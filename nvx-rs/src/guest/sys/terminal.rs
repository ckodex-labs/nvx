//! Safe terminal configuration, output-drain, and Linux kernel PTY operations.

use std::ffi::CString;
use std::os::fd::AsRawFd;

use nix::sys::termios::{ControlFlags, SetArg, cfmakeraw, tcdrain, tcgetattr, tcsetattr};

use super::{Errno, FileDescriptor, Mode, MountFlags, OpenFlags};

/// Configures a terminal for raw local operation.
pub(crate) fn configure_raw(descriptor: &FileDescriptor) -> Result<(), Errno> {
    let mut settings = tcgetattr(descriptor.borrowed())?;
    cfmakeraw(&mut settings);
    settings.control_flags |= ControlFlags::CLOCAL;
    tcsetattr(descriptor.borrowed(), SetArg::TCSANOW, &settings)
}

/// Waits until all terminal output queued on `descriptor` has been transmitted.
pub(crate) fn drain(descriptor: &FileDescriptor) -> Result<(), Errno> {
    tcdrain(descriptor.borrowed())
}

/// Ensures `devpts` is mounted at `/dev/pts` so `/dev/ptmx` can allocate PTY slaves.
#[cfg(target_os = "linux")]
fn ensure_devpts_mounted() -> Result<(), Errno> {
    if super::path_exists(c"/dev/pts/ptmx") {
        return Ok(());
    }
    match super::create_directory(c"/dev/pts", Mode::from_bits_retain(0o755)) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(error) => return Err(error),
    }
    let flags = MountFlags::MS_NOSUID | MountFlags::MS_NOEXEC;
    // SAFETY: all pointers are valid NUL-terminated C strings passed to mount(2).
    let rc = unsafe {
        nix::libc::mount(
            c"devpts".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            flags.bits(),
            c"mode=620,ptmxmode=0666".as_ptr().cast(),
        )
    };
    if rc == 0 || Errno::last() == Errno::EBUSY {
        Ok(())
    } else {
        Err(Errno::last())
    }
}

/// Sets the PTY window size (`TIOCSWINSZ`) on `master`.
pub(crate) fn set_window_size(master: &FileDescriptor, cols: u16, rows: u16) -> Result<(), Errno> {
    if cols == 0 || rows == 0 {
        return Err(Errno::EINVAL);
    }
    let winsize = nix::libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `master` is a live owned descriptor and `winsize` is initialized on the stack.
    let rc = unsafe {
        nix::libc::ioctl(
            master.raw(),
            nix::libc::TIOCSWINSZ as _,
            &winsize as *const nix::libc::winsize,
        )
    };
    if rc == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Queries the PTY window size (`TIOCGWINSZ`) as `(cols, rows)`.
#[cfg(test)]
pub(crate) fn get_window_size(fd: &FileDescriptor) -> Result<(u16, u16), Errno> {
    let mut winsize = nix::libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `fd` is a live owned descriptor and `winsize` is valid stack storage.
    let rc = unsafe {
        nix::libc::ioctl(
            fd.raw(),
            nix::libc::TIOCGWINSZ as _,
            &mut winsize as *mut nix::libc::winsize,
        )
    };
    if rc == 0 {
        Ok((winsize.ws_col, winsize.ws_row))
    } else {
        Err(Errno::last())
    }
}

/// Allocates a Linux kernel PTY `(master, slave)` pair owned by `uid:gid` sized `cols x rows`.
#[cfg(target_os = "linux")]
pub(crate) fn open_pty(
    cols: u16,
    rows: u16,
    uid: u32,
    gid: u32,
) -> Result<(FileDescriptor, FileDescriptor), Errno> {
    let _ = ensure_devpts_mounted();
    let flags = OpenFlags::O_RDWR | OpenFlags::O_NOCTTY | OpenFlags::O_CLOEXEC;
    let master = super::open(c"/dev/ptmx", flags, Mode::empty())
        .or_else(|_| super::open(c"/dev/pts/ptmx", flags, Mode::empty()))?;
    let unlock: nix::libc::c_int = 0;
    // SAFETY: `master` is an open PTY master descriptor and `unlock` is a valid stack int.
    if unsafe {
        nix::libc::ioctl(
            master.raw(),
            nix::libc::TIOCSPTLCK as _,
            &unlock as *const nix::libc::c_int,
        )
    } != 0
    {
        return Err(Errno::last());
    }
    let mut pty_num: nix::libc::c_uint = 0;
    // SAFETY: `master` is an open PTY master descriptor and `pty_num` is a valid stack uint.
    if unsafe {
        nix::libc::ioctl(
            master.raw(),
            nix::libc::TIOCGPTN as _,
            &mut pty_num as *mut nix::libc::c_uint,
        )
    } != 0
    {
        return Err(Errno::last());
    }
    let slave_path = CString::new(format!("/dev/pts/{pty_num}")).map_err(|_| Errno::EINVAL)?;
    let _ = super::chown(&slave_path, uid, gid);
    let _ = super::chmod(&slave_path, Mode::from_bits_retain(0o620));
    let slave = super::open(&slave_path, flags, Mode::empty())?;
    let _ = set_window_size(&master, cols.max(1), rows.max(1));
    let _ = master.borrowed().as_raw_fd();
    Ok((master, slave))
}

/// Non-Linux fallback for host unit-test compilation (guest binaries always target Linux).
#[cfg(not(target_os = "linux"))]
pub(crate) fn open_pty(
    _cols: u16,
    _rows: u16,
    _uid: u32,
    _gid: u32,
) -> Result<(FileDescriptor, FileDescriptor), Errno> {
    Err(Errno::ENOTSUP)
}
