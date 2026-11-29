//! Kernel-verified local peer and process identity on each supported Unix.
use std::{io, os::fd::{AsRawFd, FromRawFd}, os::unix::{ffi::OsStrExt, net::UnixStream}, path::Path};

pub fn same_user_peer(stream: &UnixStream) -> io::Result<u32> {
    let pid = peer(stream)?;
    u32::try_from(pid)
        .ok()
        .filter(|&value| value > 0)
        .ok_or_else(|| io::Error::other("Local peer process identity rejected"))
}

#[cfg(target_os = "linux")]
fn peer(stream: &UnixStream) -> io::Result<libc::pid_t> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(), &mut length,
        )
    };
    if result != 0 || credentials.uid != unsafe { libc::geteuid() } {
        return Err(io::Error::other("Local peer owner rejected"));
    }
    Ok(credentials.pid)
}

#[cfg(target_os = "macos")]
fn peer(stream: &UnixStream) -> io::Result<libc::pid_t> {
    let fd = stream.as_raw_fd();
    let (mut uid, mut gid) = (0, 0);
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 || uid != unsafe { libc::geteuid() } {
        return Err(io::Error::other("Local peer owner rejected"));
    }
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&mut pid as *mut libc::pid_t).cast(), &mut length)
    };
    if result != 0 || length as usize != std::mem::size_of_val(&pid) {
        return Err(io::Error::other("Local peer process identity unavailable"));
    }
    Ok(pid)
}

#[cfg(target_os = "macos")]
pub mod mac {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::PathBuf};

    pub struct Process {
        pub parent: u32,
        pub group: u32,
        pub start: u64,
        pub command: String,
    }

    pub fn process(pid: u32) -> Option<Process> {
        let id = i32::try_from(pid).ok().filter(|value| *value > 0)?;
        let mut result: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = i32::try_from(std::mem::size_of_val(&result)).ok()?;
        let bytes = unsafe { libc::proc_pidinfo(id, libc::PROC_PIDTBSDINFO, 0, (&mut result as *mut libc::proc_bsdinfo).cast(), size) };
        if bytes != size || result.pbi_pid != pid || result.pbi_uid != unsafe { libc::geteuid() } {
            return None;
        }
        let command = result.pbi_name.iter().take_while(|byte| **byte != 0).map(|byte| *byte as u8).collect::<Vec<_>>();
        Some(Process {
            parent: result.pbi_ppid,
            group: result.pbi_pgid,
            start: result.pbi_start_tvsec.checked_mul(1_000_000)?.checked_add(result.pbi_start_tvusec)?,
            command: String::from_utf8_lossy(&command).into_owned(),
        })
    }

    pub fn executable(pid: u32) -> Option<PathBuf> {
        let first = process(pid)?.start;
        let mut name = [0u8; 4096];
        let length = unsafe { libc::proc_pidpath(i32::try_from(pid).ok()?, name.as_mut_ptr().cast(), name.len() as u32) };
        if length <= 0 || first != process(pid)?.start {
            return None;
        }
        Some(PathBuf::from(OsStr::from_bytes(name.split(|byte| *byte == 0).next()?)))
    }

    pub fn directory(pid: u32) -> Option<PathBuf> {
        let start = process(pid)?.start;
        let mut vnode: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
        let size = i32::try_from(std::mem::size_of_val(&vnode)).ok()?;
        let count = unsafe {
            libc::proc_pidinfo(i32::try_from(pid).ok()?, libc::PROC_PIDVNODEPATHINFO, 0, (&mut vnode as *mut libc::proc_vnodepathinfo).cast(), size)
        };
        if count != size || start != process(pid)?.start { return None; }
        let bytes = vnode.pvi_cdir.vip_path.iter().flatten().take_while(|byte| **byte != 0)
            .map(|byte| *byte as u8).collect::<Vec<_>>();
        if bytes.is_empty() { return None; }
        Some(PathBuf::from(OsStr::from_bytes(&bytes)))
    }

    pub fn children(pid: u32) -> Vec<u32> {
        let Ok(pid) = i32::try_from(pid) else { return Vec::new(); };
        let mut children = [0i32; 32];
        let bytes = unsafe { libc::proc_listchildpids(pid, children.as_mut_ptr().cast(), std::mem::size_of_val(&children) as i32) };
        let entries = (bytes.max(0) as usize / std::mem::size_of::<i32>()).min(children.len());
        children[..entries].iter().filter_map(|child| u32::try_from(*child).ok()).filter(|child| *child > 0).collect()
    }
}

/// A full listen backlog must not stall the TUI's input loop.
pub fn connect_nonblocking(path: &Path) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::other("PNG handoff socket path rejected"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (out, byte) in address.sun_path.iter_mut().zip(bytes) {
        *out = *byte as libc::c_char;
    }
    #[cfg(target_os = "linux")]
    let socket_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let socket_type = libc::SOCK_STREAM;
    let fd = unsafe { libc::socket(libc::AF_UNIX, socket_type, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = u8::try_from(length).map_err(io::Error::other)?;
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        stream.set_nonblocking(true)?;
    }

    if unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(any(test, feature = "test-support"))]
pub fn fill_test_backlog(path: &Path) -> Vec<UnixStream> {
    let mut clients = Vec::new();
    for _ in 0..32 {
        match connect_nonblocking(path) {
            Ok(stream) => clients.push(stream),
            Err(error) => {
                assert!(matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::ECONNREFUSED)), "{error}");
                assert!(!clients.is_empty());
                return clients;
            }
        }
    }
    panic!("fixture failed to fill the socket backlog");
}
