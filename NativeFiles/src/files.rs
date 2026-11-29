use crate::profiles::Profile;
use sha2::{Digest, Sha256};
use serde_json::{Value, json};
use ssh2::{CheckResult, KnownHostFileKind, Session};
use std::{
    fs::OpenOptions,
    io::Read,
    net::{TcpStream, ToSocketAddrs},
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

pub(super) fn error(_: impl std::fmt::Display) -> String {
    "SFTP operation failed (connection, permissions or server error)".into()
}

pub(super) fn list_directory(p: &Profile, path: &Path, cancel: &AtomicBool) -> Result<Value, String> {
    let session = connect(p)?;
    let sftp = session.sftp().map_err(error)?;
    let path = path.strip_prefix("~").unwrap_or(path);
    let directory = remote_path(&sftp, path, false)?;
    let mut handle = sftp.opendir(&directory).map_err(error)?;
    let started = std::time::Instant::now();
    let mut rows = Vec::new();
    let mut truncated = false;
    loop {
        if cancel.load(Ordering::Relaxed) || started.elapsed() > Duration::from_secs(15) {
            return Err("Directory listing cancelled or timed out".into());
        }
        match handle.readdir() {
            Ok((entry, info)) => {
                let Some(name) = entry.file_name().and_then(|name| name.to_str()) else { continue };
                if name == "." || name == ".." { continue; }
                if rows.len() == 1000 { truncated = true; break; }
                let kind = info.perm.unwrap_or_default() & 0o170000;
                let folder = kind == 0o040000;
                let link = kind == 0o120000;
                let size = info.size.filter(|&bytes| kind == 0o100000 && bytes <= i64::MAX as u64);
                rows.push((!folder, name.to_lowercase(), json!({
                    "name":name,"directory":folder,"link":link,"size":size
                })));
            }
            Err(err) if matches!(err.code(), ssh2::ErrorCode::SFTP(1) | ssh2::ErrorCode::Session(-16)) => break,
            Err(err) => return Err(error(err)),
        }
    }
    rows.sort_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
    Ok(json!({
        "path":directory,
        "parent":directory.parent().unwrap_or(Path::new("/")),
        "entries":rows.into_iter().map(|row| row.2).collect::<Vec<_>>(),
        "truncated":truncated
    }))
}

pub(super) fn connect(p: &Profile) -> Result<Session, String> {
    connect_checked(p, None)
}

pub(super) fn connect_original(p: &Profile, original: &str) -> Result<Session, String> {
    connect_checked(p, Some(original))
}

pub(super) fn connect_checked(p: &Profile, original: Option<&str>) -> Result<Session, String> {
    let endpoint = p.endpoint()?;
    let mut session = Session::new().map_err(error)?;
    if p.preferences.ssh_jump_alias.is_empty() {
        let addresses = (endpoint.host.as_str(), endpoint.port).to_socket_addrs().map_err(error)?;
        let tcp = addresses.take(4).find_map(|address| TcpStream::connect_timeout(&address, Duration::from_secs(5)).ok())
            .ok_or("SSH address is unavailable")?;
        tcp.set_read_timeout(Some(Duration::from_secs(5))).map_err(error)?;
        tcp.set_write_timeout(Some(Duration::from_secs(5))).map_err(error)?;
        session.set_tcp_stream(tcp);
        session.set_timeout(5000);
    } else {
        session.set_tcp_stream(crate::ssh_jump::open(
            &p.preferences.ssh_jump_alias, &endpoint.host, endpoint.port,
        )?);
        session.set_timeout(15000);
    }
    session.handshake().map_err(|_| "SSH or gateway handshake failed; verify trust and reachability")?;
    session.set_timeout(5000);
    let (key, _) = session.host_key().ok_or("SSH host key unavailable")?;
    if original.is_some_and(|expected| format!("{:x}", Sha256::digest(key)) != expected) {
        return Err("Original SSH host key changed; pending work cannot authenticate to a different server".into());
    }

    let trust = if p.preferences.known_hosts.is_empty() {
        PathBuf::from(std::env::var_os("HOME").ok_or("Home unavailable")?).join(".ssh/known_hosts")
    } else {
        PathBuf::from(&p.preferences.known_hosts)
    };
    let mut known = session.known_hosts().map_err(error)?;
    known.read_file(&trust, KnownHostFileKind::OpenSSH)
        .map_err(|_| "Known hosts are unavailable; verify the server before connecting")?;
    let result = if endpoint.known_host == endpoint.host {
        known.check_port(&endpoint.host, endpoint.port, key)
    } else {
        known.check(&endpoint.known_host, key)
    };
    match result {
        CheckResult::Match => (),
        CheckResult::Mismatch => return Err("SSH host key changed; verify it with the host owner before updating trust".into()),
        _ => return Err("Unknown SSH host key; verify its fingerprint before transferring files".into()),
    }

    if let Some(password) = &p.password {
        session.userauth_password(&endpoint.user, password).map_err(|_| "SSH server password rejected")?;
    } else {
        for identity in &endpoint.identities {
            if try_identity(&session, &endpoint.user, identity).is_ok() { break; }
        }
        if !session.authenticated() {
            session.userauth_agent(&endpoint.user)
                .map_err(|_| "SSH authentication failed; provide an identity or unlock the key in your SSH agent")?;
        }
    }
    if !session.authenticated() { return Err("SSH authentication rejected".into()); }
    Ok(session)
}

fn try_identity(session: &Session, user: &str, path: &Path) -> Result<(), String> {
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path).map_err(error)?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file() && metadata.len() <= 1_048_576) {
        return Err("Invalid private identity file".into());
    }
    let mut bytes = Vec::new();
    (&mut file).take(1_048_577).read_to_end(&mut bytes).map_err(error)?;
    let result = if bytes.len() <= 1_048_576 {
        std::str::from_utf8(&bytes).map_err(error)
            .and_then(|key| session.userauth_pubkey_memory(user, None, key, None).map_err(error))
    } else {
        Err("SSH identity exceeds input limit".into())
    };
    bytes.fill(0);
    result
}
pub(super) fn remote_path(
    sftp: &ssh2::Sftp,
    path: &Path,
    allow_missing: bool,
) -> Result<PathBuf, String> {
    if path.as_os_str().len() > 4096
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.to_string_lossy().contains('\0')
    {
        return Err("Invalid remote path".into());
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        sftp.realpath(Path::new(".")).map_err(error)?.join(path)
    };
    let mut current = PathBuf::from("/");
    let parts: Vec<_> = absolute.components().collect();
    for (i, c) in parts.iter().enumerate() {
        if matches!(c, Component::RootDir | Component::CurDir) {
            continue;
        }
        current.push(c.as_os_str());
        match sftp.lstat(&current) {
            Ok(stat) => {
                if stat.perm.is_some_and(|p| p & 0o170000 == 0o120000) {
                    return Err(
                        "Remote symlink paths require a verified real directory; transfer refused"
                            .into(),
                    );
                }
            }
            Err(e)
                if allow_missing
                    && i == parts.len() - 1
                    && e.code() == ssh2::ErrorCode::SFTP(2) =>
            {
                ()
            }
            Err(e) => return Err(error(e)),
        }
    }
    Ok(absolute)
}
