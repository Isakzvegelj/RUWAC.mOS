//! Offer a staged PNG to the exact local RUWAC client in a selected outer pane.
use ruwac_protocol::{Request, request, valid_id};
use ruwac_pty::{attachment, image_offer as handoff};
use serde_json::{Value, json};
use std::{io, os::fd::AsRawFd, path::PathBuf};

#[cfg(target_os = "macos")]
fn executable(pid: u32) -> Option<PathBuf> {
    ruwac_pty::platform::mac::executable(pid)
}

#[cfg(target_os = "linux")]
fn executable(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

fn local_client(process: handoff::Process) -> bool {
    executable(process.pid)
        .and_then(|path| path.file_name().map(|name| name == "ruwac" || name == "ruwac (deleted)"))
        .unwrap_or(false)
        && process.live()
}

/// The desktop holds the pipe open only while the original input context is current.
fn control_active(fd: i32) -> bool {
    let mut event = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut event, 1, 0) == 0 }
}

pub fn offer(
    pane: &str,
    expected_pid: u32,
    path: &str,
    call: &impl Fn(&Request) -> io::Result<Value>,
) -> io::Result<Value> {
    if !valid_id(pane, "pane") {
        return Err(io::Error::other("Explicit outer pane required for PNG handoff"));
    }
    let control = io::stdin();
    let mut descriptor: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(control.as_raw_fd(), &mut descriptor) } != 0
        || descriptor.st_mode & libc::S_IFMT != libc::S_IFIFO
    {
        return Err(io::Error::other("PNG handoff requires a live local control pipe"));
    }
    let active = || control_active(control.as_raw_fd());
    let expected = handoff::Process::read(expected_pid)?;
    let outer_current = || -> io::Result<()> {
        let job = call(&request("job.query", json!({"pane":pane})))?;
        let job = &job["result"];
        if !active() || !local_client(expected) || job["pane"] != pane || job["selected"] != true
            || job["pane_ended"] != false || job["foreground"]["pid"].as_u64() != Some(u64::from(expected_pid))
        {
            return Err(io::Error::other("The local nested RUWAC target or focus changed"));
        }
        Ok(())
    };

    outer_current()?;
    attachment::validate_file(path)?;
    let listener = handoff::Offer::new(expected)?;
    outer_current()?;
    // This is only the native key used to claim the file offer. The outer pane
    // never receives the file path or a submit key.
    let reply = call(&request("pane.sendText", json!({"pane":pane,"text":"\u{16}"})))?;
    if reply["result"]["queued_bytes"] != 1 {
        return Err(io::Error::other("The nested RUWAC pane could not receive Ctrl+V"));
    }
    let mut stream = listener.accept(active)?.ok_or_else(|| {
        io::Error::other("The inner RUWAC client did not claim the PNG. Check the draft before trying again")
    })?;
    let claim: Value = serde_json::from_slice(&handoff::receive(&mut stream, active)?)?;
    if claim != json!({"version":1,"kind":"local-image"}) {
        return Err(io::Error::other("PNG handoff request rejected"));
    }
    outer_current()?;
    if !handoff::consumer_live(&stream) {
        return Err(io::Error::other("The inner RUWAC client revoked the PNG claim"));
    }
    handoff::send(&mut stream, &serde_json::to_vec(&json!({"version":1,"path":path}))?)?;
    let receipt: Value = serde_json::from_slice(&handoff::receive(&mut stream, active)?)?;
    if receipt["version"] != 1 || receipt["queued"] != true || receipt["submitted"] != false {
        return Err(io::Error::other("PNG handoff receipt rejected"));
    }
    Ok(json!({"pane":pane,"queued":true,"submitted":false,"local_nested_handoff":true}))
}
