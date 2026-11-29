mod files;
mod files_resume;
mod files_rsync;
mod profiles;
mod ssh_jump;

use profiles::Profile;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{BufRead, Read, Write},
    path::PathBuf,
    sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}},
    time::Duration,
};

#[derive(Deserialize)]
struct Request {
    profile: Profile,
    #[serde(flatten)]
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    Start { local: PathBuf, remote: PathBuf, upload: bool, overwrite: bool },
    Resume { id: String },
    Discard { id: String },
    Rsync { local: PathBuf, remote: PathBuf, upload: bool, overwrite: bool },
    Recover { id: String },
    Directory { path: PathBuf },
    List,
}

fn perform(request: Request, cancel: &AtomicBool, bytes: Arc<AtomicU64>) -> Result<Value, String> {
    let p = &request.profile;
    p.validate()?;
    if cancel.load(Ordering::Acquire) { return Err("Transfer paused".into()); }
    let result = match request.action {
        Action::Start { local, remote, upload, overwrite } => {
            let receipt = files_resume::start(p, &local, &remote, upload, overwrite, cancel, &bytes)?;
            json!({"message":format!("Verified {} bytes; resumed at {}", receipt.bytes, receipt.resumed_from),"receipt":receipt})
        }
        Action::Resume { id } => {
            let receipt = files_resume::resume(p, &id, cancel, &bytes)?;
            json!({"message":format!("Verified {} bytes; resumed at {}", receipt.bytes, receipt.resumed_from),"receipt":receipt})
        }
        Action::Discard { id } => {
            files_resume::discard(p, &id, cancel)?;
            json!({"message":"Partial transfer discarded"})
        }
        Action::Rsync { local, remote, upload, overwrite } => {
            let receipt = files_rsync::transfer(p, &local, &remote, upload, overwrite, cancel, bytes)?;
            json!({"message":format!("Verified {} bytes across {} files and {} folders", receipt.bytes, receipt.files, receipt.directories),"receipt":receipt})
        }
        Action::Recover { id } => json!({"message":files_rsync::recover(p, &id, cancel)?}),
        Action::Directory { path } => json!({"directory":files::list_directory(p, &path, cancel)?}),
        Action::List => {
            let mut jobs = Vec::new();
            for job in files_resume::list(p)? {
                jobs.push(json!({"id":job.id,"upload":job.upload,"local":job.local,"remote":job.remote,
                    "phase":job.phase,"eligible":job.eligible(p),"kind":"sftp"}));
            }
            for job in files_rsync::pending(p)? {
                jobs.push(json!({"id":job.id,"upload":job.upload,"destination":job.destination,
                    "phase":job.phase,"eligible":job.eligible(p),"kind":"rsync"}));
            }
            json!({"jobs":jobs})
        }
    };
    Ok(result)
}

fn publish(message: Value) -> bool {
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, &message).is_ok()
        && output.write_all(b"\n").is_ok() && output.flush().is_ok()
}

fn read_request() -> Result<Request, String> {
    const MAX: u64 = 65_536;
    let mut line = Vec::new();
    std::io::stdin().lock().take(MAX + 1).read_until(b'\n', &mut line)
        .map_err(|_| "Transfer request unavailable")?;
    let result = if line.len() as u64 <= MAX && line.last() == Some(&b'\n') {
        serde_json::from_slice(&line).map_err(|_| "Invalid transfer request".into())
    } else { Err("Invalid transfer request size".into()) };
    line.fill(0);
    result
}

fn main() {
    let request = match read_request() {
        Ok(request) => request,
        Err(error) => { publish(json!({"kind":"error","message":error})); return; }
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let bytes = Arc::new(AtomicU64::new(0));
    let finished = Arc::new(AtomicBool::new(false));

    let cancellation = cancel.clone();
    std::thread::spawn(move || {
        // A cancel byte or a closed pipe pauses this transfer. Closing the
        // parent process also closes the pipe and prevents an orphaned rsync.
        let _ = std::io::stdin().read(&mut [0]);
        cancellation.store(true, Ordering::Release);
    });

    let progress = {
        let (done, cancel, bytes) = (finished.clone(), cancel.clone(), bytes.clone());
        std::thread::spawn(move || {
            let mut last = 0;
            while !done.load(Ordering::Acquire) {
                let value = bytes.load(Ordering::Relaxed);
                if value != last {
                    if !publish(json!({"kind":"progress","bytes":value})) {
                        cancel.store(true, Ordering::Release);
                        break;
                    }
                    last = value;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    let result = perform(request, &cancel, bytes);
    finished.store(true, Ordering::Release);
    let _ = progress.join();
    match result {
        Ok(result) => publish(json!({"kind":"complete","result":result})),
        Err(error) => publish(json!({"kind":"error","message":error})),
    };
}
