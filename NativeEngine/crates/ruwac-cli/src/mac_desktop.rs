use std::{
    ffi::OsStr,
    io,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

pub(super) struct Desktop {
    bundle: PathBuf,
    executable: PathBuf,
}

impl Desktop {
    pub(super) fn installed() -> Option<Self> {
        if std::env::var_os("RUWAC_GUI_ENTRY").is_some() {
            return None;
        }
        let binary = std::env::current_exe().ok()?.canonicalize().ok()?;
        let helpers = binary.parent().filter(|path| path.ends_with("Helpers"))?;
        let contents = helpers.parent().filter(|path| path.ends_with("Contents"))?;
        let bundle = contents.parent().filter(|path| path.extension() == Some(OsStr::new("app")))?;
        let executable = contents.join("MacOS/RUWAC");
        executable.is_file().then(|| Self {
            bundle: bundle.to_path_buf(),
            executable,
        })
    }

    pub(super) fn default_socket() -> PathBuf {
        PathBuf::from(format!(
            "/tmp/ruwac-macos-{}/control.sock",
            unsafe { libc::geteuid() }
        ))
    }

    pub(super) fn gui(&self, requested: Option<&Path>, explicit: bool, options: &[String]) -> io::Result<()> {
        match options {
            [flag] if flag == "--help" => {
                println!("Usage: ruwac [--socket PRIVATE_SOCKET] gui [--session SESSION_ID]... [--show-machines] [--new-instance] [--allow-workspace-control] [--allow-rdp-control]");
                return Ok(());
            }
            [flag] if flag == "--version" => {
                return Err(Command::new("/usr/libexec/PlistBuddy")
                    .args(["-c", "Print :CFBundleDisplayName"])
                    .arg(self.bundle.join("Contents/Info.plist"))
                    .exec());
            }
            _ => (),
        }
        let options = GuiOptions::parse(options)?;
        if explicit && options.socket.is_some() {
            return Err(io::Error::other("duplicate GUI socket"));
        }
        let requested = options.socket.as_deref().or(requested);
        if requested.is_some_and(|socket| !socket.is_absolute()) {
            return Err(io::Error::other("The macOS GUI requires an absolute private socket"));
        }
        if requested.is_none() && options.sessions.is_empty() && options.other.is_empty() && !options.fresh {
            return Err(Command::new("/usr/bin/open").arg("-a").arg(&self.bundle).exec());
        }

        let base = Self::default_socket();
        let socket = if let Some(requested) = requested {
            if options.sessions.is_empty() {
                super::startup::ensure(requested)?;
            } else {
                require_sessions(requested, &options.sessions)?;
            }
            requested.to_path_buf()
        } else if options.sessions.is_empty() {
            let history = standard_history(&base)?;
            let route = super::engine::route_for_desktop(&base, &history)?;
            PathBuf::from(route["socket"].as_str().ok_or_else(missing_socket)?)
        } else {
            let order = super::engine::lookup_order(&base);
            let first = super::find_session(&order, Some(&options.sessions[0])).map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("The requested local session is unavailable"))?;
            require_sessions(&first, &options.sessions)?;
            first
        };
        self.launch(&socket, &options)
    }

    pub(super) fn engine_gui(&self, requested: Option<&Path>) -> io::Result<()> {
        let base = Self::default_socket();
        let current = requested.unwrap_or(&base);
        let report = if current == base {
            let history = standard_history(&base)?;
            super::engine::start_desktop_separate(current, &history)?
        } else {
            super::engine::start_separate(current)?
        };
        let socket = report["engine"]["socket"].as_str().ok_or_else(missing_socket)?;
        self.launch(Path::new(socket), &GuiOptions::default())
    }

    fn launch(&self, socket: &Path, options: &GuiOptions) -> io::Result<()> {
        super::startup::connect(socket)?;
        let mut command = Command::new(&self.executable);
        command.args(["--ruwac-cli", "--socket"]).arg(socket);
        for id in &options.sessions {
            command.args(["--session", id]);
        }
        command.args(&options.other);
        Err(command.exec())
    }
}

#[derive(Default)]
struct GuiOptions {
    sessions: Vec<String>,
    socket: Option<PathBuf>,
    other: Vec<String>,
    fresh: bool,
}

impl GuiOptions {
    fn parse(args: &[String]) -> io::Result<Self> {
        let mut options = Self::default();
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--socket" => {
                    let socket = args.next().map(PathBuf::from).filter(|path| path.is_absolute())
                        .ok_or_else(|| io::Error::other("--socket requires an absolute private path"))?;
                    if options.socket.replace(socket).is_some() {
                        return Err(io::Error::other("duplicate GUI socket"));
                    }
                }
                "--session" => {
                    let id = args.next().filter(|id| ruwac_protocol::valid_id(id, "session"))
                        .ok_or_else(|| io::Error::other("--session requires a RUWAC session ID"))?;
                    if options.sessions.len() >= 64 || options.sessions.contains(id) {
                        return Err(io::Error::other("duplicate session or workspace view limit"));
                    }
                    options.sessions.push(id.clone());
                }
                "--new-instance" => options.fresh = true,
                "--show-machines" | "--allow-workspace-control" | "--allow-rdp-control" => {
                    if options.other.contains(flag) {
                        return Err(io::Error::other("duplicate GUI option"));
                    }
                    options.other.push(flag.clone());
                }
                _ => return Err(io::Error::other("unknown option for the macOS GUI")),
            }
        }
        Ok(options)
    }
}

fn standard_history(base: &Path) -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("An absolute home directory is required"))?;
    let support = home.join("Library/Application Support/RUWAC");
    std::fs::create_dir_all(&support)?;
    let directory = support.join("Engine");
    super::engine::private_directory(&directory)?;
    super::engine::private_directory(base.parent().ok_or_else(missing_socket)?)?;
    Ok(directory.join("history.json"))
}

fn require_sessions(socket: &Path, sessions: &[String]) -> io::Result<()> {
    let reply = super::rpc_quiet(socket, &ruwac_protocol::request("session.list", serde_json::json!({})))?;
    let listed = reply["result"].as_array().ok_or_else(|| io::Error::other("Invalid session list"))?;
    if sessions.iter().all(|id| listed.iter().any(|row| row["id"] == id.as_str())) {
        Ok(())
    } else {
        Err(io::Error::other("The requested sessions must exist on the same selected engine"))
    }
}

fn missing_socket() -> io::Error {
    io::Error::other("The selected engine socket is unavailable")
}
