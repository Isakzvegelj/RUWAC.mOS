use serde::Deserialize;
use std::{net::Ipv6Addr, path::PathBuf, process::{Command, Stdio}};

#[derive(Deserialize)]
pub struct Profile {
    pub id: String,
    pub server: String,
    pub username: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "ssh")]
    pub protocol: String,
    #[serde(default)]
    pub secret_reference: String,
    #[serde(default)]
    pub preferences: Preferences,
    #[serde(default)]
    pub password: Option<String>,
}

fn ssh() -> String { "SSH".into() }

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub identity_file: String,
    pub identity_secret_reference: String,
    pub known_hosts: String,
    pub ssh_jump_alias: String,
    pub gateway: String,
}

pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub known_host: String,
    pub identities: Vec<PathBuf>,
}

impl Profile {
    pub fn validate(&self) -> Result<(), String> {
        if self.protocol != "SSH" || self.id.is_empty() || self.id.len() > 128
            || !valid_host(&self.server) || !valid_user(&self.username) || self.port == Some(0)
        {
            return Err("Invalid SSH transfer endpoint".into());
        }
        for value in [&self.preferences.identity_file, &self.preferences.known_hosts] {
            if !value.is_empty() && (!value.starts_with('/') || value.len() > 4096 || value.chars().any(char::is_control)) {
                return Err("Invalid SSH transfer path".into());
            }
        }
        if !self.preferences.ssh_jump_alias.is_empty() {
            crate::ssh_jump::validate(&self.preferences.ssh_jump_alias)?;
        }
        Ok(())
    }

    pub fn endpoint(&self) -> Result<Endpoint, String> {
        self.validate()?;
        let mut ssh = Command::new("/usr/bin/ssh");
        ssh.arg("-G").stdin(Stdio::null()).stderr(Stdio::null());
        if let Some(port) = self.port { ssh.args(["-p", &port.to_string()]); }
        if !self.username.is_empty() { ssh.args(["-l", &self.username]); }
        let output = ssh.args(["--", &self.server]).output().map_err(|_| "OpenSSH configuration unavailable")?;
        if !output.status.success() { return Err("OpenSSH could not resolve this endpoint".into()); }
        let fields = std::str::from_utf8(&output.stdout).map_err(|_| "Invalid OpenSSH configuration output")?;
        let values = |key: &'static str| fields.lines().filter_map(move |line| {
            line.split_once(' ').filter(|(field, _)| *field == key).map(|(_, value)| value)
        });
        let host = values("hostname").next().filter(|value| valid_host(value)).ok_or("Invalid resolved SSH host")?;
        let port = values("port").next().and_then(|value| value.parse().ok()).filter(|&port| port != 0)
            .ok_or("Invalid resolved SSH port")?;
        let user = values("user").next().filter(|value| !value.is_empty() && valid_user(value))
            .ok_or("Invalid resolved SSH username")?;
        let known_host = values("hostkeyalias").next().unwrap_or(host);
        if !valid_host(known_host) { return Err("Invalid SSH host-key alias".into()); }
        // The GUI has an explicit jump field. An arbitrary ProxyCommand from
        // OpenSSH configuration cannot substitute for a verified transfer route.
        let configured_proxy = values("proxyjump").chain(values("proxycommand")).any(|value| value != "none");
        if configured_proxy && self.preferences.ssh_jump_alias.is_empty() {
            return Err("Set the SSH jump alias in the machine's transfer settings".into());
        }
        let explicit = &self.preferences.identity_file;
        let identities = if explicit.is_empty() {
            let home = std::env::var_os("HOME").map(PathBuf::from).ok_or("Home unavailable")?;
            values("identityfile").filter_map(|value| {
                if let Some(relative) = value.strip_prefix("~/") { Some(home.join(relative)) }
                else if value.starts_with('/') { Some(PathBuf::from(value)) }
                else { None }
            }).take(16).collect()
        } else {
            vec![PathBuf::from(explicit)]
        };
        Ok(Endpoint { host: host.into(), port, user: user.into(), known_host: known_host.into(), identities })
    }
}

fn valid_host(value: &str) -> bool {
    if value.contains(':') { return value.parse::<Ipv6Addr>().is_ok(); }
    !value.is_empty() && value.len() <= 253 && !value.starts_with('-')
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_user(value: &str) -> bool {
    value.len() <= 64 && !value.starts_with('-')
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
