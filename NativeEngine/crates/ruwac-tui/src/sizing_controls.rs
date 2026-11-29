use super::{Confirmation, Connection, Mode, call};
use serde_json::{Value, json};
use std::io;

// This pair is enabled only for the bundled TUI started by the Mac Sessions view.
pub(super) const OPEN: &[u8] = b"\x1b]7779;sizing-menu\x07";
pub(super) const READY: &[u8] = b"\x1b]7779;sizing-ready\x07";

pub(super) enum Action {
    Claim {
        generation: String,
        takeover: bool,
    },
    Release,
}

impl Action {
    pub(super) fn apply(self, connection: &mut Connection, session: &str) -> io::Result<()> {
        match self {
            Self::Claim {
                generation,
                takeover,
            } => {
                call(
                    connection,
                    "session.sizeClaim",
                    json!({"session":session,"expected_generation":generation,"takeover":takeover}),
                )
                .map_err(|error| {
                    if serde_json::from_str::<Value>(&error.to_string())
                        .is_ok_and(|reply| reply["code"] == "SIZE_STALE")
                    {
                        io::Error::other("Sizing changed. Open the confirmation again.")
                    } else {
                        error
                    }
                })?;
                if let Some((rows, cols)) = connection.viewport {
                    call(connection, "client.resize", json!({"rows":rows,"cols":cols}))?;
                }
            }
            Self::Release => {
                call(connection, "session.sizeRelease", json!({"session":session}))?;
            }
        }
        Ok(())
    }
}

fn status(connection: &mut Connection, session: &str) -> io::Result<Value> {
    let current = call(connection, "session.size", json!({"session":session}))?;
    if current["policy"] != "controller_owned" {
        return Err(io::Error::other("This session uses legacy sizing"));
    }
    Ok(current)
}

fn generation(current: &Value) -> io::Result<&str> {
    current["generation"]
        .as_str()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| io::Error::other("Sizing generation unavailable"))
}

pub(super) fn claim(connection: &mut Connection, session: &str) -> io::Result<()> {
    let current = status(connection, session)?;
    Action::Claim {
        generation: generation(&current)?.to_owned(),
        takeover: false,
    }
    .apply(connection, session)
}

pub(super) fn prompt(
    connection: &mut Connection,
    session: &str,
    take_only: bool,
) -> io::Result<Mode> {
    let current = status(connection, session)?;
    let generation = generation(&current)?;
    let owner = connection.sizing_lease.as_deref() == Some(generation);
    let (label, action) = if owner {
        if take_only {
            return Err(io::Error::other("This terminal already controls sizing"));
        }
        ("Release sizing control", Action::Release)
    } else {
        let takeover = current["controller_present"]
            .as_bool()
            .ok_or_else(|| io::Error::other("Sizing controller state unavailable"))?;
        (
            if takeover {
                "Replace the sizing controller"
            } else {
                "Take sizing control"
            },
            Action::Claim {
                generation: generation.to_owned(),
                takeover,
            },
        )
    };
    Ok(Mode::Confirm {
        action: Confirmation::Sizing(action),
        label: format!("{label} ({}×{})", current["cols"], current["rows"]),
    })
}
