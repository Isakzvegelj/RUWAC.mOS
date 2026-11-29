use std::{env, fs, path::PathBuf};

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let manifest = env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory");
    let project = PathBuf::from(manifest).join("../../../project.yml");
    println!("cargo:rerun-if-changed={}", project.display());
    let yaml = match fs::read_to_string(&project) {
        Ok(yaml) => yaml,
        // A standalone NativeEngine checkout carries the core version only.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("read Mac project version: {error}"),
    };
    let mut revisions = yaml.lines().filter_map(|line| {
        line.trim().strip_prefix("RUWAC_PORT_REVISION:").and_then(|value| {
            value.trim().strip_prefix('"')?.strip_suffix('"')
        })
    });
    let revision = revisions
        .next()
        .filter(|text| !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse::<u32>().ok())
        .filter(|number| *number > 0)
        .expect("project.yml must have a positive RUWAC_PORT_REVISION");
    assert!(revisions.next().is_none(), "multiple RUWAC_PORT_REVISION settings");
    println!("cargo:rustc-env=RUWAC_BUILD_MAC_PORT_REVISION={revision}");
}
