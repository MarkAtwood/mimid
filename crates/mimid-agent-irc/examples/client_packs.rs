//! Write the IRC client packs' generated command tables.
//!
//! Without arguments the example rewrites the committed files under
//! `clients/irc`. `--check` writes nothing and exits non-zero if any
//! committed file is missing or differs. Cargo never runs this example
//! as part of a build.

#![forbid(unsafe_code)]

use std::path::Path;

use mimid_agent_irc::client_pack;

fn main() {
    let check = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => {
            eprintln!("usage: client_packs [--check]");
            std::process::exit(2);
        }
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc");
    let mut stale = Vec::new();
    for artifact in client_pack::artifacts() {
        let path = root.join(artifact.path);
        if check {
            match std::fs::read_to_string(&path) {
                Ok(committed) if committed == artifact.contents => {}
                Ok(_) => stale.push(format!("{} is stale", path.display())),
                Err(error) => stale.push(format!("{}: {error}", path.display())),
            }
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .unwrap_or_else(|error| panic!("creating {}: {error}", parent.display()));
        }
        std::fs::write(&path, artifact.contents)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        println!("wrote {}", path.display());
    }
    if !stale.is_empty() {
        for problem in stale {
            eprintln!("{problem}");
        }
        eprintln!("run `cargo run -p mimid-agent-irc --example client_packs` to regenerate");
        std::process::exit(1);
    }
    if check {
        println!("all IRC client-pack artifacts are current");
    }
}
