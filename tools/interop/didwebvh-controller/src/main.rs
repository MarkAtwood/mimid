//! mimid-didwebvh-controller: a did:webvh controller for test people, over
//! `mls_didwebvh::controller` (draft-atwood-mls-didwebvh-credential).
//! INVENTED, NOT FROM SPEC: the commands, the state file and its format are
//! this tool's own.
//!
//! ```text
//! mimid-didwebvh-controller create <state> <log> --domain D --path P \
//!     --user <mimi user URI> --device <hex Ed25519 key>...
//! mimid-didwebvh-controller devices <state> <log> --device <hex key>...
//! mimid-didwebvh-controller show <state>
//! ```
//!
//! `create` makes a DID `did:webvh:<scid>:<D>:<P>` with one update key,
//! whose DID document lists the devices and has the user's URI in
//! `alsoKnownAs` (decision mimid-1wgh.4.81.21). `devices` appends an entry
//! listing exactly the devices given, to add or revoke one. Both write the
//! `did.jsonl` to `<log>` by renaming a temporary file into place, which is
//! what the agent's `[did_webvh] log_file` watch expects.
//!
//! `mls_didwebvh::controller::DidLog` cannot be read back from a
//! `did.jsonl`, so `<state>` keeps what rebuilds it: the update key's seed,
//! the DID's domain, path and `alsoKnownAs`, and each entry's time and
//! devices. Ed25519 signatures and JCS are deterministic, so replaying the
//! state rebuilds the same bytes; `devices` checks that against `<log>`
//! before appending, and refuses if they differ.
//!
//! # Limitations
//!
//! - The state file holds the update key's seed in the clear; it is
//!   written 0600 and refused if it already exists. Anyone who reads it
//!   controls the DID.
//! - One update key, no pre-rotation (`nextKeyHashes`), no witnesses.
//! - The seed comes from `/dev/urandom`, so this runs on Unix only.
//! - The controller takes a single path segment (ASCII letters, digits,
//!   `-` and `.`), so the DID resolves to `https://<D>/<P>/did.jsonl`.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail, ensure};
use mls_didwebvh::PublicKey;
use mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use serde::{Deserialize, Serialize};

/// What rebuilds a DID's log.
#[derive(Serialize, Deserialize)]
struct State {
    /// The update key's RFC 8032 private key, hex.
    seed: String,
    domain: String,
    path: String,
    also_known_as: Vec<String>,
    entries: Vec<Entry>,
}

/// One log entry: its `versionTime` and the devices its DID document lists.
#[derive(Serialize, Deserialize)]
struct Entry {
    time: String,
    /// Ed25519 public keys, hex.
    devices: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("create") => create(&args[1..]),
        Some("devices") => devices(&args[1..]),
        Some("show") => show(&args[1..]),
        _ => bail!(
            "usage: mimid-didwebvh-controller create <state> <log> --domain D --path P \
             --user URI --device HEX... | devices <state> <log> --device HEX... | show <state>"
        ),
    }
}

/// `--name value` options after the positional arguments; `--device` may
/// repeat.
fn options(args: &[String]) -> anyhow::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(name) = it.next() {
        let name = name
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("expected an option, got {name}"))?;
        let value = it.next().ok_or_else(|| anyhow!("--{name} needs a value"))?;
        out.push((name.to_owned(), value.clone()));
    }
    Ok(out)
}

fn one(options: &[(String, String)], name: &str) -> anyhow::Result<String> {
    let mut found = options.iter().filter(|(n, _)| n == name);
    let value = found.next().ok_or_else(|| anyhow!("--{name} is required"))?;
    ensure!(found.next().is_none(), "--{name} given twice");
    Ok(value.1.clone())
}

fn device_list(options: &[(String, String)]) -> anyhow::Result<Vec<String>> {
    let devices: Vec<String> = options
        .iter()
        .filter(|(n, _)| n == "device")
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect();
    ensure!(!devices.is_empty(), "at least one --device is required");
    for d in &devices {
        key(d)?;
    }
    for (n, _) in options {
        ensure!(
            ["device", "domain", "path", "user"].contains(&n.as_str()),
            "unknown option --{n}"
        );
    }
    Ok(devices)
}

fn key(hex_key: &str) -> anyhow::Result<PublicKey> {
    let bytes = hex::decode(hex_key).with_context(|| format!("device {hex_key}: not hex"))?;
    PublicKey::try_from(bytes.as_slice())
        .map_err(|_| anyhow!("device {hex_key}: an Ed25519 key is 32 bytes, not {}", bytes.len()))
}

fn signer(state: &State) -> anyhow::Result<UpdateKey> {
    let seed: [u8; 32] = hex::decode(&state.seed)?
        .try_into()
        .map_err(|_| anyhow!("the state's seed is not 32 bytes"))?;
    Ok(UpdateKey::from_seed(&seed))
}

/// The log `state` describes, rebuilt entry by entry.
fn rebuild(state: &State) -> anyhow::Result<DidLog> {
    let signer = signer(state)?;
    let (first, rest) = state
        .entries
        .split_first()
        .ok_or_else(|| anyhow!("the state has no entries"))?;
    let keys = |e: &Entry| e.devices.iter().map(|d| key(d)).collect::<anyhow::Result<Vec<_>>>();
    let mut log = DidLog::create_also_known_as(
        &state.domain,
        &state.path,
        &first.time,
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &keys(first)?,
        &state.also_known_as,
    )
    .map_err(|e| anyhow!("the first entry: {e}"))?;
    for entry in rest {
        log.append(&entry.time, &Parameters::default(), &signer, &keys(entry)?)
            .map_err(|e| anyhow!("the entry at {}: {e}", entry.time))?;
    }
    Ok(log)
}

/// Now as a did:webvh `versionTime`: RFC 3339 UTC, whole seconds.
fn now() -> anyhow::Result<String> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = i64::try_from(days)? + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

fn write_log(path: &Path, log: &DidLog) -> anyhow::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, log.did_log()).with_context(|| temporary.display().to_string())?;
    fs::rename(&temporary, path).with_context(|| path.display().to_string())?;
    Ok(())
}

fn save(path: &Path, state: &State, new: bool) -> anyhow::Result<()> {
    let text = serde_json::to_vec_pretty(state)?;
    if new {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("{}: refusing to replace a state file", path.display()))?;
        file.write_all(&text)?;
    } else {
        let temporary = path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&text)?;
        fs::rename(&temporary, path)?;
    }
    Ok(())
}

fn load(path: &Path) -> anyhow::Result<State> {
    let text = fs::read(path).with_context(|| path.display().to_string())?;
    Ok(serde_json::from_slice(&text).with_context(|| path.display().to_string())?)
}

fn create(args: &[String]) -> anyhow::Result<()> {
    ensure!(args.len() >= 2, "create <state> <log> --domain D --path P --user URI --device HEX...");
    let (state_path, log_path) = (Path::new(&args[0]), Path::new(&args[1]));
    let opts = options(&args[2..])?;
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let state = State {
        seed: hex::encode(seed),
        domain: one(&opts, "domain")?,
        path: one(&opts, "path")?,
        also_known_as: vec![one(&opts, "user")?],
        entries: vec![Entry {
            time: now()?,
            devices: device_list(&opts)?,
        }],
    };
    let log = rebuild(&state)?;
    save(state_path, &state, true)?;
    write_log(log_path, &log)?;
    println!("{}", log.verified().head_did());
    Ok(())
}

fn devices(args: &[String]) -> anyhow::Result<()> {
    ensure!(args.len() >= 2, "devices <state> <log> --device HEX...");
    let (state_path, log_path) = (Path::new(&args[0]), Path::new(&args[1]));
    let opts = options(&args[2..])?;
    let mut state = load(state_path)?;
    let current = rebuild(&state)?;
    let on_disk = fs::read(log_path).with_context(|| log_path.display().to_string())?;
    ensure!(
        current.did_log() == on_disk,
        "{} is not the log {} rebuilds; refusing to append",
        log_path.display(),
        state_path.display()
    );
    let mut time = now()?;
    if state.entries.last().is_some_and(|e| e.time >= time) {
        bail!("the last entry is not older than now ({time}); wait a second");
    }
    state.entries.push(Entry {
        time: std::mem::take(&mut time),
        devices: device_list(&opts)?,
    });
    let log = rebuild(&state)?;
    save(state_path, &state, false)?;
    write_log(log_path, &log)?;
    println!("{} version {}", log.verified().head_did(), state.entries.len());
    Ok(())
}

fn show(args: &[String]) -> anyhow::Result<()> {
    ensure!(args.len() == 1, "show <state>");
    let state = load(Path::new(&args[0]))?;
    let log = rebuild(&state)?;
    println!("did: {}", log.verified().head_did());
    println!("alsoKnownAs: {}", state.also_known_as.join(" "));
    for (i, e) in state.entries.iter().enumerate() {
        println!("version {} at {}: {}", i + 1, e.time, e.devices.join(" "));
    }
    Ok(())
}
