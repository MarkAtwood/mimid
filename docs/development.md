# Developing mimid

This is the entry point for work on mimid itself, and for other implementations that need its wire formats and test material. The guides for using, installing and operating it are [agent.md](agent.md), [installing.md](installing.md) and [operating.md](operating.md).

## Project home

Every top-level path has a purpose. Build and configuration files stay at the root because Cargo, CI and the tools expect them there; local-only state is ignored rather than committed.

| Path | What it is | Who maintains it, and with what |
|---|---|---|
| `.agents/` | Project-local agent skills, currently the Beads workflow | Agent tooling; no product code |
| `.beads/` | The Beads issue database, tracked by git | `bd`; never stage it as part of an unrelated change |
| `.claude/` | Claude Code settings and hooks; its `worktrees/` are local agent checkouts | Agent tooling; `worktrees/` is ignored |
| `.codex/` | Codex configuration and hooks | Agent tooling; no product code |
| `.config/nextest.toml` | The test runner's ten-minute hang bound | Test infrastructure |
| `.github/workflows/ci.yml` | CI, running the checks in [AGENTS.md](../AGENTS.md) | CI and build changes |
| `.gitignore` | Local build output and state that must not be committed | The local-only paths listed below |
| `.private/` | Local-only operations notes: host addresses, account names and credential locations | The operator's machine; gitignored, never committed, and absent from a fresh worktree unless copied there |
| `AGENTS.md`, `CLAUDE.md` | The agent instructions and the pointer that includes them | Project-wide agent workflow and architecture rules |
| `Cargo.toml`, `Cargo.lock` | The Rust workspace and its exact dependency pins | Dependency and workspace-membership changes |
| `LICENSE`, `NOTICE` | Apache-2.0 licensing and notices | Releases and relicensing only |
| `README.md` | The short overview and guide router | The documentation set |
| `_typos.toml` | Configuration for the `typos` check | Documentation spelling |
| `clients/` | `libmimidfe`, the C front-end client library and its tests | `mimid-frontend-ctest` and [clients/c/README.md](../clients/c/README.md) |
| `crates/` | All Rust crates and their tests | The code and tests in each crate |
| `docs/` | User, installer, operator and developer documentation, design notes and interop notes | The behaviour each document describes |
| `tools/` | `tools/interop/`, separate interoperability workspaces and scripts with their own lockfiles, and `tools/acceptance/`, browser acceptance tests for a JMAP Chat client | Each tool's README, and the workspace check loop in [AGENTS.md](../AGENTS.md); acceptance starts at [its README](../tools/acceptance/jmap-chat-js/README) |

`target/` is build output and is ignored. `.dolt/`, `*.db`, `.beads-credential-key` and `.beads/proxieddb/` are local Beads/Dolt state, and `.claude/worktrees/` holds local agent worktrees; all are ignored. `.git/` is the checkout's own metadata and is not part of the project surface. No tracked top-level artifact is merely generated output, no tracked file is misplaced, and no tracked file was removed in this tidy-up.

The notes at the root of `docs/` (`didwebvh-*.md`, `irc-lessons.md`) and `docs/interop/` are working notes and test plans rather than user guides; they stay where their authors and tests refer to them. `docs/design/` holds designs and decisions that need more than a bead, not step-by-step instructions.

## Specifications

Where a draft is ambiguous, the chosen reading is recorded as a decision and cited in the code.

| Draft | Version |
|---|---|
| draft-ietf-mimi-protocol | -07 |
| draft-ietf-mimi-content | -10 |
| draft-ietf-mimi-room-policy | -04 |
| draft-ietf-mimi-arch | -03 |
| draft-ietf-mls-extensions | -11 |
| draft-ietf-mls-ratchet-tree-options | -02 |
| draft-atwood-mls-didwebvh-credential | -01 |

## Provisional codepoints

These are values the drafts suggest or request but IANA has not assigned, because the registries or the documents are not yet published. mimid uses them as written and will follow any change at assignment.

| Value | What | Source |
|---|---|---|
| extension types 0x0006–0x0008 | `app_data_dictionary`, `supported_wire_formats`, `required_wire_formats` | mls-extensions-11 §7.1, "(suggested)" |
| proposal types 0x0008–0x000a | `app_data_update`, `app_ephemeral`, `self_remove` | mls-extensions-11 §7.2, "(suggested)" |
| components 0x0001–0x0005 | `app_components`, `safe_aad`, `content_media_types`, `last_resort_key_package`, `app_ack` | mls-extensions-11 §7.5, initial contents of a registry not yet created |
| components 0x0020–0x0023 | `frank_aad`, `franking_agent`, `participant_list`, `room_metadata` | protocol-07 §10, requested in that registry |

mimid also uses values in the private-use range of the MLS Component Types registry (0x8000–0xFFFF, mls-extensions-11 §7.5). 0xF013 is the did:webvh draft's interim value; the rest are mimid's own. IANA has assigned none of them. An implementation that does not know one cannot take part in a feature that requires it; a GroupContext component, such as `call_room`, is required of every member of the room.

| Value | What | Decision |
|---|---|---|
| component 0xF013 | the did:webvh heads record (configurable as `heads_component`) | mimid-1wgh.4.81.35 |
| component 0xF020 | `unverified_abusive_messages`: unfranked messages in an AbuseReport's `abuse_extensions`, which only a mimid hub reads and records as unverified | mimid-1wgh.60 |
| component 0xF021 | `media_keys`: the call-room component whose exported secret keys a call's media | mimid-1wgh.112 |
| component 0xF022 | `call_room`: the marker that makes a parent-dependent room a call's own room ([agent.md](agent.md#jmap-vtc-calls-and-why-it-is-off)) | mimid-1wgh.205 |
| component 0xF023 | `mimid_self_room`: the room a user's own devices share user-level state in | mimid-1wgh.229 |
| component 0xF024 | `refusal_reason` in the `extensions190` wire profile | mimid-1wgh.354 |
| component 0xF025 | `required_components` in that wire profile | mimid-1wgh.355 |
| component 0xF026 | `retry_hint` in that wire profile | mimid-1wgh.356 |

## Crates

A crate depends only on crates above it in the [AGENTS.md crate map](../AGENTS.md#crate-map), dev-dependencies included.

| Crate | Contents |
|---|---|
| `mimid-telemetry` | Log format and event-name policy, OpenTelemetry export, and the rate-limited refusal counter |
| `mimid-test-rules` | Source checks for rules the compiler cannot enforce, such as a `sleep` in test code |
| `mls-didwebvh` | The did:webvh MLS credential: codec, log verification, heads record and group rules, without an MLS library |
| `mimi-mls` | All OpenMLS usage, MLS wire newtypes and label helpers |
| `mimi-content` | mimi-content CBOR message format and MessageId |
| `mimi-room-policy` | room-policy codecs and policy evaluation |
| `mimi-protocol` | Protocol wire types and franking, and the room component update logic the hub and agents share |
| `mimid-live` | The live stream's messages and strict CBOR codec: the one protocol between agent and provider |
| `mimid-frontend` | The front-end protocol's messages, framing, strict CBOR codec, per-connection limits and C profile |
| `mimid-server` | The `mimid` provider server: hub and follower roles, the live stream, asset server and admin CLI |
| `mimid-agent-core` | The client engine: one user's MLS keys and rooms, reaching their provider over the live stream |
| `mimid-agent-store` | The agent's plaintext records, journal consumer, actions, change feed, blobs, credentials and service commands |
| `mimid-frontend-client` | A Rust front end's connection to the agent, record mirror, `StoreApi` and `Authenticator` |
| `mimid-agent-jmap` | The JMAP Chat front end over `mimid-agent-store` |
| `mimid-agent-irc` | The IRC front end over `mimid-agent-store`, in process or over the front-end socket |
| `mimid-irc` | The `mimid-irc` program: IRC outside the agent's process |
| `mimid-agent` | The `mimid-agent` daemon: the plaintext store and its JMAP Chat, IRC and front-end listeners |
| `mimid-frontend-ctest` | Builds `clients/c` with sanitizers and tests it against `mimid-frontend` |

The `mimi-*` crates, `mls-didwebvh`, `mimid-live` and `mimid-frontend` are synchronous and do no I/O. OpenMLS appears outside `mimi-mls` only as a dev-dependency for an independent test oracle. Each crate documents its own limitations in the `# Limitations` section of its rustdoc.

mimid builds against a fork of OpenMLS ([MarkAtwood/openmls](https://github.com/MarkAtwood/openmls)) carrying fixes that are not yet in an OpenMLS release.

## Build and test

```sh
cargo build --workspace
cargo nextest run --workspace --all-features   # cargo install cargo-nextest
cargo test --workspace --all-features --doc
```

Tests are fully offline and wait on events, never on clocks. [`.config/nextest.toml`](../.config/nextest.toml) kills a test that runs past ten minutes, so a lost wakeup is reported by name instead of hanging the run.

The complete pre-commit gate, including `fmt`, `typos`, clippy, the feature powerset, rustdoc and the separate interop workspaces, is in [AGENTS.md](../AGENTS.md#build-and-test). [CI](../.github/workflows/ci.yml) runs the same checks. See [installing.md](installing.md) for release binaries.

## Design, fixtures and interoperability

- [docs/design/](design/) holds the designs, protocol notes and open questions. [AGENTS.md](../AGENTS.md) holds the architecture rules and the crate dependency order.
- [docs/commit-messages.md](commit-messages.md) says what a commit message must contain; [AGENTS.md](../AGENTS.md#agent-workflow) says when to ask before committing or pushing.
- [tools/interop/](../tools/interop/) holds the tools that run against other implementations and the separate workspaces CI checks. Each tool's README says how to run it.
- Wire-format fixtures come from sources outside mimid: draft examples, working group files, hand-encoded bytes and other implementations (OpenMLS, mls-rs, Haven's mimi-core), each with a `PROVENANCE` file. The fixture direction is decode, compare, re-encode and require byte-identical output. Spec errata go back to the working groups.
