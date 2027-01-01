//! The room catalogue on IRC (docs/design/room-catalogue.md §6.1, §7;
//! §8 "Front ends", IRC; bead mimid-7n7n.41.9): LIST shows the catalogue
//! rooms the user is not in, marked, and asks no hub anything; JOIN of a
//! catalogue room's name joins it at once; 324 shows `+s` and `+i` from
//! the room's policy, MODE changes them in one Commit or answers 482,
//! and every member's client sees the MODE line; the `*mimid` service's
//! catalogue commands. alice of a.example hosts the rooms; bob of
//! b.example meets them.
//!
//! Oracles: decisions mimid-1wgh.315 to .319, .324 and .328 for the
//! words, numerics and modes; mimid-1wgh.343 for the readings they left
//! open; what alice set when she made each room; the count of GroupInfo
//! requests bob's agent sent (feature `fail-points`), which is how "no
//! look-up" is shown rather than taken on the front end's word; and
//! Modern's 322, 324, 473 and 482.
//!
//! Every wait is on a line from the server or on the change feed, never
//! on a clock (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB_B, Running, config, config_toml, two_providers, until_store};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_irc::name_store::NameStore;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_store::action::RoomAccess;
use mimid_agent_store::catalogue::NewSighting;
use mimid_agent_store::record::{
    CatalogueDetails, CatalogueRoom, DetailsRecord, DetailsSource, RoomFacts, SightingKind,
};
use mimid_agent_store::service::catalogue::JOIN_SEEN;
use mimid_agent_store::{State, Store};
use mimid_frontend::flow;
use mimid_live::OpKind;
use tokio::sync::watch;

/// alice's nick and hostmask, the same on every daemon: the nick is made
/// from the user URI alone (§7.3).
const ALICE_NICK: &str = "alice-a-cr3p";
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";

/// A room no hub serves, whose details bob's catalogue is given by hand,
/// with hostile text in them.
const HOSTILE: &str = "mimi://c.example/r/hostile";

/// `config` with `[irc]` on a free loopback port.
fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// How many GroupInfo requests `store`'s agent has sent.
fn group_info_requests(store: &Store) -> u64 {
    store.provider().requests(OpKind::FetchGroupInfo)
}

/// Now, in seconds.
fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Today, `YYYY-MM-DD`, as the markers say it.
fn today() -> String {
    mimid_agent_store::service::catalogue::day(now_s())
}

/// The 322s of a LIST, by channel: (count, topic). Every line of the
/// answer is a 322 or the 323 that ends it, so no peer text split one.
async fn list(irc: &mut Irc, line: &str) -> Vec<(String, String, String)> {
    irc.send(line).await;
    let lines = irc.sync().await;
    assert_eq!(
        lines.last().map(|m| m.command.as_str()),
        Some("323"),
        "{lines:#?}"
    );
    lines
        .iter()
        .filter(|m| m.command != "323")
        .map(|m| {
            assert_eq!(m.command, "322", "{}", m.raw);
            assert_eq!(m.params.len(), 4, "{}", m.raw);
            (
                m.params[1].clone(),
                m.params[2].clone(),
                m.params[3].clone(),
            )
        })
        .collect()
}

/// The text of the `*mimid` NOTICEs answering `command`. Every other
/// line that came before the PONG is left to be read: what a command
/// sets going (the JOIN of a room it made or joined, the MODE line of an
/// access change) comes with a sync of the agent's, which may finish
/// before the PONG or after it (bead mimid-67e0.8).
async fn service(irc: &mut Irc, command: &str) -> Vec<String> {
    irc.send(&format!("PRIVMSG *mimid :{command}")).await;
    let (said, other): (Vec<Msg>, Vec<Msg>) = irc
        .sync()
        .await
        .into_iter()
        .partition(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"));
    irc.unread(other);
    said.iter().map(|m| m.text().to_owned()).collect()
}

/// The 322 of `channel` in `rows`.
fn row<'a>(rows: &'a [(String, String, String)], channel: &str) -> &'a (String, String, String) {
    rows.iter()
        .find(|(c, _, _)| c == channel)
        .unwrap_or_else(|| panic!("no 322 of {channel}: {rows:#?}"))
}

/// The number the `catalogue` answer `lines` gave the room shown as
/// `label`.
fn number(lines: &[String], label: &str) -> String {
    lines
        .iter()
        .find(|l| l.contains(label))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| panic!("{label} in {lines:#?}"))
        .to_owned()
}

/// Waits for `mask`'s JOIN of `channel` and the burst after it.
async fn joined(irc: &mut Irc, mask: &str, channel: &str) {
    irc.until(&format!("{mask} JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == mask && m.params[0] == channel
    })
    .await;
    irc.until_command("366").await;
}

/// Waits for the MODE line of `channel` from `mask`; its modes.
async fn mode_line(irc: &mut Irc, mask: &str, channel: &str) -> String {
    let m = irc
        .until(&format!("MODE {channel} from {mask}"), |m| {
            m.command == "MODE" && m.source == mask && m.params[0] == channel
        })
        .await;
    m.params[1..].join(" ")
}

/// The 324 of `channel`'s modes.
async fn modes(irc: &mut Irc, channel: &str) -> String {
    irc.send(&format!("MODE {channel}")).await;
    let answer = irc.until_command("324").await;
    assert_eq!(answer.params[1], channel, "{}", answer.raw);
    answer.params[2].clone()
}

/// The whole of §8 "Front ends", IRC, in one scenario across two
/// providers: LIST and `catalogue` from what is stored, hostile text
/// included; `lookup` once with its warning, refused and not asked again;
/// JOIN of a catalogue name, refused and accepted; MODE as a member and
/// as the admin, seen by both; `create ... public`, `access`,
/// `forget-room` by number and `join` by URI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_catalogue_on_irc_across_two_providers() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&with_irc(config(&a, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&b, BOB_B, dir.path(), "any"))).await;

    // alice's rooms: one open and not discoverable, one neither.
    let open = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Openhouse",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await
        .unwrap();
    alice
        .store
        .set_subject(&open.key, "drop in any time")
        .await
        .unwrap();
    let shut = alice
        .store
        .create_room_with(alice.store.new_key(), "Shut", RoomAccess::default(), &[])
        .await
        .unwrap();

    // bob was shown both in a message from alice; and declined an invite
    // to a third, whose details carry hostile text.
    for (uri, name) in [(&open.uri, "Openhouse"), (&shut.uri, "Shut")] {
        bob.store
            .record_sighting(NewSighting {
                uri: uri.clone(),
                kind: SightingKind::Message,
                at: now_s(),
                by: Some(ALICE.to_owned()),
                message: Some("M-test".to_owned()),
                name: Some(name.to_owned()),
            })
            .unwrap();
    }
    bob.store
        .record_sighting(NewSighting {
            uri: HOSTILE.to_owned(),
            kind: SightingKind::Declined,
            at: now_s(),
            by: Some(ALICE.to_owned()),
            message: None,
            name: Some("x\u{202e}\r\n:evil PRIVMSG".to_owned()),
        })
        .unwrap();
    bob.store
        .record_catalogue_details(CatalogueDetails {
            uri: HOSTILE.to_owned(),
            epoch: 3,
            fetched_at: now_s(),
            source: DetailsSource::Fetched,
            record: DetailsRecord::Room(RoomFacts {
                room_name: Some("Hostile\u{200b}Room\r\n".to_owned()),
                room_subject: Some("line one\r\nQUIT :gone\0 \u{202e}txt.exe\u{200b}".to_owned()),
                users: 4,
                leaves: 4,
                ..RoomFacts::default()
            }),
        })
        .unwrap();
    bob.store.save().await.unwrap();

    let (mut irc, burst) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[]).await;
    let bob_nick = burst.iter().find(|m| m.command == "001").unwrap().params[0].clone();
    let bob_mask = format!("{bob_nick}!bob@b.example");
    let asked = group_info_requests(&bob.store);

    // LIST: no joined channel, then the three, marked; nothing asked.
    let rows = list(&mut irc, "LIST").await;
    let date = today();
    assert_eq!(rows.len(), 3, "{rows:#?}");
    assert_eq!(
        row(&rows, "#Openhouse"),
        &(
            "#Openhouse".to_owned(),
            "0".to_owned(),
            format!(
                "[not joined; link from {ALICE_NICK} {date}] (no details; /msg *mimid lookup \
                 #Openhouse)"
            )
        )
    );
    assert_eq!(row(&rows, "#Shut").1, "0");
    // Hostile text: one 322, CR and LF spaces, NUL gone, bidi and
    // zero-width kept for the client to render (AGENTS.md); the channel
    // name has only channel characters.
    let (_, count, topic) = row(&rows, "#HostileRoom");
    assert_eq!(count, "4");
    assert!(
        topic.starts_with(&format!(
            "[not joined; invite from {ALICE_NICK} declined {date}; private] line one  QUIT :gone"
        )),
        "{topic:?}"
    );
    assert!(
        topic.contains('\u{202e}') && !topic.contains('\0'),
        "{topic:?}"
    );
    let rows = list(&mut irc, "LIST #openhouse,#Shut").await;
    let mut channels: Vec<&str> = rows.iter().map(|(c, _, _)| c.as_str()).collect();
    channels.sort_unstable();
    assert_eq!(channels, ["#Openhouse", "#Shut"]);

    // The listing, numbered; the hostile subject escaped.
    let lines = service(&mut irc, "catalogue").await;
    assert_eq!(group_info_requests(&bob.store), asked, "no look-up yet");
    assert!(
        lines
            .iter()
            .any(|l| l.contains(&format!("#Openhouse {}", open.uri))
                && l.contains(&format!("link from {ALICE_NICK} {date}; no details"))),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains(r#""line one\r\nQUIT :gone\0 \u{202e}txt.exe\u{200b}""#)),
        "{lines:#?}"
    );
    let filtered = service(&mut irc, "catalogue HOUSE").await;
    assert_eq!(filtered.len(), 1, "{filtered:#?}");

    // lookup by number: the warning first, once per connection.
    let n = number(&lines, "#Openhouse");
    let said = service(&mut irc, &format!("lookup {n}")).await;
    assert_eq!(group_info_requests(&bob.store), asked + 1);
    assert_eq!(
        said,
        [
            mimid_agent_store::service::catalogue::LOOKUP_WARNING.to_owned(),
            format!(
                "#Openhouse {}: \"Openhouse\", 1 user(s), private, open, as of {date}",
                open.uri
            ),
            "    \"drop in any time\"".to_owned(),
        ]
    );
    let rows = list(&mut irc, "LIST #Openhouse").await;
    assert_eq!(
        rows,
        [(
            "#Openhouse".to_owned(),
            "1".to_owned(),
            format!("[not joined; link from {ALICE_NICK} {date}; private] drop in any time")
        )]
    );
    let said = service(&mut irc, "lookup #Shut").await;
    assert_eq!(
        said,
        [format!(
            "#Shut {}: closed when looked up on {date} (notAuthorized)",
            shut.uri
        )]
    );
    let said = service(&mut irc, "lookup #Shut").await;
    assert!(
        said[0].contains("was closed when last looked up"),
        "{said:#?}"
    );
    assert_eq!(
        group_info_requests(&bob.store),
        asked + 2,
        "not asked again"
    );
    let rows = list(&mut irc, "LIST #Shut").await;
    assert_eq!(
        rows[0].2,
        format!("[not joined; link from {ALICE_NICK} {date}] (closed as of {date})")
    );

    // JOIN of a closed catalogue room: 473, nothing joined.
    irc.send("JOIN #Shut").await;
    let refused = irc.until_command("473").await;
    assert_eq!(refused.params[1], "#Shut", "{}", refused.raw);
    // JOIN of the open one joins at once, and says what that revealed.
    irc.send("JOIN #Openhouse").await;
    let notice = irc
        .until("the join's NOTICE", |m| {
            m.command == "NOTICE" && m.text().starts_with("mimid: joining")
        })
        .await;
    assert!(
        notice
            .text()
            .contains("its members, its hub and your provider"),
        "{}",
        notice.raw
    );
    joined(&mut irc, &bob_mask, "#Openhouse").await;
    let rows = list(&mut irc, "LIST").await;
    assert_eq!(row(&rows, "#Openhouse").1, "2", "now a joined channel");
    assert!(!row(&rows, "#Openhouse").2.starts_with("[not joined"));

    // 324 from the policy; a member may not change it.
    assert_eq!(modes(&mut irc, "#Openhouse").await, "+nst");
    irc.send("MODE #Openhouse -s").await;
    let denied = irc.until_command("482").await;
    assert_eq!(denied.params[1], "#Openhouse");
    assert!(
        denied.text().contains("canChangeRoomMembershipStyle"),
        "{}",
        denied.raw
    );

    // The admin, on her own IRC client: one MODE line is one Commit,
    // and both members' clients see it from her.
    until_store("bob in alice's record of Openhouse", &alice.store, |s| {
        s.state()
            .rooms()
            .get(&open.key)
            .is_some_and(|r| r.participants.iter().any(|p| p.user == BOB_B))
    })
    .await;
    let (mut hers, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let epoch = alice.store.agent().lock().await.epoch(&open.uri).unwrap();
    hers.send("MODE #Openhouse -s+i").await;
    assert_eq!(mode_line(&mut hers, ALICE_MASK, "#Openhouse").await, "+i-s");
    assert_eq!(mode_line(&mut irc, ALICE_MASK, "#Openhouse").await, "+i-s");
    assert_eq!(
        alice.store.agent().lock().await.epoch(&open.uri).unwrap(),
        epoch + 1,
        "one Commit"
    );
    assert_eq!(modes(&mut hers, "#Openhouse").await, "+int");

    // create ... public, then access shown and changed.
    let said = service(&mut irc, "create #pub public").await;
    assert!(said[0].starts_with("hosted \"pub\" at "), "{said:#?}");
    joined(&mut irc, &bob_mask, "#pub").await;
    assert_eq!(modes(&mut irc, "#pub").await, "+nt");
    let said = service(&mut irc, "access #pub").await;
    assert_eq!(said.len(), 1, "{said:#?}");
    assert!(
        said[0].starts_with("#pub mimi://b.example/r/")
            && said[0]
                .ends_with(": discoverable, open (anyone with its URI may join); as it was made"),
        "{said:#?}"
    );
    let said = service(&mut irc, "access #pub private invite").await;
    assert!(
        said[0].ends_with("is now private (not discoverable), invite only; every member sees it at their next sync"),
        "{said:#?}"
    );
    assert_eq!(mode_line(&mut irc, &bob_mask, "#pub").await, "+is");

    // forget-room by the number catalogue printed.
    let lines = service(&mut irc, "catalogue").await;
    let n = number(&lines, "#Shut");
    let said = service(&mut irc, &format!("forget-room {n}")).await;
    assert_eq!(said.len(), 1, "{said:#?}");
    assert!(
        said[0].starts_with(&format!("forgot {}", shut.uri)),
        "{said:#?}"
    );
    let rows = list(&mut irc, "LIST").await;
    assert!(!rows.iter().any(|(c, _, _)| c == "#Shut"), "{rows:#?}");

    // join by a room URI the catalogue does not hold.
    let drop_in = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Drop",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await
        .unwrap();
    let said = service(&mut irc, &format!("join {}", drop_in.uri)).await;
    assert_eq!(
        said,
        [format!(
            "joining {}: {JOIN_SEEN}; the room follows at the next sync",
            drop_in.uri
        )]
    );
    let join = irc
        .until("the JOIN of alice's third room", |m| {
            m.command == "JOIN"
                && m.source == bob_mask
                && !["#Openhouse", "#pub"].contains(&m.params[0].as_str())
        })
        .await;
    until_store("bob in Drop", &alice.store, |s| {
        s.state()
            .rooms()
            .get(&drop_in.key)
            .is_some_and(|r| r.participants.iter().any(|p| p.user == BOB_B))
    })
    .await;
    assert!(join.params[0].starts_with('#'), "{}", join.raw);

    drop(hers);
    drop(irc);
    bob.stop().await;
    alice.stop().await;
}

/// [`service`] leaves the lines that are not its answer to be read, so
/// a JOIN the command set going is found by the wait after it whether
/// it came before the PONG or after. It came before once under load,
/// when the agent's sync finished before the front end read the PING,
/// and `the_catalogue_on_irc_across_two_providers` waited for a JOIN
/// that `service` had dropped (bead mimid-67e0.8).
///
/// Oracle: the order is forced. A server of the test's own answers the
/// PING with the service's NOTICE, the JOIN and its 366, then the PONG,
/// the order the daemon wrote when its sync won the race.
#[tokio::test]
async fn a_line_before_the_pong_is_left_for_the_wait_after() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, mut write) = socket.into_split();
        let mut lines = BufReader::new(read).lines();
        while let Some(line) = lines.next_line().await.unwrap() {
            let Some(token) = line.strip_prefix("PING :") else {
                continue;
            };
            let answer = format!(
                ":*mimid!mimid@mimid.invalid NOTICE bob :hosted \"pub\"\r\n\
                 :bob!bob@b.example JOIN #pub\r\n\
                 :mimid.invalid 366 bob #pub :End of /NAMES list\r\n\
                 :mimid.invalid PONG mimid.invalid :{token}\r\n"
            );
            write.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let mut irc = Irc::connect(addr).await;
    let said = service(&mut irc, "create #pub public").await;
    assert_eq!(said, ["hosted \"pub\""]);
    let join = irc.waiting().expect("the JOIN is left to be read");
    assert_eq!(
        (join.command.as_str(), &join.params[..]),
        ("JOIN", &["#pub".to_owned()][..])
    );
    assert_eq!(irc.waiting().map(|m| m.command), Some("366".to_owned()));
    drop(irc);
    server.await.unwrap();
}

/// A `mimid-irc` program for `config`'s daemon, its state under `dir`,
/// presenting the agent token, serving until its sender says stop.
struct Program {
    addr: std::net::SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Program {
    async fn start(config: &Config, dir: &Path) -> Self {
        let path = dir.join("mimid-irc.toml");
        std::fs::write(
            &path,
            format!(
                "state_dir = \"{}\"\nsocket = \"{}\"\ncredential_file = \"{}\"\n\
                 [irc]\nlisten = \"127.0.0.1:0\"\nwebpush = false\n",
                dir.join("state").display(),
                config.state_dir.join(flow::SOCKET_NAME).display(),
                config
                    .state_dir
                    .join(mimid_agent::token::TOKEN_FILE)
                    .display(),
            ),
        )
        .unwrap();
        let program = mimid_irc::config::Config::load(&path).unwrap();
        let started = mimid_irc::Program::start(&program).await.unwrap();
        let addr = started.irc_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(started.serve(stopped));
        Self { addr, stop, task }
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.task.await.unwrap();
    }
}

/// The catalogue rooms' channel names `mimid-irc` kept in its
/// `irc.sqlite` under `dir`, read while it is stopped.
async fn kept_name(dir: &Path, uri: &str) -> Option<String> {
    let names = DbNames::open_async(&dir.join("state").join(DATABASE_FILE))
        .await
        .unwrap();
    names.catalogue_channel(&CatalogueRoom {
        uri: uri.to_owned(),
        first_met: 0,
        last_met: 0,
        ext: Default::default(),
    })
}

/// The catalogue out of the agent's process, through the `mimid-irc`
/// program over the front-end socket (bead mimid-7n7n.41.12; decision
/// mimid-1wgh.345): LIST shows the catalogue rooms; their names are kept
/// in `irc.sqlite` and read back after a restart; JOIN of a catalogue
/// name joins; MODE ±s ±i changes the access of a room bob administers
/// and the MODE line comes back; a room forgotten gives up its kept
/// name.
///
/// Oracles: the in-process scenario above for the lines (the same
/// 322s, the same JOIN NOTICE, the same MODE lines), the agent's own
/// store for what changed, and the program's `irc.sqlite` read by
/// `DbNames` while the program is stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_catalogue_through_mimid_irc_out_of_process() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob_config = Config::parse(&config_toml(
        &b,
        BOB_B,
        dir.path(),
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let bob = Running::start(&bob_config).await;
    assert!(bob.irc.is_none(), "no IRC in bob's agent");
    let irc_dir = dir.path().join("mimid-irc");
    std::fs::create_dir_all(&irc_dir).unwrap();

    let open = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Openhouse",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await
        .unwrap();
    let shut = alice
        .store
        .create_room_with(alice.store.new_key(), "Shut", RoomAccess::default(), &[])
        .await
        .unwrap();
    for (uri, name) in [(&open.uri, "Openhouse"), (&shut.uri, "Shut")] {
        bob.store
            .record_sighting(NewSighting {
                uri: uri.clone(),
                kind: SightingKind::Message,
                at: now_s(),
                by: Some(ALICE.to_owned()),
                message: Some("M-test".to_owned()),
                name: Some(name.to_owned()),
            })
            .unwrap();
    }
    bob.store.save().await.unwrap();
    let date = today();

    // LIST, from the catalogue the mirror loaded.
    let program = Program::start(&bob_config, &irc_dir).await;
    let (mut irc, _) = Irc::register(program.addr, &bob.token(), "bob", &[]).await;
    let rows = list(&mut irc, "LIST").await;
    assert_eq!(rows.len(), 2, "{rows:#?}");
    assert_eq!(
        row(&rows, "#Openhouse").2,
        format!(
            "[not joined; link from {ALICE_NICK} {date}] (no details; /msg *mimid lookup \
             #Openhouse)"
        )
    );
    assert_eq!(row(&rows, "#Shut").1, "0");
    drop(irc);
    program.stop().await;

    // The names are in irc.sqlite. One is changed there by hand while
    // the program is stopped, so that a restart that shows it has read
    // the file and not made the name again.
    assert_eq!(
        kept_name(&irc_dir, &open.uri).await.as_deref(),
        Some("#Openhouse")
    );
    assert_eq!(
        kept_name(&irc_dir, &shut.uri).await.as_deref(),
        Some("#Shut")
    );
    {
        let mut names = DbNames::open_async(&irc_dir.join("state").join(DATABASE_FILE))
            .await
            .unwrap();
        names
            .set_catalogue_channel(&mut State::new(BOB_B), &shut.uri, "#Closet")
            .unwrap();
    }
    let program = Program::start(&bob_config, &irc_dir).await;
    let (mut irc, burst) = Irc::register(program.addr, &bob.token(), "bob", &[]).await;
    let bob_nick = burst.iter().find(|m| m.command == "001").unwrap().params[0].clone();
    let bob_mask = format!("{bob_nick}!bob@b.example");
    let rows = list(&mut irc, "LIST").await;
    let mut channels: Vec<&str> = rows.iter().map(|(c, _, _)| c.as_str()).collect();
    channels.sort_unstable();
    assert_eq!(channels, ["#Closet", "#Openhouse"], "{rows:#?}");

    // JOIN of a catalogue name joins at once, as in process.
    irc.send("JOIN #Openhouse").await;
    let notice = irc
        .until("the join's NOTICE", |m| {
            m.command == "NOTICE" && m.text().starts_with("mimid: joining")
        })
        .await;
    assert!(
        notice
            .text()
            .contains("its members, its hub and your provider"),
        "{}",
        notice.raw
    );
    joined(&mut irc, &bob_mask, "#Openhouse").await;
    let rows = list(&mut irc, "LIST #Openhouse").await;
    assert_eq!(rows[0].1, "2", "now a joined channel: {rows:#?}");
    assert_eq!(modes(&mut irc, "#Openhouse").await, "+nst");

    // MODE ±s ±i on a room bob administers: one MODE line back, from
    // him, and the agent's record changed.
    irc.send("JOIN #mine").await;
    joined(&mut irc, &bob_mask, "#mine").await;
    assert_eq!(modes(&mut irc, "#mine").await, "+inst");
    irc.send("MODE #mine -s-i").await;
    assert_eq!(mode_line(&mut irc, &bob_mask, "#mine").await, "-is");
    assert_eq!(modes(&mut irc, "#mine").await, "+nt");
    let mine = |store: &Store| {
        store
            .state()
            .rooms()
            .values()
            .find(|r| r.name.as_deref() == Some("mine"))
            .map(|r| (r.discoverable, r.open_join))
    };
    assert_eq!(mine(&bob.store), Some((true, true)));
    irc.send("MODE #mine +i").await;
    assert_eq!(mode_line(&mut irc, &bob_mask, "#mine").await, "+i");
    assert_eq!(mine(&bob.store), Some((true, false)));

    // A room forgotten at the agent gives its kept name up. The answer
    // and the change travel apart; a TOPIC set after it comes through
    // the feed after it, so once its line is here the change is too.
    let said = service(&mut irc, &format!("forget-room {}", shut.uri)).await;
    assert!(
        said[0].starts_with(&format!("forgot {}", shut.uri)),
        "{said:#?}"
    );
    irc.send("TOPIC #mine :after the forgetting").await;
    irc.until("the TOPIC of #mine", |m| {
        m.command == "TOPIC" && m.params[0] == "#mine"
    })
    .await;
    let rows = list(&mut irc, "LIST #Closet").await;
    assert!(rows.is_empty(), "{rows:#?}");
    drop(irc);
    program.stop().await;
    assert_eq!(kept_name(&irc_dir, &shut.uri).await, None);

    bob.stop().await;
    alice.stop().await;
}

/// The refusals one connection of bob's is given, a member of
/// `#Openhouse` (`+s`) who holds no moderation capability, for `MODE -s`,
/// `TOPIC` and `JOIN` of the closed catalogue room `#Shut`: each answer
/// as `<command> <params after the nick>`. Each step waits for the
/// numeric or the NOTICE that ends it, whichever path gives which.
async fn refusals(irc: &mut Irc) -> Vec<String> {
    let shown = |m: &Msg| format!("{} {}", m.command, m.params[1..].join(" "));
    let mut lines = Vec::new();
    irc.send("MODE #Openhouse -s").await;
    let m = irc
        .until("the answer to MODE -s", |m| {
            m.command == "482"
                || (m.command == "NOTICE" && m.text().starts_with("mimid: the modes"))
        })
        .await;
    lines.push(shown(&m));
    irc.send("TOPIC #Openhouse :mine now").await;
    let m = irc
        .until("the answer to TOPIC", |m| {
            m.command == "482"
                || (m.command == "NOTICE" && m.text().starts_with("mimid: the subject"))
        })
        .await;
    lines.push(shown(&m));
    irc.send("JOIN #Shut").await;
    let m = irc
        .until("the answer to JOIN #Shut", |m| {
            ["473", "403"].contains(&m.command.as_str())
        })
        .await;
    lines.push(shown(&m));
    lines
}

/// Refusals by room policy and by the hub are answered the same in the
/// agent's process and through `mimid-irc` over the front-end socket
/// (bead mimid-ltf0; decision mimid-1wgh.348): MODE ±s and TOPIC by a
/// member are 482 naming the capability the role lacks, and JOIN of a
/// catalogue room the hub or the policy refuses is 473.
///
/// Oracles: decision mimid-1wgh.318 and §7.14 for 482 with the
/// capability; decision mimid-1wgh.343 item 7 for 473; the in-process
/// lines for the lines out of process, compared whole; the agent's
/// store for what was not changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_are_answered_alike_in_and_out_of_process() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob_config = with_irc(
        Config::parse(&config_toml(
            &b,
            BOB_B,
            dir.path(),
            "any",
            "[frontend]\nenabled = true\n",
        ))
        .unwrap(),
    );
    let bob = Running::start(&bob_config).await;
    let irc_dir = dir.path().join("mimid-irc");
    std::fs::create_dir_all(&irc_dir).unwrap();

    let open = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Openhouse",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await
        .unwrap();
    let shut = alice
        .store
        .create_room_with(alice.store.new_key(), "Shut", RoomAccess::default(), &[])
        .await
        .unwrap();
    for (uri, name) in [(&open.uri, "Openhouse"), (&shut.uri, "Shut")] {
        bob.store
            .record_sighting(NewSighting {
                uri: uri.clone(),
                kind: SightingKind::Message,
                at: now_s(),
                by: Some(ALICE.to_owned()),
                message: Some("M-test".to_owned()),
                name: Some(name.to_owned()),
            })
            .unwrap();
    }
    bob.store.save().await.unwrap();

    // bob joins Openhouse, in process, as a member.
    let (mut inside, burst) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[]).await;
    let bob_nick = burst.iter().find(|m| m.command == "001").unwrap().params[0].clone();
    let bob_mask = format!("{bob_nick}!bob@b.example");
    inside.send("JOIN #Openhouse").await;
    joined(&mut inside, &bob_mask, "#Openhouse").await;
    let in_process = refusals(&mut inside).await;
    assert_eq!(
        in_process[..2],
        [
            "482 #Openhouse Your role in this room may not change who can find or join it \
             (canChangeRoomMembershipStyle)",
            "482 #Openhouse Your role in this room may not change its subject \
             (canChangeRoomSubject)",
        ]
    );
    assert!(
        in_process[2].starts_with("473 #Shut Cannot join channel (+i): "),
        "{in_process:#?}"
    );

    // The same through mimid-irc, whose mirror loads the room joined.
    let program = Program::start(&bob_config, &irc_dir).await;
    let (mut outside, _) = Irc::register(program.addr, &bob.token(), "bob", &[]).await;
    joined(&mut outside, &bob_mask, "#Openhouse").await;
    let out_of_process = refusals(&mut outside).await;
    assert_eq!(out_of_process, in_process);

    // Nothing was changed or joined on either path.
    {
        let state = bob.store.state();
        let room = state.rooms().values().find(|r| r.uri == open.uri).unwrap();
        assert_ne!(room.subject.as_deref(), Some("mine now"));
        assert!(!room.discoverable, "still +s");
        assert!(
            !state.rooms().values().any(|r| r.uri == shut.uri),
            "Shut was not joined"
        );
    }
    drop(outside);
    program.stop().await;
    drop(inside);
    bob.stop().await;
    alice.stop().await;
}
