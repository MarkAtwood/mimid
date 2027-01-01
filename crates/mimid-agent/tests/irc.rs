//! The IRC front end (docs/design/agent-frontends.md §3 step 8, §4, §7;
//! docs/irc-lessons.md "Must do"), driven over raw TCP by a test client
//! with its own parser (tests/common/irc.rs), against daemons on one
//! in-process mimid server (a.example).
//!
//! Oracles: the numerics, commands and parameters the lessons and the
//! design name, written out here by hand; the exact text each side sent;
//! the `senderMsgId` a JMAP client of the same daemon reads.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::irc::{Irc, Msg, Side};
use common::{ALICE, BOB, Running, Server, config, server};
use mimid_agent::config::IrcSetting;
use mimid_agent::{Config, Daemon};
use mimid_agent_store::Store;
use mimid_agent_store::action::Outcome;
use mimid_agent_store::record::{Room, RoomStatus};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// The default `[irc].server_name`.
const SERVER: &str = "mimid.invalid";

/// alice's and bob's nicks and hostmasks: `<local>-<label>`, the own
/// provider included (§7.3).
const ALICE_NICK: &str = "alice-a-cr3p";
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const BOB_NICK: &str = "bob-a-s5ov";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";

/// How many round trips of another connection a held PING is given to
/// show itself, in `a_ping_is_answered_once_the_agent_is_free`. Each is
/// a full socket round trip through the same front end, so the daemon is
/// demonstrably serving across all of them.
const WITNESSES: usize = 20;

/// The caps a full client asks for.
const ALL_CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// [`ALL_CAPS`] with what `METADATA` needs: `draft/metadata-2` itself,
/// and `batch`, which ~/PROJECT/IETF/specs/ircv3-metadata.md says MUST
/// be negotiated to use it.
const METADATA_CAPS: [&str; 5] = [
    "message-tags",
    "server-time",
    "echo-message",
    "batch",
    "draft/metadata-2",
];

/// `config` with `[irc]` on a free loopback port.
fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// A daemon serving in a task, possibly without HTTP.
struct Served {
    irc: SocketAddr,
    /// The HTTP address, with JMAP on.
    http: Option<SocketAddr>,
    store: Arc<Store>,
    token: String,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Served {
    async fn start(config: &Config) -> Self {
        let daemon = Daemon::start(config).await.unwrap();
        let irc = daemon.irc_addr().expect("[irc] listens");
        assert!(irc.ip().is_loopback());
        let http = daemon.local_addr();
        let store = Arc::clone(daemon.store());
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(daemon.serve(async move {
            let _ = stopped.await;
        }));
        let token =
            std::fs::read_to_string(config.state_dir.join(mimid_agent::token::TOKEN_FILE)).unwrap();
        Self {
            irc,
            http,
            store,
            token,
            stop,
            task,
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        eprintln!("waiting for the daemon to stop");
        self.task.await.unwrap().unwrap();
    }
}

/// bob's daemon: IRC only, no HTTP listener at all.
fn irc_only(server: &Server, user: &'static str, dir: &std::path::Path, invites: &str) -> Config {
    let mut config = with_irc(config(server, user, dir, invites));
    config.jmap.enabled = false;
    config.listen = None;
    config
}

/// The numeric `code` lines of `lines`.
fn numerics<'a>(lines: &'a [Msg], code: &str) -> Vec<&'a Msg> {
    lines.iter().filter(|m| m.command == code).collect()
}

/// Waits for the JOIN of `channel` by `mask` and the NAMES that follow;
/// the nicks listed, with their prefixes.
///
/// An error numeric naming `channel` (4xx, `channel` its second
/// parameter) fails the test at once: the JOIN was refused and will not
/// come. Without that exit a refused JOIN left the test waiting, which
/// in a full workspace run was 11.5 hours (bead mimid-2f1o).
async fn joined(irc: &mut Irc, mask: &str, channel: &str) -> Vec<String> {
    let refused = |m: &Msg| {
        m.command.len() == 3
            && m.command.starts_with('4')
            && m.params.get(1).map(String::as_str) == Some(channel)
    };
    let join = irc
        .until(&format!("JOIN {channel}"), |m| {
            (m.command == "JOIN" && m.source == mask && m.params[0] == channel) || refused(m)
        })
        .await;
    assert!(!refused(&join), "JOIN {channel} refused: {}", join.raw);
    let mut names = Vec::new();
    loop {
        let m = irc.line().await;
        match m.command.as_str() {
            "353" => {
                assert_eq!(m.params[2], channel);
                names.extend(m.text().split(' ').map(str::to_owned));
            }
            "366" => return names,
            "332" | "333" => assert_eq!(m.params[1], channel),
            other => panic!("unexpected {other} in the JOIN burst: {}", m.raw),
        }
    }
}

/// A registered client's PING is answered only once the agent is free,
/// so a PONG says the agent could have taken the user's next message
/// (decision mimid-1wgh.132, bead mimid-w8ye). Before it the PONG was
/// written from the connection task without touching the agent, and a
/// daemon wedged on the agent lock answered every PING while every
/// other command on the same connection would have blocked.
///
/// The agent lock is held here as a sync holds it. The check that no
/// PONG has been written is bounded by work and not by a clock: the
/// second connection makes [`WITNESSES`] round trips of `CAP LIST`,
/// which is answered from memory and needs no store, so the daemon is
/// shown to be serving that whole time. One round trip was not enough.
/// The two connections are separate tasks, so a single `CAP LIST` can
/// finish before the first connection has been scheduled at all, and
/// the test passed without the fix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ping_is_answered_once_the_agent_is_free() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let irc_addr = alice.irc.unwrap();
    let (mut client, _) = Irc::register(irc_addr, &alice.token(), "alice", &ALL_CAPS).await;
    let (mut other, _) = Irc::register(irc_addr, &alice.token(), "alice", &[]).await;

    // A free agent answers as before.
    client.send("PING :free").await;
    assert_eq!(client.until_command("PONG").await.text(), "free");

    let held = alice.store.agent().lock().await;
    client.send("PING :held").await;
    for _ in 0..WITNESSES {
        other.send("CAP LIST").await;
        assert_eq!(other.until_command("CAP").await.params[1], "LIST");
        while let Some(line) = client.waiting() {
            assert_ne!(
                line.command, "PONG",
                "the PONG was written while the agent was held: {}",
                line.raw
            );
        }
    }

    drop(held);
    assert_eq!(client.until_command("PONG").await.text(), "held");
    drop((client, other));
    alice.stop().await;
}

/// The test client answers the server's PING on its own, before the
/// test reads anything, and the PING is not handed to the test as a
/// line (bead mimid-jd8c).
///
/// A test that waits on the store rather than on a line says nothing on
/// its connection for as long as that wait takes, and the front end
/// closes a connection that has not spoken for
/// [`mimid_agent_irc::DEFAULT_PING_AFTER`] plus
/// [`mimid_agent_irc::DEFAULT_PONG_WITHIN`]. The socket here is a pipe,
/// so what is pinned is the client, not the front end: the PONG is
/// written while the test is reading the other end.
#[tokio::test]
async fn the_test_client_answers_a_ping_it_was_not_waiting_for() {
    let (client, server) = tokio::io::duplex(4096);
    let mut irc = Irc::over(client);
    let (server_read, mut server_write) = tokio::io::split(server);
    server_write
        .write_all(format!(":{SERVER} PING {SERVER}\r\n:{SERVER} NOTICE * :after\r\n").as_bytes())
        .await
        .unwrap();
    let mut answers = tokio::io::BufReader::new(server_read).lines();
    assert_eq!(
        answers.next_line().await.unwrap().unwrap(),
        format!("PONG :{SERVER}")
    );
    // The line after it is the next one the test sees.
    let next = irc.line().await;
    assert_eq!((next.command.as_str(), next.text()), ("NOTICE", "after"));
    assert!(
        !irc.seen.iter().any(|m| m.command == "PING"),
        "{:#?}",
        irc.seen
    );
}

/// Decision mimid-1wgh.92: the plain listener binds an address that is
/// not loopback and serves a client there, with the credential still
/// required. Before it, `[irc] listen` was refused by the config check
/// and again by the bind, and the accept loop dropped every peer that
/// was not loopback.
///
/// Limitation: the peer here is still loopback, since a test that is
/// fully offline (AGENTS.md) has no second interface to connect from.
/// What this pins is the bind and the accept loop no longer refusing;
/// the removed peer check has no code left to exercise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_listener_off_loopback_serves_a_client() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut config = config(&server, ALICE, dir.path(), "any");
    // Every interface, which is not a loopback address.
    config.irc = Some(IrcSetting {
        listen: "0.0.0.0:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    assert!(
        config
            .irc
            .as_ref()
            .is_some_and(|i| !i.listen.ip().is_loopback())
    );
    let alice = Running::start(&config).await;
    let addr = alice.irc.expect("[irc] listens off loopback");
    assert!(!addr.ip().is_loopback(), "bound {addr}");
    let token = alice.token();

    // A client reaching that port is served, and still has to log in.
    let reach = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    let (mut irc, _burst) = Irc::register(reach, &token, ALICE_NICK, &ALL_CAPS).await;
    irc.send("PING :off-loopback").await;
    let pong = irc.until_command("PONG").await;
    assert_eq!(pong.text(), "off-loopback");

    // The credential is still mandatory on this listener.
    let mut wrong = Irc::connect(reach).await;
    wrong.send(&format!("PASS {token}x")).await;
    wrong.send("NICK intruder").await;
    wrong.send("USER intruder 0 * :no").await;
    wrong.until_command("464").await;
    assert!(wrong.closes().await, "a wrong credential is cut off");

    alice.stop().await;
}

/// Oracle: docs/irc-lessons.md "Registration", "Keepalive", "Line length
/// and encoding", "Channel state", "Messages"; §4 "Loopback and
/// authentication".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_queries_and_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();

    // A wrong PASS, and no PASS: 464, then ERROR, then the end.
    for pass in [Some(format!("{token}x")), Some(String::new()), None] {
        let mut irc = Irc::connect(addr).await;
        if let Some(pass) = &pass {
            irc.send(&format!("PASS :{pass}")).await;
        }
        irc.send("NICK alice").await;
        irc.send("USER alice 0 * :Alice").await;
        let refused = irc.line().await;
        assert_eq!(refused.command, "464", "{pass:?}: {}", refused.raw);
        let error = irc.line().await;
        assert_eq!(error.command, "ERROR");
        assert!(error.text().starts_with("Closing Link"), "{}", error.raw);
        assert!(irc.closes().await);
        assert!(!irc.seen.iter().any(|m| m.command == "001"));
    }
    // Before a good PASS nothing but registration is read: the refusals
    // of the operator verbs and the four server queries live in the
    // registered dispatch only, so a client that has shown no credential
    // gets 451, and not 491, 481, the user's URI and their provider's
    // domain in an ADMIN reply, or this server's ISUPPORT tokens from
    // VERSION.
    for refused in [
        "JOIN #x",
        "OPER alice secret",
        "KILL x :y",
        "WALLOPS :hi",
        "ADMIN",
        "LUSERS",
        "LINKS",
        "VERSION",
    ] {
        let mut irc = Irc::connect(addr).await;
        irc.send(refused).await;
        assert_eq!(irc.line().await.command, "451", "{refused}");
        assert!(
            !irc.seen
                .iter()
                .any(|m| ["256", "251", "364", "351", "005"].contains(&m.command.as_str())),
            "{refused}: {:?}",
            irc.seen
        );
        drop(irc);
    }
    // An HTTP request is closed at once, unanswered. `CONNECT` is one of
    // the methods sniffed for, so as a first line it never reaches the
    // IRC verb of that name.
    for request in ["GET / HTTP/1.1", "CONNECT other.example:443 HTTP/1.1"] {
        let mut irc = Irc::connect(addr).await;
        irc.send(request).await;
        assert!(irc.closes().await, "{request}");
        assert!(irc.seen.is_empty(), "{request}: {:?}", irc.seen);
    }

    // CAP LS 302 holds registration until CAP END; REQ is all or none.
    let mut irc = Irc::connect(addr).await;
    irc.send("CAP LS 302").await;
    let ls = irc.line().await;
    assert_eq!(
        ls.raw,
        format!(
            ":{SERVER} CAP * LS :account-tag batch draft/chathistory draft/event-playback \
             draft/message-redaction draft/metadata-2=max-subs=20,max-keys=0 \
             draft/read-marker echo-message extended-join message-tags \
             multi-prefix sasl=PLAIN,SCRAM-SHA-256 server-time soju.im/account-required \
             soju.im/webpush standard-replies userhost-in-names"
        )
    );
    irc.send(&format!("PASS {token}")).await;
    irc.send("NICK wanted").await;
    irc.send("USER u 0 * :real name").await;
    irc.send("CAP REQ :message-tags bogus").await;
    let nak = irc.line().await;
    assert_eq!(nak.raw, format!(":{SERVER} CAP * NAK :message-tags bogus"));
    irc.send("CAP REQ :message-tags server-time echo-message")
        .await;
    let ack = irc.line().await;
    assert_eq!(
        ack.raw,
        format!(":{SERVER} CAP * ACK :message-tags server-time echo-message")
    );
    irc.send("CAP END").await;
    let first = irc.seen.len();
    irc.until_command("422").await;
    let burst = irc.seen[first..].to_vec();
    let commands: Vec<&str> = burst.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(commands[..3], ["001", "NICK", "002"], "{burst:#?}");
    let welcome = &burst[0];
    assert_eq!(welcome.params[0], ALICE_NICK);
    assert_eq!(
        welcome.text(),
        format!("Welcome to the mimid IRC Network {ALICE_MASK}")
    );
    assert_eq!(burst[1].source, "wanted!alice@a.example");
    assert_eq!(burst[1].params, [ALICE_NICK]);
    let v004 = numerics(&burst, "004");
    assert_eq!(v004.len(), 1);
    assert_eq!(v004[0].params[1], SERVER);
    assert_eq!(v004[0].params[4], "binost");
    let tokens: Vec<&str> = numerics(&burst, "005")
        .iter()
        .flat_map(|m| m.params[1..m.params.len() - 1].iter().map(String::as_str))
        .collect();
    for wanted in [
        "CASEMAPPING=ascii",
        "CHANTYPES=#&",
        "PREFIX=(o)@",
        "CHANMODES=b,,,inst",
        "NICKLEN=30",
        "CHANNELLEN=64",
        "TARGMAX=PRIVMSG:1,NOTICE:1,JOIN:,PART:,KICK:1,WHOIS:1,MONITOR:",
        "MONITOR=100",
        "LINELEN=512",
        "UTF8ONLY",
        "NETWORK=mimid",
    ] {
        assert!(tokens.contains(&wanted), "{wanted} in {tokens:?}");
    }
    let logged_in = numerics(&burst, "900");
    assert_eq!(
        logged_in[0].params,
        [
            ALICE_NICK,
            ALICE_MASK,
            ALICE_NICK,
            &format!("You are now logged in as {ALICE}")
        ]
    );
    let order: Vec<&str> = commands
        .iter()
        .copied()
        .filter(|c| ["001", "002", "003", "004", "005", "900", "422"].contains(c))
        .collect();
    assert_eq!(order.first(), Some(&"001"));
    assert_eq!(order.last(), Some(&"422"));
    assert!(!tokens.iter().any(|t| t.contains("SASL")));

    // Once registered, CAP's target is the nick.
    irc.send("CAP LIST").await;
    let list = irc.line().await;
    assert_eq!(list.params[0], ALICE_NICK);

    // PING: `:server PONG server :token`.
    irc.send("PING :abc def").await;
    let pong = irc.line().await;
    assert_eq!(pong.raw, format!(":{SERVER} PONG {SERVER} :abc def"));
    irc.send("PING plain").await;
    let pong = irc.line().await;
    assert_eq!(pong.raw, format!(":{SERVER} PONG {SERVER} :plain"));

    // A later NICK is 432, never 462.
    irc.send("NICK other").await;
    let refused = irc.line().await;
    assert_eq!(refused.command, "432", "{}", refused.raw);

    // A long line is 417, and the connection stays.
    irc.send(&format!("PRIVMSG #x :{}", "y".repeat(600))).await;
    assert_eq!(irc.line().await.command, "417");
    // With message-tags, 8191 octets of tags are allowed besides 512.
    let tag = "t".repeat(8000);
    irc.send(&format!("@+x={tag} PING :tagged")).await;
    let pong = irc.line().await;
    assert_eq!((pong.command.as_str(), pong.text()), ("PONG", "tagged"));
    irc.send(&format!("@+x={} PING :over", "t".repeat(8200)))
        .await;
    assert_eq!(irc.line().await.command, "417");
    irc.send(&format!("PING :{}", "z".repeat(20_000))).await;
    assert_eq!(irc.line().await.command, "417");
    // Invalid UTF-8 is refused with a NOTICE.
    irc.send_raw(b"PRIVMSG #x :\xff\xfe\r\n").await;
    let notice = irc.line().await;
    assert_eq!(notice.command, "NOTICE");
    assert!(notice.text().contains("UTF-8"), "{}", notice.raw);

    // NOTICE is never answered with an error.
    irc.send("NOTICE nobody-x :hi").await;
    irc.send("NOTICE #nowhere :hi").await;
    irc.send("NOTICE").await;
    irc.send("NOTICE bob-a-s5ov").await;
    irc.send("NOTICE *mimid :help").await;
    irc.send("NOTICE mimid :help").await;
    let answers = irc.sync().await;
    assert!(answers.is_empty(), "{answers:#?}");
    // PRIVMSG without text is 412, to no one 401, an unknown command 421.
    irc.send("PRIVMSG #x").await;
    irc.send("PRIVMSG nobody-x :hi").await;
    irc.send("FROBNICATE").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["412", "401", "421"], "{answers:#?}");

    // WHO always ends with 315, WHOIS with 318.
    irc.send("WHO nobody-x").await;
    irc.send("WHOIS nobody-x").await;
    irc.send(&format!("WHOIS {ALICE_NICK}")).await;
    irc.send("WHOIS *mimid").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    // alice's WHOIS now carries a 320 between 312 and 330: her DID, or
    // that she has none, which is the BasicCredential case and must not
    // be silent (bead mimid-i0id.11). The service nick has no 320, and
    // carries a 335 instead: RPL_WHOISBOT, which says it is the service
    // rather than a person (ircv3-bot-mode.md; bead mimid-1wgh.138.1).
    assert_eq!(
        codes,
        [
            "315", "401", "318", "311", "312", "320", "330", "318", "311", "312", "335", "318"
        ],
        "{answers:#?}"
    );
    assert_eq!(
        answers[3].params,
        [ALICE_NICK, ALICE_NICK, "alice", "a.example", "*", ALICE]
    );
    // The 320 line, then 330: index 5 is the DID line now.
    assert_eq!(
        answers[5].params,
        [
            ALICE_NICK,
            ALICE_NICK,
            "DID none (their provider vouches for this name)"
        ]
    );
    // §7.15: 330 gives the user URI as the account.
    assert_eq!(
        answers[6].params,
        [ALICE_NICK, ALICE_NICK, ALICE, "is logged in as"]
    );

    // WHOWAS answers for a nick this run gave and always ends with 369;
    // a missing nick is a single 431, with no 369 after it (decision
    // mimid-1wgh.143).
    irc.send("WHOWAS").await;
    irc.send(&format!("WHOWAS {ALICE_NICK} 2")).await;
    irc.send("WHOWAS ALICE-A-CR3P").await;
    irc.send("WHOWAS nobody-x").await;
    // The service is not a MIMI user, and one nick is read, not a list.
    irc.send("WHOWAS *mimid").await;
    irc.send(&format!("WHOWAS {ALICE_NICK},*mimid")).await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(
        codes,
        [
            "431", "314", "312", "369", "314", "312", "369", "406", "369", "406", "369", "406",
            "369"
        ],
        "{answers:#?}"
    );
    // 314 carries what WHOIS 311 carries, the user URI as the realname.
    assert_eq!(
        answers[1].params,
        [ALICE_NICK, ALICE_NICK, "alice", "a.example", "*", ALICE]
    );
    // 312's server info describes the server and says since when the
    // nick has stood for this user. Since the history is kept (bead
    // mimid-1wgh.140.8, amending decision mimid-1wgh.143) the time is
    // the record's and not this run's, so the claim is no longer
    // bounded by the run.
    assert_eq!(answers[2].params[1..3], [ALICE_NICK, SERVER]);
    assert!(
        answers[2]
            .text()
            .starts_with("mimid-agent; this nick has meant them since 2"),
        "{}",
        answers[2].raw
    );
    // `WHOWAS ALICE-A-CR3P` is answered under the nick as the daemon gave it.
    assert_eq!(answers[4].params[1], ALICE_NICK);
    // 406 names the nick as the client spelled it.
    assert_eq!(
        answers[7].params,
        [ALICE_NICK, "nobody-x", "There was no such nickname"]
    );
    assert_eq!(answers[11].params[1], format!("{ALICE_NICK},*mimid"));

    // JOIN of a name that is no room hosts one (§7.1).
    irc.send("JOIN #lobby").await;
    let names = joined(&mut irc, ALICE_MASK, "#lobby").await;
    assert_eq!(names, [format!("@{ALICE_NICK}")]);
    let topic = numerics(&irc.seen, "332").last().unwrap().text().to_owned();
    assert!(topic.starts_with("lobby | mimi://a.example/"), "{topic}");
    // A JOIN of a channel shown already is not answered again.
    irc.send("JOIN #LOBBY").await;
    assert!(irc.sync().await.is_empty());

    // MODE queries: 324, no 329 (§7.15), then the lists; never 482.
    irc.send("MODE #lobby").await;
    irc.send("MODE #lobby b").await;
    irc.send("MODE #lobby e").await;
    irc.send("MODE #lobby I").await;
    irc.send("MODE #lobby +b").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["324", "368", "349", "347", "368"], "{answers:#?}");
    assert_eq!(answers[0].params[1..], ["#lobby", "+inst"]);
    // §7.14: with no subject set, TOPIC reads 332 alone: no setter or
    // time is known, so no 333; the JOIN burst had none either.
    assert!(numerics(&irc.seen, "333").is_empty(), "{:#?}", irc.seen);
    irc.send("TOPIC #lobby").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["332"], "{answers:#?}");
    assert_eq!(answers[0].params[1], "#lobby");
    assert_eq!(answers[0].text(), topic);
    // The creator sets the subject: TOPIC from her own mask, `subject |
    // name | URI`; then 333 names her and the hub's time.
    let uri = topic.strip_prefix("lobby | ").unwrap().to_owned();
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    irc.send("TOPIC #lobby :plans for friday").await;
    let changed = irc.until_command("TOPIC").await;
    assert_eq!(changed.source, ALICE_MASK);
    assert_eq!(
        changed.params,
        ["#lobby", &format!("plans for friday | lobby | {uri}")]
    );
    irc.send("TOPIC #lobby").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["332", "333"], "{answers:#?}");
    assert_eq!(answers[0].text(), changed.params[1]);
    assert_eq!(answers[1].params[1..3], ["#lobby", ALICE_MASK]);
    let at: u64 = answers[1].params[3].parse().unwrap();
    assert!(at >= before && at <= before + 60, "{at} vs {before}");
    // A NUL is no MIMI Utf8String: not a rights problem, so a NOTICE.
    irc.send("TOPIC #lobby :a\0b").await;
    let answers = irc.sync().await;
    assert_eq!(answers.len(), 1, "{answers:#?}");
    assert_eq!(answers[0].command, "NOTICE");
    assert!(
        answers[0]
            .text()
            .contains("subject of #lobby was not changed"),
        "{}",
        answers[0].raw
    );
    // WHO of the channel: one 352 per member, then 315.
    irc.send("WHO #lobby").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["352", "315"], "{answers:#?}");
    assert_eq!(
        answers[0].params,
        [
            ALICE_NICK,
            "#lobby",
            "alice",
            "a.example",
            SERVER,
            ALICE_NICK,
            "H@",
            &format!("0 {ALICE}")
        ]
    );
    // The service answers from its own nick.
    irc.send("PRIVMSG *mimid :help").await;
    let answers = irc.sync().await;
    assert!(!answers.is_empty());
    for m in &answers {
        assert_eq!(
            (m.source.as_str(), m.command.as_str()),
            (format!("*mimid!mimid@{SERVER}").as_str(), "NOTICE")
        );
    }
    // The help says what user@domain stands for (§7.15).
    assert!(
        answers
            .iter()
            .any(|m| m.text().contains("which stands for mimi://domain/u/name")),
        "{answers:#?}"
    );
    // ISON and USERHOST.
    irc.send(&format!("ISON {ALICE_NICK} *MIMID mimid nobody-x"))
        .await;
    irc.send(&format!("USERHOST {ALICE_NICK}")).await;
    let answers = irc.sync().await;
    assert_eq!(answers[0].text(), format!("{ALICE_NICK} *mimid"));
    assert_eq!(answers[1].text(), format!("{ALICE_NICK}=+alice@a.example"));

    // QUIT: ERROR first, then the end.
    irc.send("QUIT :bye").await;
    assert_eq!(irc.line().await.command, "ERROR");
    assert!(irc.closes().await);

    // A second connection is the same user, joined to the same rooms.
    let (mut again, _) = Irc::register(addr, &token, "x", &[]).await;
    let names = joined(&mut again, ALICE_MASK, "#lobby").await;
    assert_eq!(names, [format!("@{ALICE_NICK}")]);
    // Stopping the daemon closes it with ERROR.
    alice.stop().await;
    let rest: Vec<String> = {
        assert!(again.closes().await);
        again.seen.iter().map(|m| m.command.clone()).collect()
    };
    assert_eq!(rest.last().map(String::as_str), Some("ERROR"));
}

/// Bead mimid-1wgh.140.11: a NICK is taken only where
/// `names::is_nick` accepts it. The burst writes the asked nick raw as
/// the source of the NICK line that changes it to the user's, so an
/// invalid one must be answered 432 and never reach `client_nick`, and a
/// valid one after it must still register.
///
/// Oracle: Modern's "NICK message" (ERR_ERRONEUSNICKNAME for a nick the
/// server does not accept, ERR_NONICKNAMEGIVEN without one). The test
/// client refuses any line over 512 octets as it reads, so every reply
/// and every line of the burst is checked against LINELEN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invalid_nick_cannot_split_or_overrun_the_registration_burst() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;
    let mut irc = Irc::connect(alice.irc).await;
    irc.send("CAP LS 302").await;
    irc.send(&format!("PASS {}", alice.token)).await;
    irc.send("USER visitor 0 * :a test client").await;

    let over = "n".repeat(mimid_agent_irc::names::NICKLEN + 1);
    let huge = "n".repeat(mimid_agent_irc::line::MAX_ECHO + 1);
    let invalid = [
        "NICK :two words".to_owned(),
        "NICK :carriage\rreturn".to_owned(),
        "NICK :bell\u{7}inside".to_owned(),
        "NICK :\u{202e}bidi".to_owned(),
        "NICK :\u{200b}zero-width".to_owned(),
        format!("NICK :{over}"),
        format!("NICK :{huge}"),
    ];
    for line in &invalid {
        irc.send(line).await;
    }
    // A CR without LF stays in one line, so the parser hands the NICK
    // parameter the CR and what follows: it must not become a command.
    irc.send("NICK :injected\rNICK pwned").await;
    irc.send("NICK").await;
    irc.send("NICK :").await;
    // End negotiation with no valid NICK: none of the invalid ones may
    // have been kept, so nothing registers yet.
    irc.send("CAP END").await;
    let replies = irc.sync().await;
    let refused: Vec<&Msg> = replies.iter().filter(|m| m.command == "432").collect();
    assert_eq!(refused.len(), invalid.len() + 1, "{replies:#?}");
    for msg in &refused {
        assert_eq!(msg.text(), "Erroneous nickname", "{}", msg.raw);
    }
    assert_eq!(
        replies.iter().filter(|m| m.command == "431").count(),
        2,
        "{replies:#?}"
    );
    assert!(
        replies.iter().all(|m| m.command != "001"),
        "no invalid NICK registered: {replies:#?}"
    );

    // A valid NICK after them registers. At NICKLEN it is at the limit
    // the front end advertises, which it must accept.
    let valid = "v".repeat(mimid_agent_irc::names::NICKLEN);
    let first = irc.seen.len();
    irc.send(&format!("NICK {valid}")).await;
    irc.until_command("422").await;
    let burst = &irc.seen[first..];
    assert!(burst.iter().any(|m| m.command == "001"), "{burst:#?}");
    let changed: Vec<&Msg> = burst.iter().filter(|m| m.command == "NICK").collect();
    assert_eq!(changed.len(), 1, "{burst:#?}");
    assert_eq!(
        changed[0].source,
        format!("{valid}!alice@a.example"),
        "{}",
        changed[0].raw
    );
    assert_eq!(changed[0].params, [ALICE_NICK], "{}", changed[0].raw);
    assert!(
        burst.iter().all(|m| m.raw.len() <= 512),
        "every burst line fits LINELEN: {burst:#?}"
    );
    assert!(
        burst.iter().all(|m| !m.raw.contains("two words")
            && !m.raw.contains("injected")
            && !m.raw.contains(over.as_str())
            && !m.raw.contains(huge.as_str())),
        "nothing an invalid NICK carried reaches the burst: {burst:#?}"
    );

    // Registered, the same rule rejects an invalid change and no
    // nickname is still 431 (Modern, "NICK message").
    irc.send("NICK :two words").await;
    assert_eq!(
        irc.until_command("432").await.text(),
        "Erroneous nickname",
        "the invalid nick is refused"
    );
    irc.send(&format!("NICK :{huge}")).await;
    assert_eq!(
        irc.until_command("432").await.text(),
        "Erroneous nickname",
        "and its answer fits the line"
    );
    irc.send("NICK").await;
    assert_eq!(irc.until_command("431").await.text(), "No nickname given");
    alice.stop().await;
}

/// Oracle: §7.1 (JOIN hosts, PART leaves), §7.2 (no queries), §4 "The
/// mapping" (PRIVMSG with msgid and time, echo-message, splitting), with
/// a JMAP client of alice's daemon reading the same messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_daemons_chat_over_irc_and_jmap() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &ALL_CAPS).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &["message-tags"]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    // bob has no nick at alice's yet: his URI is taken.
    a.send(&format!("INVITE {BOB} #lobby")).await;
    let inviting = a.until_command("341").await;
    assert_eq!(inviting.params, [ALICE_NICK, BOB_NICK, "#lobby"]);
    // bob's daemon joins at its sync (invites = "any").
    let names = joined(&mut b, BOB_MASK, "#lobby").await;
    assert!(names.contains(&format!("@{ALICE_NICK}")), "{names:?}");
    assert!(names.contains(&BOB_NICK.to_owned()), "{names:?}");
    a.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;

    // alice to bob, exact text both ways; echo-message for alice only.
    let text = ":colon first, spaces  and é€😀";
    a.send(&format!("PRIVMSG #lobby :{text}")).await;
    let echo = a
        .until("the echo", |m| {
            m.command == "PRIVMSG" && m.source == ALICE_MASK
        })
        .await;
    assert_eq!(echo.params, ["#lobby", text]);
    let got = b
        .until("alice's message", |m| {
            m.command == "PRIVMSG" && m.source == ALICE_MASK
        })
        .await;
    assert_eq!(got.params, ["#lobby", text]);
    let msgid = echo.tags["msgid"].clone();
    assert_eq!(got.tags["msgid"], msgid, "the echo carries the same msgid");
    assert!(echo.tags["time"].ends_with('Z') && echo.tags["time"].contains('.'));
    assert!(!got.tags.contains_key("time"), "bob has no server-time");

    let reply = "bob here: \u{202e}bidi stays data";
    b.send(&format!("PRIVMSG #lobby :{reply}")).await;
    let before = b.sync().await;
    assert!(
        !before.iter().any(|m| m.command == "PRIVMSG"),
        "no echo without echo-message: {before:#?}"
    );
    let got = a
        .until("bob's message", |m| {
            m.command == "PRIVMSG" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(got.params, ["#lobby", reply]);
    let bob_msgid = got.tags["msgid"].clone();
    b.send("PRIVMSG #lobby :\x01ACTION waves\x01").await;
    let action = a
        .until("bob's action", |m| {
            m.command == "PRIVMSG" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(action.params[1], "\x01ACTION waves\x01");
    // Other CTCP never reaches a peer.
    b.send("PRIVMSG #lobby :\x01VERSION\x01").await;

    // alice's JMAP client reads the same messages under the same ids.
    let jmap = alice.client().await;
    let chats = jmap.get("Chat", None).await;
    let chat = chats[0]["id"].as_str().unwrap().to_owned();
    let messages = jmap.messages(&chat).await;
    let by_id = |id: &str| {
        messages
            .iter()
            .find(|m| m["senderMsgId"] == json!(id))
            .unwrap_or_else(|| panic!("{id} in {messages:#?}"))
            .clone()
    };
    assert_eq!(by_id(&msgid)["body"], json!(text));
    assert_eq!(by_id(&bob_msgid)["body"], json!(reply));
    assert!(
        !messages
            .iter()
            .any(|m| m["body"].as_str().unwrap_or("").contains("VERSION"))
    );
    // A message from JMAP comes to IRC from alice's own mask, with its
    // senderMsgId as msgid; a long one is split, the first piece alone
    // carrying msgid.
    let long = format!("{}\n{}", "x".repeat(700), "second line é".repeat(3));
    let created = jmap
        .create(
            "Message",
            json!({"chatId": chat, "body": long, "sentAt": "2026-11-20T12:00:00Z"}),
        )
        .await;
    let jmap_id = jmap
        .get("Message", Some(vec![created["id"].as_str().unwrap()]))
        .await[0]["senderMsgId"]
        .as_str()
        .unwrap()
        .to_owned();
    for irc in [&mut a, &mut b] {
        let first = irc
            .until("the JMAP message", |m| {
                m.command == "PRIVMSG" && m.tags.get("msgid") == Some(&jmap_id)
            })
            .await;
        assert_eq!(first.source, ALICE_MASK);
        let mut pieces = vec![first.params[1].clone()];
        while pieces.concat().len() < long.len() - 1 {
            let next = irc.line().await;
            assert_eq!(next.command, "PRIVMSG", "{}", next.raw);
            assert!(!next.tags.contains_key("msgid"));
            pieces.push(next.params[1].clone());
        }
        assert!(pieces.len() >= 3, "{pieces:?}");
        let (first_line, second_line) = long.split_once('\n').unwrap();
        let joined: String = pieces.concat();
        assert_eq!(joined, format!("{first_line}{second_line}"));
        assert_eq!(pieces.last().unwrap(), second_line);
    }

    // An edit from JMAP is a new line `(edited) ...` replying to the first
    // version; a retraction a server NOTICE naming it (§4 "The mapping").
    let message_id = created["id"].as_str().unwrap().to_owned();
    let answer = jmap
        .call(
            "Message/set",
            json!({"update": {&message_id: {"body": "edited text"}}}),
        )
        .await;
    assert!(answer["updated"].get(&message_id).is_some(), "{answer}");
    for irc in [&mut a, &mut b] {
        let edit = irc
            .until("the edit", |m| {
                m.command == "PRIVMSG" && m.text().starts_with("(edited)")
            })
            .await;
        assert_eq!(edit.source, ALICE_MASK);
        assert_eq!(edit.params, ["#lobby", "(edited) edited text"]);
        assert_eq!(edit.tags["+draft/reply"], jmap_id);
        assert_ne!(edit.tags["msgid"], jmap_id);
    }
    let answer = jmap
        .call(
            "Message/set",
            json!({"update": {&message_id: {"deletedForAll": true}}}),
        )
        .await;
    assert!(answer["updated"].get(&message_id).is_some(), "{answer}");
    for irc in [&mut a, &mut b] {
        let gone = irc
            .until("the retraction", |m| {
                m.command == "NOTICE" && m.source == SERVER
            })
            .await;
        assert_eq!(
            gone.params,
            ["#lobby", &format!("{ALICE_NICK} retracted a message")]
        );
        assert_eq!(gone.tags["+draft/reply"], jmap_id);
    }

    // WHOIS lists bob's channel.
    a.send(&format!("WHOIS {BOB_NICK}")).await;
    let answers = a.sync().await;
    let whois: Vec<&Msg> = answers
        .iter()
        .filter(|m| m.command.starts_with('3'))
        .collect();
    assert_eq!(whois[0].command, "311");
    assert_eq!(
        whois[0].params[1..],
        [BOB_NICK, "bob", "a.example", "*", BOB]
    );
    assert!(
        whois
            .iter()
            .any(|m| m.command == "319" && m.text() == "#lobby")
    );
    assert_eq!(whois.last().unwrap().command, "318");
    // bob's MODE b query is answered, not 482.
    b.send("MODE #lobby b").await;
    let answers = b.sync().await;
    assert!(answers.iter().any(|m| m.command == "368"), "{answers:#?}");
    assert!(!answers.iter().any(|m| m.command == "482"));

    // +o and -o change bob's role; both sides see MODE from the server.
    for mode in ["+o", "-o"] {
        a.send(&format!("MODE #lobby {mode} {BOB_NICK}")).await;
        for irc in [&mut a, &mut b] {
            irc.until(&format!("MODE {mode}"), |m| {
                m.command == "MODE" && m.source == SERVER && m.params == ["#lobby", mode, BOB_NICK]
            })
            .await;
        }
    }
    // A ban mask other than nick or nick!*@* changes nothing.
    a.send("MODE #lobby +b *!*@a.example").await;
    let answers = a.sync().await;
    assert!(
        answers
            .iter()
            .any(|m| m.command == "NOTICE" && m.text().contains("ban mask")),
        "{answers:#?}"
    );

    // PART leaves the room for good (§7.1): alice sees bob go. MIMI
    // carries no reason for a leave, so she sees the fixed text (§7.16).
    b.send("PART #lobby :bye now").await;
    let part = b.until_command("PART").await;
    assert_eq!(part.source, BOB_MASK);
    assert_eq!(part.params, ["#lobby", "bye now"]);
    let seen = a
        .until("bob's PART", |m| {
            m.command == "PART" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(seen.params, ["#lobby", "no longer in this room"]);
    // alice's PART line comes from her daemon's sync of the Commit that
    // removed bob; bob's record is still Leaving until his own daemon
    // syncs it. JOIN of the name of a room still being left asks to go
    // back (decision mimid-1wgh.367) while the device is still in the
    // group, which is a 403 and not the new room (bead mimid-2f1o).
    let lobby = {
        let state = bob.store.state();
        let rooms: Vec<&Room> = state.rooms().values().collect();
        assert_eq!(rooms.len(), 1, "{rooms:#?}");
        rooms[0].uri.clone()
    };
    until_record(&bob.store, &lobby, "bob is out", |(status, _)| {
        *status == RoomStatus::Left
    })
    .await;
    // JOIN of the same name now hosts a new room of bob's alone: the
    // old room is not open, so its hub refuses him and the name is given
    // up.
    b.send("JOIN #lobby").await;
    let names = joined(&mut b, BOB_MASK, "#lobby").await;
    assert_eq!(names, [format!("@{BOB_NICK}")]);

    drop(b);
    bob.stop().await;
    alice.stop().await;
}

/// Oracle: §7.5, §7.13: a pending invite is an INVITE to the channel its
/// room will have, JOIN of it accepts, `allow` has the next invite joined
/// at once, and `deny` revokes the consent, so the inviter can invite no
/// more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_and_consent_from_irc() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "from-allowed")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    /// JOIN of the channel `invite` names, then `invite`.
    async fn host_and_invite(a: &mut Irc, invite: &str) {
        let channel = invite.rsplit(' ').next().unwrap();
        a.send(&format!("JOIN {channel}")).await;
        joined(a, ALICE_MASK, channel).await;
        a.send(invite).await;
        let invited = a.until_command("341").await;
        assert_eq!(invited.params[1..], [BOB_NICK, channel]);
    }
    async fn invited(b: &mut Irc) -> String {
        let invite = b.until_command("INVITE").await;
        assert_eq!(invite.source, ALICE_MASK);
        assert_eq!(invite.params[0], BOB_NICK);
        invite.params[1].clone()
    }

    host_and_invite(&mut a, &format!("INVITE {BOB} #one")).await;
    let pending = invited(&mut b).await;
    assert_eq!(pending, "#one");
    b.send("PRIVMSG *mimid :invites").await;
    let listed = b.until_command("NOTICE").await;
    assert!(
        listed.text().contains("JOIN #one or JOIN &invite-"),
        "{}",
        listed.raw
    );
    assert!(listed.text().contains(ALICE_NICK), "{}", listed.raw);
    b.send(&format!("JOIN {pending}")).await;
    let names = joined(&mut b, BOB_MASK, "#one").await;
    assert!(names.contains(&format!("@{ALICE_NICK}")), "{names:?}");
    // A wrong invite number is 403.
    b.send("JOIN &invite-999").await;
    b.until_command("403").await;

    // The first allow answers the first invite's room request. A second
    // one, with nothing outstanding, is the any-room grant this test
    // means: the next invite is joined without asking. The domain's case
    // does not matter; the user part's is kept.
    b.send("PRIVMSG *mimid :allow alice@A.Example").await;
    b.until_command("NOTICE").await;
    b.send("PRIVMSG *mimid :allow alice@A.Example").await;
    let allowed = b.until_command("NOTICE").await;
    assert_eq!(allowed.source, format!("*mimid!mimid@{SERVER}"));
    assert!(
        allowed.text().starts_with(&format!("allowed {ALICE}")),
        "{}",
        allowed.raw
    );
    // INVITE by user@domain, for a user who has a nick here too.
    host_and_invite(&mut a, "INVITE bob@a.example #two").await;
    joined(&mut b, BOB_MASK, "#two").await;
    let invites = b.seen.iter().filter(|m| m.command == "INVITE").count();
    assert_eq!(invites, 1, "#two came without an INVITE");

    // deny (by URI): consent is revoked, so alice can no longer fetch
    // bob's KeyPackages to invite him.
    b.send(&format!("PRIVMSG *mimid :deny {ALICE}")).await;
    let denied = b.until_command("NOTICE").await;
    assert!(
        denied.text().starts_with(&format!("denied {ALICE}")),
        "{}",
        denied.raw
    );
    a.send("JOIN #three").await;
    joined(&mut a, ALICE_MASK, "#three").await;
    a.send(&format!("INVITE {BOB} #three")).await;
    let refused = a.until_command("NOTICE").await;
    // The code is the spec's name, not the Rust variant's
    // (protocol-07 §5.2; decision mimid-1wgh.399).
    assert!(refused.text().contains("noConsent"), "{}", refused.raw);
    assert!(
        !a.seen
            .iter()
            .any(|m| m.command == "341" && m.params[2] == "#three")
    );
    let later = b.sync().await;
    assert!(!later.iter().any(|m| m.command == "INVITE"), "{later:#?}");

    // devices and forget-device (bead mimid-e64f.23): bob's one device is
    // this one, and it cannot be forgotten from itself; an unknown id is
    // refused too.
    b.send("PRIVMSG *mimid :devices").await;
    let devices = b.until_command("NOTICE").await;
    assert!(
        devices.text().starts_with("device ") && devices.text().ends_with(" (this device)"),
        "{}",
        devices.raw
    );
    let id = devices.text().split(' ').nth(1).unwrap().to_owned();
    for target in [id.as_str(), "nope"] {
        b.send(&format!("PRIVMSG *mimid :forget-device {target}"))
            .await;
        let refused = b.until_command("NOTICE").await;
        assert!(
            refused
                .text()
                .starts_with(&format!("forget-device {target} failed")),
            "{}",
            refused.raw
        );
    }

    bob.stop().await;
    alice.stop().await;
}

/// bob hosts and invites alice, whose daemon leaves his invites pending:
/// the invite names of §7.13 (tests/common/irc.rs `invite_names`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_invites_are_shown_under_their_rooms_channels() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(
        &server,
        ALICE,
        dir.path(),
        "from-allowed",
    )))
    .await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), alice.token().trim(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc.unwrap(), bob.token().trim(), "bob", &[]).await;
    common::irc::invite_names(
        Side {
            irc: &mut a,
            nick: ALICE_NICK,
            mask: ALICE_MASK,
            uri: ALICE,
        },
        &alice.store,
        Side {
            irc: &mut b,
            nick: BOB_NICK,
            mask: BOB_MASK,
            uri: BOB,
        },
    )
    .await;
    drop((a, b));
    bob.stop().await;
    alice.stop().await;
}

/// Oracle: §2 "The change feed": a connection that falls behind the
/// bounded log (`TooOld`) shows its channels again from the records; and
/// docs/irc-lessons.md "Split 353 NAMES".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_behind_the_feed_resyncs_from_the_records() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    // With the self room on (the default), each person added below is an
    // op for it; they go in a few messages, and stopping the daemon does
    // not wait for them (bug mimid-pdcx).
    let config = irc_only(&server, ALICE, dir.path(), "any");
    let alice = Served::start(&config).await;
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &[]).await;
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;

    // A room written into the records with no change, holding many
    // members with long nicks; then more changes than the log keeps in
    // one save.
    let participants: Vec<_> = (0..120)
        .map(|i| json!({"user": format!("mimi://far.example/u/member-{i:03}-{}", "n".repeat(14)), "role": 2}))
        .chain(std::iter::once(json!({"user": ALICE, "role": 1})))
        .collect();
    let hidden: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/hidden",
        "name": "hidden",
        "status": "active",
        "participants": participants,
        "roleNames": {"1": "admin", "2": "member"},
    }))
    .unwrap();
    // The agent held, so no sync saves in between: one batch.
    let agent = alice.store.agent().lock().await;
    alice.store.state().insert_room(hidden);
    for i in 0..mimid_agent_store::feed::MAX_LOGGED_CHANGES + 10 {
        alice.store.add_person(
            alice.store.new_key(),
            &format!("mimi://flood.example/u/p{i}"),
            None,
        );
    }
    alice.store.save().await.unwrap();
    drop(agent);

    let told = a.until_command("NOTICE").await;
    assert!(told.text().contains("fell behind"), "{}", told.raw);
    let names = joined(&mut a, ALICE_MASK, "#hidden").await;
    assert_eq!(names.len(), 121);
    assert!(names.contains(&format!("@{ALICE_NICK}")));
    let lines_353 = a
        .seen
        .iter()
        .filter(|m| m.command == "353" && m.params[2] == "#hidden")
        .count();
    assert!(lines_353 > 1, "353 is split over {lines_353} lines");
    // #lobby is still shown, not joined again.
    let lobby_joins = a
        .seen
        .iter()
        .filter(|m| m.command == "JOIN" && m.params[0] == "#lobby")
        .count();
    assert_eq!(lobby_joins, 1);

    // The self room's sending is no reason to wait (bug mimid-pdcx);
    // the bound is far above a stop's usual second or two.
    tokio::time::timeout(std::time::Duration::from_secs(60), alice.stop())
        .await
        .expect("the daemon stopped");
}

/// The status and participants of the record of room `uri` in `store`.
fn room_record(store: &Store, uri: &str) -> Option<(RoomStatus, Vec<String>)> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.uri == uri)
        .map(|r| {
            (
                r.status,
                r.participants.iter().map(|p| p.user.clone()).collect(),
            )
        })
}

/// Waits until `ready` holds of the record of room `uri` in `store`,
/// and returns that record.
async fn until_record(
    store: &Store,
    uri: &str,
    what: &str,
    ready: impl Fn(&(RoomStatus, Vec<String>)) -> bool,
) -> (RoomStatus, Vec<String>) {
    common::until_store(what, store, |store| {
        room_record(store, uri).filter(&ready).is_some()
    })
    .await;
    room_record(store, uri)
        .filter(&ready)
        .expect("the condition held a moment ago")
}

/// Oracle: §7.1: PART leaves the room and only a new invite brings the
/// user back; then the room is the user's again, so its record is active
/// and both front ends show it and its new messages (bead mimid-bmtk).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_room_left_and_joined_again_is_shown_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;
    let bob = Served::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;
    let jmap = common::Client::connect(
        &format!("http://{}", bob.http.expect("bob serves JMAP")),
        &bob.token,
    )
    .await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    a.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;
    let uri = {
        let state = bob.store.state();
        let rooms: Vec<&Room> = state.rooms().values().collect();
        assert_eq!(rooms.len(), 1, "{rooms:#?}");
        rooms[0].uri.clone()
    };

    b.send("PART #lobby").await;
    b.until_command("PART").await;
    a.until("bob's PART", |m| {
        m.command == "PART" && m.source == BOB_MASK
    })
    .await;
    until_record(&bob.store, &uri, "bob is out", |(status, _)| {
        *status == RoomStatus::Left
    })
    .await;

    // alice invites bob again; his daemon joins (invites = "any").
    a.send(&format!("INVITE {BOB_NICK} #lobby")).await;
    let inviting = a.until_command("341").await;
    assert_eq!(inviting.params, [ALICE_NICK, BOB_NICK, "#lobby"]);
    let (status, participants) =
        until_record(&bob.store, &uri, "bob is back", |(_, participants)| {
            participants.iter().any(|p| p == BOB)
        })
        .await;
    assert_eq!(status, RoomStatus::Active, "{participants:?}");
    assert_eq!(bob.store.state().rooms().len(), 1, "the same record");
    let names = joined(&mut b, BOB_MASK, "#lobby").await;
    assert!(names.contains(&format!("@{ALICE_NICK}")), "{names:?}");
    assert!(names.contains(&BOB_NICK.to_owned()), "{names:?}");

    // New messages reach bob over IRC and JMAP.
    a.send("PRIVMSG #lobby :welcome back").await;
    let got = b
        .until("alice's message", |m| {
            m.command == "PRIVMSG" && m.source == ALICE_MASK
        })
        .await;
    assert_eq!(got.params, ["#lobby", "welcome back"]);
    let chats = jmap.get("Chat", None).await;
    let chat = chats
        .iter()
        .find(|c| common::bound_to(&bob.store, c, &uri))
        .unwrap_or_else(|| panic!("a Chat for {uri} in {chats:#?}"));
    assert_eq!(
        chat["members"].as_array().map(Vec::len),
        Some(2),
        "bob is a member again: {chat:#?}"
    );
    let chat = chat["id"].as_str().unwrap().to_owned();
    let messages = jmap.messages(&chat).await;
    assert!(
        messages.iter().any(|m| m["body"] == json!("welcome back")),
        "{messages:#?}"
    );
    // bob can write in it again, from JMAP.
    jmap.create(
        "Message",
        json!({"chatId": chat, "body": "glad to be back", "sentAt": "2026-11-20T12:00:00Z"}),
    )
    .await;
    let got = a
        .until("bob's message", |m| {
            m.command == "PRIVMSG" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(got.params, ["#lobby", "glad to be back"]);

    drop((a, b));
    bob.stop().await;
    alice.stop().await;
}

/// Oracle: §7.12: `JOIN 0` leaves every room, each as PART does (§7.1):
/// a PART line per channel from the user's own mask, every room's record
/// leaving and then left, the other participant sees the user go, and
/// nothing is shown on a new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_0_leaves_every_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    for channel in ["#one", "#two"] {
        a.send(&format!("JOIN {channel}")).await;
        joined(&mut a, ALICE_MASK, channel).await;
    }
    a.send(&format!("INVITE {BOB} #one")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#one").await;
    a.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;
    let uris: Vec<String> = alice
        .store
        .state()
        .rooms()
        .values()
        .map(|r| r.uri.clone())
        .collect();
    assert_eq!(uris.len(), 2);

    a.send("JOIN 0").await;
    let answers = a.sync().await;
    let mut parted: Vec<&str> = answers
        .iter()
        .map(|m| {
            assert_eq!(m.command, "PART", "only PART lines: {answers:#?}");
            assert_eq!(m.source, ALICE_MASK);
            assert_eq!(m.text(), "left every room");
            m.params[0].as_str()
        })
        .collect();
    parted.sort_unstable();
    assert_eq!(parted, ["#one", "#two"]);
    for uri in &uris {
        let (status, _) = room_record(&alice.store, uri).unwrap();
        assert_ne!(status, RoomStatus::Active, "{uri}");
    }
    // For real: bob sees alice go, and her records end left.
    b.until("alice's PART", |m| {
        m.command == "PART" && m.source == ALICE_MASK && m.params[0] == "#one"
    })
    .await;
    for uri in &uris {
        until_record(&alice.store, uri, "alice is out", |(status, _)| {
            *status == RoomStatus::Left
        })
        .await;
    }
    // A second JOIN 0 has nothing to leave.
    a.send("JOIN 0").await;
    let answers = a.sync().await;
    assert!(answers.is_empty(), "{answers:#?}");
    // A new connection shows no channel.
    let (mut again, burst) = Irc::register(alice.irc, &alice.token, "x", &[]).await;
    let later = again.sync().await;
    assert!(
        !burst.iter().chain(&later).any(|m| m.command == "JOIN"),
        "{burst:#?} {later:#?}"
    );

    drop((a, b, again));
    bob.stop().await;
    alice.stop().await;
}

/// Oracle: §7.14 (Mark, 2026-11-21): TOPIC sets the MIMI room subject
/// (protocol-07 §7.6 `room_subject`), which the hub allows by
/// room-policy-04 §8.2 `canChangeRoomSubject`: the admin role holds it,
/// the member role does not (decision mimid-1wgh.56). Every member's IRC
/// shows the change as TOPIC from the Commit's sender, the topic being
/// `subject | name | URI`, with 333 naming the setter and the hub's time.
/// A role without the capability gets 482. JMAP Chat has no subject for a
/// group Chat (`topic` is for channel Chats only), so JMAP shows none.
/// §7.15: INVITE by `user@domain` of a user never seen. §7.16: a PART
/// reason reaches the user's other IRC connections, and other members
/// see the fixed text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topic_sets_the_subject_for_every_member() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut a2, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice2", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    joined(&mut a2, ALICE_MASK, "#lobby").await;
    // bob has never been seen at alice's: user@domain names him.
    a.send("INVITE bob@a.example #lobby").await;
    let inviting = a.until_command("341").await;
    assert_eq!(inviting.params, [ALICE_NICK, BOB_NICK, "#lobby"]);
    joined(&mut b, BOB_MASK, "#lobby").await;
    for irc in [&mut a, &mut a2] {
        irc.until("bob's JOIN", |m| {
            m.command == "JOIN" && m.source == BOB_MASK
        })
        .await;
    }
    let uri = alice
        .store
        .state()
        .rooms()
        .values()
        .next()
        .unwrap()
        .uri
        .clone();

    // alice, the admin, sets the subject; all three connections see it.
    a.send("TOPIC #lobby :plans for friday").await;
    let topic = format!("plans for friday | lobby | {uri}");
    for irc in [&mut a, &mut a2, &mut b] {
        let changed = irc.until_command("TOPIC").await;
        assert_eq!(changed.source, ALICE_MASK);
        assert_eq!(changed.params, ["#lobby", topic.as_str()]);
    }
    // bob's TOPIC query: 332 and 333 with alice and the hub's time, the
    // same as alice's own.
    let mut set = Vec::new();
    for irc in [&mut a, &mut b] {
        irc.send("TOPIC #lobby").await;
        let answers = irc.sync().await;
        let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
        assert_eq!(codes, ["332", "333"], "{answers:#?}");
        assert_eq!(answers[0].text(), topic);
        assert_eq!(answers[1].params[1..3], ["#lobby", ALICE_MASK]);
        set.push(answers[1].params[3].clone());
    }
    assert_eq!(set[0], set[1], "one time for both members");

    // bob is a member: his role lacks canChangeRoomSubject, so 482, and
    // nothing changes.
    b.send("TOPIC #lobby :mine now").await;
    let answers = b.sync().await;
    assert_eq!(answers.len(), 1, "{answers:#?}");
    assert_eq!(answers[0].command, "482");
    assert_eq!(answers[0].params[1], "#lobby");
    assert!(
        answers[0].text().contains("canChangeRoomSubject"),
        "{}",
        answers[0].raw
    );
    assert!(!a.sync().await.iter().any(|m| m.command == "TOPIC"));

    // Made an op (role admin), bob may: alice sees TOPIC from bob, and a
    // new connection's JOIN burst carries the topic and 333 naming him.
    a.send(&format!("MODE #lobby +o {BOB_NICK}")).await;
    b.until("MODE +o", |m| m.command == "MODE" && m.params[1] == "+o")
        .await;
    b.send("TOPIC #lobby :bob's topic").await;
    let topic = format!("bob's topic | lobby | {uri}");
    for irc in [&mut a, &mut a2, &mut b] {
        let changed = irc.until_command("TOPIC").await;
        assert_eq!(changed.source, BOB_MASK);
        assert_eq!(changed.params, ["#lobby", topic.as_str()]);
    }
    let (mut a3, burst) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice3", &[]).await;
    let mut burst = burst;
    burst.extend(a3.sync().await);
    let topics = numerics(&burst, "332");
    assert_eq!(topics.len(), 1, "{burst:#?}");
    assert_eq!(topics[0].params[1..], ["#lobby", topic.as_str()]);
    let set = numerics(&burst, "333");
    assert_eq!(set.len(), 1, "{burst:#?}");
    assert_eq!(set[0].params[1..3], ["#lobby", BOB_MASK]);

    // The store keeps the subject; the JMAP Chat shows the room's name
    // and has no field for the subject.
    let jmap = alice.client().await;
    let chats = jmap.get("Chat", None).await;
    assert_eq!(chats[0]["name"], json!("lobby"));
    assert!(chats[0].get("topic").is_none(), "{chats:#?}");

    // §7.16: alice PARTs with a reason. Her other connections show it;
    // bob sees the fixed text, since MIMI carries no reason.
    a.send("PART #lobby :off to lunch").await;
    for irc in [&mut a, &mut a2, &mut a3] {
        let part = irc.until_command("PART").await;
        assert_eq!(part.source, ALICE_MASK);
        assert_eq!(part.params, ["#lobby", "off to lunch"]);
    }
    let part = b
        .until("alice's PART", |m| {
            m.command == "PART" && m.source == ALICE_MASK
        })
        .await;
    assert_eq!(part.params, ["#lobby", "no longer in this room"]);

    drop((a, a2, a3, b));
    bob.stop().await;
    alice.stop().await;
}

/// Whether `store` holds a message with `body`.
fn holds(store: &Store, body: &str) -> bool {
    store.state().messages().values().any(|m| m.body == body)
}

/// Waits until `store` no longer holds a message with `body`.
async fn until_gone(store: &Store, body: &str) {
    common::until_store(&format!("{body:?} to be deleted"), store, |store| {
        !holds(store, body)
    })
    .await;
}

/// The service's next NOTICE to the user.
async fn service_says(irc: &mut Irc) -> String {
    irc.until("the service's NOTICE", |m| {
        m.command == "NOTICE" && m.source.starts_with("*mimid!")
    })
    .await
    .text()
    .to_owned()
}

/// The reference of the one batch of type `kind` in `lines`, and the
/// lines tagged with it. Asserts that the batch was closed.
fn batched<'a>(lines: &'a [Msg], kind: &str) -> (String, Vec<&'a Msg>) {
    let open = lines
        .iter()
        .find(|m| m.command == "BATCH" && m.params.get(1).is_some_and(|k| k == kind))
        .unwrap_or_else(|| panic!("no {kind} batch: {lines:#?}"));
    let reference = open.params[0]
        .strip_prefix('+')
        .expect("a batch opens with its reference")
        .to_owned();
    let closing = format!("-{reference}");
    assert!(
        lines
            .iter()
            .any(|m| m.command == "BATCH" && m.params[0] == closing),
        "the {kind} batch is closed: {lines:#?}"
    );
    let inside = lines
        .iter()
        .filter(|m| m.tags.get("batch").is_some_and(|t| *t == reference))
        .collect();
    (reference, inside)
}

/// Mark 2026-11-22: DIDs are exposed as meshIRCd exposes them (bead
/// mimid-i0id.11) — WHOIS numeric 320 in its `DID <uri>` shape, and
/// `METADATA <nick> GET identity` — while anything that would set one is
/// refused, because in mimid a DID comes from the MLS leaf credential
/// and not from the client (mimid-5ltz).
///
/// The METADATA half answers in draft/metadata-2's shapes (bead
/// mimid-i0id.12), so the oracle for the framing is
/// ~/PROJECT/IETF/specs/ircv3-metadata.md and the nine `METADATA` codes
/// of ircv3-registry-standard-replies.yml, while the key's name and the
/// value's shape stay meshIRCd's (decision mimid-1wgh.157). Alice holds
/// a BasicCredential and so has no DID: the 761 a DID would answer is
/// not reachable from this fixture, and neither is 320's `DID <uri>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dids_are_exposed_as_meshircd_exposes_them() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let (mut a, burst) = Irc::register(addr, &token, ALICE_NICK, &METADATA_CAPS).await;

    // A client that took the capability while registering is owed its
    // own metadata before the MOTD ends, and an empty batch when it has
    // none, which is alice.
    let (_, own) = batched(&burst, "metadata");
    let opened = burst
        .iter()
        .find(|m| m.command == "BATCH" && m.params.get(1).is_some_and(|k| k == "metadata"))
        .unwrap();
    assert_eq!(opened.params[2], ALICE_NICK, "{}", opened.raw);
    assert!(own.is_empty(), "no DID, so an empty batch: {own:#?}");

    // The capability carries its bounds, since this client asked CAP LS
    // 302. `max-keys=0` is the same answer SET's refusal gives.
    a.send("CAP LS 302").await;
    let ls = a.sync().await;
    let offered: String = ls
        .iter()
        .filter(|m| m.command == "CAP")
        .map(|m| m.text().to_owned())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        offered.contains("draft/metadata-2=max-subs=20,max-keys=0"),
        "{offered}"
    );

    // WHOIS of oneself: alice has a BasicCredential, so 320 says there is
    // no DID rather than staying silent about it.
    a.send(&format!("WHOIS {ALICE_NICK}")).await;
    let special = a.until("320", |m| m.command == "320").await;
    assert!(
        special.text().starts_with("DID "),
        "meshIRCd's shape: {}",
        special.raw
    );
    assert!(special.text().contains("none"), "{}", special.raw);
    a.until("318", |m| m.command == "318").await;

    // GET answers inside a `metadata` batch, one reply per key in the
    // order the keys were given, and no 762: that numeric is 3.2's
    // RPL_METADATAEND, which metadata-2 does not define.
    a.send("METADATA * GET identity nonsense").await;
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| m.command != "762"),
        "no end-of-metadata numeric: {said:#?}"
    );
    let (_, replies) = batched(&said, "metadata");
    let codes: Vec<&str> = replies.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["766", "766"], "{replies:#?}");
    // 766 RPL_KEYNOTSET names the target, which the 3.2 shape left out.
    assert_eq!(
        replies[0].params,
        [ALICE_NICK, ALICE_NICK, "identity", "key not set"],
        "{}",
        replies[0].raw
    );
    // A key this server does not serve is not set, rather than invalid:
    // `nonsense` is a well-formed key name.
    assert_eq!(replies[1].params[2], "nonsense", "{}", replies[1].raw);

    // A key name outside `a-z0-9_./-` is invalid, and the failure rides
    // in the batch with the replies.
    a.send("METADATA * GET IDENTITY").await;
    let said = a.sync().await;
    let (_, replies) = batched(&said, "metadata");
    assert_eq!(replies.len(), 1, "{replies:#?}");
    assert_eq!(replies[0].command, "FAIL", "{}", replies[0].raw);
    assert_eq!(
        replies[0].params[..3],
        ["METADATA", "KEY_INVALID", "IDENTITY"],
        "{}",
        replies[0].raw
    );

    // LIST holds only the keys that are set, so none of them here.
    a.send("METADATA * LIST").await;
    let said = a.sync().await;
    let (_, listed) = batched(&said, "metadata");
    assert!(listed.is_empty(), "{listed:#?}");

    // Anything that would set an identity is refused with the one
    // registered code for it, CLEAR naming every key with an asterisk.
    for (attempt, key) in [
        ("METADATA * SET identity :{}", "identity"),
        ("METADATA * CLEAR", "*"),
    ] {
        a.send(attempt).await;
        let refused = a.until("FAIL", |m| m.command == "FAIL").await;
        assert_eq!(
            refused.params[..4],
            ["METADATA", "KEY_NO_PERMISSION", ALICE_NICK, key],
            "{attempt}: {}",
            refused.raw
        );
        assert!(
            refused.text().contains("MLS credential"),
            "{attempt}: the reason is said: {}",
            refused.raw
        );
    }

    // An unknown nick is an invalid target, not ERR_NOSUCHNICK; an
    // unknown subcommand says which; a missing one is 461.
    a.send("METADATA nosuchnick GET identity").await;
    let refused = a.until("FAIL", |m| m.command == "FAIL").await;
    assert_eq!(
        refused.params[..3],
        ["METADATA", "INVALID_TARGET", "nosuchnick"],
        "{}",
        refused.raw
    );
    a.send("METADATA * DESTR0Y").await;
    let refused = a.until("FAIL", |m| m.command == "FAIL").await;
    assert_eq!(
        refused.params[..3],
        ["METADATA", "SUBCOMMAND_INVALID", "DESTR0Y"],
        "{}",
        refused.raw
    );
    a.send("METADATA").await;
    let short = a.until("461", |m| m.command == "461").await;
    assert_eq!(short.params[1], "METADATA", "{}", short.raw);

    alice.stop().await;
}

/// WHOWAS answers "used to mean" and not only "known here since",
/// because the nick a person held is kept in their record (bead
/// mimid-1wgh.140.8, amending decision mimid-1wgh.143).
///
/// The one place a nick changes meaning is `Names::load`, when a nick
/// kept in a record was taken first, so that is what this sets up: the
/// record says carol holds the nick the user themself is given, so on
/// load carol is given another and her record keeps the one she had.
/// A restart is what makes the point -- the in-memory times die with the
/// run, so only the record can say what a nick meant before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whowas_says_what_a_nick_used_to_mean() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;

    // carol's record claims the nick the user themself gets.
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;
    let carol = "mimi://far.example/u/carol";
    {
        let agent = alice.store.agent().lock().await;
        let person = alice.store.add_person(alice.store.new_key(), carol, None);
        let mut person = person;
        person.ext.insert(
            "irc".to_owned(),
            json!({ "nick": ALICE_NICK, "since": 1_000 }),
        );
        alice.store.state().insert_person(person);
        alice.store.save().await.unwrap();
        drop(agent);
    }
    alice.stop().await;

    // A second run reads the records: the nick is the user's, so carol
    // is given another and hers goes into her history.
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &[]).await;
    a.send(&format!("WHOWAS {ALICE_NICK}")).await;
    let said = a.sync().await;
    let who = numerics(&said, "314");
    let when = numerics(&said, "312");
    assert_eq!(who.len(), 2, "the user, and carol before them: {said:#?}");
    assert_eq!(when.len(), 2, "{said:#?}");
    assert_eq!(numerics(&said, "369").len(), 1, "one end: {said:#?}");

    // The nick means the user now, and meant carol until the moment the
    // second run read the records.
    assert_eq!(who[0].params[5], ALICE, "{}", who[0].raw);
    assert!(
        when[0].text().contains("has meant them since"),
        "{}",
        when[0].raw
    );
    assert_eq!(who[1].params[5], carol, "{}", who[1].raw);
    assert!(
        when[1]
            .text()
            .contains("this nick meant them from 1970-01-01T00:00:01.000Z to 2"),
        "the window her record kept: {}",
        when[1].raw
    );

    // And her own nick now is not the one she gave up.
    a.send(&format!("WHOIS {carol}")).await;
    let said = a.sync().await;
    let hers = numerics(&said, "311");
    assert_eq!(hers.len(), 1, "{said:#?}");
    assert_ne!(hers[0].params[1], ALICE_NICK, "{}", hers[0].raw);

    alice.stop().await;
}

/// A user URI arrives from a peer's MLS credential and nothing between
/// there and the wire bounds its length or keeps it writable (bead
/// mimid-1wgh.140.11), so the four lines that carry one are bounded:
/// 311's realname, 314's, 352's trailing and 330's account.
///
/// The test client asserts 512 octets on every line it reads, so an
/// unbounded write fails the test by itself. 330 is the one that cannot
/// be cut: its account is a middle parameter, and `Out::to_wire` writes
/// an unwritable middle parameter as `*`, which would claim an account
/// literally named `*` -- so the numeric is left out instead (decision
/// mimid-1wgh.150).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_uri_cannot_overrun_or_split_a_line() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;

    // Two URIs a credential could hold that no check here rejects: one
    // far longer than a line, and one with a space in its local part.
    let long = format!("mimi://far.example/u/{}", "x".repeat(600));
    let spaced = "mimi://far.example/u/bob smith";
    let room: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/wide",
        "name": "wide",
        "status": "active",
        "participants": [
            {"user": ALICE, "role": 1},
            {"user": long, "role": 2},
            {"user": spaced, "role": 2},
        ],
        "roleNames": {"1": "admin", "2": "member"},
    }))
    .unwrap();
    {
        let agent = alice.store.agent().lock().await;
        alice.store.state().insert_room(room);
        alice.store.save().await.unwrap();
        drop(agent);
    }
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &["userhost-in-names"]).await;
    let joined = a.sync().await;

    // NAMES shows three members and no line is over the limit, which the
    // client checks as it reads.
    let names: Vec<String> = numerics(&joined, "353")
        .iter()
        .flat_map(|m| {
            m.text()
                .split(' ')
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(names.len(), 3, "{names:#?}");
    // Every mask is carried, because its parts are cut at the source
    // rather than the whole being refused here.
    let masks = names.iter().filter(|n| n.contains('@')).count();
    assert_eq!(masks, 3, "{names:#?}");
    assert!(
        names.iter().all(|n| n.len() <= 1 + 30 + 1 + 64 + 1 + 64),
        "a mask is nick!user@host within its bounds: {names:#?}"
    );

    // WHO of the channel: three replies, none of them overrunning.
    a.send("WHO #wide").await;
    let said = a.sync().await;
    let nicks: Vec<String> = numerics(&said, "352")
        .iter()
        .map(|m| m.params[5].clone())
        .collect();
    assert_eq!(nicks.len(), 3, "{said:#?}");

    // WHOIS and WHOWAS of each, by nick: the long URI cannot be sent as
    // a target at all, since the line holding it is itself over 512.
    // Each answers one 311 and one 314, and 330 only where the URI can
    // be written as an account, which neither the long one nor the one
    // with a space can.
    for nick in nicks {
        a.send(&format!("WHOIS {nick}")).await;
        let said = a.sync().await;
        assert_eq!(numerics(&said, "311").len(), 1, "{nick}: {said:#?}");
        assert_eq!(
            numerics(&said, "330").len(),
            usize::from(nick == ALICE_NICK),
            "{nick}: {said:#?}"
        );
        a.send(&format!("WHOWAS {nick}")).await;
        let said = a.sync().await;
        assert_eq!(numerics(&said, "314").len(), 1, "{nick}: {said:#?}");
    }

    // And the long URI as a target is refused for the line's length, not
    // answered: 417, which the parser gives before any verb.
    a.send(&format!("WHOIS {long}")).await;
    let said = a.sync().await;
    assert_eq!(said.len(), 1, "{said:#?}");
    assert_eq!(said[0].command, "417", "{}", said[0].raw);

    alice.stop().await;
}

/// `userhost-in-names` puts each member's full mask in 353 where the
/// nick alone was (bead mimid-1wgh.140.12), which carries the MIMI
/// identity into NAMES as `extended-join` and `account-tag` carry it
/// elsewhere.
///
/// Oracle: ~/PROJECT/IETF/specs/ircv3-userhost-in-names.md, that with
/// the capability 353 holds "the full nick!user@host" and the prefix
/// stays where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn userhost_in_names_carries_the_mask() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;

    let names_of = |said: &[Msg]| -> Vec<String> {
        numerics(said, "353")
            .iter()
            .flat_map(|m| {
                m.text()
                    .split(' ')
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    };

    // Without the capability, the nick alone, as before.
    let (mut plain, _) = Irc::register(alice.irc, &alice.token, "alice", &[]).await;
    plain.send("JOIN #lobby").await;
    joined(&mut plain, ALICE_MASK, "#lobby").await;
    plain.send("NAMES #lobby").await;
    let said = plain.sync().await;
    assert_eq!(names_of(&said), [format!("@{ALICE_NICK}")], "{said:#?}");

    // With it, the mask, under the same prefix.
    let (mut full, _) =
        Irc::register(alice.irc, &alice.token, "alice", &["userhost-in-names"]).await;
    full.sync().await;
    full.send("NAMES #lobby").await;
    let said = full.sync().await;
    assert_eq!(
        names_of(&said),
        [format!("@{ALICE_MASK}")],
        "the full mask: {said:#?}"
    );
    assert!(ALICE_MASK.contains('@'), "which is a mask: {ALICE_MASK}");

    // The capability is acknowledged and listed.
    full.send("CAP LIST").await;
    let said = full.sync().await;
    let listed = said
        .iter()
        .find(|m| m.command == "CAP" && m.params[1] == "LIST")
        .expect("a CAP LIST reply");
    assert!(
        listed.text().split(' ').any(|c| c == "userhost-in-names"),
        "{}",
        listed.raw
    );

    alice.stop().await;
}

/// "List all channels" and "list all users", which took a parameter and
/// ignored it: `LIST <channel>` returned every room (bead
/// mimid-1wgh.140.14) and `WHO <mask>` answered nothing (bead
/// mimid-1wgh.140.15).
///
/// Oracles: Modern's "LIST message", whose first parameter is a list of
/// names and whose second is ELIST conditions this server does not
/// advertise; its "WHO message", where a mask draws from the visible
/// users, "users who either aren't invisible (user mode +i) or have a
/// common channel with the requesting client" -- and 004 names `i` as
/// this server's only user mode, so that is the members of the channels
/// shown; and its "LINKS message", which takes no parameters at all
/// (bead mimid-1wgh.140.17).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_and_who_take_their_parameters() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;

    // A second room with a member of its own, written before the
    // connection registers so the sweep of the records shows it.
    let peer = "mimi://far.example/u/bob";
    let room: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/ops",
        "name": "ops",
        "status": "active",
        "participants": [{"user": ALICE, "role": 1}, {"user": peer, "role": 2}],
        "roleNames": {"1": "admin", "2": "member"},
    }))
    .unwrap();
    {
        let agent = alice.store.agent().lock().await;
        alice.store.state().insert_room(room);
        alice.store.save().await.unwrap();
        drop(agent);
    }
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &[]).await;
    a.sync().await;
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;

    // Both channels with no parameter.
    a.send("LIST").await;
    let said = a.sync().await;
    let mut channels: Vec<&str> = numerics(&said, "322")
        .iter()
        .map(|m| m.params[1].as_str())
        .collect();
    channels.sort_unstable();
    assert_eq!(channels, ["#lobby", "#ops"], "{said:#?}");
    assert_eq!(numerics(&said, "323").len(), 1, "{said:#?}");

    // Only the one named, in either case, and a list of two names.
    for (line, want) in [
        ("LIST #ops", vec!["#ops"]),
        ("LIST #OPS", vec!["#ops"]),
        ("LIST #ops,#lobby", vec!["#lobby", "#ops"]),
        ("LIST #nosuch", vec![]),
        // An ELIST condition this server never advertised is ignored,
        // and the names still filter.
        ("LIST #ops C>0", vec!["#ops"]),
    ] {
        a.send(line).await;
        let said = a.sync().await;
        let mut got: Vec<&str> = numerics(&said, "322")
            .iter()
            .map(|m| m.params[1].as_str())
            .collect();
        got.sort_unstable();
        assert_eq!(got, want, "{line}: {said:#?}");
        assert_eq!(numerics(&said, "323").len(), 1, "{line}: {said:#?}");
    }

    // `WHO *` is everyone visible: both members of #ops, alice again
    // under #lobby only once, and the service.
    a.send("WHO *").await;
    let said = a.sync().await;
    let mut nicks: Vec<&str> = numerics(&said, "352")
        .iter()
        .map(|m| m.params[5].as_str())
        .collect();
    nicks.sort_unstable();
    assert_eq!(nicks, ["*mimid", ALICE_NICK, "bob-far-rtt7"], "{said:#?}");
    assert_eq!(numerics(&said, "315").len(), 1, "{said:#?}");

    // A mask over nicks, and one that matches nobody.
    for (line, want) in [
        ("WHO bob*", vec!["bob-far-rtt7"]),
        ("WHO *-far-*", vec!["bob-far-rtt7"]),
        ("WHO ali*", vec![ALICE_NICK]),
        ("WHO ?mim?d", vec!["*mimid"]),
        ("WHO mim?d", vec![]),
        ("WHO ?ob-far-????", vec!["bob-far-rtt7"]),
        ("WHO zoe*", vec![]),
    ] {
        a.send(line).await;
        let said = a.sync().await;
        let got: Vec<&str> = numerics(&said, "352")
            .iter()
            .map(|m| m.params[5].as_str())
            .collect();
        assert_eq!(got, want, "{line}: {said:#?}");
        assert_eq!(numerics(&said, "315").len(), 1, "{line}: {said:#?}");
    }

    // A mask over the host part, which Modern makes a MAY.
    a.send("WHO *far.example").await;
    let said = a.sync().await;
    let got: Vec<&str> = numerics(&said, "352")
        .iter()
        .map(|m| m.params[5].as_str())
        .collect();
    assert_eq!(got, ["bob-far-rtt7"], "{said:#?}");

    // An exact nick and a channel still answer as they did.
    a.send("WHO #ops").await;
    let said = a.sync().await;
    assert_eq!(numerics(&said, "352").len(), 2, "{said:#?}");
    a.send(&format!("WHO {ALICE_NICK}")).await;
    let said = a.sync().await;
    assert_eq!(numerics(&said, "352").len(), 1, "{said:#?}");

    // LINKS takes no parameters in Modern, so one is ignored rather
    // than matched: the answer is this agent either way.
    let mut answers = Vec::new();
    for line in ["LINKS", "LINKS *", "LINKS other.example"] {
        a.send(line).await;
        let said = a.sync().await;
        answers.push(
            said.iter()
                .map(|m| (m.command.clone(), m.params.clone()))
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(answers[0], answers[1], "a mask changes nothing");
    assert_eq!(answers[0], answers[2], "nor does another name");
    assert_eq!(
        answers[0].iter().filter(|(code, _)| code == "364").count(),
        1,
        "{:#?}",
        answers[0]
    );

    alice.stop().await;
}

/// The first line matching `want`, within five PING round trips, or a
/// panic naming what was wanted.
///
/// A line the change feed causes arrives after the change that caused
/// it, and nothing on the same path refutes its absence, so this is
/// bounded on round trips rather than on a clock: it fails, naming the
/// line, where `Irc::until` would wait for ever.
async fn within_a_few(irc: &mut Irc, what: &str, want: impl Fn(&Msg) -> bool) -> Msg {
    const ROUND_TRIPS: usize = 5;
    let mut seen = Vec::new();
    for _ in 0..ROUND_TRIPS {
        let said = irc.sync().await;
        if let Some(found) = said.iter().find(|m| want(m)) {
            return found.clone();
        }
        seen.extend(said);
    }
    panic!("{what} did not arrive in {ROUND_TRIPS} round trips: {seen:#?}");
}

/// A change saved before a client's line arrives is shown before that
/// line is answered (bead mimid-wrwb): the connection applies what the
/// store has published before it reads the line, rather than taking
/// whichever of the two its loop happens to pick. Twenty rounds, each a
/// coin toss before the fix.
///
/// Each rename's self-state echo is applied by the agent's sync while the
/// next rename is made, which is how this caught a merge undoing a
/// rename made during it (bead mimid-hehk.273;
/// mimid-agent-store's `a_rename_made_while_an_entry_is_merged_is_kept`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_saved_before_a_line_is_shown_before_its_answer() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;
    let peer = "mimi://far.example/u/bob";
    let room: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/ops",
        "name": "ops",
        "status": "active",
        "participants": [{"user": ALICE, "role": 1}, {"user": peer, "role": 2}],
        "roleNames": {"1": "admin", "2": "member"},
    }))
    .unwrap();
    let bob = {
        let agent = alice.store.agent().lock().await;
        alice.store.state().insert_room(room);
        let bob = alice.store.add_person(alice.store.new_key(), peer, None);
        alice.store.state().insert_person(bob.clone());
        alice.store.save().await.unwrap();
        drop(agent);
        bob
    };
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &METADATA_CAPS).await;
    a.sync().await;
    a.send("METADATA * SUB display-name").await;
    a.until("770", |m| m.command == "770").await;
    a.sync().await;

    for round in 0..20 {
        let name = format!("Bob {round}");
        alice.store.rename_person(&bob.key, Some(name.clone()));
        alice.store.save().await.unwrap();
        let said = a.sync().await;
        assert!(
            said.iter()
                .any(|m| m.command == "METADATA" && m.params.last() == Some(&name)),
            "round {round}: the rename before the PONG: {said:#?}"
        );
    }
}

/// A subscriber is told when a key it subscribed to changes, and only
/// then (bead mimid-i0id.13), and WHOIS carries the keys that are set
/// to a client that took the capability (760 RPL_WHOISKEYVALUE).
///
/// Oracles: ~/PROJECT/IETF/specs/ircv3-metadata.md, "Notifications" --
/// a client receives updates for "themselves", "channels they are joined
/// to", "other clients in the channels they are joined to", and the
/// users they monitor -- and its 760, which the spec makes a MAY for a
/// WHOIS "on a user with metadata set".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_metadata_subscriber_is_told_when_a_key_changes() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;

    // A room with a member, so the member is a user this connection
    // receives updates for.
    let peer = "mimi://far.example/u/bob";
    let room: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/ops",
        "name": "ops",
        "status": "active",
        "participants": [{"user": ALICE, "role": 1}, {"user": peer, "role": 2}],
        "roleNames": {"1": "admin", "2": "member"},
    }))
    .unwrap();
    let bob = {
        let agent = alice.store.agent().lock().await;
        alice.store.state().insert_room(room);
        let bob = alice.store.add_person(alice.store.new_key(), peer, None);
        alice.store.state().insert_person(bob.clone());
        alice.store.save().await.unwrap();
        drop(agent);
        bob
    };
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &METADATA_CAPS).await;
    a.sync().await;

    // Nothing is said before the client subscribes.
    alice
        .store
        .rename_person(&bob.key, Some("Bob One".to_owned()));
    alice.store.save().await.unwrap();
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| m.command != "METADATA"),
        "no subscription yet: {said:#?}"
    );

    a.send("METADATA * SUB display-name").await;
    a.until("770", |m| m.command == "770").await;

    // A name set on a member of a shown channel is a change this
    // connection receives.
    alice
        .store
        .rename_person(&bob.key, Some("Bob Two".to_owned()));
    alice.store.save().await.unwrap();
    let told = within_a_few(&mut a, "the notification", |m| m.command == "METADATA").await;
    assert_eq!(
        told.params,
        ["bob-far-rtt7", "display-name", "*", "Bob Two"],
        "{}",
        told.raw
    );

    // The same value again is not a change, and a change to something
    // else about the person is not one either: the store writes the
    // record, and what decides is whether the value moved.
    alice
        .store
        .rename_person(&bob.key, Some("Bob Two".to_owned()));
    alice.store.save().await.unwrap();
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| m.command != "METADATA"),
        "unchanged: {said:#?}"
    );

    // A key that goes away is notified as an empty value (decision
    // mimid-1wgh.171).
    alice.store.rename_person(&bob.key, None);
    alice.store.save().await.unwrap();
    let cleared = within_a_few(&mut a, "the clearing", |m| m.command == "METADATA").await;
    assert_eq!(
        cleared.params,
        ["bob-far-rtt7", "display-name", "*", ""],
        "{}",
        cleared.raw
    );

    // A key this connection did not subscribe to says nothing.
    a.send("METADATA * UNSUB display-name").await;
    a.until("771", |m| m.command == "771").await;
    alice
        .store
        .rename_person(&bob.key, Some("Bob Three".to_owned()));
    alice.store.save().await.unwrap();
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| m.command != "METADATA"),
        "unsubscribed: {said:#?}"
    );

    // WHOIS carries the keys that are set, to a client with the
    // capability: 760 beside 320's DID line, not instead of it.
    a.send("WHOIS bob-far-rtt7").await;
    let said = a.sync().await;
    let keys = numerics(&said, "760");
    assert_eq!(keys.len(), 1, "{said:#?}");
    assert_eq!(
        keys[0].params,
        [ALICE_NICK, "bob-far-rtt7", "display-name", "*", "Bob Three"],
        "{}",
        keys[0].raw
    );
    assert_eq!(numerics(&said, "320").len(), 1, "320 stays: {said:#?}");

    alice.stop().await;
}

/// `display-name` is the registry's key for exactly what this front end
/// has to do to a name to make an IRC name of it (bead mimid-i0id.15):
/// a nick is the user URI's local part, and a channel name is the
/// room's name with every character IRC cannot carry filtered out. The
/// key carries the name itself.
///
/// Oracle: ~/PROJECT/IETF/specs/ircv3-registry-metadata-keys.yml, which
/// lists the key for a user and for a channel, "any string" its format
/// and emoji allowed in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn display_name_carries_the_name_irc_had_to_mangle() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Served::start(&irc_only(&server, ALICE, dir.path(), "any")).await;

    // A room whose name IRC cannot carry, holding a member this user
    // has a name of their own for. Written before the connection
    // registers, because `insert_room` logs no change for the feed to
    // carry: what shows the channel is the registration's own sweep of
    // the records.
    let peer = "mimi://far.example/u/bob";
    let room: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/ops",
        "name": "Ops Room ⚙",
        "status": "active",
        "participants": [{"user": ALICE, "role": 1}, {"user": peer, "role": 2}],
        "roleNames": {"1": "admin", "2": "member"},
    }))
    .unwrap();
    let bob = {
        let agent = alice.store.agent().lock().await;
        alice.store.state().insert_room(room);
        let bob = alice.store.add_person(
            alice.store.new_key(),
            peer,
            Some("Bob, of far.example".to_owned()),
        );
        alice.store.save().await.unwrap();
        drop(agent);
        bob
    };
    let (mut a, _) = Irc::register(alice.irc, &alice.token, "alice", &METADATA_CAPS).await;
    // The sweep of the records runs after 422, so the JOIN lands just
    // after the burst. Waiting for a PING's answer bounds this on the
    // other outcome instead of on the JOIN that may never come.
    let said = a.sync().await;
    let join = said
        .iter()
        .find(|m| m.command == "JOIN")
        .unwrap_or_else(|| panic!("the room in the records is joined: {said:#?}"));
    let channel = join.params[0].clone();
    assert_eq!(
        channel, "#OpsRoom",
        "the name IRC could carry: {}",
        join.raw
    );

    // The channel's one key is the room's name, emoji and spaces kept.
    a.send(&format!("METADATA {channel} LIST")).await;
    let said = a.sync().await;
    let (_, listed) = batched(&said, "metadata");
    assert_eq!(listed.len(), 1, "{listed:#?}");
    assert_eq!(
        listed[0].params,
        [ALICE_NICK, &channel, "display-name", "*", "Ops Room ⚙"],
        "{}",
        listed[0].raw
    );
    assert_eq!(listed[0].command, "761", "{}", listed[0].raw);

    // `identity` is a user's key and not a channel's, so a channel does
    // not have it rather than refusing it.
    a.send(&format!("METADATA {channel} GET identity")).await;
    let said = a.sync().await;
    let (_, replies) = batched(&said, "metadata");
    assert_eq!(replies.len(), 1, "{replies:#?}");
    assert_eq!(replies[0].command, "766", "{}", replies[0].raw);

    // A user's `display-name` is the name this user gave them, which the
    // nick -- the URI's local part -- does not carry.
    a.send(&format!("METADATA {peer} GET display-name")).await;
    let said = a.sync().await;
    let (_, replies) = batched(&said, "metadata");
    assert_eq!(replies.len(), 1, "{replies:#?}");
    assert_eq!(replies[0].command, "761", "{}", replies[0].raw);
    assert_eq!(
        replies[0].params[2..],
        ["display-name", "*", "Bob, of far.example"],
        "{}",
        replies[0].raw
    );
    let nick = replies[0].params[1].clone();
    assert_eq!(
        nick, "bob-far-rtt7",
        "the nick carries no name: {}",
        replies[0].raw
    );

    // LIST of that user holds the name and not the DID, which is unset.
    a.send(&format!("METADATA {nick} LIST")).await;
    let said = a.sync().await;
    let (_, listed) = batched(&said, "metadata");
    assert_eq!(listed.len(), 1, "{listed:#?}");
    assert_eq!(listed[0].params[2], "display-name", "{}", listed[0].raw);

    // A name is any string, so one longer than a line is cut on a UTF-8
    // boundary rather than written past the limit, which the test
    // client asserts on every line it reads.
    let long = "é".repeat(600);
    alice.store.rename_person(&bob.key, Some(long.clone()));
    a.send(&format!("METADATA {nick} GET display-name")).await;
    let said = a.sync().await;
    let (_, replies) = batched(&said, "metadata");
    let shown = replies[0].params[4].clone();
    assert!(shown.len() < long.len(), "cut: {} octets", shown.len());
    assert!(long.starts_with(&shown), "a prefix of the name");
    assert!(
        shown.ends_with('é'),
        "cut on a character boundary: {shown:?}"
    );

    alice.stop().await;
}

/// A full subscription list -- 20 keys of 64 octets, which are this
/// server's two bounds -- is 1300 octets of key names, and `SUBS`
/// reports all of them however they were subscribed to. One numeric
/// cannot carry that, so 772 holds as many keys as fit and the rest
/// follow in another, which is what "zero or more `RPL_METADATASUBS`
/// replies" (~/PROJECT/IETF/specs/ircv3-metadata.md, `SUBS`) allows
/// for. 770 and 771 are packed the same way: each is bounded by the
/// command that asked for it, but the server's own prefix and numeric
/// are longer than the client's `METADATA * SUB `, so a command at the
/// line limit answers past it.
///
/// The 512-octet bound is asserted by the test client on every line it
/// reads, so this test fails by itself when a line overruns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_subscription_list_is_split_over_lines() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let (mut a, _) = Irc::register(addr, &token, ALICE_NICK, &METADATA_CAPS).await;

    // 20 keys of 64 octets each: the longest list this server accepts.
    // They go in batches of four, because 20 of them do not fit the
    // line that would ask for them.
    let keys: Vec<String> = (0..20)
        .map(|n| format!("k{n:02}{}", "x".repeat(61)))
        .collect();
    for key in &keys {
        assert_eq!(key.len(), 64, "{key}");
    }
    for batch in keys.chunks(4) {
        a.send(&format!("METADATA * SUB {}", batch.join(" "))).await;
        let said = a.sync().await;
        assert!(
            said.iter()
                .all(|m| m.command != "417" && m.command != "FAIL"),
            "{said:#?}"
        );
        let ok = numerics(&said, "770");
        let listed: usize = ok.iter().map(|m| m.params.len() - 1).sum();
        assert_eq!(listed, batch.len(), "{said:#?}");
    }

    // SUBS reports the whole list, over as many 772 lines as it takes.
    a.send("METADATA * SUBS").await;
    let said = a.sync().await;
    let (_, subs) = batched(&said, "metadata-subs");
    assert!(subs.len() > 1, "772 is split: {subs:#?}");
    let listed: Vec<&String> = subs.iter().flat_map(|m| &m.params[1..]).collect();
    assert_eq!(listed.len(), keys.len(), "every key is named once");
    assert!(
        keys.iter().all(|key| listed.contains(&key)),
        "the keys are the ones subscribed to: {subs:#?}"
    );

    // And UNSUB takes them back, four at a time for the same reason.
    for batch in keys.chunks(4) {
        a.send(&format!("METADATA * UNSUB {}", batch.join(" ")))
            .await;
        let said = a.sync().await;
        let gone = numerics(&said, "771");
        let listed: usize = gone.iter().map(|m| m.params.len() - 1).sum();
        assert_eq!(listed, batch.len(), "{said:#?}");
    }
    a.send("METADATA * SUBS").await;
    let said = a.sync().await;
    let (_, subs) = batched(&said, "metadata-subs");
    assert!(subs.is_empty(), "{subs:#?}");

    alice.stop().await;
}

/// The subscription list draft/metadata-2 keeps per connection: SUB,
/// UNSUB and SUBS over keys this server does not serve, which the spec
/// requires to be allowed ("The server MUST allow clients to subscribe
/// to any valid keys"), bounded by the `max-subs` the capability
/// advertises, and SYNC answering only what is subscribed.
///
/// Oracle: ~/PROJECT/IETF/specs/ircv3-metadata.md, its `SUB` section for
/// the ordering rule and 770, 771 and 772 from its numeric table.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metadata_subscriptions_are_kept_per_connection() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let (mut a, _) = Irc::register(addr, &token, ALICE_NICK, &METADATA_CAPS).await;

    // Nothing is subscribed to until the client says so, and SUBS
    // answers that as an empty `metadata-subs` batch.
    a.send("METADATA * SUBS").await;
    let said = a.sync().await;
    let (_, subs) = batched(&said, "metadata-subs");
    assert!(subs.is_empty(), "{subs:#?}");

    // Two keys, one of them served here and one not.
    a.send("METADATA * SUB identity display-name").await;
    let ok = a.until("770", |m| m.command == "770").await;
    assert_eq!(
        ok.params,
        [ALICE_NICK, "identity", "display-name"],
        "in the order given: {}",
        ok.raw
    );
    a.send("METADATA * SUBS").await;
    let said = a.sync().await;
    let (_, subs) = batched(&said, "metadata-subs");
    assert_eq!(subs.len(), 1, "{subs:#?}");
    assert_eq!(subs[0].command, "772", "{}", subs[0].raw);
    assert_eq!(
        subs[0].params,
        [ALICE_NICK, "display-name", "identity"],
        "{}",
        subs[0].raw
    );

    // SYNC answers a batch of the subscribed keys that are set. Alice
    // has no DID, so it is empty, and nothing unsubscribed appears.
    a.send("METADATA * SYNC").await;
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| m.command != "774"),
        "nothing is postponed: {said:#?}"
    );
    let (_, synced) = batched(&said, "metadata");
    assert!(synced.is_empty(), "{synced:#?}");

    // The 21st key is refused and stops the rest being read, which is
    // what naming the first key left out is for.
    let many: Vec<String> = (0..21).map(|n| format!("k{n}")).collect();
    a.send(&format!("METADATA * SUB {}", many.join(" "))).await;
    let said = a.sync().await;
    let failed: Vec<&Msg> = said.iter().filter(|m| m.command == "FAIL").collect();
    assert_eq!(failed.len(), 1, "{said:#?}");
    assert_eq!(
        failed[0].params[..3],
        ["METADATA", "TOO_MANY_SUBS", "k18"],
        "the bound is 20 and two keys were already held: {}",
        failed[0].raw
    );
    let ok: Vec<&Msg> = said.iter().filter(|m| m.command == "770").collect();
    assert_eq!(ok.len(), 1, "{said:#?}");
    assert_eq!(ok[0].params.len(), 1 + 18, "{}", ok[0].raw);

    // UNSUB answers a key it was not holding as unsubscribed too.
    a.send("METADATA * UNSUB identity never-held").await;
    let gone = a.until("771", |m| m.command == "771").await;
    assert_eq!(
        gone.params,
        [ALICE_NICK, "identity", "never-held"],
        "{}",
        gone.raw
    );

    // A second connection subscribes to nothing of the first's.
    let (mut b, _) = Irc::register(addr, &token, ALICE_NICK, &METADATA_CAPS).await;
    b.send("METADATA * SUBS").await;
    let said = b.sync().await;
    let (_, subs) = batched(&said, "metadata-subs");
    assert!(subs.is_empty(), "a fresh connection holds none: {subs:#?}");

    alice.stop().await;
}

/// USERS, which Modern lists as obsolete and mimid cannot answer, is
/// refused with its own numeric and not with 421 (bead
/// mimid-1wgh.140.13). SUMMON was refused here too until decision
/// mimid-1wgh.167 gave it a meaning; it has its own tests now.
///
/// Oracles: ~/PROJECT/IETF/specs/ircdocs-modern.html "Obsolete
/// Commands", which drops the command and defines no numeric for it,
/// and RFC 2812 §5.2, where 446 "MUST be returned by any server which
/// doesn't implement it". The text is §5.2's literal string, pinned on
/// the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn obsolete_verbs_are_refused_with_their_own_numerics() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut irc, _) = Irc::register(alice.irc.unwrap(), &alice.token(), ALICE_NICK, &[]).await;

    // Bare and with the parameter it took, in either case: the refusal
    // comes before any parameter is read.
    for line in ["USERS", &format!("USERS {SERVER}"), "users"] {
        irc.send(line).await;
    }
    let answers = irc.sync().await;
    let got: Vec<(&str, &str)> = answers
        .iter()
        .map(|m| (m.command.as_str(), m.text()))
        .collect();
    assert_eq!(
        got,
        [
            ("446", "USERS has been disabled"),
            ("446", "USERS has been disabled"),
            ("446", "USERS has been disabled"),
        ],
        "{answers:#?}"
    );

    // SUMMON's refusals, which are not a disabled numeric: no user
    // named, a user this run does not know, another server, and a
    // channel this connection does not show.
    for (line, code) in [
        ("SUMMON".to_owned(), "411"),
        ("SUMMON nosuchnick".to_owned(), "401"),
        (format!("SUMMON {ALICE_NICK} other.example"), "402"),
        (format!("SUMMON {ALICE_NICK} {SERVER} #nosuch"), "403"),
    ] {
        irc.send(&line).await;
        let answer = irc.sync().await;
        assert_eq!(answer.len(), 1, "{line}: {answer:#?}");
        assert_eq!(answer[0].command, code, "{line}: {}", answer[0].raw);
        assert!(
            answer[0].params[0] == ALICE_NICK,
            "{line}: {}",
            answer[0].raw
        );
    }
    for answer in &answers {
        assert_eq!(answer.params[0], ALICE_NICK, "{}", answer.raw);
    }

    alice.stop().await;
}

/// The five verbs mimid knows and cannot apply answer their own numeric,
/// and a verb it does not know still answers 421 (bead mimid-1wgh.140.2,
/// decision mimid-1wgh.141). The texts are Modern's literal strings,
/// pinned on the wire because Modern lets them vary: a reworded or
/// smart-quoted one would pass a code-only assertion.
///
/// The refusal comes before any parameter count, so the bare forms are
/// refused too. That OPER's password is never read is proved by the log
/// canary (`no_token_in_logs`), not here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_verbs_are_refused_with_their_own_numerics() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let (mut irc, _) = Irc::register(addr, &alice.token(), ALICE_NICK, &[]).await;

    for line in [
        "OPER alice secret",
        "OPER",
        "oper alice secret",
        "CONNECT other.example",
        "SQUIT other.example :bye",
        &format!("KILL {ALICE_NICK} :bye"),
        "WALLOPS :hello",
        "CONNECT",
        "SQUIT",
        "KILL",
        "WALLOPS",
        "OPERATOR",
    ] {
        irc.send(line).await;
    }
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(
        codes,
        [
            "491", "491", "491", "481", "481", "481", "481", "481", "481", "481", "481", "421",
        ],
        "{answers:#?}"
    );
    assert_eq!(
        answers[0].raw,
        format!(":{SERVER} 491 {ALICE_NICK} :No O-lines for your host")
    );
    assert_eq!(
        answers[3].raw,
        format!(":{SERVER} 481 {ALICE_NICK} :Permission Denied- You're not an IRC operator")
    );
    // 421 keeps its `<command>`, and OPER's arm does not swallow a verb
    // that merely starts with it.
    assert_eq!(answers[11].params[1], "OPERATOR", "{}", answers[11].raw);
    assert_eq!(answers[11].params.len(), 3, "{}", answers[11].raw);

    // `KILL <own nick>` was a numeric and nothing else: nothing is queued
    // behind it and the connection still answers.
    let after = irc.sync().await;
    assert!(after.is_empty(), "{after:#?}");

    alice.stop().await;
}

/// Decision mimid-1wgh.224: the service is `*mimid!mimid@<server>`, and
/// `mimid` is a nick like any other, so a message to it is 401 while no
/// one holds it. A clean break: no alias, and WHOIS and MONITOR treat
/// `mimid` as they treat any unknown nick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_is_star_mimid_and_mimid_is_no_one() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let (mut a, _) = Irc::register(addr, &token, ALICE_NICK, &ALL_CAPS).await;

    a.send("PRIVMSG *mimid :help").await;
    let answers = a.sync().await;
    assert!(!answers.is_empty());
    for m in &answers {
        assert_eq!(
            (m.source.as_str(), m.command.as_str()),
            (format!("*mimid!mimid@{SERVER}").as_str(), "NOTICE"),
            "{}",
            m.raw
        );
    }
    assert_eq!(answers[0].text(), "mimid service commands:", "{answers:#?}");

    a.send("PRIVMSG mimid :help").await;
    let answers = a.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["401"], "{answers:#?}");
    assert_eq!(answers[0].params[1], "mimid");

    a.send("WHOIS mimid").await;
    let answers = a.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["401", "318"], "{answers:#?}");
    a.send("WHOIS *mimid").await;
    let answers = a.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["311", "312", "335", "318"], "{answers:#?}");
    assert_eq!(answers[0].params[1..4], ["*mimid", "mimid", SERVER]);

    // WHO of the exact nick is the service alone, with the bot flag,
    // and not a mask that also matches a person ending in `mimid`.
    a.send("WHO *mimid").await;
    let answers = a.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["352", "315"], "{answers:#?}");
    assert_eq!(
        answers[0].params[2..7],
        ["mimid", SERVER, SERVER, "*mimid", "HB"]
    );

    a.send("MONITOR + mimid,*mimid").await;
    let answers = a.sync().await;
    let online: Vec<&Msg> = numerics(&answers, "730");
    let offline: Vec<&Msg> = numerics(&answers, "731");
    assert_eq!(online.len(), 1, "{answers:#?}");
    assert_eq!(online[0].text(), format!("*mimid!mimid@{SERVER}"));
    assert_eq!(offline.len(), 1, "{answers:#?}");
    assert_eq!(offline[0].text(), "mimid");

    a.send("ISON *mimid mimid").await;
    let answers = a.sync().await;
    assert_eq!(answers[0].text(), "*mimid", "{answers:#?}");

    alice.stop().await;
}

/// Mark 2026-11-22: the service's commands reach it both as `/msg *mimid
/// <command>` and as the raw `MIMID <command>` verb, and the new
/// commands answer. The service nick stays the documented path, so both
/// must give the same answer for the same command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_answers_the_nick_and_the_raw_verb() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let (mut a, _) = Irc::register(addr, &token, ALICE_NICK, &ALL_CAPS).await;

    // The same command, both ways, gives the same first line.
    a.send("PRIVMSG *mimid :version").await;
    let by_nick = service_says(&mut a).await;
    a.send("MIMID version").await;
    let by_verb = service_says(&mut a).await;
    assert_eq!(by_nick, by_verb, "both forms reach one handler");
    assert!(by_nick.contains("mimid-agent-irc"), "{by_nick}");

    // The trailing form a client may send instead.
    a.send("MIMID :version").await;
    assert_eq!(service_says(&mut a).await, by_nick);

    // The verb with nothing after it is a parameter error, not silence.
    a.send("MIMID").await;
    let refused = a.until("461", |m| m.command == "461").await;
    assert_eq!(refused.params[1], "MIMID", "{}", refused.raw);

    // rooms: with none yet, it says so; then the room alice hosts.
    a.send("MIMID rooms").await;
    assert!(service_says(&mut a).await.contains("no rooms"));
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send("MIMID rooms").await;
    let listed = service_says(&mut a).await;
    assert!(listed.contains("#lobby"), "{listed}");
    assert!(listed.contains("in"), "{listed}");

    // identity of yourself: there is no Person record for the user
    // themself, so it says so and points at `devices` rather than
    // claiming not to know them.
    a.send(&format!("MIMID identity {ALICE_NICK}")).await;
    let mine = service_says(&mut a).await;
    assert_eq!(mine, format!("{ALICE} is you"), "{mine}");
    assert!(service_says(&mut a).await.contains("devices"));

    // A name nobody here knows.
    a.send("MIMID identity nosuchnick").await;
    assert!(service_says(&mut a).await.contains("no nick here"));

    // whoami: who, which binding, where the state lives; never a token.
    a.send("MIMID whoami").await;
    let who = service_says(&mut a).await;
    assert_eq!(who, format!("you are {ALICE}"), "{who}");
    let binding = service_says(&mut a).await;
    assert!(binding.contains("live stream"), "{binding}");
    let state = service_says(&mut a).await;
    assert!(state.contains("mimid.sqlite"), "{state}");
    assert!(!state.contains(&token), "whoami must never show the token");
    let front = service_says(&mut a).await;
    assert!(front.contains("mimid-agent-irc"), "{front}");

    // sync: runs one and reports it.
    a.send("MIMID sync").await;
    assert_eq!(service_says(&mut a).await, "syncing now");
    let synced = service_says(&mut a).await;
    assert!(synced.starts_with("synced:"), "{synced}");

    // report and link both need a channel that exists here.
    a.send("MIMID report #nosuch m1").await;
    assert!(service_says(&mut a).await.contains("no such channel"));
    a.send("MIMID link #nosuch m1").await;
    assert!(service_says(&mut a).await.contains("no such channel"));

    // With a real channel but no such message.
    a.send("MIMID link #lobby notamsgid").await;
    assert!(
        service_says(&mut a).await.contains("is no message"),
        "an unknown msgid is named back"
    );
    a.send("MIMID report #lobby notamsgid").await;
    assert!(
        service_says(&mut a)
            .await
            .contains("at least one message id"),
        "a report with no resolvable id says so"
    );

    // Usage lines when the arguments are missing.
    a.send("MIMID report").await;
    assert!(service_says(&mut a).await.starts_with("usage: report"));
    a.send("MIMID link").await;
    assert!(service_says(&mut a).await.starts_with("usage: link"));
    a.send("MIMID link #lobby").await;
    assert!(service_says(&mut a).await.starts_with("usage: link"));

    // An unknown service command is named back, pointing at help.
    a.send("MIMID nonsense").await;
    let unknown = service_says(&mut a).await;
    assert!(unknown.contains("nonsense"), "{unknown}");
    assert!(unknown.contains("help"), "{unknown}");

    alice.stop().await;
}

/// Bead mimid-1wgh.138.3: the msgid tag a client was shown turns back
/// into its message, by every path to the service (the nick, the raw
/// verb, SQUERY), with the room named by its channel here; and the hex
/// message ID it answers with turns back into the same message.
///
/// Oracles: the tag on the echo the client received, and the channel
/// and nick this connection uses; the store's own record for the ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn msgid_names_the_message_a_client_was_shown() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), ALICE_NICK, &ALL_CAPS).await;
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send("PRIVMSG #lobby :find me again").await;
    let echo = a
        .until("the echo", |m| {
            m.command == "PRIVMSG" && m.text() == "find me again"
        })
        .await;
    let msgid = echo.tags["msgid"].clone();
    let (id, uri) = {
        let state = alice.store.state();
        let record = state
            .messages()
            .values()
            .find(|m| m.sender_msg_id == msgid)
            .expect("the record of the echoed message");
        (
            record.mimi_id.expect("its message ID"),
            state.rooms()[&record.room].uri.clone(),
        )
    };
    let id: String = id.0.iter().map(|o| format!("{o:02x}")).collect();

    let mut answers = Vec::new();
    for asked in [
        format!("PRIVMSG *mimid :msgid {msgid}"),
        format!("MIMID msgid {msgid}"),
        format!("SQUERY *mimid :msgid {msgid}"),
        format!("MIMID msgid {id}"),
    ] {
        a.send(&asked).await;
        let said: Vec<String> = a
            .sync()
            .await
            .iter()
            .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
            .map(|m| m.text().to_owned())
            .collect();
        answers.push(said);
    }
    assert_eq!(
        answers[0][..3],
        [
            format!("msgid {msgid} is message {id}"),
            format!("  room: #lobby {uri}"),
            format!("  from: {ALICE_NICK} {ALICE}"),
        ],
        "{answers:#?}"
    );
    assert!(
        answers[0][3].starts_with("  accepted by the hub: "),
        "{answers:#?}"
    );
    for other in &answers[1..] {
        assert_eq!(*other, answers[0], "every path answers alike");
    }

    a.send("MIMID msgid nonsense").await;
    assert!(service_says(&mut a).await.contains("neither a msgid"));
    alice.stop().await;
}

/// Disappearing messages from IRC (docs/design/agent-frontends.md §7.21,
/// §7.22): `/msg *mimid burn` sends a burn-on-read message, which bob's
/// daemon deletes once his IRC client got it, alice's copy staying; a
/// message with no rule stays; `/msg *mimid expire` sets bob's local
/// policy for the room, which deletes his copies only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burn_and_expire_from_irc() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &ALL_CAPS).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &["message-tags"]).await;
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;

    let shown = |text: &'static str| {
        move |m: &Msg| m.command == "PRIVMSG" && m.source == ALICE_MASK && m.text() == text
    };
    a.send("PRIVMSG #lobby :stays").await;
    b.until("a plain line", shown("stays")).await;
    a.send("PRIVMSG *mimid :burn #lobby  secret  words").await;
    b.until("the burn line", shown("secret  words")).await;
    until_gone(&bob.store, "secret  words").await;
    // The sender's record is written when its send is answered, which on
    // the live stream can come after bob's daemon was pushed the line and
    // burned it; so it is waited for, and then must still be there.
    common::until_store("the sender's copy", &alice.store, |store| {
        holds(store, "secret  words")
    })
    .await;
    assert!(
        holds(&alice.store, "secret  words"),
        "the sender's copy stays"
    );
    assert!(holds(&bob.store, "stays"));
    a.send("PRIVMSG *mimid :burn #nowhere x").await;
    assert!(service_says(&mut a).await.contains("no such channel"));
    a.send("PRIVMSG *mimid :burn #lobby").await;
    assert!(service_says(&mut a).await.starts_with("usage"));

    let room = bob
        .store
        .state()
        .room_of_uri(&alice.store.state().rooms().values().next().unwrap().uri)
        .cloned()
        .unwrap();
    b.send("PRIVMSG *mimid :expire #lobby").await;
    assert_eq!(service_says(&mut b).await, "#lobby: messages are kept");
    b.send("PRIVMSG *mimid :expire #lobby soon").await;
    assert!(service_says(&mut b).await.contains("is no duration"));
    b.send("PRIVMSG *mimid :expire #lobby 2s").await;
    assert!(
        service_says(&mut b)
            .await
            .starts_with("#lobby: messages are deleted here 2s after they arrive")
    );
    assert_eq!(
        bob.store.state().rooms()[&room].message_expiry_seconds,
        Some(2)
    );
    // "stays" arrived long enough ago, or will have soon.
    until_gone(&bob.store, "stays").await;
    a.send("PRIVMSG #lobby :short-lived").await;
    b.until("the short-lived line", shown("short-lived")).await;
    until_gone(&bob.store, "short-lived").await;
    assert!(holds(&alice.store, "short-lived") && holds(&alice.store, "stays"));
    b.send("PRIVMSG *mimid :expire #lobby off").await;
    assert_eq!(service_says(&mut b).await, "#lobby: messages are kept");
    assert_eq!(
        bob.store.state().rooms()[&room].message_expiry_seconds,
        None
    );

    drop((a, b));
    bob.stop().await;
    alice.stop().await;
}

/// `LUSERS` on `irc`, and the lines it answered with.
async fn lusers(irc: &mut Irc) -> Vec<Msg> {
    irc.send("LUSERS").await;
    irc.sync().await
}

/// The `code` line of `lines`, which must be the only one.
fn only<'a>(lines: &'a [Msg], code: &str) -> &'a Msg {
    let found = numerics(lines, code);
    assert_eq!(found.len(), 1, "one {code} in {lines:#?}");
    found[0]
}

/// VERSION answers 351 and the ISUPPORT replies, where it answered 421
/// (bead mimid-1wgh.140.7). Modern's "VERSION message": a server SHOULD
/// respond with "one RPL_VERSION reply and one or more RPL_ISUPPORT
/// replies", and 351 is `<client> <version> <server> :<comments>`.
///
/// The tokens are compared against the ones registration sent, so the
/// two answers cannot drift: both come from `Session::send_isupport`.
/// The target rule is ADMIN's, which Modern words identically for both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn version_answers_351_and_the_isupport_replies() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut irc, burst) = Irc::register(alice.irc.unwrap(), &alice.token(), ALICE_NICK, &[]).await;

    let tokens = |lines: &[Msg]| -> Vec<String> {
        numerics(lines, "005")
            .iter()
            .flat_map(|m| m.params[1..m.params.len() - 1].to_vec())
            .collect()
    };
    // 004's `<version>`, so 351 is checked against the same constant
    // the registration burst used rather than a literal here.
    let four = numerics(&burst, "004");
    let version = four[0].params[2].clone();
    let at_registration = tokens(&burst);
    assert!(
        at_registration.iter().any(|t| t == "UTF8ONLY"),
        "{at_registration:?}"
    );

    irc.send("VERSION").await;
    let answer = irc.sync().await;
    let said = numerics(&answer, "351");
    assert_eq!(said.len(), 1, "one 351: {answer:#?}");
    assert_eq!(
        said[0].params[..3],
        [ALICE_NICK, &version, SERVER],
        "{}",
        said[0].raw
    );
    assert!(
        !said[0].params[3].is_empty(),
        "the comments are said: {}",
        said[0].raw
    );
    assert_eq!(tokens(&answer), at_registration, "{answer:#?}");
    assert!(
        answer.iter().all(|m| m.command != "421"),
        "no unknown command: {answer:#?}"
    );

    // The target rule is ADMIN's: this server, a nick this run gave, or
    // 402 for anything else.
    for line in [
        "VERSION".to_owned(),
        "VERSION *".to_owned(),
        format!("VERSION {SERVER}"),
        format!("VERSION {ALICE_NICK}"),
    ] {
        irc.send(&line).await;
        let answer = irc.sync().await;
        assert_eq!(numerics(&answer, "351").len(), 1, "{line}: {answer:#?}");
    }
    irc.send("VERSION irc.example.net").await;
    let answer = irc.sync().await;
    assert_eq!(answer.len(), 1, "{answer:#?}");
    assert_eq!(answer[0].command, "402", "{}", answer[0].raw);

    alice.stop().await;
}

/// ADMIN answers with the agent's own facts and nothing else (bead
/// mimid-1wgh.140.1, decision mimid-1wgh.142): the four replies Modern's
/// ADMIN section names, in their numbers from
/// ~/PROJECT/IETF/specs/ircdocs-modern-numerics.yml, with the user's URI,
/// their provider's domain and their MIMI address, and no path, no bind
/// address and no peer.
///
/// Every parameter is compared, which is what pins the negative claim: a
/// reply fixed exactly cannot have grown a line about the host. 256's
/// `<server>` is a middle parameter, so it is pinned on the wire too --
/// as a trailing one it would still parse into the same `params`.
///
/// A target that names no server here is 402, every other wildcard
/// included: mimid matches no masks, and a nick belonging to a user at
/// another provider is not a client connected to this server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_answers_with_the_agents_own_facts() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut irc, _) = Irc::register(alice.irc.unwrap(), &alice.token(), ALICE_NICK, &[]).await;

    let want: Vec<(String, Vec<String>)> = vec![
        (
            "256".to_owned(),
            vec![
                ALICE_NICK.to_owned(),
                SERVER.to_owned(),
                "Administrative info".to_owned(),
            ],
        ),
        (
            "257".to_owned(),
            vec![ALICE_NICK.to_owned(), format!("The mimid agent of {ALICE}")],
        ),
        (
            "258".to_owned(),
            vec![
                ALICE_NICK.to_owned(),
                "Run by its own user; a.example serves this user's identity, not this agent"
                    .to_owned(),
            ],
        ),
        (
            "259".to_owned(),
            vec![
                ALICE_NICK.to_owned(),
                "alice@a.example (a MIMI address, not an email address)".to_owned(),
            ],
        ),
    ];
    // No target; the literal `*`; this server by name, in either case;
    // an empty parameter, which names no server the wire could carry;
    // the user's own nick and the service nick, the only clients
    // connected here.
    for line in [
        "ADMIN",
        "ADMIN *",
        &format!("ADMIN {SERVER}"),
        "ADMIN MIMID.INVALID",
        "ADMIN :",
        &format!("ADMIN {ALICE_NICK}"),
        "ADMIN *mimid",
    ] {
        irc.send(line).await;
        let answer = irc.sync().await;
        let got: Vec<(String, Vec<String>)> = answer
            .iter()
            .map(|m| (m.command.clone(), m.params.clone()))
            .collect();
        assert_eq!(got, want, "{line}: {answer:#?}");
        assert_eq!(
            answer[0].raw,
            format!(":{SERVER} 256 {ALICE_NICK} {SERVER} :Administrative info"),
            "{line}"
        );
    }

    // Another server's name, a wildcard that is not `*`, and users at
    // other providers: 402, the name echoed, and nothing else.
    for target in [
        "irc.example.net",
        "mimid.*",
        "*.invalid",
        BOB_NICK,
        "mimi://far.example/u/zoe",
        "zoe@far.example",
    ] {
        irc.send(&format!("ADMIN {target}")).await;
        let answer = irc.sync().await;
        assert_eq!(answer.len(), 1, "{target}: {answer:#?}");
        assert_eq!(answer[0].command, "402", "{target}: {}", answer[0].raw);
        assert_eq!(
            answer[0].params,
            [ALICE_NICK, target, "No such server"],
            "{}",
            answer[0].raw
        );
    }

    // A nick this run has given is a client of this server by this front
    // end's own account, since WHOIS answers 312 naming this server for
    // it. ADMIN of that same nick answered 402, which contradicted the
    // 312 (bead mimid-1wgh.152); it now answers as for no target at all.
    irc.send("WHOIS mimi://far.example/u/zoe").await;
    let whois = irc.sync().await;
    let on = numerics(&whois, "312");
    assert_eq!(on.len(), 1, "{whois:#?}");
    let zoe = on[0].params[1].clone();
    assert_eq!(on[0].params[2], SERVER, "{}", on[0].raw);
    for line in [
        format!("ADMIN {zoe}"),
        format!("ADMIN {}", zoe.to_uppercase()),
    ] {
        irc.send(&line).await;
        let answer = irc.sync().await;
        let got: Vec<(String, Vec<String>)> = answer
            .iter()
            .map(|m| (m.command.clone(), m.params.clone()))
            .collect();
        assert_eq!(got, want, "{line}: {answer:#?}");
    }

    alice.stop().await;
}

/// LUSERS counts this user's clients and this connection's channels
/// (bead mimid-1wgh.140.1, decision mimid-1wgh.142): the seven numerics
/// Modern's LUSERS section lists, with one user who is invisible (mimid
/// answers `221 +i`), zero *other* servers, which is Modern's word and
/// where meshIRCd counts itself, zero operators, the connections not
/// logged in, the channels shown, and the registered connections with
/// the most seen at one time.
///
/// A one-to-one room is a query and not a channel, so 254 and LIST agree
/// on the same set: a 254 taken from the records would count it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lusers_counts_this_users_clients_and_channels() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let (mut a, _) = Irc::register(addr, &token, ALICE_NICK, &[]).await;
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;

    // A one-to-one room straight into the records, as
    // `a_connection_behind_the_feed_resyncs_from_the_records` writes
    // one: two rooms in the store, one channel on this connection.
    let direct: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/with-zoe",
        "status": "active",
        "direct": true,
        "participants": [
            {"user": ALICE, "role": 1},
            {"user": "mimi://far.example/u/zoe", "role": 1},
        ],
        "roleNames": {"1": "admin"},
    }))
    .unwrap();
    alice.store.state().insert_room(direct);
    alice.store.save().await.unwrap();
    assert_eq!(alice.store.state().rooms().len(), 2);

    let lines = lusers(&mut a).await;
    let codes: Vec<&str> = lines.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(
        codes,
        ["251", "252", "253", "254", "255", "265", "266"],
        "{lines:#?}"
    );
    assert_eq!(
        lines[0].params,
        [ALICE_NICK, "There are 1 users and 1 invisible on 0 servers"],
        "{}",
        lines[0].raw
    );
    assert_eq!(lines[1].params, [ALICE_NICK, "0", "operator(s) online"]);
    assert_eq!(lines[2].params, [ALICE_NICK, "0", "unknown connection(s)"]);
    assert_eq!(lines[3].params, [ALICE_NICK, "1", "channels formed"]);
    assert_eq!(
        lines[4].params,
        [ALICE_NICK, "I have 1 clients and 0 servers"],
        "{}",
        lines[4].raw
    );
    assert_eq!(
        lines[5].params,
        [ALICE_NICK, "1", "1", "Current local users 1, max 1"]
    );
    assert_eq!(
        lines[6].params,
        [ALICE_NICK, "1", "1", "Current global users 1, max 1"]
    );
    // The channels 254 counts are the ones LIST walks.
    a.send("LIST").await;
    let listed = a.sync().await;
    assert_eq!(numerics(&listed, "322").len(), 1, "{listed:#?}");

    // A connection that has not logged in is an unknown connection.
    // The limiter counts it before its first line is read, so once a
    // PING of its own is answered the count includes it.
    let mut idle = Irc::connect(addr).await;
    idle.sync().await;
    let seen = lusers(&mut a).await;
    assert_eq!(only(&seen, "253").params[1], "1");
    assert_eq!(
        only(&seen, "255").params[1],
        "I have 1 clients and 0 servers"
    );
    // A connection leaves the counts before its peer sees it close
    // (`conn::run` drops the session before the shutdown).
    idle.send("QUIT").await;
    assert!(idle.closes().await);

    // A second client of the same user: 255, 265 and 266 say two, and
    // the high-water mark follows. It is in the registry, and out of
    // the unknown connections, before 001 is sent.
    let (mut b, _) = Irc::register(addr, &token, "alice", &[]).await;
    let seen = lusers(&mut a).await;
    assert_eq!(only(&seen, "253").params[1], "0");
    assert_eq!(
        only(&seen, "255").params[1],
        "I have 2 clients and 0 servers"
    );
    assert_eq!(
        only(&seen, "265").params,
        [ALICE_NICK, "2", "2", "Current local users 2, max 2"]
    );
    assert_eq!(
        only(&seen, "266").params,
        [ALICE_NICK, "2", "2", "Current global users 2, max 2"]
    );

    // The count falls when that client goes; the maximum does not.
    b.send("QUIT").await;
    assert!(b.closes().await);
    let seen = lusers(&mut a).await;
    assert_eq!(
        only(&seen, "265").params,
        [ALICE_NICK, "1", "2", "Current local users 1, max 2"]
    );
    assert_eq!(
        only(&seen, "255").params[1],
        "I have 1 clients and 0 servers"
    );

    // Modern gives LUSERS "Parameters: None", so RFC 2812's mask and
    // target are read as nothing: no 461 and no 402.
    a.send("LUSERS mask mimid.invalid").await;
    let surplus = a.sync().await;
    let bare = lusers(&mut a).await;
    let raw = |lines: &[Msg]| -> Vec<String> { lines.iter().map(|m| m.raw.clone()).collect() };
    assert_eq!(raw(&surplus), raw(&bare));

    alice.stop().await;
}

/// LINKS answers with this server alone (bead mimid-1wgh.140.1, decision
/// mimid-1wgh.142): Modern's LINKS section requires zero or more 364 and
/// then one 365, and lets a server omit any server on the network,
/// itself included, so one self-entry is the whole answer for a network
/// of one. A 364 per room, per peer or per provider is the disclosure
/// the bead forbids, and 365's first parameter is the literal `*`.
///
/// With a peer at another provider in the records, nothing in any of the
/// three server queries names the data directory, the bind address, the
/// listener's port or that peer's domain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_answers_with_this_server_alone() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();
    let direct: Room = serde_json::from_value(json!({
        "key": alice.store.new_key(),
        "uri": "mimi://a.example/r/with-zoe",
        "status": "active",
        "direct": true,
        "participants": [
            {"user": ALICE, "role": 1},
            {"user": "mimi://far.example/u/zoe", "role": 1},
        ],
        "roleNames": {"1": "admin"},
    }))
    .unwrap();
    alice.store.state().insert_room(direct);
    alice.store.save().await.unwrap();
    let (mut irc, _) = Irc::register(addr, &alice.token(), ALICE_NICK, &[]).await;

    irc.send("LINKS").await;
    let answer = irc.sync().await;
    assert_eq!(answer.len(), 2, "{answer:#?}");
    assert_eq!(
        answer[0].raw,
        format!(":{SERVER} 364 {ALICE_NICK} {SERVER} {SERVER} :0 mimid-agent")
    );
    assert_eq!(
        answer[1].params,
        [ALICE_NICK, "*", "End of /LINKS list"],
        "{}",
        answer[1].raw
    );
    // "Parameters: None": a remote server and a server mask are read as
    // nothing.
    irc.send("LINKS *.example x").await;
    let surplus = irc.sync().await;
    assert_eq!(surplus, answer, "{surplus:#?}");

    irc.send("ADMIN").await;
    irc.send("LUSERS").await;
    irc.send("LINKS").await;
    let said = irc.sync().await;
    let port = addr.port().to_string();
    for line in &said {
        for secret in [
            dir.path().to_str().unwrap(),
            "127.0.0.1",
            &port,
            "far.example",
        ] {
            assert!(!line.raw.contains(secret), "{secret:?} in {}", line.raw);
        }
    }

    alice.stop().await;
}

/// The targets `MONITOR +` is given in these tests, `n0` to `n<count-1>`:
/// short enough that a command naming a hundred of them fits one line.
fn monitor_targets(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|n| format!("{prefix}{n}")).collect()
}

/// `MONITOR`'s own replies, against the IRCv3 Monitor spec
/// (~/PROJECT/IETF/specs/ircv3-monitor.md) and the numbers in
/// ircdocs-modern-numerics.yml: 730 at :926-927, 731 at :929-930, 732 at
/// :932-933, 733 at :935-936, 734 at :938-939, 461 at :593-594.
///
/// Oracle: the parameters each numeric's shape gives (:107, :121, :133,
/// :140, :146), written out here by hand, and the modifiers' own rules
/// (:70-101): `-` and `C` answer nothing, `L` always ends with 733, `S`
/// never does. Every absence is bounded by a following `PING`, whose
/// `PONG` ends what [`Irc::sync`] collects, so "nothing else" means
/// nothing before a round trip the daemon demonstrably served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monitor_answers_the_list_and_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut irc, burst) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;

    // Support is announced by the 005 token and by nothing else
    // (ircv3-monitor.md:60-65), and TARGMAX says the command takes a list.
    let tokens: Vec<String> = numerics(&burst, "005")
        .iter()
        .flat_map(|m| m.params[1..m.params.len() - 1].iter().cloned())
        .collect();
    assert!(tokens.contains(&"MONITOR=100".to_owned()), "{tokens:?}");
    assert!(
        tokens
            .contains(&"TARGMAX=PRIVMSG:1,NOTICE:1,JOIN:,PART:,KICK:1,WHOIS:1,MONITOR:".to_owned()),
        "{tokens:?}"
    );

    // A bare MONITOR, and a target parameter that holds no target.
    irc.send("MONITOR").await;
    irc.send("MONITOR + ,,").await;
    irc.send("MONITOR +").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["461", "461", "461"], "{answers:#?}");
    assert_eq!(
        answers[0].params,
        [ALICE_NICK, "MONITOR", "Not enough parameters"]
    );

    // The user's own nick and the service are reachable; a nick this run
    // has not given is not. 730 carries the hostmask, 731 the bare nick.
    irc.send(&format!("MONITOR + {ALICE_NICK},*mimid,nobody-x"))
        .await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["730", "731"], "{answers:#?}");
    assert_eq!(
        answers[0].params,
        [ALICE_NICK, &format!("{ALICE_MASK},*mimid!mimid@{SERVER}")]
    );
    assert_eq!(answers[1].params, [ALICE_NICK, "nobody-x"]);

    // Already monitored: not added again, and not reported again
    // (ircv3-monitor.md:72-73), under either spelling.
    irc.send(&format!("MONITOR + {},*MIMID", ALICE_NICK.to_uppercase()))
        .await;
    assert!(irc.sync().await.is_empty());

    // L lists what was asked for, as it was asked for, and always ends
    // with 733.
    irc.send("MONITOR L").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["732", "733"], "{answers:#?}");
    assert_eq!(
        answers[0].params,
        [ALICE_NICK, &format!("*mimid,{ALICE_NICK},nobody-x")]
    );
    assert_eq!(answers[1].params, [ALICE_NICK, "End of MONITOR list"]);

    // S reports every entry and sends no terminator.
    irc.send("MONITOR S").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["730", "731"], "{answers:#?}");

    // `-` answers nothing at all, and takes the entry out.
    irc.send("MONITOR - nobody-x").await;
    assert!(irc.sync().await.is_empty());
    irc.send("MONITOR L").await;
    let answers = irc.sync().await;
    assert_eq!(
        answers[0].params,
        [ALICE_NICK, &format!("*mimid,{ALICE_NICK}")]
    );

    // `C` answers nothing, and then L is 733 alone: there is no target
    // for a 732 to carry.
    irc.send("MONITOR C").await;
    assert!(irc.sync().await.is_empty());
    irc.send("MONITOR L").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["733"], "{answers:#?}");
    // S of an empty list says nothing.
    irc.send("MONITOR S").await;
    assert!(irc.sync().await.is_empty());

    // What the spec leaves open, refused rather than guessed at: a
    // modifier it does not define, two modifiers in one command
    // (:48-54), a parameter too many, and a target that is no nick here
    // (:67-68), the `nick!user@host` subscription :38-42 rules out among
    // them.
    for (sent, context, description) in [
        ("MONITOR X", "X", "Unknown modifier"),
        ("MONITOR +-", "+-", "Unknown modifier"),
        ("MONITOR + a-nick b-nick", "b-nick", "Too many parameters"),
        ("MONITOR L extra", "extra", "Too many parameters"),
        (
            "MONITOR + bob-a-s5ov!bob@a.example",
            "bob-a-s5ov!bob@a.example",
            "Target is not a nick here",
        ),
        ("MONITOR + 9bob", "9bob", "Target is not a nick here"),
        // Decision mimid-1wgh.224: `*mimid` is the one name with a `*`.
        ("MONITOR + foo*bar", "foo*bar", "Target is not a nick here"),
    ] {
        irc.send(sent).await;
        let answers = irc.sync().await;
        assert_eq!(answers.len(), 1, "{sent}: {answers:#?}");
        assert_eq!(answers[0].command, "FAIL", "{sent}");
        assert_eq!(
            answers[0].params,
            ["MONITOR", "INVALID_PARAMS", context, description],
            "{sent}"
        );
    }
    // None of them entered the list.
    irc.send("MONITOR L").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["733"], "{answers:#?}");

    alice.stop().await;
}

/// Oracle: ircv3-monitor.md:144-151 -- 734 `ERR_MONLISTFULL` is for a
/// list that is "full, so the command failed", carrying `<limit>` and
/// then `<targets>`, "the list of targets, as the client sent them, that
/// cannot be added", and the description with its full stop. The command
/// is all-or-nothing, so a `+` over the bound adds nothing at all
/// (decision mimid-1wgh.146).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monitor_refuses_a_list_past_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut irc, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let limit = mimid_agent_irc::MAX_MONITOR;

    // One more than the bound, in one command: one 734 naming every
    // target, in the order sent, and an empty list afterwards.
    let over = monitor_targets("n", limit + 1);
    irc.send(&format!("MONITOR + {}", over.join(","))).await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["734"], "{answers:#?}");
    assert_eq!(
        answers[0].params,
        [
            ALICE_NICK,
            &limit.to_string(),
            &over.join(","),
            "Monitor list is full."
        ]
    );
    irc.send("MONITOR L").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["733"], "nothing was added: {answers:#?}");

    // A rejected list too long for one line is packed over several 734s,
    // each repeating `<limit>` and the description, and together they
    // name every target once in order (INVENTED, NOT FROM SPEC; decision
    // mimid-1wgh.146).
    let long = monitor_targets("nn", limit + 1);
    irc.send(&format!("MONITOR + {}", long.join(","))).await;
    let answers = irc.sync().await;
    assert!(answers.len() > 1, "{answers:#?}");
    let mut named = Vec::new();
    for m in &answers {
        assert_eq!(m.command, "734");
        assert_eq!(m.params[0], ALICE_NICK);
        assert_eq!(m.params[1], limit.to_string());
        assert_eq!(m.params[3], "Monitor list is full.");
        named.extend(m.params[2].split(',').map(str::to_owned));
    }
    assert_eq!(named, long);

    // Exactly the bound fits, is listed whole, and one more is refused.
    let fits = monitor_targets("n", limit);
    irc.send(&format!("MONITOR + {}", fits.join(","))).await;
    let answers = irc.sync().await;
    for m in &answers {
        assert_eq!(m.command, "731", "all unknown nicks: {m:?}");
    }
    irc.send("MONITOR L").await;
    let answers = irc.sync().await;
    let mut listed: Vec<String> = Vec::new();
    for m in &answers {
        if m.command == "732" {
            listed.extend(m.text().split(',').map(str::to_owned));
        }
    }
    assert_eq!(listed.len(), limit, "{answers:#?}");
    assert_eq!(answers.last().unwrap().command, "733");
    irc.send("MONITOR + one-more").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["734"], "{answers:#?}");
    assert_eq!(
        answers[0].params,
        [
            ALICE_NICK,
            &limit.to_string(),
            "one-more",
            "Monitor list is full."
        ]
    );

    alice.stop().await;
}

/// The point of the verb here: a 730 says the user has a client in a
/// group this user shares, not that they are present, and not that they
/// are a participant (bead mimid-1wgh.140.5; decision mimid-1wgh.146).
///
/// Oracle: the service's `kick` takes bob's devices out of the group and
/// leaves him a participant (`Store::kick`; decision mimid-1wgh.182), so
/// after it `NAMES #lobby` still lists
/// bob's nick while MONITOR reports him offline. The 731 is also proof
/// that the count reached the front end on the committer's own side,
/// where no event reports the membership change. The second connection
/// of the same user monitors nothing and is told nothing, which is what a
/// per-connection list means.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monitor_reports_reachability_not_participation() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let addr = alice.irc.unwrap();
    let (mut a, _) = Irc::register(addr, &alice.token(), "alice", &ALL_CAPS).await;
    let (mut quiet, _) = Irc::register(addr, &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    a.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;

    // bob's one device is in the group, so he is reachable.
    a.send(&format!("MONITOR + {BOB_NICK}")).await;
    let online = a.until_command("730").await;
    assert_eq!(online.params, [ALICE_NICK, BOB_MASK]);

    // The kick removes his devices and leaves him a participant.
    a.send(&format!("PRIVMSG *mimid :kick #lobby {BOB_NICK}"))
        .await;
    let offline = a.until_command("731").await;
    assert_eq!(offline.params, [ALICE_NICK, BOB_NICK]);
    a.send("NAMES #lobby").await;
    let names = a.until_command("353").await;
    assert!(
        names.text().split(' ').any(|n| n == BOB_NICK),
        "still a participant: {}",
        names.raw
    );

    // The other connection of the same user asked for nothing and was
    // told nothing: its list is empty (733 with no 732 before it), and
    // nothing it was ever sent was a 730 or a 731, the autojoin burst it
    // also collects here aside.
    quiet.send("MONITOR L").await;
    let answers = quiet.sync().await;
    assert_eq!(
        answers.last().map(|m| m.command.as_str()),
        Some("733"),
        "{answers:#?}"
    );
    assert!(
        !quiet
            .seen
            .iter()
            .any(|m| ["730", "731", "732"].contains(&m.command.as_str())),
        "{:#?}",
        quiet.seen
    );

    bob.stop().await;
    alice.stop().await;
}

/// A kicked user comes back by asking (room-policy-04 §2.1: "The user is
/// allowed to re-enter the room at any time"; decision mimid-1wgh.364;
/// bead mimid-1wgh.138.26): after the service's `kick`, bob's `join` of
/// the room adds his device by external Commit, the answer says the
/// others see it return, he gets the channel back, and alice's MONITOR
/// reports him reachable again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kicked_user_comes_back_by_join() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &ALL_CAPS).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    a.send(&format!("MONITOR + {BOB_NICK}")).await;
    a.until_command("730").await;

    a.send(&format!("PRIVMSG *mimid :kick #lobby {BOB_NICK}"))
        .await;
    a.until_command("731").await;
    b.until("bob out of #lobby", |m| {
        ["PART", "KICK"].contains(&m.command.as_str()) && m.params[0] == "#lobby"
    })
    .await;

    // The service's answer comes either way, so a refused join fails
    // here rather than leaving the waits below with nothing to wait for.
    let uri = alice
        .store
        .state()
        .rooms()
        .values()
        .next()
        .unwrap()
        .uri
        .clone();
    b.send(&format!("PRIVMSG *mimid :join {uri}")).await;
    let said = service_says(&mut b).await;
    assert!(
        said.starts_with(&format!("joining {uri}: ")) && said.contains("this device came back"),
        "{said}"
    );
    let back = b
        .until("bob's JOIN #lobby again", |m| {
            m.command == "JOIN" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(back.params[0], "#lobby");
    let online = a.until_command("730").await;
    assert_eq!(online.params, [ALICE_NICK, BOB_MASK]);

    bob.stop().await;
    alice.stop().await;
}

/// The first of the front end's answer to a JOIN (a server NOTICE from
/// `mimid: `) and `mask`'s JOIN: whichever comes first, so that a JOIN
/// that hosts a room without a word fails at once rather than waiting
/// for a NOTICE that never comes.
async fn join_answer(irc: &mut Irc, mask: &str) -> Msg {
    irc.until("the JOIN's answer or the JOIN", |m| {
        (m.command == "NOTICE" && m.text().starts_with("mimid: "))
            || (m.command == "JOIN" && m.source == mask)
    })
    .await
}

/// Bug mimid-1wgh.138.27 (decision mimid-1wgh.367): IRC `JOIN` of the
/// channel a kicked user was in brings them back into that room, as the
/// service's `join <uri>` does (room-policy-04 §2.1: "The user is allowed
/// to re-enter the room at any time"), and does not host a new room of
/// the same name. Before the fix the left room had given its name up, and
/// JOIN hosted a new `#lobby` without a word.
///
/// Oracles: room-policy-04 §2.1; alice's MONITOR reports bob's device
/// back, and bob's store holds the one room, active, with alice's URI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_of_the_channel_a_kicked_user_was_in_rejoins_that_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &ALL_CAPS).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    a.send(&format!("MONITOR + {BOB_NICK}")).await;
    a.until_command("730").await;
    let uri = alice
        .store
        .state()
        .rooms()
        .values()
        .next()
        .unwrap()
        .uri
        .clone();

    a.send(&format!("PRIVMSG *mimid :kick #lobby {BOB_NICK}"))
        .await;
    a.until_command("731").await;
    b.until("bob out of #lobby", |m| {
        ["PART", "KICK"].contains(&m.command.as_str()) && m.params[0] == "#lobby"
    })
    .await;
    until_record(&bob.store, &uri, "bob's record is left", |(status, _)| {
        *status == RoomStatus::Left
    })
    .await;

    b.send("JOIN #lobby").await;
    let answer = join_answer(&mut b, BOB_MASK).await;
    assert_eq!(
        answer.command, "NOTICE",
        "a JOIN with no answer: {answer:?}"
    );
    assert!(
        answer
            .text()
            .starts_with(&format!("mimid: joining {uri}: "))
            && answer.text().contains("this device came back"),
        "{}",
        answer.text()
    );
    let back = b
        .until("bob's JOIN #lobby again", |m| {
            m.command == "JOIN" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(back.params[0], "#lobby");
    let online = a.until_command("730").await;
    assert_eq!(online.params, [ALICE_NICK, BOB_MASK]);
    {
        let state = bob.store.state();
        let rooms: Vec<&Room> = state.rooms().values().collect();
        assert_eq!(rooms.len(), 1, "no new room: {rooms:#?}");
        assert_eq!(rooms[0].uri, uri);
        assert_eq!(rooms[0].status, RoomStatus::Active);
    }

    bob.stop().await;
    alice.stop().await;
}

/// Bug mimid-1wgh.138.28: a PART's removing Commit can still be on its way
/// while the user JOINs the channel again (decision mimid-1wgh.367). Until
/// that Commit is read, the room's record is `Leaving`; JOIN must say so and
/// not try a second join, rather than "this device is in <room> already".
///
/// Oracles: a server NOTICE says the leave is still going through and to
/// try again, then 403; the room is still the one record, `Leaving`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_of_a_channel_while_its_leave_is_in_progress_says_to_retry() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    let key = bob
        .store
        .state()
        .rooms()
        .values()
        .next()
        .unwrap()
        .key
        .clone();

    // Bob's leave is sent and the hub accepts it, but his syncs are held,
    // so the Commit that removes him is not read: his record stays Leaving.
    let held = bob.store.hold_syncs().await;
    assert_eq!(bob.store.leave(&key).await.unwrap(), Outcome::Accepted);
    bob.store.save().await.unwrap();
    b.until("bob's PART", |m| {
        m.command == "PART" && m.source == BOB_MASK && m.params[0] == "#lobby"
    })
    .await;
    assert_eq!(
        bob.store.state().rooms()[&key].status,
        RoomStatus::Leaving,
        "the leave has not finished"
    );

    b.send("JOIN #lobby").await;
    let answer = b
        .until("the leave-in-progress answer", |m| {
            (m.command == "NOTICE" && m.text().contains("leave is still going through"))
                || (m.command == "403" && m.params.get(1).map(String::as_str) == Some("#lobby"))
        })
        .await;
    assert_eq!(
        answer.command, "NOTICE",
        "JOIN while leaving was not answered with the leave in progress: {answer:?}"
    );
    assert!(answer.text().contains("try again"), "{}", answer.text());
    let refused = b
        .until("the 403 after the NOTICE", |m| {
            m.command == "403" && m.params.get(1).map(String::as_str) == Some("#lobby")
        })
        .await;
    assert!(
        refused.text().contains("leave is still going through"),
        "{}",
        refused.text()
    );
    {
        let state = bob.store.state();
        assert_eq!(
            state.rooms().len(),
            1,
            "no second room: {:#?}",
            state.rooms()
        );
        assert_eq!(state.rooms()[&key].status, RoomStatus::Leaving);
    }

    drop(held);
    bob.stop().await;
    alice.stop().await;
}

/// Decision mimid-1wgh.367: JOIN of the channel of a room the user left
/// for good (here by PART, which takes them off the participant list,
/// protocol-07 §3.5), in a room that is not open, asks to go back, is
/// refused by the hub, and only then hosts a new room under the name,
/// saying so first: the NOTICE names the old room's URI, which is not
/// lost. Before the fix the new room came without a word.
///
/// Oracles: the hub's refusal (room-policy-04 §8.1.1: only a listed
/// participant holds `canAddOwnClient`); bob's store holds both rooms,
/// the old one left, and alice's room never shows bob again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_of_a_channel_left_for_good_hosts_a_new_room_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    let old = alice
        .store
        .state()
        .rooms()
        .values()
        .next()
        .unwrap()
        .uri
        .clone();

    b.send("PART #lobby").await;
    parted(&mut b, BOB_MASK, "#lobby").await;
    parted(&mut a, BOB_MASK, "#lobby").await;
    until_record(&bob.store, &old, "bob's record is left", |(status, _)| {
        *status == RoomStatus::Left
    })
    .await;

    b.send("JOIN #lobby").await;
    let answer = join_answer(&mut b, BOB_MASK).await;
    assert_eq!(
        answer.command, "NOTICE",
        "a JOIN with no answer: {answer:?}"
    );
    assert!(
        answer.text().contains(&old) && answer.text().contains("new room"),
        "{}",
        answer.text()
    );
    let new = b
        .until("bob's JOIN of the new room", |m| {
            m.command == "JOIN" && m.source == BOB_MASK
        })
        .await;
    assert_eq!(new.params[0], "#lobby");
    {
        let state = bob.store.state();
        assert_eq!(state.rooms().len(), 2, "{:#?}", state.rooms());
        let left = state.rooms().values().find(|r| r.uri == old).unwrap();
        assert_eq!(left.status, RoomStatus::Left);
        let hosted = state.rooms().values().find(|r| r.uri != old).unwrap();
        assert_eq!(hosted.status, RoomStatus::Active);
        assert_eq!(hosted.name.as_deref(), Some("lobby"));
    }
    let names = names_of(&mut a, "#lobby").await;
    assert!(!names.iter().any(|n| n == BOB_NICK), "{names:?}");

    bob.stop().await;
    alice.stop().await;
}

/// The nicks of the NAMES reply to `NAMES channel`, prefixes stripped.
async fn names_of(irc: &mut Irc, channel: &str) -> Vec<String> {
    irc.send(&format!("NAMES {channel}")).await;
    let mut names = Vec::new();
    loop {
        let m = irc.line().await;
        match m.command.as_str() {
            "353" if m.params[2] == channel => names.extend(
                m.text()
                    .split(' ')
                    .map(|n| n.trim_start_matches(['@', '+']).to_owned()),
            ),
            "366" if m.params[1] == channel => return names,
            _ => {}
        }
    }
}

/// Waits for the PART of `channel` by `mask`, unless one was read
/// already while waiting for something else.
async fn parted(irc: &mut Irc, mask: &str, channel: &str) {
    let part = |m: &Msg| m.command == "PART" && m.source == mask && m.params[0] == channel;
    if !irc.seen.iter().any(part) {
        irc.until(&format!("{mask}'s PART of {channel}"), part)
            .await;
    }
}

/// Oracle: decision mimid-1wgh.182 (bead mimid-1wgh.177.1.17). `KICK`
/// takes the user off the room's participant list and all their clients
/// out of the group (room-policy-04 §8.1.2 `canRemoveParticipant`,
/// `Agent::remove`), as an IRC user expects of KICK: bob leaves NAMES,
/// alice sees him PART, and bob's own client sees itself PART.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kick_takes_the_user_off_the_participant_list() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    a.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;

    // The participant list is read again before the answer, so NAMES
    // right after it already leaves bob out.
    a.send(&format!("KICK #lobby {BOB_NICK} :bye")).await;
    let said = a
        .until("the answer", |m| {
            m.command == "NOTICE" && m.text().starts_with("mimid: ")
        })
        .await;
    let names = names_of(&mut a, "#lobby").await;
    assert!(
        !names.iter().any(|n| n == BOB_NICK),
        "no longer a participant: {names:?}; {}",
        said.raw
    );
    assert!(names.iter().any(|n| n == ALICE_NICK), "{names:?}");
    parted(&mut a, BOB_MASK, "#lobby").await;
    parted(&mut b, BOB_MASK, "#lobby").await;

    bob.stop().await;
    alice.stop().await;
}

/// Oracle: decision mimid-1wgh.182. The service's `remove` does what
/// `KICK` does; a member whose role lacks room-policy-04 §8.1.2
/// `canRemoveParticipant` and `canKick` is refused by KICK and by both
/// service commands, and nothing changes; a channel or nick not known
/// here is refused before anything is sent: 403 and 401 to KICK, a
/// NOTICE from the service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_remove_matches_kick_and_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Served::start(&irc_only(&server, BOB, dir.path(), "any")).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc, &bob.token, "bob", &[]).await;

    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;
    a.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;

    // bob is a member, not an admin: each way of taking alice out is
    // refused, and she stays.
    b.send(&format!("KICK #lobby {ALICE_NICK}")).await;
    let refused = b
        .until("the refusal", |m| {
            m.command == "NOTICE" && m.text().starts_with("mimid: removing")
        })
        .await;
    assert!(refused.text().contains(ALICE_NICK), "{}", refused.raw);
    for command in ["remove", "kick"] {
        b.send(&format!("PRIVMSG *mimid :{command} #lobby {ALICE_NICK}"))
            .await;
        let said = service_says(&mut b).await;
        assert!(said.contains("failed"), "{command}: {said}");
    }
    let names = names_of(&mut b, "#lobby").await;
    assert!(names.iter().any(|n| n == ALICE_NICK), "{names:?}");

    // What is not known here is refused before anything is sent.
    a.send(&format!("KICK #nowhere {BOB_NICK}")).await;
    let m = a.until_command("403").await;
    assert_eq!(m.params, [ALICE_NICK, "#nowhere", "No such channel"]);
    a.send("KICK #lobby nobody-here").await;
    let m = a.until_command("401").await;
    assert_eq!(
        m.params,
        [ALICE_NICK, "nobody-here", "No such nick/channel"]
    );
    a.send("KICK #lobby").await;
    let m = a.until_command("461").await;
    assert_eq!(m.params[1], "KICK");
    for command in ["remove", "kick"] {
        a.send(&format!("PRIVMSG *mimid :{command} #nowhere {BOB_NICK}"))
            .await;
        let said = service_says(&mut a).await;
        assert!(said.contains("no such channel"), "{command}: {said}");
        a.send(&format!("PRIVMSG *mimid :{command} #lobby nobody-here"))
            .await;
        let said = service_says(&mut a).await;
        assert!(said.contains("is no nick here"), "{command}: {said}");
        a.send(&format!("PRIVMSG *mimid :{command} #lobby")).await;
        let said = service_says(&mut a).await;
        assert!(said.starts_with(&format!("usage: {command} ")), "{said}");
    }
    let names = names_of(&mut a, "#lobby").await;
    assert!(names.iter().any(|n| n == BOB_NICK), "{names:?}");

    // alice, the room's admin, removes bob through the service: as KICK.
    a.send(&format!("PRIVMSG *mimid :remove #lobby {BOB_NICK} spam"))
        .await;
    let said = service_says(&mut a).await;
    assert!(said.contains("removed"), "{said}");
    let names = names_of(&mut a, "#lobby").await;
    assert!(!names.iter().any(|n| n == BOB_NICK), "{names:?}");
    parted(&mut a, BOB_MASK, "#lobby").await;
    parted(&mut b, BOB_MASK, "#lobby").await;

    bob.stop().await;
    alice.stop().await;
}

/// Oracle: ~/PROJECT/IETF/specs/ircv3-setname.md:28-37 (a server
/// advertising the capability MUST support the command, and MUST then
/// send `NAMELEN`) and :84-89 (`CANNOT_CHANGE_REALNAME` for a change
/// rejected for any other reason). mimid refuses the command, so neither
/// the capability nor the token is sent, and no server-to-client
/// `SETNAME` is ever written (decision mimid-1wgh.146).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setname_is_refused_and_never_advertised() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let addr = alice.irc.unwrap();

    let mut irc = Irc::connect(addr).await;
    irc.send("CAP LS 302").await;
    let ls = irc.line().await;
    for absent in ["setname", "extended-monitor"] {
        assert!(
            !ls.text().split(' ').any(|c| c == absent),
            "{absent} in {}",
            ls.raw
        );
    }
    drop(irc);

    let (mut irc, burst) = Irc::register(addr, &alice.token(), "alice", &ALL_CAPS).await;
    let tokens: Vec<String> = numerics(&burst, "005")
        .iter()
        .flat_map(|m| m.params[1..m.params.len() - 1].iter().cloned())
        .collect();
    assert!(
        !tokens.iter().any(|t| t.starts_with("NAMELEN")),
        "{tokens:?}"
    );

    // One FAIL and nothing else: no 421, no echoed SETNAME, no numeric.
    irc.send("SETNAME :Bruce Wayne").await;
    irc.send("SETNAME Batman").await;
    irc.send("SETNAME").await;
    let answers = irc.sync().await;
    assert_eq!(answers.len(), 3, "{answers:#?}");
    for m in &answers {
        assert_eq!(m.command, "FAIL");
        assert_eq!(m.params[0], "SETNAME");
        assert_eq!(m.params[1], "CANNOT_CHANGE_REALNAME");
        assert_eq!(m.params.len(), 3, "code, then the description");
    }

    // The realname WHOIS reports is the user URI, unchanged.
    irc.send(&format!("WHOIS {ALICE_NICK}")).await;
    let whois = irc.until_command("311").await;
    assert_eq!(whois.text(), ALICE);

    // And another connection of the same user is told nothing.
    let (mut other, _) = Irc::register(addr, &alice.token(), "alice", &ALL_CAPS).await;
    other.send("PING :still-nothing").await;
    other.until_command("PONG").await;
    assert!(
        !other.seen.iter().any(|m| m.command == "SETNAME"),
        "{:#?}",
        other.seen
    );

    alice.stop().await;
}

/// Neither verb is answered before registration, so neither is a second
/// place a credential could be checked: `crate::register`'s 451 is what
/// an unregistered connection gets, and the authorization boundary stays
/// the one check that ends registration (docs/design/frontend-auth.md
/// §4.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monitor_and_setname_are_not_answered_before_registration() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let mut irc = Irc::connect(alice.irc.unwrap()).await;
    irc.send("CAP LS 302").await;
    irc.until_command("CAP").await;
    irc.send("MONITOR + nobody-x").await;
    irc.send("MONITOR L").await;
    irc.send("SETNAME :Bruce Wayne").await;
    let answers = irc.sync().await;
    let codes: Vec<&str> = answers.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["451", "451", "451"], "{answers:#?}");
    alice.stop().await;
}

/// A name the client sent and a reply echoes back must still leave one
/// line the client can read: a name the parameter grammar cannot carry,
/// or one long enough to push the reply past the 512 octets this front
/// end advertises as `LINELEN`, goes out as `*`.
///
/// Oracles: the Modern IRC Client Protocol §"Parameters" -- a parameter
/// that holds a space, is empty or begins with `:` must be the last one,
/// and `nospcrlfcl` admits neither NUL, CR nor LF -- and §"Message
/// Format"'s 512 octets, which `Irc::next` asserts of every line it
/// reads. The three sites are the ones that echo a name a client chose:
/// ADMIN's 402, WHOWAS's 406 and the 369 after it, and MONITOR's `FAIL`
/// context.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_echoed_name_cannot_break_the_reply_line() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let (mut irc, _) = Irc::register(alice.irc.unwrap(), &alice.token(), ALICE_NICK, &[]).await;

    // Long enough that the reply would pass 512 octets, short enough
    // that the inbound guard admits the line at all (510 octets).
    let long = "a".repeat(480);
    // `long` fits the grammar and not the line; the rest fit neither.
    // `:a b` arrives as the one name `a b`: a leading colon is not
    // reachable from the wire, because `line::parse` takes it as the
    // marker of the last parameter rather than as part of the value.
    for name in [long.as_str(), "a\rb", "a\0b", ":a b"] {
        for (line, codes) in [
            (format!("ADMIN {name}"), &["402"][..]),
            (format!("WHOWAS {name}"), &["406", "369"][..]),
        ] {
            irc.send(&line).await;
            let answer = irc.sync().await;
            let got: Vec<&str> = answer.iter().map(|m| m.command.as_str()).collect();
            assert_eq!(got, codes, "{name:?}: {answer:#?}");
            for msg in &answer {
                assert_eq!(msg.params[1], "*", "{name:?}: {msg:#?}");
            }
        }
        irc.send(&format!("MONITOR + {name}")).await;
        let answer = irc.sync().await;
        let got: Vec<&str> = answer.iter().map(|m| m.command.as_str()).collect();
        assert_eq!(got, ["FAIL"], "{name:?}: {answer:#?}");
        assert_eq!(answer[0].params[2], "*", "{name:?}: {answer:#?}");
    }
    // A name that fits both is still echoed as it was sent, so the
    // guard above is not simply answering `*` to everything.
    irc.send("WHOWAS nobody-x").await;
    let answer = irc.sync().await;
    assert_eq!(answer[0].params[1], "nobody-x", "{answer:#?}");
    alice.stop().await;
}
