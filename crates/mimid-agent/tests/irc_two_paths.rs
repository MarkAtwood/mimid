//! The IRC front end on its two paths (bead mimid-wmdj.1.6, front-end
//! protocol step 5b): in the agent's process over the daemon's `Store`
//! and `Credentials`, and outside it over mimid-frontend-client against
//! the same kind of daemon's front-end socket, its names in its own
//! `irc.sqlite`. The same IRC scenario is run on both, and the client
//! must see the same lines; and a third time through the `mimid-irc`
//! program itself (bead mimid-wmdj.1.7), started from its own
//! configuration file. Then, on the remote path only, what an IRC
//! user sees while the agent is down (decisions mimid-1wgh.267 and
//! mimid-1wgh.301), and the requests the protocol does not carry
//! (decision mimid-1wgh.286), `call` among them only as a `Service`
//! command, compared on all three paths (bead mimid-1wgh.138.21).
//!
//! Oracles: the in-process transcript is the oracle for the remote one;
//! the agent-down texts are the constants the decisions name, and what
//! was refused is checked in the agent's store afterwards, not taken on
//! the front end's word.
//!
//! Every wait is on a line from the server or on the client's status,
//! never on a clock (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::path::Path;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Running, config, config_toml, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::api::AGENT_DOWN;
use mimid_frontend::flow;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// The default `[irc].server_name`, which the remote front end is given
/// too so that the two transcripts can be compared line for line.
const SERVER: &str = "mimid.invalid";

/// alice's nick and hostmask (tests/irc.rs).
const ALICE_NICK: &str = "alice-a-cr3p";
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";

/// The caps a full client asks for.
const ALL_CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// What the decision mimid-1wgh.301 texts start with: the server NOTICEs
/// when the agent goes and comes back.
const AGENT_GONE: &str = "mimid: the agent is not running";
const AGENT_BACK: &str = "mimid: the agent is back";

/// alice's daemon with `[irc]` in its process. Web Push off: the remote
/// front end here is not given a push store, the program's is switched
/// off ([`program_config`]), and push adds a capability and `VAPID`.
fn in_process(server: &common::Server, dir: &Path) -> Config {
    let mut config = config(server, ALICE, dir, "never");
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        webpush: false,
        ..IrcSetting::default()
    });
    config
}

/// alice's daemon with no `[irc]` and its front-end socket on.
fn with_socket(server: &common::Server, dir: &Path) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap()
}

/// The IRC front end outside the agent's process, serving until dropped.
struct Remote {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Remote {
    /// Connects to `config`'s daemon's socket with `token`, its names in
    /// `dir`, and serves on a free loopback port.
    async fn start(config: &Config, token: &str, dir: &Path) -> Self {
        let names = DbNames::open_async(&dir.join(DATABASE_FILE)).await.unwrap();
        let irc = IrcFrontEnd::connect(
            mimid_frontend_client::Config::new(
                config.state_dir.join(flow::SOCKET_NAME),
                "irc",
                "two-paths",
                token.as_bytes().to_vec(),
            ),
            IrcOptions::new("127.0.0.1:0".parse().unwrap(), SERVER),
            None,
            Box::new(names),
        )
        .await
        .unwrap();
        let addr = irc.local_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(irc.serve(stopped));
        Self { addr, stop, task }
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.task.await.unwrap();
    }
}

/// A line as the comparison reads it: its source, command and
/// parameters, without its tags (`msgid` and `time` differ by run).
/// 003 is left out: it carries the moment the front end started. A room
/// URI is made at random when the room is, so each is shown as `<room>`.
fn shown(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command != "003")
        .map(|m| without_room_uris(&format!("{} {} {:?}", m.source, m.command, m.params)))
        .collect()
}

/// `text` with every `mimi://<domain>/r/<id>` as `<room>`.
fn without_room_uris(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("mimi://") {
        out.push_str(&rest[..at]);
        let uri = &rest[at..];
        let end = uri
            .find(|c: char| c.is_whitespace() || c == '"' || c == ',' || c == '\x01')
            .unwrap_or(uri.len());
        if uri[..end].contains("/r/") {
            out.push_str("<room>");
        } else {
            out.push_str(&uri[..end]);
        }
        rest = &uri[end..];
    }
    out.push_str(rest);
    out
}

/// The scenario: register, JOIN a new channel, PRIVMSG it, set its
/// TOPIC, ask the service for help, NAMES, PART. Each step waits for the
/// line that ends it, so the order of what comes is the front end's and
/// not the scheduler's. Returns every line the client received.
async fn scenario(addr: SocketAddr, token: &str) -> Vec<Msg> {
    let (mut irc, _) = Irc::register(addr, token, "alice", &ALL_CAPS).await;

    irc.send("JOIN #lobby").await;
    irc.until("the NAMES end of #lobby", |m| {
        m.command == "366" && m.params[1] == "#lobby"
    })
    .await;

    irc.send("PRIVMSG #lobby :hello over either path").await;
    irc.until("the echo of the PRIVMSG", |m| {
        m.command == "PRIVMSG" && m.source == ALICE_MASK && m.text() == "hello over either path"
    })
    .await;

    irc.send("TOPIC #lobby :the subject").await;
    irc.until("the TOPIC", |m| {
        // `<subject> | <name> | <room URI>` (tests/irc.rs).
        m.command == "TOPIC" && m.text().starts_with("the subject | ")
    })
    .await;

    // Answered by the front end on both paths.
    irc.send("PRIVMSG *mimid :help").await;
    irc.sync().await;

    irc.send("NAMES #lobby").await;
    irc.until("the NAMES end", |m| m.command == "366").await;

    irc.send("PART #lobby :bye").await;
    irc.until("the PART", |m| {
        m.command == "PART" && m.source == ALICE_MASK
    })
    .await;
    irc.sync().await;
    irc.seen.clone()
}

/// `mimid-irc`'s configuration file for `config`'s daemon, under `dir`,
/// presenting the agent token: no Web Push, as [`in_process`] has it.
fn program_config(config: &Config, dir: &Path) -> mimid_irc::config::Config {
    let path = dir.join("mimid-irc.toml");
    std::fs::write(
        &path,
        format!(
            "state_dir = \"{}\"\nsocket = \"{}\"\ncredential_file = \"{}\"\n\
             [irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"{SERVER}\"\nwebpush = false\n",
            dir.join("mimid-irc-state").display(),
            config.state_dir.join(flow::SOCKET_NAME).display(),
            config
                .state_dir
                .join(mimid_agent::token::TOKEN_FILE)
                .display(),
        ),
    )
    .unwrap();
    mimid_irc::config::Config::load(&path).unwrap()
}

/// The same scenario in process, through the front-end socket and
/// through the `mimid-irc` program gives the client the same lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_sees_the_same_lines_in_and_out_of_process_and_through_mimid_irc() {
    let inside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let alice = Running::start(&in_process(&server, dir.path())).await;
        let lines = scenario(alice.irc.unwrap(), &alice.token()).await;
        alice.stop().await;
        lines
    };
    let outside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        assert!(alice.irc.is_none(), "no IRC in the agent's process");
        let remote = Remote::start(&config, &alice.token(), dir.path()).await;
        let lines = scenario(remote.addr, &alice.token()).await;
        // What the remote front end did reached the agent's own store.
        {
            let state = alice.store.state();
            let room = state
                .rooms()
                .values()
                .find(|r| r.name.as_deref() == Some("lobby"))
                .expect("the room JOIN hosted is the agent's");
            assert_eq!(room.subject.as_deref(), Some("the subject"));
            assert!(
                state
                    .messages()
                    .values()
                    .any(|m| m.room == room.key && m.body == "hello over either path")
            );
        }
        remote.stop().await;
        alice.stop().await;
        lines
    };
    let program = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let started = mimid_irc::Program::start(&program_config(&config, dir.path()))
            .await
            .unwrap();
        let addr = started.irc_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(started.serve(stopped));
        let lines = scenario(addr, &alice.token()).await;
        stop.send_replace(true);
        task.await.unwrap();
        alice.stop().await;
        lines
    };
    let (inside, outside, program) = (shown(&inside), shown(&outside), shown(&program));
    assert!(
        inside.iter().any(|l| l.contains("JOIN")) && inside.len() > 20,
        "the scenario ran: {inside:#?}"
    );
    assert_eq!(
        inside, outside,
        "the client saw different lines in process and out of it"
    );
    assert_eq!(
        inside, program,
        "the client saw different lines in process and through mimid-irc"
    );
}

/// The CTCP queries [`ctcp_scenario`] sends to the service, each in its
/// PRIVMSG body: service verbs that run at the agent outside its process
/// (`status`, `catalogue`, `msgid`) and one the front end answers
/// (`rooms`), a verb in lower case, the standard queries, and hostile
/// bodies: an overlong argument, an empty verb, an unknown verb, a
/// second CTCP packed after the first, a DCC SEND offer.
fn ctcp_queries() -> Vec<String> {
    vec![
        "\x01CLIENTINFO\x01".to_owned(),
        "\x01CLIENTINFO STATUS\x01".to_owned(),
        "\x01STATUS\x01".to_owned(),
        "\x01status\x01".to_owned(),
        // No closing delimiter: §2's MUST accept.
        "\x01Catalogue".to_owned(),
        "\x01ROOMS\x01".to_owned(),
        "\x01MSGID 01ARZ3NDEKTSV4RRFFQ69G5FAV\x01".to_owned(),
        format!("\x01MSGID {}\x01", "Z".repeat(470)),
        "\x01VERSION\x01".to_owned(),
        "\x01NOSUCHVERB with params\x01".to_owned(),
        "\x01\x01".to_owned(),
        "\x01STATUS\x01\x01PING 1\x01".to_owned(),
        "\x01DCC SEND a.txt 127.0.0.1 9\x01".to_owned(),
    ]
}

/// Registers, JOINs #lobby, and sends each of [`ctcp_queries`] to the
/// service, waiting for its answer before the next; returns, for each,
/// the service's NOTICE bodies.
async fn ctcp_scenario(addr: SocketAddr, token: &str) -> Vec<Vec<String>> {
    let (mut irc, _) = Irc::register(addr, token, "alice", &ALL_CAPS).await;
    irc.send("JOIN #lobby").await;
    irc.until("the NAMES end of #lobby", |m| {
        m.command == "366" && m.params[1] == "#lobby"
    })
    .await;
    irc.sync().await;
    let mut answers = Vec::new();
    for query in ctcp_queries() {
        irc.send(&format!("PRIVMSG *mimid :{query}")).await;
        let lines = irc.sync().await;
        answers.push(
            lines
                .iter()
                .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
                .map(|m| without_room_uris(m.text()))
                .collect(),
        );
    }
    answers
}

/// A service verb as a CTCP query (bead mimid-1wgh.138.15; decision
/// mimid-1wgh.357) is answered the same in the agent's process and
/// outside it over the front-end socket, as framed CTCP replies; and the
/// framing holds on the answers themselves.
///
/// Oracles: the in-process transcript for the remote one; the `status`
/// lines of an empty outbox, which the `/msg` form answers in
/// [`what_the_socket_does_not_carry_is_answered`]; the grammar of the
/// decision for the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctcp_to_the_service_reads_the_same_in_and_out_of_process() {
    let inside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let alice = Running::start(&in_process(&server, dir.path())).await;
        let answers = ctcp_scenario(alice.irc.unwrap(), &alice.token()).await;
        alice.stop().await;
        answers
    };
    let outside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let remote = Remote::start(&config, &alice.token(), dir.path()).await;
        let answers = ctcp_scenario(remote.addr, &alice.token()).await;
        remote.stop().await;
        alice.stop().await;
        answers
    };
    assert_eq!(
        inside, outside,
        "the client saw different CTCP replies in process and out of it"
    );

    let queries = ctcp_queries();
    let answer = |query: &str| -> &Vec<String> {
        let at = queries.iter().position(|q| q == query).unwrap();
        &inside[at]
    };
    let one = |query: &str| -> &str {
        let lines = answer(query);
        assert_eq!(lines.len(), 1, "{query:?}: {lines:#?}");
        &lines[0]
    };

    // CLIENTINFO names every service verb, from the one list. It can take
    // more than one reply now that the list outgrew one IRC line (bead
    // mimid-1wgh.138.13); together they name all of them.
    let info = answer("\x01CLIENTINFO\x01").join(" ");
    for verb in mimid_agent_store::service::VERBS {
        let upper = verb.to_ascii_uppercase();
        assert!(
            info.split([' ', '\x01']).any(|t| t == upper),
            "{upper} is not in {info:?}"
        );
    }
    assert!(
        one("\x01CLIENTINFO STATUS\x01").starts_with("\x01CLIENTINFO STATUS: "),
        "{inside:#?}"
    );

    // A verb in either case, counted replies of the /msg lines.
    let status = [
        "\x01STATUS 1/4 outbox: empty, nothing waits to be sent\x01",
        "\x01STATUS 2/4 out of sync: none\x01",
        "\x01STATUS 3/4 behind a gap: none\x01",
        "\x01STATUS 4/4 key packages: 3 of this device's at the provider, as last counted; \
         key-packages counts again\x01",
    ];
    assert_eq!(answer("\x01STATUS\x01"), &status);
    assert_eq!(answer("\x01status\x01"), &status);

    assert!(
        one("\x01Catalogue").starts_with("\x01CATALOGUE 1/1 the catalogue is empty"),
        "{inside:#?}"
    );
    assert_eq!(
        answer("\x01ROOMS\x01"),
        &["\x01ROOMS 1/1 #lobby  in  <room>\x01"]
    );
    let msgid = answer("\x01MSGID 01ARZ3NDEKTSV4RRFFQ69G5FAV\x01");
    assert_eq!(msgid.len(), 2, "{msgid:#?}");
    assert!(
        msgid[0].starts_with("\x01MSGID 1/2 no message here has msgid 01ARZ3NDEKTSV4RRFFQ69G5FAV")
    );

    // An overlong argument: the answer quoting it is cut, marked `+`,
    // and the pieces give the line back (every line fitting 512 octets
    // is the harness's own check on each one it reads).
    let long = answer(&format!("\x01MSGID {}\x01", "Z".repeat(470)));
    assert!(long.len() >= 2, "{long:#?}");
    let total = long.len();
    let mut joined = String::new();
    for (i, reply) in long.iter().enumerate() {
        let body = reply
            .strip_prefix("\x01MSGID ")
            .and_then(|r| r.strip_suffix('\x01'))
            .unwrap_or_else(|| panic!("{reply:?}"));
        let (head, text) = body.split_once(' ').unwrap();
        let more = if i + 1 < total { "+" } else { "" };
        assert_eq!(head, format!("{}/{total}{more}", i + 1));
        joined.push_str(text);
    }
    assert!(
        joined.starts_with(&format!("\"{}\" is neither a msgid", "Z".repeat(470))),
        "{joined}"
    );

    // The standard VERSION answers, not the service's, in one reply.
    assert!(one("\x01VERSION\x01").starts_with("\x01VERSION mimid"));

    // What is no command is an ERRMSG, and runs nothing.
    assert_eq!(
        one("\x01NOSUCHVERB with params\x01"),
        "\x01ERRMSG NOSUCHVERB :not a message this service answers\x01"
    );
    assert!(one("\x01\x01").starts_with("\x01ERRMSG "), "{inside:#?}");
    let packed = one("\x01STATUS\x01\x01PING 1\x01");
    assert!(
        packed.starts_with("\x01ERRMSG STATUS\u{2401}\u{2401}PING")
            && packed.matches('\x01').count() == 2,
        "{packed:?}"
    );
    assert!(
        one("\x01DCC SEND a.txt 127.0.0.1 9\x01")
            .starts_with("\x01ERRMSG DCC :the service takes no file"),
        "{inside:#?}"
    );
}

/// Outside the agent's process, with the agent stopped: the connection
/// stays open and is told; PING is answered; PRIVMSG is 404 and JOIN of
/// a new channel 403, each with D7's text; a login cannot be checked and
/// says so. When the agent is back the connection is told, and nothing
/// sent while it was down reached the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_down_is_told_and_every_write_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = with_socket(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();
    let remote = Remote::start(&config, &token, dir.path()).await;
    let (mut irc, _) = Irc::register(remote.addr, &token, "alice", &ALL_CAPS).await;
    irc.send("JOIN #kept").await;
    irc.until("the NAMES end of #kept", |m| m.command == "366")
        .await;

    alice.stop().await;
    irc.until("the agent-gone NOTICE", |m| {
        m.command == "NOTICE" && m.text().starts_with(AGENT_GONE)
    })
    .await;

    // A keepalive is answered: the user stays connected.
    irc.send("PING :still-here").await;
    assert_eq!(irc.until_command("PONG").await.text(), "still-here");

    irc.send("PRIVMSG #kept :sent while down").await;
    let refused = irc.until("404", |m| m.command == "404").await;
    assert_eq!(refused.params[1], "#kept");
    assert_eq!(refused.text(), format!("Cannot send: {AGENT_DOWN}"));

    irc.send("JOIN #while-down").await;
    let refused = irc.until("403", |m| m.command == "403").await;
    assert_eq!(refused.params[1], "#while-down");
    assert_eq!(
        refused.text(),
        format!("Cannot host the room: {AGENT_DOWN}")
    );

    // A command that runs at the agent says it was not done.
    irc.send("PRIVMSG *mimid :whoami").await;
    let said = irc
        .until("the service's answer", |m| {
            m.command == "NOTICE" && m.source.starts_with("*mimid!")
        })
        .await;
    assert_eq!(said.text(), format!("not done: {AGENT_DOWN}"));

    // The right credential cannot be checked, and the user is told why
    // before the refusal.
    let mut late = Irc::connect(remote.addr).await;
    late.send(&format!("PASS {token}")).await;
    late.send("NICK alice").await;
    late.send("USER alice 0 * :late").await;
    let told = late
        .until("the could-not-check NOTICE", |m| m.command == "NOTICE")
        .await;
    assert_eq!(
        told.text(),
        format!("mimid: your credential could not be checked: {AGENT_DOWN}")
    );
    late.until("464", |m| m.command == "464").await;
    drop(late);

    let again = Running::start(&config).await;
    irc.until("the agent-back NOTICE", |m| {
        m.command == "NOTICE" && m.text() == AGENT_BACK
    })
    .await;
    {
        let state = again.store.state();
        assert!(
            !state
                .messages()
                .values()
                .any(|m| m.body == "sent while down"),
            "a refused PRIVMSG was kept and sent later"
        );
        assert!(
            !state
                .rooms()
                .values()
                .any(|r| r.name.as_deref() == Some("while-down")),
            "a refused JOIN hosted a room later"
        );
    }
    // And writes go through again.
    irc.send("PRIVMSG #kept :sent once it is back").await;
    irc.until("the echo", |m| {
        m.command == "PRIVMSG" && m.text() == "sent once it is back"
    })
    .await;

    drop(irc);
    remote.stop().await;
    again.stop().await;
}

/// What the front-end protocol does not carry is answered, not dropped
/// (decision mimid-1wgh.286): WHOIS of the user's own nick says their
/// DID is not known here rather than "none", and a service command that
/// runs at the agent comes back with the agent's answer, the nick it
/// named turned into the URI. A
/// room's access is carried (decision mimid-1wgh.345 item 8): MODE -s
/// changes it and the MODE line comes back; a catalogue number is not,
/// and is answered with what to give instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_socket_does_not_carry_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = with_socket(&server, dir.path());
    let alice = Running::start(&config).await;
    let remote = Remote::start(&config, &alice.token(), dir.path()).await;
    let (mut irc, _) = Irc::register(remote.addr, &alice.token(), "alice", &ALL_CAPS).await;
    irc.send("JOIN #calls").await;
    irc.until("the NAMES end of #calls", |m| m.command == "366")
        .await;

    irc.send(&format!("WHOIS {ALICE_NICK}")).await;
    let lines = irc.sync().await;
    let did: Vec<_> = lines.iter().filter(|m| m.command == "320").collect();
    assert_eq!(did.len(), 1, "{lines:#?}");
    assert!(
        did[0].text().starts_with("DID not known here"),
        "{}",
        did[0].text()
    );

    // At the agent, which knows the user's DID; the nick became the URI.
    irc.send(&format!("PRIVMSG *mimid :identity {ALICE_NICK}"))
        .await;
    let lines = irc.sync().await;
    let said: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(Msg::text)
        .collect();
    assert!(
        said.iter().any(|l| l.contains(ALICE)),
        "the agent's answer names the user by URI: {said:#?}"
    );
    assert!(
        !said.iter().any(|l| l.contains("no nick here")),
        "the nick was turned into the URI before it was sent: {said:#?}"
    );

    // The room catalogue's commands run at the agent, a channel of a room
    // shown here sent as its URI (decision mimid-1wgh.343 item 10).
    irc.send("PRIVMSG *mimid :catalogue").await;
    irc.send("PRIVMSG *mimid :access #calls").await;
    let lines = irc.sync().await;
    let said: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(Msg::text)
        .collect();
    assert_eq!(said.len(), 2, "{lines:#?}");
    assert!(said[0].starts_with("the catalogue is empty"), "{said:#?}");
    assert!(
        said[1].starts_with("mimi://a.example/r/")
            && said[1].ends_with(": private (not discoverable), invite only; as it was made"),
        "{said:#?}"
    );

    // A room's access goes over the socket as SetRoomAccess (decision
    // mimid-1wgh.345 item 8): the MODE line comes back when the change
    // is read back, as in process, and the agent's record has it.
    irc.send("MODE #calls -s").await;
    let mode = irc
        .until("the MODE line of #calls", |m| {
            m.command == "MODE" && m.source == ALICE_MASK && m.params[0] == "#calls"
        })
        .await;
    assert_eq!(mode.params[1..].join(" "), "-s");
    assert!(
        alice
            .store
            .state()
            .rooms()
            .values()
            .any(|r| r.discoverable && !r.open_join),
        "the agent's record of #calls is discoverable"
    );

    // A catalogue number is still the front end's alone: the agent runs
    // each Service request on its own and keeps no listing (decision
    // mimid-1wgh.345 item 8; mimid-1wgh.343 item 1).
    irc.send("PRIVMSG *mimid :join 1").await;
    let lines = irc.sync().await;
    let said: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(Msg::text)
        .collect();
    assert_eq!(
        said,
        [
            "1 is no number of a catalogue listing here; run catalogue, or give the room URI \
          (mimi://<domain>/r/<id>)"
        ],
        "{lines:#?}"
    );

    // `msgid` runs at the agent, which holds the records (bead
    // mimid-1wgh.138.3), by the raw verb as by the nick; the room comes
    // back as its URI, the agent having no channel for it.
    irc.send("PRIVMSG #calls :find me again").await;
    let echo = irc
        .until("the echo", |m| {
            m.command == "PRIVMSG" && m.text() == "find me again"
        })
        .await;
    let msgid = echo.tags["msgid"].clone();
    for asked in [
        format!("MIMID msgid {msgid}"),
        format!("PRIVMSG *mimid :msgid {msgid}"),
    ] {
        irc.send(&asked).await;
        let lines = irc.sync().await;
        let said: Vec<&str> = lines
            .iter()
            .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
            .map(Msg::text)
            .collect();
        assert!(
            said.len() == 4
                && said[0].starts_with(&format!("msgid {msgid} is message "))
                && said[1].starts_with("  room: mimi://a.example/r/")
                && said[2] == format!("  from: {ALICE}"),
            "{asked}: {said:#?}"
        );
    }

    // `status` runs at the agent, which holds the outbox and the groups
    // (bead mimid-1wgh.138.6), and `STATS a` ends with its lines.
    let empty = [
        "outbox: empty, nothing waits to be sent",
        "out of sync: none",
        "behind a gap: none",
    ];
    irc.send("MIMID status").await;
    let lines = irc.sync().await;
    let said: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(Msg::text)
        .collect();
    // Then the KeyPackage stock as last counted (bead mimid-1wgh.138.11).
    assert_eq!(said[..3], empty, "{lines:#?}");
    assert_eq!(said.len(), 4, "{lines:#?}");
    assert!(said[3].starts_with("key packages: "), "{lines:#?}");
    irc.send("STATS a").await;
    let lines = irc.sync().await;
    let stats: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "249")
        .map(Msg::text)
        .collect();
    // The stock may move between the two: the runner tops it up.
    let (rest, last) = stats.split_at(stats.len().saturating_sub(1));
    assert!(rest.ends_with(&empty), "{stats:#?}");
    assert!(
        last.first()
            .is_some_and(|l| l.starts_with("key packages: ")),
        "{stats:#?}"
    );

    drop(irc);
    remote.stop().await;
    alice.stop().await;
}

/// A client without echo-message: the room commands' scenario checks that
/// a line `burn` sent is not shown back to it.
const NO_ECHO_CAPS: [&str; 2] = ["message-tags", "server-time"];

/// The room commands moved to the shared service (bead
/// mimid-1wgh.138.14), each asked by channel and one by the room's URI:
/// `expire`, `burn`, `report`, `link`, `remove` and `kick`, and a
/// channel not shown here. After `burn` a TOPIC is set and waited for,
/// so the burn's own line, if it were shown, would come before it. Users
/// are named by URI, as the agent's answers name them out of process
/// (decision mimid-1wgh.301). Returns every line the client received.
async fn room_commands(
    addr: SocketAddr,
    token: &str,
    store: &mimid_agent_store::Store,
) -> Vec<Msg> {
    let (mut irc, _) = Irc::register(addr, token, "alice", &NO_ECHO_CAPS).await;
    irc.send("JOIN #deck").await;
    irc.until("the NAMES end of #deck", |m| {
        m.command == "366" && m.params[1] == "#deck"
    })
    .await;
    let uri = store
        .state()
        .rooms()
        .values()
        .find(|r| r.name.as_deref() == Some("deck"))
        .map(|r| r.uri.clone())
        .expect("JOIN hosted the room");
    let nobody = "mimi://a.example/u/nobody";
    for command in [
        "expire #deck".to_owned(),
        "expire #deck 2h".to_owned(),
        format!("expire {uri}"),
        "expire #deck off".to_owned(),
    ] {
        irc.send(&format!("PRIVMSG *mimid :{command}")).await;
        irc.sync().await;
    }
    irc.send("PRIVMSG *mimid :burn #deck gone once read").await;
    irc.sync().await;
    irc.send("TOPIC #deck :after the burn").await;
    irc.until("the TOPIC after the burn", |m| {
        m.command == "TOPIC" && m.text().starts_with("after the burn | ")
    })
    .await;
    for command in [
        "report #deck not-a-message".to_owned(),
        "link #deck 01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        format!("remove #deck {nobody}"),
        format!("kick #deck {nobody}"),
        "burn #nowhere not sent".to_owned(),
    ] {
        irc.send(&format!("PRIVMSG *mimid :{command}")).await;
        irc.sync().await;
    }
    irc.seen.clone()
}

/// Waits until a newly registered client has been shown `#deck`.
async fn irc_sync_join(irc: &mut Irc) {
    irc.until("the NAMES end of #deck", |m| {
        m.command == "366" && m.params[1] == "#deck"
    })
    .await;
}

/// The room commands of bead mimid-1wgh.138.14 answer the same in
/// process and through the front-end socket (bead mimid-1wgh.138.22): a
/// room is named by the channel it is shown as, not by its URI, and a
/// line sent with `burn` is the connection's own send, shown back only
/// with echo-message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_room_commands_answer_the_same_in_and_out_of_process() {
    let inside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let alice = Running::start(&in_process(&server, dir.path())).await;
        let lines = room_commands(alice.irc.unwrap(), &alice.token(), &alice.store).await;
        alice.stop().await;
        lines
    };
    let outside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let remote = Remote::start(&config, &alice.token(), dir.path()).await;
        let lines = room_commands(remote.addr, &alice.token(), &alice.store).await;
        // The burn reached the agent's store, burnOnRead.
        assert!(
            alice
                .store
                .state()
                .messages()
                .values()
                .any(|m| m.body == "gone once read" && m.expiry.burn_on_read),
            "the burn was sent"
        );
        // With echo-message the burn's line comes back to the client that
        // sent it, as any line it sent does, and the answer says no more.
        let (mut echo, _) = Irc::register(remote.addr, &alice.token(), "alice", &ALL_CAPS).await;
        irc_sync_join(&mut echo).await;
        let before = echo.seen.len();
        echo.send("PRIVMSG *mimid :burn #deck echoed back").await;
        let line = echo
            .until("the burn's echo", |m| {
                m.command == "PRIVMSG" && m.text() == "echoed back"
            })
            .await;
        assert_eq!(
            (line.source.as_str(), line.params[0].as_str()),
            (ALICE_MASK, "#deck")
        );
        echo.sync().await;
        let after = &echo.seen[before..];
        assert!(
            !after.iter().any(|m| m.source.starts_with("*mimid!")),
            "the burn was answered by its line alone: {after:#?}"
        );
        drop(echo);
        remote.stop().await;
        alice.stop().await;
        lines
    };
    let (inside, outside) = (shown(&inside), shown(&outside));
    let said = |lines: &[String], text: &str| lines.iter().any(|l| l.contains(text));
    assert!(
        said(&inside, "#deck: messages are kept")
            && said(&inside, "#deck: messages are deleted here 2h after")
            && said(&inside, "give at least one message id of #deck")
            && said(&inside, "is no message of #deck")
            && said(&inside, "#nowhere: no such channel here"),
        "the scenario ran in process, naming the room by channel: {inside:#?}"
    );
    assert!(
        !said(&inside, "gone once read"),
        "in process the burn's line is the connection's own: {inside:#?}"
    );
    assert_eq!(
        inside, outside,
        "the room commands answered differently in process and out of it"
    );
}

/// `edit` (bead mimid-1wgh.138.12): alice's line in `#memo`, edited by
/// its msgid, then a word that names no message, a channel not shown
/// here, and no text. The edit waits for the `(edited)` line the change
/// shows, so the transcript's order is the front end's. Returns every
/// line the client received and the msgid edited.
async fn edit_commands(
    addr: SocketAddr,
    token: &str,
    store: &mimid_agent_store::Store,
) -> (Vec<Msg>, String) {
    let (mut irc, _) = Irc::register(addr, token, "alice", &NO_ECHO_CAPS).await;
    irc.send("JOIN #memo").await;
    irc.until("the NAMES end of #memo", |m| {
        m.command == "366" && m.params[1] == "#memo"
    })
    .await;
    irc.send("PRIVMSG #memo :a draft line").await;
    common::until_store("the line at the hub", store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.body == "a draft line" && m.mimi_id.is_some())
    })
    .await;
    irc.sync().await;
    let msgid = store
        .state()
        .messages()
        .values()
        .find(|m| m.body == "a draft line")
        .unwrap()
        .sender_msg_id
        .clone();
    irc.send(&format!("PRIVMSG *mimid :edit #memo {msgid} first line"))
        .await;
    irc.until("the (edited) line", |m| {
        m.command == "PRIVMSG" && m.text() == "(edited) first line"
    })
    .await;
    irc.sync().await;
    for command in [
        "edit #memo not-a-message x".to_owned(),
        "edit #nowhere x y".to_owned(),
        format!("edit #memo {msgid}"),
    ] {
        irc.send(&format!("PRIVMSG *mimid :{command}")).await;
        irc.sync().await;
    }
    (irc.seen.clone(), msgid)
}

/// `edit` answers the same in process, through the front-end socket and
/// through the `mimid-irc` program (bead mimid-1wgh.138.12): the room is
/// named by its channel on each path, and the edit reaches the agent's
/// store. The msgid differs by run, so each transcript shows it as
/// `<msgid>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edit_answers_the_same_in_and_out_of_process_and_through_mimid_irc() {
    let edited =
        |store: &mimid_agent_store::Store, msgid: &str| {
            store.state().messages().values().any(|m| {
                m.sender_msg_id == msgid && m.body == "first line" && m.edited_at.is_some()
            })
        };
    let shown_without = |(lines, msgid): (Vec<Msg>, String)| -> Vec<String> {
        shown(&lines)
            .into_iter()
            .map(|l| l.replace(&msgid, "<msgid>"))
            .collect()
    };
    let inside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let alice = Running::start(&in_process(&server, dir.path())).await;
        let run = edit_commands(alice.irc.unwrap(), &alice.token(), &alice.store).await;
        assert!(edited(&alice.store, &run.1), "edited in process");
        alice.stop().await;
        run
    };
    let outside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let remote = Remote::start(&config, &alice.token(), dir.path()).await;
        let run = edit_commands(remote.addr, &alice.token(), &alice.store).await;
        assert!(edited(&alice.store, &run.1), "edited through the socket");
        remote.stop().await;
        alice.stop().await;
        run
    };
    let program = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let started = mimid_irc::Program::start(&program_config(&config, dir.path()))
            .await
            .unwrap();
        let addr = started.irc_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(started.serve(stopped));
        let run = edit_commands(addr, &alice.token(), &alice.store).await;
        assert!(edited(&alice.store, &run.1), "edited through mimid-irc");
        stop.send_replace(true);
        task.await.unwrap();
        alice.stop().await;
        run
    };
    let (inside, outside, program) = (
        shown_without(inside),
        shown_without(outside),
        shown_without(program),
    );
    let said = |text: &str| inside.iter().any(|l| l.contains(text));
    assert!(
        said("#memo: edited your message <msgid>")
            && said("not-a-message is no message of #memo")
            && said("#nowhere: no such channel here")
            && said("usage: edit #channel <msgid> <text>"),
        "the scenario ran in process, naming the room by channel: {inside:#?}"
    );
    assert_eq!(
        inside, outside,
        "edit answered differently in process and out of it"
    );
    assert_eq!(
        inside, program,
        "edit answered differently in process and through mimid-irc"
    );
}

/// `call` (bead mimid-1wgh.138.21): a call link sent to `#huddle`, then
/// a channel not shown here and no URL. After the call a TOPIC is set
/// and waited for, so the call's own line, if it were shown to this
/// client without echo-message, would come before it. The answer comes
/// after the call is recorded, so the caller checks the store after.
/// Returns every line the client received.
async fn call_commands(addr: SocketAddr, token: &str) -> Vec<Msg> {
    let (mut irc, _) = Irc::register(addr, token, "alice", &NO_ECHO_CAPS).await;
    irc.send("JOIN #huddle").await;
    irc.until("the NAMES end of #huddle", |m| {
        m.command == "366" && m.params[1] == "#huddle"
    })
    .await;
    irc.send("PRIVMSG *mimid :call #huddle https://meet.example/abc standup")
        .await;
    irc.sync().await;
    irc.send("TOPIC #huddle :after the call").await;
    irc.until("the TOPIC after the call", |m| {
        m.command == "TOPIC" && m.text().starts_with("after the call")
    })
    .await;
    for command in ["call #nowhere https://meet.example/x", "call #huddle"] {
        irc.send(&format!("PRIVMSG *mimid :{command}")).await;
        irc.sync().await;
    }
    irc.seen.clone()
}

/// `call` answers the same in process, through the front-end socket and
/// through the `mimid-irc` program (bead mimid-1wgh.138.21, which
/// supersedes decision mimid-1wgh.301's refusal): out of process it is
/// sent to the agent's `Service` with the channel as the room's URI, as
/// the other room commands are, and the call reaches the agent's store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_answers_the_same_in_and_out_of_process_and_through_mimid_irc() {
    let called = |store: &mimid_agent_store::Store| {
        store.state().messages().values().any(|m| {
            m.calls
                .iter()
                .any(|c| c.url == "https://meet.example/abc" && c.description == "standup")
        })
    };
    let inside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let alice = Running::start(&in_process(&server, dir.path())).await;
        let lines = call_commands(alice.irc.unwrap(), &alice.token()).await;
        assert!(called(&alice.store), "called in process");
        alice.stop().await;
        lines
    };
    let outside = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let remote = Remote::start(&config, &alice.token(), dir.path()).await;
        let lines = call_commands(remote.addr, &alice.token()).await;
        assert!(called(&alice.store), "called through the socket");
        remote.stop().await;
        alice.stop().await;
        lines
    };
    let program = {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = with_socket(&server, dir.path());
        let alice = Running::start(&config).await;
        let started = mimid_irc::Program::start(&program_config(&config, dir.path()))
            .await
            .unwrap();
        let addr = started.irc_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(started.serve(stopped));
        let lines = call_commands(addr, &alice.token()).await;
        assert!(called(&alice.store), "called through mimid-irc");
        stop.send_replace(true);
        task.await.unwrap();
        alice.stop().await;
        lines
    };
    let (inside, outside, program) = (shown(&inside), shown(&outside), shown(&program));
    let said = |text: &str| inside.iter().any(|l| l.contains(text));
    assert!(
        said("#nowhere: no such channel here") && said("usage: call #channel"),
        "the scenario ran in process, naming the room by channel: {inside:#?}"
    );
    assert!(
        !said("meet.example/abc"),
        "in process the call's line is the connection's own: {inside:#?}"
    );
    assert_eq!(
        inside, outside,
        "call answered differently in process and out of it"
    );
    assert_eq!(
        inside, program,
        "call answered differently in process and through mimid-irc"
    );
}

/// bob's nick and hostmask (tests/irc.rs).
const BOB_NICK: &str = "bob-a-s5ov";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";

/// Bug mimid-1wgh.138.27 (decision mimid-1wgh.367), outside the agent's
/// process: bob's IRC front end runs over his daemon's front-end socket,
/// its names in its own `irc.sqlite`, where the name his left room held
/// is kept. After the service's `kick`, his `JOIN #lobby` brings his
/// device back into alice's room, as `join <uri>` does (room-policy-04
/// §2.1), and hosts no new room. tests/irc.rs has the same in process.
///
/// Oracles: room-policy-04 §2.1; alice's MONITOR reports bob's device
/// back, and bob's agent holds the one room, active, with alice's URI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_of_a_kicked_rooms_channel_rejoins_it_out_of_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&in_process(&server, dir.path())).await;
    let bob_config = Config::parse(&config_toml(
        &server,
        BOB,
        dir.path(),
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let bob = Running::start(&bob_config).await;
    let names = tempfile::tempdir().unwrap();
    let remote = Remote::start(&bob_config, &bob.token(), names.path()).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &ALL_CAPS).await;
    let (mut b, _) = Irc::register(remote.addr, &bob.token(), "bob", &[]).await;

    a.send("JOIN #lobby").await;
    a.until("the NAMES end of #lobby", |m| {
        m.command == "366" && m.params[1] == "#lobby"
    })
    .await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    b.until("bob's JOIN #lobby", |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == "#lobby"
    })
    .await;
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

    b.send("JOIN #lobby").await;
    let answer = b
        .until("the JOIN's answer or the JOIN", |m| {
            (m.command == "NOTICE" && m.text().starts_with("mimid: "))
                || (m.command == "JOIN" && m.source == BOB_MASK)
        })
        .await;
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
        let rooms: Vec<_> = state.rooms().values().collect();
        assert_eq!(rooms.len(), 1, "no new room: {rooms:#?}");
        assert_eq!(rooms[0].uri, uri);
        assert_eq!(
            rooms[0].status,
            mimid_agent_store::record::RoomStatus::Active
        );
    }

    remote.stop().await;
    bob.stop().await;
    alice.stop().await;
}
