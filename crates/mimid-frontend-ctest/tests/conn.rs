//! The C connection without a socket (`mfe-tool conn`): what it queues
//! for the hello and three requests, and how it matches the agent's
//! frames, fed one octet at a time, to those requests (§4.1): by id, a
//! Records keeping its Load open and Loaded ending it, a Subscribe
//! answered staying the subscription a later TooOld may name, pushes
//! matched to nothing, and anything out of place refused. A request
//! the decoder refuses is not queued (`mfe-tool send-bad-t`), and an
//! allocation that fails ends the connection (`mfe-allocfail`).

use std::io::Write as _;
use std::process::Stdio;

use mimid_frontend::cbor::Value;
use mimid_frontend::frame;
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, Change, Changed, CredentialRevoked, ErrorCode, ErrorMessage,
    FrontEndHello, FrontEndMessage, Loaded, Op, Record, RecordEntry, RecordImage, RecordType,
    Records, Request, Secret, TooOld,
};
use mimid_frontend_ctest::{ALLOCFAIL, command, hex, tool};

fn framed(messages: &[AgentMessage]) -> Vec<u8> {
    messages
        .iter()
        .flat_map(|m| m.to_frame().unwrap())
        .collect()
}

fn hello() -> AgentMessage {
    AgentMessage::Hello(AgentHello {
        v: 1,
        boot: [7; 16],
        user: "mimi://a/u/a".to_owned(),
        extra: Vec::new(),
    })
}

fn answer(id: u64) -> AgentMessage {
    AgentMessage::Answer(Answer {
        id,
        result: None,
        extra: Vec::new(),
    })
}

/// The frames `mfe-tool conn` queues: the hello, then Load, Subscribe
/// from 0 and Ping, with ids 1, 2 and 3.
fn expected_output() -> String {
    let mut bytes = FrontEndMessage::Hello(FrontEndHello {
        v: 1,
        front_end: "test".to_owned(),
        instance: "one".to_owned(),
        credential: Secret::new(b"tok".to_vec()),
        extra: Vec::new(),
    })
    .to_frame()
    .unwrap();
    for (id, op) in [(1, Op::Load), (2, Op::Subscribe { from: 0 }), (3, Op::Ping)] {
        bytes.extend(
            FrontEndMessage::Request(Request {
                id,
                op,
                extra: Vec::new(),
            })
            .to_frame()
            .unwrap(),
        );
    }
    format!("output {}\noutstanding 3\n", hex(&bytes))
}

#[test]
fn answers_are_matched_to_their_requests() {
    let image = RecordImage::new(Value::Map(vec![(
        Value::Text("key".into()),
        Value::Text("R1".into()),
    )]))
    .unwrap();
    let input = framed(&[
        hello(),
        AgentMessage::Records(Records {
            id: 1,
            records: vec![RecordEntry::Record(Record {
                record_type: RecordType::Room,
                record: image.clone(),
                extra: Vec::new(),
            })],
            extra: Vec::new(),
        }),
        AgentMessage::Loaded(Loaded {
            id: 1,
            seq: 5,
            extra: Vec::new(),
        }),
        answer(2),
        AgentMessage::Changed(Changed {
            seq: 6,
            change: Change::MessageAdded("M1".to_owned()),
            record: Some(image),
            stub: None,
            extra: Vec::new(),
        }),
        answer(3),
        AgentMessage::TooOld(TooOld {
            id: 2,
            extra: Vec::new(),
        }),
        AgentMessage::CredentialRevoked(CredentialRevoked {
            credential: 4,
            extra: Vec::new(),
        }),
    ]);
    let expected = expected_output()
        + "message AgentHello request none data none outstanding 3\n\
           user mimi://a/u/a boot 07070707070707070707070707070707\n\
           message Records id 1 request Load data load outstanding 3\n\
           message Loaded id 1 request Load data load outstanding 2\n\
           message Answer id 2 request Subscribe data subscribe outstanding 1\n\
           message Changed request none data none outstanding 1\n\
           message Answer id 3 request Ping data ping outstanding 0\n\
           message TooOld id 2 request Subscribe data none outstanding 0\n\
           message CredentialRevoked request none data none outstanding 0\n";
    assert_eq!(tool(&["conn"], &input), expected);
}

#[test]
fn an_answer_to_no_request_ends_the_connection() {
    let input = framed(&[hello(), answer(9), answer(1)]);
    let expected = expected_output()
        + "message AgentHello request none data none outstanding 3\n\
           user mimi://a/u/a boot 07070707070707070707070707070707\n\
           error Unexpected(\"an answer to no outstanding request\")\n\
           id 9\n";
    assert_eq!(tool(&["conn"], &input), expected);
}

#[test]
fn a_message_before_the_agents_hello_ends_the_connection() {
    let input = framed(&[AgentMessage::Loaded(Loaded {
        id: 1,
        seq: 1,
        extra: Vec::new(),
    })]);
    let expected = expected_output()
        + "error Unexpected(\"a message before AgentHello\")\n\
           id 1\n";
    assert_eq!(tool(&["conn"], &input), expected);
}

#[test]
fn a_refused_hello_is_the_last_message() {
    let input = framed(&[
        AgentMessage::Error(ErrorMessage::new(None, ErrorCode::Unauthorized)),
        answer(1),
    ]);
    let expected = expected_output()
        + "message Error request none data none outstanding 3\n\
           error Unexpected(\"a message after the connection ended\")\n\
           id 1\n";
    assert_eq!(tool(&["conn"], &input), expected);
}

#[test]
fn a_frame_the_decoder_refuses_ends_the_connection() {
    let mut input = framed(&[hello()]);
    // Ping's keys out of order: {"id": 1, "t": ...}, sent by an agent.
    input.extend(
        frame::encode(&[
            0xa2, 0x62, b'i', b'd', 0x01, 0x61, b't', 0x66, b'A', b'n', b's', b'w', b'e', b'r',
        ])
        .unwrap(),
    );
    input.extend(framed(&[answer(1)]));
    let expected = expected_output()
        + "message AgentHello request none data none outstanding 3\n\
           user mimi://a/u/a boot 07070707070707070707070707070707\n\
           error NotCanonical\n\
           id none\n";
    assert_eq!(tool(&["conn"], &input), expected);
}

/// A request whose "t" is not text is refused before its name is read:
/// for an integer the value had no bytes, and copying them read address
/// 0 (bead mimid-hehk.205).
#[test]
fn a_request_whose_t_is_no_text_is_refused() {
    assert_eq!(tool(&["send-bad-t"], b""), "send -2 outstanding 0\n");
}

/// Every allocation the connection makes in `mfe_conn_next` fails in its
/// turn, and each failure leaves the connection failed: the frame it was
/// reading is gone, so going on would miss a message without a sign
/// (bead mimid-hehk.209).
#[test]
fn a_failed_allocation_ends_the_connection() {
    let input = framed(&[hello(), answer(1)]);
    let mut failures = 0;
    for n in 0.. {
        let mut child = command(ALLOCFAIL)
            .arg(n.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("mfe-allocfail starts");
        child
            .stdin
            .take()
            .expect("a stdin pipe")
            .write_all(&input)
            .expect("stdin written");
        let output = child.wait_with_output().expect("mfe-allocfail runs");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stderr.is_empty(),
            "allocation {n}: {}\nstderr:\n{stderr}\nstdout:\n{stdout}",
            output.status
        );
        if stdout.ends_with("fired 0\n") {
            assert!(stdout.ends_with("rc 0\nfired 0\n"), "{stdout}");
            break;
        }
        failures += 1;
        assert!(
            stdout.ends_with("then -3\nfired 1\n"),
            "allocation {n} failed, and the connection went on:\n{stdout}"
        );
    }
    assert!(failures > 0, "mfe_conn_next allocated nothing");
}
