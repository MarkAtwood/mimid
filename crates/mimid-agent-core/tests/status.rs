//! `ReceivedMessage::status_report` and
//! `Agent::status_notification_policy` (bead mimid-1wgh.11.11).

mod common;

use mimi_content::{
    Disposition, Extensions, MESSAGE_STATUS_CONTENT_TYPE, MessageId, MessageStatus,
    MessageStatusError, MessageStatusReport, MimiContent, NestedPart, Part, PerMessageStatus,
};
use mimi_room_policy::component_id::STATUS_NOTIFICATION_POLICY;
use mimi_room_policy::{Optionality, StatusNotificationPolicy};
use mimid_agent_core::lookup::RoomLookup;
use mimid_agent_core::{HostOptions, ReceivedMessage};

fn content(content_type: &str, body: Vec<u8>) -> MimiContent {
    MimiContent {
        salt: [7; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions::default(),
        nested_part: NestedPart {
            disposition: Disposition::UNSPECIFIED,
            language: String::new(),
            part: Part::Single {
                content_type: content_type.to_owned(),
                content: body,
            },
        },
    }
}

fn received(content: MimiContent) -> ReceivedMessage {
    ReceivedMessage {
        room: "mimi://a.example/r/room".to_owned(),
        sender: "mimi://a.example/u/alice".to_owned(),
        message_id: MessageId([1; 32]),
        accepted_at: 0,
        content,
        application_data: Vec::new(),
        text: None,
        withheld: None,
        frank: None,
        sender_key: Vec::new(),
        sender_binding: None,
    }
}

#[test]
fn status_report_is_taken_only_from_the_status_media_type() {
    let report = MessageStatusReport::new(vec![PerMessageStatus {
        message_id: MessageId([2; 32]),
        status: MessageStatus::Read,
    }]);
    let message = received(content(MESSAGE_STATUS_CONTENT_TYPE, report.encode()));
    assert_eq!(message.status_report(), Some(Ok(report.clone())));

    // The media type essence ignores parameters and ASCII case.
    let message = received(content(
        "Application/MIMI-Message-Status; charset=binary",
        MessageStatusReport::new(Vec::new()).encode(),
    ));
    assert_eq!(
        message.status_report(),
        Some(Ok(MessageStatusReport::new(Vec::new())))
    );

    // A text part is an ordinary message.
    let message = received(content("text/plain", b"hi".to_vec()));
    assert_eq!(message.status_report(), None);

    // A non-SinglePart body is an ordinary message.
    let mut content = content(MESSAGE_STATUS_CONTENT_TYPE, report.encode());
    content.nested_part.part = Part::Null;
    assert_eq!(received(content).status_report(), None);
}

#[test]
fn a_status_part_with_bad_cbor_is_an_error_not_a_message() {
    let message = received(content(
        MESSAGE_STATUS_CONTENT_TYPE,
        [vec![0x81, 0x82, 0x58, 0x20], vec![3; 32]].concat(),
    ));
    assert!(matches!(
        message.status_report(),
        Some(Err(MessageStatusError::Cbor(_)))
    ));
}

#[tokio::test]
async fn the_rooms_status_notification_policy_is_read_from_its_component() {
    let dir = tempfile::tempdir().unwrap();
    let server = common::server(dir.path(), &[common::ALICE]).await;
    let mut alice = common::device(&server, common::ALICE, dir.path(), "alice").await;

    let policy = StatusNotificationPolicy {
        delivery_notifications: Optionality::Optional,
        read_receipts: Optionality::Forbidden,
    };
    let room = alice
        .host_room(&HostOptions {
            status_notifications: Some(policy.clone()),
            ..HostOptions::named("receipts")
        })
        .await
        .unwrap();
    assert_eq!(alice.status_notification_policy(&room), Some(policy));
    let RoomLookup::Room(details) = alice.room_details(&room).await.unwrap() else {
        panic!("room details");
    };
    assert!(
        details
            .base_room_policy
            .unwrap()
            .policy_component_ids
            .contains(&STATUS_NOTIFICATION_POLICY),
        "the base policy lists the status component"
    );

    let plain = alice
        .host_room(&HostOptions::named("no policy"))
        .await
        .unwrap();
    assert_eq!(alice.status_notification_policy(&plain), None);
    let RoomLookup::Room(details) = alice.room_details(&plain).await.unwrap() else {
        panic!("room details");
    };
    assert!(
        !details
            .base_room_policy
            .unwrap()
            .policy_component_ids
            .contains(&STATUS_NOTIFICATION_POLICY)
    );
    assert_eq!(
        alice.status_notification_policy("mimi://a.example/r/absent"),
        None
    );
}
