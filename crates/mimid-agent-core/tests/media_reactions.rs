//! MIMI media reactions (mimi-content-10 §5.3;
//! draft-atwood-jmap-chat-mimi-00 §Reactions; decision
//! mimid-1wgh.388): a message with media sent as a reaction has the
//! reaction disposition on its text, media and root parts; an ordinary
//! attachment message keeps render/attachment.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, device, poll_until, server};
use mimi_content::{Disposition, MimiContent, Part, PartSemantics};
use mimid_agent_core::{ContentOptions, Event, HostOptions, OutgoingAttachment};

async fn pair(
    dir: &std::path::Path,
) -> (
    mimid_agent_core::Agent,
    mimid_agent_core::Agent,
    String,
    common::Server,
) {
    let server = server(dir, &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir, "alice").await;
    let mut bob = device(&server, BOB, dir, "bob").await;
    for agent in [&mut alice, &mut bob] {
        agent.publish_key_packages(1).await.unwrap();
    }
    let room = alice.host_room(&HostOptions::named("media")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).await.unwrap(), room);
    (alice, bob, room, server)
}

fn image() -> OutgoingAttachment {
    OutgoingAttachment {
        content: b"\x89PNG\r\n\x1a\nnot really".to_vec(),
        content_type: "image/png".to_owned(),
        filename: "pixel.png".to_owned(),
    }
}

fn audio() -> OutgoingAttachment {
    OutgoingAttachment {
        content: b"ID3 not really".to_vec(),
        content_type: "audio/mpeg".to_owned(),
        filename: "sound.mp3".to_owned(),
    }
}

async fn target(
    alice: &mut mimid_agent_core::Agent,
    bob: &mut mimid_agent_core::Agent,
    server: &common::Server,
    room: &str,
) -> mimi_content::MessageId {
    let sent = alice.send_text(room, "target").await.unwrap();
    poll_until(bob, server, |event| match event {
        Event::Message(message) if message.message_id == sent.message_id => Some(()),
        _ => None,
    })
    .await;
    sent.message_id
}

async fn reply(
    alice: &mut mimid_agent_core::Agent,
    bob: &mut mimid_agent_core::Agent,
    server: &common::Server,
    room: &str,
    text: &str,
    files: &[OutgoingAttachment],
    options: &ContentOptions,
) -> mimi_content::MimiContent {
    let sent = alice
        .send_message_with(room, text, files, options)
        .await
        .unwrap();
    let got = poll_until(bob, server, |event| match event {
        Event::Message(message) if message.message_id == sent.message_id => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(got.reactions(), None);
    MimiContent::decode(&got.application_data).unwrap()
}

#[tokio::test]
async fn one_media_reaction_is_a_reaction_with_media() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, mut bob, room, server) = pair(dir.path()).await;
    let target = target(&mut alice, &mut bob, &server, &room).await;
    let mut options = ContentOptions::new();
    options.media_reaction = true;
    options.in_reply_to = Some(target);
    let content = reply(
        &mut alice,
        &mut bob,
        &server,
        &room,
        "",
        std::slice::from_ref(&image()),
        &options,
    )
    .await;
    assert_eq!(content.in_reply_to, Some(target));
    assert_eq!(content.nested_part.disposition, Disposition::REACTION);
    let Part::External(part) = &content.nested_part.part else {
        panic!("one media part without text is sent on its own: {content:?}");
    };
    assert_eq!(part.content_type, "image/png");
}

#[tokio::test]
async fn text_and_two_media_parts_are_all_reaction() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, mut bob, room, server) = pair(dir.path()).await;
    let target = target(&mut alice, &mut bob, &server, &room).await;
    let mut options = ContentOptions::new();
    options.media_reaction = true;
    options.in_reply_to = Some(target);
    let content = reply(
        &mut alice,
        &mut bob,
        &server,
        &room,
        "listen",
        &[image(), audio()],
        &options,
    )
    .await;
    assert_eq!(content.in_reply_to, Some(target));
    let body = &content.nested_part;
    assert_eq!(body.disposition, Disposition::REACTION);
    let Part::Multi {
        part_semantics: PartSemantics::ProcessAll,
        parts,
    } = &body.part
    else {
        panic!("text and media make a MultiPart: {content:?}");
    };
    assert_eq!(parts.len(), 3);
    assert!(
        parts
            .iter()
            .all(|part| part.disposition == Disposition::REACTION),
        "{parts:?}"
    );
    assert!(matches!(
        &parts[0].part,
        Part::Single { content, .. } if content == b"listen"
    ));
    assert!(matches!(&parts[1].part, Part::External(_)));
    assert!(matches!(&parts[2].part, Part::External(_)));
}

#[tokio::test]
async fn a_media_reaction_is_not_an_emoji_reaction() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, mut bob, room, server) = pair(dir.path()).await;
    let target = target(&mut alice, &mut bob, &server, &room).await;
    let mut options = ContentOptions::new();
    options.media_reaction = true;
    options.in_reply_to = Some(target);
    let sent = alice
        .send_message_with(&room, "look", &[image()], &options)
        .await
        .unwrap();
    let got = poll_until(&mut bob, &server, |event| match event {
        Event::Message(message) if message.message_id == sent.message_id => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(got.reactions(), None);
    let media = got.media_reaction_parts();
    assert_eq!(media.len(), 1, "{media:?}");
    assert_eq!(media[0].0, 2, "the image follows the text at index 1");
    assert!(matches!(media[0].1.part, Part::External(_)));
    assert_eq!(got.attachments().len(), 1);
}

#[tokio::test]
async fn media_reaction_false_keeps_render_and_attachment() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, mut bob, room, server) = pair(dir.path()).await;
    let target = target(&mut alice, &mut bob, &server, &room).await;
    let mut options = ContentOptions::new();
    options.in_reply_to = Some(target);
    let content = reply(
        &mut alice,
        &mut bob,
        &server,
        &room,
        "look",
        std::slice::from_ref(&image()),
        &options,
    )
    .await;
    assert_eq!(content.in_reply_to, Some(target));
    let body = &content.nested_part;
    assert_eq!(body.disposition, Disposition::RENDER);
    let Part::Multi { parts, .. } = &body.part else {
        panic!("text and media make a MultiPart: {content:?}");
    };
    assert_eq!(parts[0].disposition, Disposition::RENDER);
    assert_eq!(parts[1].disposition, Disposition::ATTACHMENT);
}

#[tokio::test]
async fn one_plain_attachment_without_text_keeps_attachment() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, mut bob, room, server) = pair(dir.path()).await;
    let target = target(&mut alice, &mut bob, &server, &room).await;
    let mut options = ContentOptions::new();
    options.in_reply_to = Some(target);
    let content = reply(
        &mut alice,
        &mut bob,
        &server,
        &room,
        "",
        std::slice::from_ref(&image()),
        &options,
    )
    .await;
    assert_eq!(content.nested_part.disposition, Disposition::ATTACHMENT);
    assert!(matches!(content.nested_part.part, Part::External(_)));
}
