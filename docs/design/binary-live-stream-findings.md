# Findings: gaps in draft-atwood-jmap-chat-mimi-00 found by a second binding

> **Closed.** Per decision mimid-1wgh.177 (2026-12-01) the live stream
> is the only protocol between agent and provider, and the provider
> capability of draft-atwood-jmap-chat-mimi-00 leaves the draft. This
> log's purpose, finding gaps in that capability by writing it a second
> time, ended with that decision. The entries stay as a record. The
> stream is now specified on its own in docs/design/binary-live-stream.md;
> section numbers below that point into it have been updated to its
> rewritten form. Code paths below are as they were before that
> decision: `crates/mimid-server/src/jmap/` is now `src/stream/`
> (`live.rs` is `connection.rs`), and the JMAP binding's own files
> (`api.rs`, `session.rs`, `eventsource.rs`, mimid-agent-core's
> `client.rs` and `push.rs`) are gone.

The log of epic mimid-e64f (docs/design/binary-live-stream.md). Each
entry is one gap in draft-atwood-jmap-chat-mimi-00 (jmap-chat-spec
125749a), found while writing the same operations a second time for
the CBOR live stream:

- **Gap:** what is missing or ambiguous.
- **Draft:** where, with section and quote. "Draft" alone is
  draft-atwood-jmap-chat-mimi-00; "base draft" is draft-atwood-jmap-chat-00.
- **JMAP binding:** how mimid-server handles it today.
- **Stream:** how the live stream handles it.
- **Proposed text:** for the draft. Nothing here has gone to
  jmap-chat-spec; each change needs Mark's OK.
- **Decision:** Mark's answer to the proposed text, and what mimid
  does about it (branch findings-impl).

A file reference names the item it points at — a function, a constant, a
macro, a module's documentation or a test — beside its path, rather than a
line number, so it survives later edits to the file.

## F1. A Message state is not a point in what was delivered

**Gap.** The draft says when a FanoutMessage is stored and in which
Chats, but not what `Message/changes` promises when a Chat's set of
Messages grows "backwards": a new membership can make Messages visible
that were stored before the client's state. Then no state string names
"everything up to this Message", and a client cannot keep one position
per Message it has handled.

**Draft.** §application/mimi-fanout: "The server stores each
FanoutMessage it receives or originates for a room as one Message, in
the order received, in every Chat of a local account bound to that
room". §Room/update: "When the hub accepts an external Commit from an
account that has no Chat bound to the room, the server creates a Chat
bound to it, or binds the account's unbound Chat with that `roomId`
again." The base draft §Message/changes says only "Standard JMAP
`/changes`." Nothing says from which stored Message a new or re-bound
Chat starts, or whether Messages stored between the hub's acceptance
and the binding belong to it.

**JMAP binding.** mimid keeps one follower log for the provider and
derives each account's Messages from its memberships (the `visible!`
macro, crates/mimid-server/src/store/jmap.rs). A join relayed for the
account starts its membership at the next log `seq` before the hub
answers (`Store::add_follower_member`,
crates/mimid-server/src/store/follower_log.rs), so events the fanout
stores in that window become visible only when the membership row is
written, with `seq` values below the account's current high-water mark.
The Message state is therefore `s.m`, the highest visible `seq` and the
highest membership id (`message_state`,
crates/mimid-server/src/jmap/projection.rs), and `Message/changes` from
`s.m` returns first the Messages that a membership newer than `m`
reveals, then those above `s` (`Store::projection_message_changes`,
crates/mimid-server/src/store/jmap.rs). States are only comparable as
pairs; between two Messages of one `/changes` answer there is no state
at all.

**Stream.** A `Deliver` cannot carry its own position. The provider
sends a `Position` (or the `Subscribe` `Ack`) after a run of
`Deliver`s, with the state `Message/changes` itself returned for that
run, and the agent keeps the ids handled since the last position, as
it does on JMAP (docs/design/binary-live-stream.md §6.4, §6.7). Mark's answer
that a position is the JMAP Message state string (Appendix C.7 question 4) holds,
but only because positions are sparse: the stream could not resume
between two `Deliver`s without the `handled` list.

**Proposed text.** In §application/mimi-fanout, after the first
paragraph:

> A Chat that is created or bound again holds the Messages the server
> stores for its room from then on. A server MAY also place in it
> Messages it stored for the room earlier, for example those stored
> while the hub was still answering the request that bound it. Such
> Messages appear in `Message/changes` as created, even from a state
> given after they were stored. A client therefore cannot treat a
> Message state as "every Message up to some point"; it can only resume
> from a state the server gave it.

And, as a question for the base draft: whether `/changes` for chat
types promises anything about the order of `created`, which RFC 8620
§5.2 does not (see F2).

**Decision.** Take as proposed. (Mark, 2026-11-20.)

Built: nothing to build; the proposal is draft text about what a
Message state means.

## F2. Nothing promises the order in which a client sees a room's Messages

**Gap.** An MLS client must process a room's handshake messages in the
hub's order. The draft has the server store them "in the order
received", but no method returns them in that order: RFC 8620 lets
`/get` answer in any order and lets `/changes` page newest first.

**Draft.** §application/mimi-fanout: "in the order received". RFC 8620
§5.1: "The results MAY be in a different order to the "ids" in the
request arguments." RFC 8620 §5.2: "it will provide a better user
experience to return the more recent changes first". Base draft
§Message IDs: "ULIDs are lexicographically ordered by time" (at
millisecond resolution, so two Messages stored in one millisecond have
no order unless the server makes the random part monotonic).

**JMAP binding.** mimid answers `Message/get` in log order
(`ORDER BY e.seq` in `Store::projection_messages`,
crates/mimid-server/src/store/jmap.rs) and mints Message ids that
increase with the log `seq` even when the clock goes back (decision
mimid-1wgh.12.31; `next_message_id`,
crates/mimid-server/src/store/follower_log.rs). The agent handles
Messages in the order `Message/get` lists them (`Agent::receive`,
crates/mimid-agent-core/src/agent.rs), so it relies on mimid's choice,
not on the draft.

**Stream.** `Deliver`s come in the order `Message/get` lists them,
which the stream makes part of its contract: a `Deliver` is never sent
before one stored earlier for the same room (note §6.3).

**Proposed text.** In §application/mimi-fanout:

> The server assigns Message `id`s in the order in which it stores the
> Messages of a Chat, so that sorting a Chat's Messages by `id` gives
> that order. A client processes the handshake messages of a room in
> that order. A server MAY also return Messages in that order from
> `Message/get` and `Message/changes`.

**Decision.** Take as proposed. (Mark, 2026-11-20.)

Built: mimid's ids sort in storage order (follower_log.rs `next_message_id`); tests in crates/mimid-server/tests/jmap_room_create.rs (`Message/query` sorted by `id` equals `Message/get` order).

## F3. Room/send drops the hub's frank

**Gap.** The hub's SubmitMessageResponse carries the frank of an
accepted message, which the sender's own clients need to report or
verify it later. The method response does not carry it, so the sending
client gets it only by reading back its own stored Message.

**Draft.** §Room/send lists the response arguments `accountId`,
`responseCode`, `acceptedAt` and `currentEpoch`, and then: "the server
MUST store ... a Message ... with ... `frank` copied from the response
when present".

**JMAP binding.** `send`
(crates/mimid-server/src/jmap/methods/room_send.rs) writes
`responseCode` and `acceptedAt` or `currentEpoch`; the frank in
`SubmitResult::Accepted` is dropped.

**Stream.** The `Send` `Ack` carries `acceptedAt` and, when the hub
gave one, `frank` (Mark's answer, Appendix C.7 question 3).

**Proposed text.** In §Room/send, after `acceptedAt`:

> `frank` (String, optional):
> : When `responseCode` is `"accepted"` and the hub franked the
> message: the hub's Frank ({{MIMI-PROTOCOL, Section 5.4}}).

**Decision.** Take as proposed; mimid-server returns `frank`. (Mark, 2026-11-20.)

Built: `Room/send` answers `frank` (unpadded base64url of the TLS-encoded Frank) when the hub franked the message (crates/mimid-server/src/jmap/methods/room_send.rs).

## F4. A client cannot tell whether its Chat is still bound

**Gap.** Binding decides whether the server stores new FanoutMessages
for the account, whether `Room/send` and `KeyMaterial/fetch` work, and
whether a non-external `Room/update` is accepted. The draft has no
property for it, so a client learns that it is unbound only from an
`invalidArguments`.

**Draft.** §Chat.roomId: "An unbound Chat keeps its `roomId` and its
Messages. The server stores no further FanoutMessage in it, and
`KeyMaterial/fetch` and `Room/send` treat it as if no Chat in the
account had that `roomId`".

**JMAP binding.** "Unbinding is invisible on the Chat" (the `projection`
module doc, crates/mimid-server/src/jmap/projection.rs). The store knows
(`ChatRow::bound`, crates/mimid-server/src/store/jmap.rs).

**Stream.** `ListChats` gives `bound` for each Chat. The agent does not
use it yet.

**Proposed text.** In §Chat.roomId, after `roomId`:

> `roomBound` (Boolean, server-set, optional):
> : `true` while the Chat is bound to its room, `false` once it is
> unbound. Present exactly when `roomId` is.

**Decision.** Take as proposed; mimid-server exposes `roomBound`. (Mark, 2026-11-20.)

Built: every Chat has `roomBound` (projection.rs `chat_object`); the stream's `ListChats` already had `bound`.

## F5. KeyMaterial/fetch takes the KeyMaterialResponse apart

**Gap.** Every other answer from a hub that the client must reason
about comes as exact bytes or as named fields of one structure. The
KeyMaterialResponse is split into JSON fields, its `protocol` is lost,
and a client that wants the structure must rebuild and re-encode it.
That goes against the draft's own rule on exact octets.

**Draft.** §KeyMaterial/fetch: "The response has the following
arguments, decoded from the KeyMaterialResponse: ... `clients`
(Object\[]): One object per ClientKeyMaterial". §Conventions: "Servers
MUST NOT re-encode these octets, because clients sign some of them and
verify signatures over others."

**JMAP binding.** `fetch`
(crates/mimid-server/src/jmap/methods/key_material.rs) writes the
fields; the agent rebuilds a `KeyMaterialResponse` with
`Protocol::Mls10` assumed (`Jmap::key_material`,
crates/mimid-agent-core/src/client.rs).

**Stream.** The `FetchKeyMaterial` `Ack` carries the KeyMaterialResponse
as received (`response`, bstr), as `GroupInfo/fetch` already does in the
draft.

**Proposed text.** In §KeyMaterial/fetch, after `clients`:

> `response` (String):
> : The whole KeyMaterialResponse, unchanged.

**Decision.** Take: add `response`, the KeyMaterialResponse bytes, and keep the split fields. (Mark, 2026-11-20.)

Built: `KeyMaterial/fetch` adds `response`; the agent uses it when present and rebuilds from the fields otherwise (client.rs `key_material`).

## F6. The user's devices have nowhere to agree that a room was accepted

**Gap.** A Welcome puts the user in a room on every device at once. A
client that asks the user before showing a room has no place in the
draft to record the answer for the user's other devices.

**Draft.** §application/mimi-fanout stores the Welcome "only in the
account owning a KeyPackageRef named in the Welcome", and §Chat.roomId
leaves the Chat's other fields as the base draft has them. Nothing
covers a per-user, per-room flag.

**JMAP binding.** mimid uses the JMAP metadata extension's
`privateMetadata` on the Chat, under its own namespace
(`ACCEPTED_NAMESPACE`, `Jmap::chats` and `Jmap::set_accepted`; decision
mimid-1wgh.63; crates/mimid-agent-core/src/client.rs), which a
server without draft-ietf-jmap-metadata cannot hold.

**Stream.** `SetChatAccepted` and `accepted` in `ListChats`: a mimid
message, INVENTED, NOT FROM SPEC.

**Proposed text.** In §Chat.roomId:

> A client MAY record per-user state about the room, such as whether
> the user accepted it, in the Chat's `privateMetadata`
> ({{JMAP-METADATA}}), so that the user's other clients see it.

**Decision.** Take: the `privateMetadata` MAY text. (Mark, 2026-11-20.)

Built: nothing to build; the text is a MAY, and mimid already does what
it permits, on both sides: the agent records `{"accepted": true}` in
its own `privateMetadata` namespace and reads it back, and the provider
holds Chat `privateMetadata` in vendor namespaces
(crates/mimid-server/src/jmap/metadata.rs). Against a server without
the extension the agent records nothing, so every room reads as not
accepted and none is joined by `join_own_rooms`.

## F7. Attachment upload and fetch have no error vocabulary

**Gap.** Every method of the draft says which error a client gets.
Uploading an attachment and fetching one through `assetDownloadUrl`
are plain HTTP, and the draft names no status or problem type for any
refusal, so a client cannot tell "not a member of that room" from "no
such asset" from "the other provider failed".

**Draft.** §Account-Level Capability Object, `assetDownloadUrl`: "The
server MUST refuse a `roomId` that no Chat of the account has." It does
not say how. Uploads follow RFC 8620 §6.1, whose errors are about size
and quota, not about MIMI.

**JMAP binding.** mimid answers with its own RFC 9457 problem types
(`no-such-room` 404, `no-such-asset` 404, `asset-refused` 403,
`asset-provider-failed` and `peer-provider-failed` 502;
`fetch_asset_core`, `hub_failed` and `peer_failed`,
crates/mimid-server/src/jmap/blobs.rs).

**Stream.** The same refusals, each with a stream code chosen for its
status (`notFound`, `forbidden`, `serverUnavailable`, `serverFail`;
`code_of`, crates/mimid-server/src/jmap/blobs.rs). Both bindings take
the reasons from one function (`fetch_asset_core`).

**Proposed text.** In §Account-Level Capability Object, after
`assetDownloadUrl`:

> The server answers a `roomId` that no Chat of the account has, and a
> `url` it cannot find, with status 404; a `url` the room's hub or the
> asset's provider refuses with 403; and a provider that cannot be
> reached with 502. It MAY add an RFC 9457 problem body.

**Decision.** Take as proposed. (Mark, 2026-11-20.)

Built: already so; `jmap/blobs.rs` answers 403 and 404 with RFC 9457
problem bodies on both the upload and the fetch paths.

## F8. Room/reportAbuse's "refused" says nothing

**Gap.** "refused" covers every refusal but two, with no field for the
reason, so a client cannot tell a report the hub found malformed from
one it will never take.

**Draft.** §Room/reportAbuse: "`"refused"` for any other refusal. A hub
that reports a refusal reason the server cannot tell apart from others
is answered as `"refused"`."

**JMAP binding.** mimid adds `status`, the other provider's HTTP status
(INVENTED, decision mimid-1wgh.58;
`report`, crates/mimid-server/src/jmap/methods/room_report_abuse.rs),
and the agent reads it when it is there and takes it as optional
(`Jmap::report_abuse`, crates/mimid-agent-core/src/client.rs), so a
client of the draft alone meets a field the draft does not define on
mimid's `refused` answer and has to ignore it, and the agent, against a
server that follows the draft, gets a `refused` whose reason it cannot
name.

**Stream.** `Error` `refused` with `status` (`run`'s `Op::ReportAbuse`
arm, crates/mimid-server/src/jmap/live.rs).

**Proposed text.** In §Room/reportAbuse, after `responseCode`:

> `status` (UnsignedInt, optional):
> : When `responseCode` is `"refused"` and the hub is another provider:
> the HTTP status of its answer ({{MIMI-PROTOCOL, Section 5.9}}).

**Decision.** Take; the agent treats `status` as optional. (Mark, 2026-11-20.)

Built: the agent's `ReportOutcome::Refused` has `status: Option<u16>`, on both bindings; the agent's JMAP front end leaves `status` out when it has none.

## F9. KeyPackage changes cannot be followed

**Gap.** The draft tells a client to watch the KeyPackage state to learn
that a KeyPackage was handed out, and registers KeyPackage for state
change, but defines no `KeyPackage/changes`, so the client must read
every record again and compare.

**Draft.** §Handing Out KeyPackages: "A destroyed record appears in a
new state for the KeyPackage type, so a client that receives the
`StateChange` can replenish its KeyPackages." §KeyPackages defines only
`KeyPackage/get` and `KeyPackage/set`. §IANA: "Can Use for State
Change: Yes".

**JMAP binding.** No `KeyPackage/changes` (the `key_package` module doc,
crates/mimid-server/src/jmap/methods/key_package.rs); the state is a
digest of the stored KeyPackageRefs.

**Stream.** `Changed` `KeyPackage`, then `ListKeyPackages`, the same
read-all-and-compare. Neither binding can say which client's KeyPackage
went.

**Proposed text.** In §KeyPackages:

> ## KeyPackage/changes
>
> Standard JMAP `/changes` ({{RFC8620, Section 5.2}}). A KeyPackage
> handed out appears in `destroyed`.

**Decision.** Take; mimid-server implements `KeyPackage/changes` and the agent uses it. (Mark, 2026-11-20.)

Built: a `key_package_change` log written by triggers on `key_package` (migration 0013); the KeyPackage state is its highest number for the account; `KeyPackage/changes` is standard `/changes` with `maxChanges`. The agent keeps the ids of its own KeyPackages and drops those `destroyed` names (`Agent::refresh_key_packages`); on the stream, which has no counterpart, it lists them (`ListKeyPackages`). `KeyPackage/changes` went with the JMAP binding (decision mimid-1wgh.177); since then the log keeps only each account's highest row, the state (migration 0028, bead mimid-1wgh.177.1.44).

## F10. Nothing bounds the size of the MLS objects a client sends

**Gap.** A Commit with a ratchet tree, a Welcome, or the `groupInfo` and
`ratchetTree` of `Room/create` grow with the group. The draft gives no
limit and no other path for a large one, so the only bound is the JMAP
request size after base64url, which no client can see per argument.

**Draft.** §Conventions: "Every byte-string property ... is the
unpadded base64url encoding". §Room/create takes `groupInfo` and
`ratchetTree` in one call; §Room/update takes the whole `request`. No
section mentions a size.

**JMAP binding.** `maxSizeRequest` is sized so that a 4 MiB MLS object
fits after base64url (`MAX_SIZE_REQUEST`,
crates/mimid-server/src/jmap/api.rs), the largest body mimid takes on
the protocol routes (`MAX_BODY_LEN`, crates/mimid-server/src/http.rs).

**Stream.** `maxRequestBytes`, stated in `ProviderHello`, 4 MiB + 64 KiB
of raw bytes (decision mimid-1wgh.78). Counting raw bytes rather than
base64url gives the same object a different effective limit on each
binding: an object a little over 3 MiB fits the stream but not one
JMAP request with another argument beside it.

**Proposed text.** In §capability, Account-Level Capability Object:

> `maxMlsObjectSize` (UnsignedInt, optional):
> : The largest MLS or MIMI structure, in octets before base64url
> encoding, that the server accepts in any argument of this document's
> methods. A client that would send a larger one MAY choose a ratchet
> tree option ({{?MLS-RATCHET-TREE-OPTIONS}}) that keeps the tree out
> of the message.

**Decision.** Take; mimid-server advertises 4 MiB, and both bindings use that one limit. (Mark, 2026-11-20.)

Built: `maxMlsObjectSize` = 4 MiB less 64 KiB (4 128 768 octets) in the mimi capability and in `ProviderHello`; the core functions refuse a larger argument with `invalidArguments` (a KeyPackage with SetError `tooLarge`) on both bindings; `maxSizeRequest` and the stream's `maxRequestBytes` fit two such objects (Room/create), so this is the limit a client meets. The protocol routes' body cap stays `MAX_BODY_LEN`, 4 MiB (decision mimid-1wgh.6.8); the 64 KiB (`MLS_OBJECT_ENVELOPE_ALLOWANCE`, crates/mimid-server/src/jmap/mod.rs, INVENTED) is room for the envelope an object travels in to and from the hub: at most 108 octets for a FanoutMessage, 5 plus the user URI for a SubmitMessageRequest, none for an UpdateRequest. A message of exactly `maxMlsObjectSize` goes from alice at a through a's hub to bob at b (crates/mimid-server/tests/jmap_two_providers.rs, step 4a); one octet more is refused by Room/send. (Mark, 2026-11-21; bead mimid-e64f.18.)

## F11. A lost answer to Room/send or Room/update cannot be retried safely

**Gap.** If the connection drops after the hub accepted a message or
Commit but before the client got the answer, the client cannot ask
what happened. Sending again submits the same MLSMessage twice; for a
Commit it may meet `wrongEpoch` against its own Commit.

**Draft.** §Room/send: "returns `serverUnavailable` if the hub cannot be
reached". §application/mimi-fanout: "The server MUST NOT store a
FanoutMessage whose `message` is byte-identical to the `message` of a
FanoutMessage already stored in the Chat", which protects the store,
not the client's view of the outcome.

**JMAP binding.** No idempotency: each call relays again. The agent
treats an HTTP error as a failed send.

**Stream.** The same: a dropped connection loses the outstanding
`Ack`s. The client can see its own message come back as a `Deliver`,
which tells it the hub accepted it, but only after the fact and only
because the server stores the owner's own messages.

**Proposed text.** In §Room/send:

> A client that did not receive the response MAY submit the same
> `message` again. The server SHOULD answer a `message` byte-identical
> to one the hub already accepted for the room with the earlier
> response, without submitting it again.

and the same for `request` in §Room/update.

**Decision.** Take, with SHOULD; mimid-server answers a repeated `message` (Room/send) or `request` (Room/update) with the earlier response. (Mark, 2026-11-20.)

Built: `accepted_request` (migration 0013, crates/mimid-server/src/store/accepted.rs): a request the hub accepted is answered again for the same user, room and bytes for 30 days (`ACCEPTED_RETENTION_MS`, INVENTED, NOT FROM SPEC) without reaching the hub, in `Follower::relay_submit_message` and `relay_update`, so both bindings have it.

## F12. Recovering from cannotCalculateChanges is undefined for an MLS client

**Gap.** The base draft tells a client that cannot get changes to
fall back to `/get`, which for Messages means every Message. An MLS
client cannot process old handshake messages again, and has no way to
ask for "the Messages after the last one I handled".

**Draft.** Base draft §Push: "Clients SHOULD call the corresponding
`/changes` method upon receipt. On `cannotCalculateChanges`, fall back
to `/get`." The mimi draft adds nothing for `application/mimi-fanout`.

**JMAP binding.** mimid answers `cannotCalculateChanges` only for a state
it never gave (crates/mimid-server/src/jmap/projection.rs, `message_changes_since`).
The agent then reads every Message (`Jmap::messages_since`,
crates/mimid-agent-core/src/client.rs) and hands each to MLS again,
which yields Problems for the old ones.

**Stream.** `cannotResume`, then `Subscribe` without `since`: the same
replay of everything (note §6.5).

**Proposed text.** In §application/mimi-fanout:

> A client that cannot calculate Message changes from its state MAY use
> `Message/query` on each Chat, sorted by `id`, with `anchor` set to
> the last Message it processed, to fetch only the later Messages
> ({{message-order}}).

(This needs F2's order and a `Message/query` that accepts an id
anchor, which RFC 8620 §5.5 provides.)

**Decision.** Take; mimid-server sorts `Message/query` by `id` with an `anchor`, and the agent uses it on `cannotCalculateChanges`. (Mark, 2026-11-20.)

Built: `Message/query` sorts by `id`, and `anchor` with `anchorOffset` 1 gives the later Messages. The stream's counterpart is `Subscribe` with `after` (per Chat, the last Message handled) and no `since`. The agent uses them on `cannotCalculateChanges` and `cannotResume`. The proposed text above, "with `anchor` set to the last Message it processed", starts at that Message itself under RFC 8620's default `anchorOffset` of 0, so it needs `anchorOffset` 1 (or "the Messages after it"); jmap-chat-spec 813ad11 says `anchorOffset` 1.

## Push semantics (F13 to F17)

From the EventSource work of bead mimid-ak29 (the agent following the
provider's EventSource, crates/mimid-agent-core/src/push.rs and
crates/mimid-agent/src/push.rs). Each is about what
draft-atwood-jmap-chat-mimi-00 promises a client that waits for
`StateChange` events (RFC 8620 §7.1, §7.3; base draft §Push
Notifications) instead of polling. The stream answers all five by
construction: a binding that pushes the Messages must decide each of
them, and JMAP leaves them open.

### F13. What moves the Message and Chat states

**Gap.** The draft never says that each FanoutMessage stored for the
account moves the account's Message state: a Welcome, the owner's own
handshake echoed by `Room/update`, the owner's own message stored by
`Room/send`, a Commit that removes the owner's clients. Nor that a
Welcome or external Commit that creates or binds a Chat again moves the
Chat state.

**Draft.** §application/mimi-fanout: "The server stores each
FanoutMessage it receives or originates for a room as one Message ...
if that account has no Chat bound to the room, the server first binds
the account's unbound Chat for the room again or, if it has none,
creates a Chat bound to the room." §Room/update and §Room/send: "the
server MUST store, in every Chat of a local account bound to the room,
a Message". None of these mention state.

**JMAP binding.** mimid moves both: every stored event is published on
the change bus (crates/mimid-server/src/jmap/bus.rs, `Change::RoomEvent`,
`Change::Membership`), and the Chat state includes the membership
counter (`chat_state`, crates/mimid-server/src/jmap/projection.rs).

**Stream.** Every stored Message reaches the client as a `Deliver`;
a binding change reaches it as `Changed` `Chat`. The stream names both
because it pushes the objects, not states.

**Proposed text.** In §application/mimi-fanout:

> Storing a Message changes the account's Message state, and creating
> or binding a Chat again changes its Chat state ({{RFC8620, Section
> 5.1}}), so a client that watches both types in `StateChange` events
> learns of every FanoutMessage stored for it, its own included.

**Decision.** Take as proposed. (Mark, 2026-11-20.)

Built: nothing to build; the draft text describes what storing a
Message already does.

### F14. Nothing on resuming after a lost push connection

**Gap.** A client whose EventSource connection drops misses the events
sent meanwhile. The draft gives no guidance: neither whether the server
sends event ids that a client returns in `Last-Event-ID`, nor that a
client calls `/changes` from its saved states after reconnecting.

**Draft.** The draft says nothing on push beyond the two sentences of
§Handing Out KeyPackages and §Consent/changes. The base draft §Push
Notifications requires EventSource (RFC 8620 §7.3), where the event id
is a SHOULD and resuming is left to the client.

**JMAP binding.** mimid-server sends no event id; the agent sends
`Last-Event-ID` when a server set one, syncs each time a stream opens,
and keeps a fallback poll (bead mimid-ak29).

**Stream.** Resume is part of the protocol: `Subscribe` carries the
saved state and the provider replays from it (note §6.5). Nothing is
lost because the provider reads the store, not a buffer.

**Proposed text.** In §mls-messages:

> Push events carry no Messages. A client that reconnects its event
> source, or starts, calls `Message/changes` from its saved Message
> state before it relies on events again. A server MAY set an event id
> on each `state` event; a client that has one sends it in
> `Last-Event-ID`.

**Decision.** Take as proposed. (Mark, 2026-11-20.)

Built: already so; the agent sends `Last-Event-ID` on reconnect and
drives `Message/changes` from its saved state (`agent-core`'s `push`).

### F15. Only KeyPackage and Consent are tied to StateChange

**Gap.** The draft names `StateChange` for KeyPackage (a destroyed or
handed-out record) and for Consent (a request received), and nothing
else. Chat changes from binding and unbinding (§Chat.roomId,
§Room/unbind) are not tied to any event.

**Draft.** §Handing Out KeyPackages: "A destroyed record appears in a
new state for the KeyPackage type, so a client that receives the
`StateChange` can replenish its KeyPackages." §Consent/changes: "A
client that watches the Consent type in `StateChange` events learns of
requests the owner receives." §Chat.roomId says when a Chat is bound or
unbound, but not that its state changes.

**JMAP binding.** Unbinding is invisible on the Chat (the `projection`
module doc, crates/mimid-server/src/jmap/projection.rs), so it moves no
Chat state; binding moves it through the membership counter.

**Stream.** `Changed` names `Chat`, `KeyPackage` and `Consent` alike,
computed as the EventSource computes its `StateChange`
(crates/mimid-server/src/jmap/live.rs, `notices`). An unbinding is not
visible there either (see F4).

**Proposed text.** In §Chat.roomId, after the paragraph on binding:

> Binding and unbinding a Chat change its Chat state ({{RFC8620,
> Section 5.1}}).

(With F4's `roomBound`, unbinding becomes a property change.)

**Decision.** Take; mimid-server moves the Chat state on unbinding. (Mark, 2026-11-20.)

Built: the Chat state is `s.m.d.p.u`, u the account's latest leaving (a provider-wide counter, `follower_member.left_mod`); `Chat/changes` lists an unbound Chat as updated.

### F16. No promise that a pushed change is visible

**Gap.** Nothing says that when a client receives a `StateChange` for
Message, `Message/changes` from its old state already returns the new
Message. A server that announces before it commits makes the client
see "no change" and wait for the next event.

**Draft.** Silent. RFC 8620 §7.1 defines the event but not its timing
against `/changes`.

**JMAP binding.** mimid-server announces a stored event only after the
transaction that stores it commits, and the EventSource subscribes to
the change bus before it answers (server fix 2ad3188, bead mimid-ak29),
so no change falls between.

**Stream.** The same rule is built in: a `Deliver` is sent from the
store after the change (crates/mimid-server/src/jmap/live.rs, `follow`),
and the connection subscribes to the bus before its replay.

**Proposed text.** In §application/mimi-fanout:

> The server sends a `StateChange` for a stored Message only once
> `Message/changes` returns it.

**Decision.** Take, as the plain sentence. (Mark, 2026-11-20.)

Built: already so; regression test `a_pushed_message_state_already_shows_the_message` (crates/mimid-server/tests/jmap_projection.rs).

### F17. Which types a pure MLS client watches

**Gap.** An MLS client (one that never converts content) needs Message
(new FanoutMessages, Welcomes), Chat (binding), Consent (requests to
answer) and KeyPackage (to top up). The draft does not list them, so
each client finds out by reading every section.

**Draft.** The only mentions are the two in F15. The base draft §Push
Notifications lists the base types and "any type defined by a companion
capability".

**JMAP binding.** The agent asks for `types=Message,Chat,Consent` and
tops KeyPackages up on its own schedule (bead mimid-ak29).

**Stream.** One `Subscribe` covers all of it: Messages as `Deliver`s,
and `Changed` for Chat, KeyPackage and Consent.

**Proposed text.** In §capability, after the account-level object:

> A client of this capability that does not convert content needs
> `StateChange` events for the Message, Chat, Consent and KeyPackage
> types; it MAY ask for only these in the event source's `types`.

**Decision.** Take; the agent watches KeyPackage once F9 is in. (Mark, 2026-11-20.)

Built: the agent asks for `types=Message,Chat,Consent,KeyPackage` (`push::SYNC_TYPES`) and tops its KeyPackages up after each sync from `KeyPackage/changes`.

## F18. A client cannot tell its own stored message from the answer

**Gap.** The server stores the owner's own message and handshake in the
owner's Chat, so every one of the owner's clients reads it back,
including the client that sent it. Neither `Room/send` nor
`Room/update` returns the id of the Message it stored, so the sending
client can recognise its own copy only by comparing content.

**Draft.** §Room/send: "When the hub accepts the message, the server
MUST store, in every Chat of a local account bound to the room, a
Message ... The hub does not forward the owner's own message to the
owner's provider ... so this is how the owner's clients and the room's
other local participants receive it." The response arguments are
`accountId`, `responseCode`, `acceptedAt`, `currentEpoch`. §Room/update
is the same.

**JMAP binding.** The agent keeps a digest of every MLSMessage it sent
and skips stored Messages that carry one
(crates/mimid-agent-core/src/client.rs, `Jmap::is_own`), and must keep
those digests across restarts (`State::sent`).

**Stream.** The same digests (crates/mimid-agent-core/src/provider.rs,
`Sent`); the `Send` `Ack` has no `messageId` either, since the stored
copy is made after the hub answers and the bindings share that code.

**Proposed text.** In §Room/send and §Room/update, among the response
arguments:

> `messageIds` (Id\[], optional):
> : The ids of the Messages the server stored in this account for the
> accepted message, so that the sending client can recognise them when
> it reads its Messages.

**Decision.** Take; mimid-server returns `messageIds`, and the agent skips its own copies by id, with the digests as fallback. (Mark, 2026-11-20.)

Built: `Room/send` and `Room/update` answer `messageIds`; the stream's `Send` and `Update` `Ack`s carry them. The agent keeps them (`State::own_ids`) and skips those Messages, with the digests as fallback.
