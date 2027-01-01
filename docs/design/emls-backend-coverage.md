# emls backend coverage inventory (mimid-xhtb.1)

Date: 2026-12-17. Read-only inventory for epic `mimid-xhtb`.

## Sources and scope

- mimid `mimi-mls` at worktree `emls-audit`, HEAD `18b3028bfb3c56b14ebb77868a827e260272ba0c`.
- OpenMLS fork `~/PROJECT/openmls`, branch `mimid-0.9.2`, HEAD
  `75db94d024f495bc3b22668dae49b90c8862a9d5`. The fork is OpenMLS
  0.9.2 (`8a8f83b4b61fc45f28facec25e914992b3465de6`) plus 23
  non-merge commits. `upstream/main` is now
  `10d7942e0a03f3e014274f0bba79b047b152941f` and has diverged, so the
  patch list below is `8a8f83b4b..mimid-0.9.2`, not a diff against
  today's `upstream/main`.
- emls `~/PROJECT/emls`, HEAD
  `8ae00833e4262b6532cf3912df12847a1d9847ce` (2026-12-14), workspace
  version 0.2.0. Crates read: `emls`, `emls-codec`, `emls-crypto`,
  `emls-crypto-rustcrypto`, `emls-extensions`, `emls-semiprivate`,
  `emls-ratchet-tree-options`, `emls-didwebvh`, `emls-x509`, and the
  storage/transaction parts of `emls-driver`. Its `docs/conformance.md`
  was used as a map, then checked against the source.
- No code was changed in mimid or emls. No commit, push, or staging.

The question is not "does emls implement RFC 9420 and the draft names?"
It does. The question is whether it can reproduce the *specific* surface
and behaviour `mimi-mls` exposes. "Adapter" below means emls has the
primitive and `mimi-mls` must write the adapter. "Gap" means there is no
API, or emls deliberately behaves differently, so either emls must change
or `mimi-mls` must carry a compatibility layer.

## 1. The OpenMLS surface mimid uses

### 1.1 Identity, KeyPackages, Store, crypto (`identity.rs`, `store.rs`, `label.rs`)

- `Identity`: Ed25519 signature key generation/load, BasicCredential,
  optional `did:webvh` credential and/or support, optional X.509
  credential and trust store, extra application component ids,
  credential snapshots, and per-group leaf component additions.
- `Identity::key_package`: suite-1 KeyPackage, with:
  - capabilities (Basic and conditionally X.509/`did:webvh` credential
    types, `app_data_dictionary`, `required_wire_formats`, AppDataUpdate,
    GREASE);
  - LeafNode `app_data_dictionary` carrying `app_components` and
    `safe_aad`, including component-specific GREASE;
  - one-time or `last_resort_key_package` component;
  - private init/leaf keys persisted in the Store.
- `Store`: SQLite connection shared with the agent's journal/outbox and
  records, owner-namespaced rows, migrations, group listing, KeyPackage
  listing/deletion, and OpenMLS writes joining the caller's transaction
  through `Store::connection()`. Multiple owners can share one file.
- `label`: the non-group crypto MIMI and the hub use: SignWithLabel,
  VerifyWithLabel, EncryptWithLabel/DecryptWithLabel, AEAD, hash, random
  bytes, Ed25519 key pairs, X25519 HPKE private keys.
- `wire::KeyPackage::verify`: suite-1-only structural/signature/capability
  checks, lifetime at a supplied time *and* the system clock, MIMID's
  maximum lifetime, component-list checks, last-resort detection,
  KeyPackageRef, and the `satisfies`/`lists_components` predicates.

### 1.2 Member (`member.rs`)

- Create (`create`, `create_with_leaf_components`, `create_requiring`):
  GroupContext `external_senders`, `app_data_dictionary`,
  `required_wire_formats`, MIMI/did:webvh components, own leaf
  extensions/capabilities, required-component prechecks.
- Load and reload, including owner-signature-key check and caller-restored
  out-of-sync state.
- Welcome join and preview: `join_welcome`, `welcome_group`,
  `welcome_group_id`, `welcome_sender`, `welcome_details`; last-resort
  KeyPackages survive, one-time KeyPackages are consumed only on an
  accepted join; inviter/GroupInfo checks without joining.
- GroupInfo inspection: `group_info_app_components`,
  `inspect_group_info` (verified tree/signature without joining).
- External join: `join_external`, `join_external_with`,
  `join_external_with_leaf_components`; signed GroupInfo and tree
  validation, resync by signature key, `resync_removed`, inline
  AppDataUpdates (MIMI participant list and did:webvh record), caller
  `apply` for them, duplicate-group refusal, resulting commit and new
  epoch GroupInfo, immediate merge.
- Commit: adds, removes, AppDataUpdates, all stored proposals, optional
  caller `apply`, did:webvh record/removes planning, automatic removal of
  leaves that cannot process a record-changing AppDataUpdate,
  `CommitBundle` (`commit`, optional `welcome`, signed `group_info`,
  `removed_without_app_data_update`), pending-commit refusal.
- Pending commit: `has_pending_commit`, `pending_commit_added` (survives
  reload), `pending_ratchet_tree`, `merge_pending_commit`,
  `clear_pending_commit`.
- Proposals: `propose_app_data_update`, `propose_credential_update`,
  `propose_self_remove` (a plain Remove), `propose_remove`,
  `pending_proposals` (arrival order, sender, removed leaf), and
  `discard_proposals_not_held` / `discard_own_proposals`.
- Process: PublicMessage and PrivateMessage, application data, proposals,
  Commits, own PrivateMessage as `OwnMessage`, own pending Commit,
  SafeAAD decoding/trailing-AAD rules, AppDataUpdate resolution through
  the caller's `apply`, required-component checks, X.509/did:webvh checks,
  and out-of-sync marking only after a current-epoch Commit was
  authenticated.
- Send: PrivateMessage application data, SafeAAD items, configurable
  persisted block padding, no send while proposals are pending.
- Accessors: group id/epoch/own leaf/active state, out-of-sync mark,
  members, leaves, signature/encryption keys, did:webvh members/DIDs/
  heads, X.509 members with caller-run chain validation, component data,
  external senders, epoch authenticator, RFC 9420 exporter, SafeExport
  (single-use per component and epoch), ratchet tree and pending tree,
  delete, and `forget_later_epochs` (erase the current init secret and
  own path/update keys while retaining what is needed to process the
  removal Commit).

### 1.3 Observer (`observer.rs`)

- Keyless `PublicGroup` state; start from signed GroupInfo plus tree.
- `process`/`process_as`: PublicMessage proposals and Commits (Commit
  staged, not merged), SemiPrivateMessage as a named external receiver,
  SafeAAD rules, AppDataUpdate resolution through caller `apply`,
  required-component and credential checks.
- `process_proposal`: validate/store a PublicMessage proposal and describe
  it with ProposalRef.
- External-sender proposals: `propose_app_data_update`,
  `external_app_data_update`, `propose_remove`, `external_remove`, with
  correct SafeAAD.
- Pending Commit: `pending_commit_detail` (committer, every proposal with
  sender/reference, UpdatePath identity, did:webvh required removes and
  removes-without-AppDataUpdate), `merge_pending_commit`,
  `clear_pending_commit`.
- Proposal-store audits: `pending_removes_every_member`,
  `check_stored_proposals` (RFC 9420 §12.2 combinations, key uniqueness,
  did:webvh successors).
- did:webvh enforcement switch and member/SCID accessors.
- Required Safe AAD/app components, proposed required Safe AAD,
  `required_wire_formats`, `component`, `external_senders`,
  `group_context`, `ratchet_tree`, `group_info` reconstruction from
  `PartialGroupInfo`, and `verify_group_info`.
- Deliberately no membership-tag or confirmation-tag verification, no
  PrivateMessage processing, and no reload after restart.

### 1.4 Wire types (`wire/`, `wire.rs`)

`mimi-protocol` embeds these in its own TLS structures *without* a length
prefix, so every public type implements `tls_codec::Deserialize` over a
`Read` and preserves the exact bytes:

- `MLSMessage`, `KeyPackage`, `Welcome`, `GroupInfo`, `Credential`,
  `Capabilities`, `RequiredCapabilities`, `ExternalSender`,
  `HPKECiphertext`, `HPKEPublicKey`, `SignaturePublicKey`,
  `KeyPackageRef`, `ProposalRef`, `CipherSuite`, `ContentType`,
  `WireFormat`.
- `AppDataDictionary`, `WireFormats`,
  `RatchetTreeOption`/`RatchetTreePresence`/`PartialGroupInfo`.
- The SemiPrivateMessage frame, per-receiver key/nonce payload, external
  receiver list, content spans, external-receiver open/verify path.
- Strict/canonical decoding, trailing-byte rejection, exact re-encoding,
  unknown extension/credential/proposal pass-through, and MIMID's size
  caps.

### 1.5 Draft adapters already in mimid

- `didwebvh.rs` (over `mls-didwebvh`): log verification/cache, MIMI user
  URI from `alsoKnownAs`, SCID/DID extraction, credential and heads
  codecs, group-consistency checks, expected-head planning, required
  removes, AppDataUpdate-capability removes, external-sender rules,
  join/proposal/successor checks.
- `x509.rs`: credential codec, key binding, URI SAN identity,
  webpki chain validation against a caller trust store, successor rules,
  chain-problem reporting. The member does not reject peers on chain
  failure; it reports through `x509_members`.
- `media_type.rs`: the `content_media_types` component's strict parser.

### 1.6 OpenMLS fork patches MIMID relies on

| Commit | Behaviour used by mimid | emls counterpart |
|---|---|---|
| `4e26ec5d1` | KeyPackage GREASE extensions classified as GREASE | emls has explicit GREASE helpers |
| `e045d7184`, `59775e18e` | Optional/skipped received-leaf lifetime checks | `Policy::lifetime = Skip/Enforce` |
| `d2430c930`, `c6291fe71` | External-sender AppDataUpdate proposals, including authenticated_data | `emls-extensions` allows external senders; `HubGroup::frame_proposal` carries authenticated_data |
| `476620d5f` | AppDataUpdate applied after GroupContextExtensions | `emls-extensions` applies built-ins/GCE first, add-ons after |
| `1f3f1b4bf` | AppDataUpdate preserves the rest of the dictionary | `apply_updates` mutates the dictionary |
| `21c9dcce8` | KeyPackage consumed only by accepted Welcome join | `Group::join` returns `Joined::consumed`; last-resort returns `None` |
| `c4d6098c1` | External Remove with authenticated_data | `HubGroup::frame_proposal`/`finish_proposal` |
| `9763b65d3` | GCE cannot change app_data_dictionary | `DictionaryRules::validate_change` refuses it |
| `d122a72ef` | Component GREASE ends at 0x7a7a; 0x8a8a+ is private use | **Mismatch:** emls `grease::VALUES` has all 15 and `emls-extensions` does not filter GREASE from required component lists |
| `a6ee63ef8`, `64f9eab2f`, `409d7137f`, the two `Signature::as_slice` commits | Public CommitIn/FramedContentAuthData/accessors used by wire/semiprivate code | emls exposes equivalent message fields and codec types |
| `67623907f`, `1b4b64aaf`, `270b8c24f` | SemiPrivateMessage wire format and external-receiver processing | `emls-semiprivate` has frame, sender, member and external-receiver paths |
| `02476968c` | Owner-scoped SQLite storage, so several clients/users share one DB | No storage in core; caller must namespace `PartKey`s by owner |
| `75db94d02` | Queued proposals loaded in arrival order | `CachedProposal::arrival` is stored; **but the initial commit list is built in ProposalRef order** (`gather_proposals`) |

The last row is important: emls records arrival order and uses it for
conflict fallback, but `Group::commit(include_cached: true)` first tries
`state.proposals` in reference order.

## 2. What emls provides

- A `no_std + alloc`, sans-I/O RFC 9420 core (`emls`) with member
  (`Group`) and keyless hub (`HubGroup`) roles, all proposal types,
  PSKs, ReInit, branching, external commits/proposals and GREASE.
- A strict TLS codec (`emls-codec`) and a caller-supplied crypto backend
  (`emls-crypto-rustcrypto`, all RFC suites including suite 1).
- Explicit caller-owned state: `Group`/`HubGroup` are values;
  operations return `Changes { put, erase, replace, base_version }` of
  stable `PartKey`s. `prepare_*` returns a `Transaction` whose changes
  are persisted before `apply()`, so a failed store write leaves the
  group untouched. This is a good match for MIMID's shared SQLite
  transaction requirement.
- `Policy` for lifetime checks, past epochs, proposal-cache cap,
  new-member proposals and member cap; `Group::safe_export` and the
  exporter tree; `PartialGroupInfo` reconstruction; `frame_group_info`;
  `HubGroup::validate_as` for add-on wire formats.
- Add-ons: `emls-extensions` (components, app_data_dictionary,
  AppDataUpdate/AppEphemeral/SelfRemove, safe AAD, last-resort, wire
  formats), `emls-semiprivate`, `emls-ratchet-tree-options`,
  `emls-didwebvh`, `emls-x509`.
- `emls-driver` exists, but its async `Store` is not needed for MIMID's
  shared-connection design; the core `Changes` API is the relevant part.

## 3. Coverage table

Status: **covered** = direct API; **adapter** = emls has the primitive,
`mimi-mls` writes the glue; **gap** = missing API or deliberately
different behaviour; **risk** = feasible but needs a test/decision.

| MIMID surface | emls source | Status | Notes |
|---|---|---|---|
| Identity key generation/load, signature key storage | `SuiteOps::signature_key_pair`, `SignaturePrivateKey` | adapter | MIMID owns key/credential/extra-component tables |
| Labeled sign/verify, HPKE, AEAD, hash, random | `emls_crypto::labeled`, `SuiteOps` | adapter | Same suite-1 primitives; no MLS group needed |
| KeyPackage creation, capabilities, leaf extensions, last-resort | `key_package::create_key_package`, `NewKeyPackage`, `is_last_resort` | adapter | Private init/leaf keys are returned for MIMID to store |
| KeyPackage verification for providers | `validate_key_package`, `meets_required`, `Policy` | adapter/risk | MIMID must reproduce its two-clock lifetime rule and component checks; credential parsers must be registered |
| Store: caller transaction, atomic writes, owner namespace | `Changes`, `PartKey`, `Transaction`, `base_version` | adapter | Good fit; MIMID must apply put/erase/replace atomically, handle version checks, and namespace by owner |
| Store: identity/KeyPackage private material | none in core | adapter | Backend-owned tables in the same database |
| Member create | `Group::create`, `CreateParams` | adapter | Extensions/capabilities built by MIMID; registry semantics matter |
| Member load | `Group::from_parts` | adapter | Backend also owns active/out-of-sync/pending metadata |
| Welcome join | `Group::join`, `Joined` | adapter | `consumed` handles one-time vs last-resort; caller checks duplicate group id |
| Welcome previews/GroupInfo inspection | `welcome::*`, `HubGroup::from_group_info` | adapter | Decrypt/verify without consuming the KeyPackage; use a permissive registry for MIMID's preview semantics |
| External join, plain/resync | `Group::join_external`, `ExternalJoinParams` | adapter | `resync` is a `LeafIndex`; MIMID must find it and enforce its identity rule |
| **External join with inline AppDataUpdates** | `ExternalJoinParams` has no proposal field; `pending` admits only by-reference add-ons with `by_reference_only()` | **gap** | AppDataUpdate is `by_reference_only() == false`; MIMID's open join and did:webvh external join need by-value AppDataUpdate |
| Commit adds/removes/AppDataUpdates | `Group::commit`, `CommitOptions`, `CommitOutput` | adapter | `StagedCommit::tree()/context()` are public; caller `apply` must be bridged into the registry |
| **Commit includes every cached proposal** | `select_proposals` falls back to the largest valid subset | **gap** | MIMID/OpenMLS fails the whole Commit rather than silently dropping invalid cached proposals |
| **Commit cached proposal order** | `gather_proposals` iterates `state.proposals` (ProposalRef order) | **gap** | MIMID's fork loads/commits the store in arrival order; AppDataUpdate order is semantic |
| Pending commit in-process | `StagedCommit`, `Group::stage/merge` | adapter | MIMID enforces one pending Commit; emls allows several |
| **Pending commit after reload** | `UnmergedCommit` is private; no merge/clear/tree/added accessor for a stored staged Commit | **gap** | MIMID needs `pending_commit_added`, `pending_ratchet_tree`, `merge_pending_commit`, `clear_pending_commit` after reload |
| Commit's new-epoch GroupInfo | `frame_group_info` on a post-merge group | adapter/risk | No staged-GroupInfo accessor; a temp group from `state().to_parts()` + `merge(staged.clone())` can make one, at full-state cost |
| Proposal construction/sending | `Group::frame_proposal`/`frame_update`/`send` | adapter | MIMID sets public wire format and SafeAAD itself |
| Proposal cache listing/discard | `GroupState::proposals`, `CachedProposal::arrival`, `PartKey::Proposal` | adapter | Sort by arrival; deletion is direct part-table work, no public method |
| Process application data | `Received::Application` | adapter | MIMID maps sender/identity/SafeAAD; set `Policy::past_epochs = 0` to match MIMID |
| **Own PrivateMessage echo** | no `Received::OwnMessage`; own echo is `GenerationConsumed` with no sender info | **gap** | MIMID returns `Incoming::OwnMessage`; backend needs a sent-ciphertext side table or an emls API |
| Process proposals | `Received::Proposal`, cache dedupe by first arrival | adapter | MIMID's `Incoming::Proposal` only needs sender |
| Process Commits/removal | `Received::Commit`, `Received::Removed` | adapter | `Removed` deletes all parts by design; MIMID keeps inactive state until caller deletes it, so backend must keep an active flag and ignore that erase |
| Process Commit summary details | `Received::Commit.proposals`, `CommittedProposal`, `PublicCommit` | adapter | AppDataUpdate/did:webvh fields derived by MIMID; self-removal needs details from the Commit |
| Out-of-sync classification | error variants | risk | emls does not mark an error as pre/post authentication; MIMID must classify or pre-verify |
| Send, SafeAAD framing | `frame_application`, `send`, `SafeAad` | adapter | Padding block is computed by MIMID; `Padding::Bytes` is an exact count, not MIMID's block mode |
| **SafeAAD item membership** | `SafeAad::for_extensions` rejects an item whose component is not in the group's `safe_aad` list | **gap** | MIMID accepts any canonical SafeAAD item; emls also rejects all items when the required list is empty. MIMID's mls-rs interop tests rely on this |
| **Required components with GREASE** | `required_lists` filters only app_components/safe_aad; `check_leaf` requires every remaining id | **gap** | MIMID ignores component GREASE ids 0x0a0a..0x7a7a in required lists; its own leaves have a random GREASE, so emls would reject MIMID's own groups/tests |
| **Malformed leaf component list** | `DictionaryRules::check_leaf` errors | **gap** | MIMID counts an absent/malformed leaf list as empty |
| **required_wire_formats enforcement** | `WireFormatRules` requires every leaf to carry `supported_wire_formats` | **gap** | MIMID advertises the extension type but does not send `supported_wire_formats` or enforce it; a MIMID semiprivate-required room is rejected by emls |
| Member accessors, exporter, SafeExport | `Group` tree/context/export APIs | adapter | SafeExport changes must be persisted before use |
| Member padding persistence | none in `Policy` | adapter | Backend-owned per-group setting; compute exact `Padding::Bytes` for MIMID's block semantics |
| `forget_later_epochs` | no API; `EpochKeys.init_secret` and private tree are private | **gap** | Deleting `PartKey::PrivatePath` is possible, but there is no safe way to clear the current init secret while keeping the group processable |
| Observer start/state | `HubGroup::from_group_info`, `state()` | adapter | No persistence required by MIMID's Observer; MIMID's store parameter becomes backend bookkeeping |
| Observer public-message processing | `HubGroup::validate`/`apply` | adapter | MIMID's `apply` callback must be bridged; Observer keeps staged Commit |
| Observer SemiPrivateMessage receive | `HubGroup::validate_as`, `emls-semiprivate` | adapter/risk | emls requires the group to require semiprivate and the receiver to be in the current component; MIMID's explicit-key API has neither requirement |
| Observer external proposals | `HubGroup::frame_proposal`/`finish_proposal` | adapter | External AppDataUpdate and Remove both fit |
| Observer Commit detail | `Verdict::Commit.proposals`, `Staged::state()`, message decode | adapter | UpdatePath leaf is parsed from the Commit/SemiPrivate content by MIMID |
| Observer stored-proposal audits | `GroupState::proposals`, tree | adapter | MIMID re-implements its existing §12.2/key-uniqueness/did:webvh checks over emls values |
| Observer GroupInfo rebuild/verify | `PartialGroupInfo::reconstruct`, `verify_group_info_signature` | adapter | MIMID can derive the previous-tree-presence argument to preserve its current-epoch-only check |
| did:webvh credential/heads/rules | `emls-didwebvh` | adapter | emls verifies logs through `LogVerifier`; MIMID can delegate to its cache and retain its own rules/plan |
| did:webvh MIMI URI / plan / required removes | not public in `emls-didwebvh` | adapter/risk | `VerifiedLog` has no `alsoKnownAs`; MIMID already has the log, expected-heads and remove logic and can keep it over emls leaves |
| X.509 credential/binding/successor | `emls-x509`, `X509Rules`, `ChainVerifier` | adapter | Use a permissive verifier for MIMID's report-only chain policy and a URI-SAN successor rule |
| Ratchet tree options / PartialGroupInfo | `emls-ratchet-tree-options` | covered/adapter | Codec and reconstruction exist |
| SemiPrivateMessage wire codec | `emls-semiprivate` | adapter | Same draft choices; MIMID keeps its public wire types and caps |
| SemiPrivateMessage external open in `wire` | `FrameHandler::unprotect_external` | adapter/risk | emls couples the open to current group receivers; MIMID's wire API takes an explicit receiver ref/key. A MIMID-specific handler may be needed |
| Unknown extension/credential/proposal/wire types | `Registry::register_*` | adapter/risk | emls needs a parser for non-length-prefixed bodies. Vector-shaped unknown credentials/proposals can get generic `opaque<V>` parsers; commit participation needs handlers too |
| Wire `Read`-based `tls_codec::Deserialize` | emls-codec is slice-based | **gap** | No drop-in for MIMID's embedded, no-length-prefix protocol fields. MIMID needs an exact-length/streaming bridge or a caller refactor; byte-at-a-time decoding is not viable |
| Dynamic per-call `apply` for components | `Component` handlers are registered in `Registry` as `Arc<dyn Component>` | adapter/risk | emls validates/apply components through the registry, while MIMID passes a non-`'static` `FnMut` per call. Precompute per operation and use owned placeholder components, or replace the handlers |
| Proposal/extension policy knobs | `emls_extensions::register` installs fixed `DictionaryRules`, `WireFormatRules`, `UpdateHandler` | gap | MIMID's GREASE, malformed-list, SafeAAD and wire-format semantics need replacement handlers or emls options |

## 4. The gaps that matter most

### 4.1 External join cannot carry AppDataUpdate (hard blocker)

`ExternalJoinParams` has `pending` (by reference) and no by-value
proposal list. `external_reference_allowed` requires both
`external_commit_allowed()` and `by_reference_only()`; AppDataUpdate has
`by_reference_only() == false`, so it cannot even be smuggled through
`pending`.

MIMID needs by-value AppDataUpdate in an external Commit for:

- open join/join-link: adding the joiner to `participant_list` in the
  external Commit (`JoinAs::Open` in `mimid-agent-core`);
- did:webvh external join, which sets the `did_webvh_heads` record and
  possibly `app_components`;
- any caller of `Member::join_external_with[_leaf_components]`.

This is a real emls API gap, not an adapter detail. The engine already
supports such proposals when it receives one.

### 4.2 Cached proposals: order and all-or-fail differ (hard blocker for parity)

MIMID's OpenMLS fork loads the proposal store in arrival order, and
`Member::commit` includes the whole store. OpenMLS validates the complete
list and fails the Commit if any member makes it invalid; MIMID decision
`mimid-1wgh.4.65` explicitly keeps that behaviour for AppDataUpdate.

emls instead:

- gathers cached proposals in `VecMap<ProposalRef, _>` order;
- skips own Updates/self-removals and PSKs it does not hold;
- on any failure with cached proposals present, runs a fallback that
  keeps the largest valid subset and reports the rest in `skipped`.

That is reasonable RFC behaviour, but it is not MIMID's contract. It can
change AppDataUpdate ordering (same-component updates are
order-sensitive) and turns a MIMID "Commit fails" into a valid Commit
that silently omits a proposal. `CommitOptions` has no "all cached, in
this order" or "do not fall back" mode. A backend could pre-validate
the full list with emls's public-but-hidden `engine` and refuse, and
supply its own order only if emls gains an API; today it cannot make the
Commit carry references in caller order.

### 4.3 Pending commit does not survive as a controllable object (hard blocker)

MIMID stores its pending Commit in OpenMLS. After `Member::load` it can
still report `pending_commit_added`, `pending_ratchet_tree`, merge it, or
clear it. emls stores only a private `UnmergedCommit` (confirmation tag,
seed, echo key). That is enough to follow the Commit when its echo
arrives, but:

- `StagedCommit` is not serializable and has no public constructor;
- there is no `merge_staged_by_confirmation_tag`, `clear_staged`,
  `pending_tree`, or `pending_added` API;
- `Group::merge` needs the original `StagedCommit`.

A backend can persist a full post-merge snapshot at Commit time and
swap it in on merge, but that loses any state changes made while the
Commit is pending (MIMID permits application sends) and is not the same
as emls's transaction model. This wants an emls API, not a quiet
workaround.

### 4.4 No forward-secret erase for `forget_later_epochs`

MIMID's leave path clears the current epoch's `init_secret` and the
leaf/direct-path/update private keys while retaining enough to process
the removal Commit. emls keeps the current `init_secret` inside a private
`EpochKeys` in a private `EpochPart`; its only erasure APIs are past-epoch
expiry and adoption of a previous group's past epochs. `PartKey` exposes
the keys to delete private paths, but not a way to rewrite the current
Epoch part. This operation is used by `Agent::leave` and is covered by
`member_leave_forget.rs`.

### 4.5 Own-message outcome is absent

`Received` has no `OwnMessage`. The secret-tree error text explicitly
calls the own echo `GenerationConsumed`, but the error carries no sender
leaf, so the backend cannot distinguish it from a replay. MIMID's agent
and several hub tests feed a member its own fanout message and expect
`Incoming::OwnMessage`. A sent-ciphertext side table is possible; an
emls outcome is cleaner.

### 4.6 Extension semantics differ, not just the APIs

These are not necessarily emls bugs, but they are not MIMID's decisions
and must not be silently changed:

- **Required components/GREASE.** `emls_extensions::required_lists`
  filters only `app_components` and `safe_aad`. `check_leaf` then requires
  the leaf to list every remaining id. MIMID ignores component GREASE
  0x0a0a..0x7a7a in required lists. The existing mls-rs interop tests
  use a required list containing 0x3a3a and leaves that do not. MIMID's
  own leaf carries a *random* component GREASE, so an emls backend would
  accept such a group only when the random value happened to match the
  required GREASE id.
- **SafeAAD.** `SafeAad::for_extensions` requires each item to be named
  by the group's `safe_aad` list (and allows none when that list is
  empty). MIMID checks only canonical SafeAAD framing and passes any
  item to the caller. `member_mls_rs.rs` sends component 0x8001 in a
  group requiring only 0x0020 and expects success.
- **Required wire formats.** emls enforces that every leaf lists every
  required format in `supported_wire_formats`. MIMID does not send that
  leaf extension at all and only reads the group's
  `required_wire_formats`. The server test helper
  `Member::create_requiring(..., [SEMIPRIVATE_WIRE_FORMAT])` would be
  rejected by emls at creation.
- **Malformed leaf lists.** emls rejects a malformed leaf
  `app_components`/`safe_aad`; MIMID treats it as empty.
- **Dynamic application components.** emls `UpdateHandler::validate`
  rejects an AppDataUpdate for an unregistered component and
  `EphemeralHandler` does the same. MIMID's Observer deliberately stores
  an AppDataUpdate without judging its component, and a member decides
  via the per-call `apply`; MIMID's `apply` is an arbitrary non-`'static`
  `FnMut`. The registry wants owned `'static` `Component`s.

`emls_extensions::register` installs these behaviours with private
handlers and no configuration knobs. Matching MIMID means replacing the
app_data_dictionary/wire-format handlers or changing emls. That is a
substantial compatibility layer, and the differences should become
decision/wg beads rather than being discovered test-by-test.

### 4.7 Wire-codec boundary is not drop-in

`mimi-protocol` calls `MLSMessage::tls_deserialize`,
`KeyPackage::tls_deserialize`, etc. on a `Read` that may have following
fields. emls-codec is slice-based and has no `Read`/tls_codec
implementation. There is no general way to know how many bytes to read
from a `Read` before decoding, and no unread. Reading one byte at a time
is O(n²); reading to EOF consumes following fields.

The backend therefore needs a deliberate wire design:

- keep MIMID's exact-bytes/tls_codec surface and write a length-skipping
  TLS reader for the MLS structures it embeds, then use emls-codec on
  the exact slice; or
- change the protocol/wire boundary to slice-based decoding;
- or keep a shared MIMID-owned codec used by both backends.

This is a MIMID architecture task, not an emls missing feature, but it
must be in `mimid-xhtb.2`'s interface or the emls feature will not build.

### 4.8 Smaller but real differences

- emls `Policy::default` keeps two past epochs and can decrypt late
  application messages; MIMID/OpenMLS keeps none by default. The backend
  must set `past_epochs = 0` (and likely `new_member_proposals = true`,
  an effectively unbounded proposal cache, `max_members = None`) to
  match.
- emls `Received::Removed` produces a `replace` that erases the group;
  MIMID keeps an inactive member until `Member::delete`. The backend
  must own an `active` flag and suppress that erase.
- emls `Registry` defaults to refusing BasicCredential identity changes;
  MIMID's Observer reports them and does not reject them. The backend
  needs a MIMID successor policy (allow Basic rename, enforce its
  X.509/did:webvh type-change rules and external-resync identity).
- emls `X509Rules` also validates X.509 external senders through the
  chain verifier; MIMID does not chain-check them (permissive verifier
  needed), and MIMID does not validate peer chains at all.
- emls's SemiPrivateMessage handler requires the group to list the wire
  format and a current external receiver; MIMID's `process_as` and
  `wire::open_as_external_receiver` take an explicit receiver ref/key.
  A custom `FrameHandler` or lower-level open is needed for parity.
- MIMID's `SafeAad` input is an ordered list; emls uses a `BTreeMap`,
  so duplicate/out-of-order items must be checked before conversion.
- MIMID's component GREASE set must be built directly, not with
  `emls_extensions::grease_leaf_support`, which draws from all 15
  GREASE values.
- emls `Changes` needs one transaction even when MIMID's caller did not
  open one; joining a caller transaction must avoid nesting.
- emls's PSK selection skips a cached PSK it does not hold; MIMID's
  OpenMLS commit fails it. MIMID does not use PSKs, so this is low risk.

## 5. What the backend interface must expose

`mimid-xhtb.2` should not bake in OpenMLS's current method shapes. It
needs explicit operations/hooks for:

1. Atomic state write in the caller's transaction: apply `put`, `erase`,
   `replace`, and version checks for one owner, or join an open
   transaction.
2. Identity/KeyPackage private material and per-group backend metadata
   (padding, active flag, sent-ciphertext markers if needed) in the same
   database.
3. External join with by-value AppDataUpdate proposals and caller-applied
   component results.
4. Commit with a caller-chosen ordered list of cached proposals by
   reference, all-or-fail semantics, and by-value adds/removes/updates.
5. Pending Commit as a first-class persisted object: added identities,
   next tree, merge, clear, and "none" after restart.
6. Erase-forward-secrets for `forget_later_epochs`.
7. Own-message detection.
8. Per-operation component application (`FnMut`) and configurable
   required-component/SafeAAD/wire-format policy, independent of the
   concrete backend's registry.
9. Wire codecs that satisfy MIMID's `Read`-based, exact-bytes TLS
   surface without requiring the OpenMLS types.
10. Observer staging/merge, external-receiver open, GroupInfo
    reconstruction, and proposal-store audits over the backend's public
    state.

## 5a. Status at 2026-12-27 (re-checked for `mimid-xhtb.3`)

The inventory above was written against emls
`8ae00833e4262b6532cf3912df12847a1d9847ce` (2026-12-14). emls is now at
`e121e21` with 47 further commits, and the eight `mimid-compat` beads
filed from this inventory have mostly been answered. Checked against
emls's sources on `main`, not against the beads' own close notes:

| Gap | emls bead | State |
|---|---|---|
| §4.1 external join by-value AppDataUpdate | `emls-pzqw.18` | Closed. `ExternalJoinParams::proposals` |
| §4.2 cached proposals, order and all-or-fail | `emls-pzqw.19` | Closed. `GroupState::proposals_in_arrival_order`, `CommitOptions::cached_proposal_mode` with `AllOrError`, `Group::commit_all_cached` |
| §4.3 pending Commit as a controllable object | `emls-pzqw.20` | **Not needed.** Closed by mimid's move to echo-following (§5b) |
| §4.4 forward-secret erase | `emls-pzqw.21` | Closed. `Group::prepare_forget_later_epochs` |
| §4.5 own-message outcome | `emls-pzqw.22` | Closed. `Received::OwnMessage` |
| §4.6 configurable extension semantics | `emls-pzqw.23` | Closed |
| §4.7 `Read`-based codec boundary | `emls-pzqw.25` | Closed. `emls-codec` `read::decode_from_read`, `tls_codec::TlsValue` |
| §5 item 8, per-operation component apply | `emls-pzqw.24` | Closed. `emls_extensions::ComponentRules` + `Registration::other`, `'static` and registered per group, not per call |

No blocker remains in emls. `emls-pzqw.24` closed on 2026-12-27
(emls `8b594ce`), and `emls-pzqw.20` is answered by a decision on
mimid's side rather than by emls (§5b).

**Re-verified 2026-12-31** against emls's sources again, at file and
line, and against the published releases rather than `main`:
`ExternalJoinParams::proposals` (`group/external.rs:262`, its doc
naming `AppDataUpdate` and the §12.4.3.2 ordering),
`CachedProposalMode::AllOrError` (`group/send.rs:330`, whose doc cites
decision `mimid-1wgh.4.65` by name and states the cost: one bad cached
proposal stops every commit in the epoch), `Group::forget_later_epochs`
and `prepare_forget_later_epochs` (`group.rs:588`, `:601`, with
`GroupState::forgotten` and `tests/forget_later_epochs.rs`), and
`Received::OwnMessage` (`group.rs:284`, with
`tests/own_message.rs:124 another_members_replay_is_still_refused`,
which tells the echo from a replay rather than tolerating both).

All four are in **emls 0.5.0**, checked at the `v0.5.0` and `v0.5.1`
tags, and mimid already pins `=0.5.0`. Nothing here waits on a bump.

Why it was checked a third time: on 2026-12-31 an agent took the gap
list from epic `mimid-xhtb`'s design field, which still held the
2026-12-17 summary, sent all five to the emls project as current
requirements, and caused `emls-pzqw.20` to be reopened there after
Mark had settled it on 2026-12-27. The epic's design field now opens
with a header pointing here. This section was correct throughout; the
pointer to it was what failed. What is left is mimid's own:
`mimid-xhtb.10`, the echo-following work §5b costs, and `mimid-4ces`,
fixing the component logic at group construction, which is what a
`'static` `ComponentRules` requires.

### What §4.3 still needs, precisely

`StagedCommit` *is* public now, with `Group::prepare_stage`,
`Group::merge` and `Group::prepare_merge`. What `prepare_stage`
persists is still only the private `UnmergedCommit` — confirmation tag,
seed, echo key. That is enough to follow the Commit when the delivery
service echoes it back, and no more: after a reload the group knows an
unmerged Commit exists but cannot rebuild its tree, its added leaves,
or merge it without the original in-memory `StagedCommit`.

mimid's seam asks for exactly those: `MlsMember::pending_view`,
`pending_ratchet_tree`, `has_pending_commit` and
`merge_pending_commit`, and the test
`member_pending_tree::pending_commit_added_survives_a_reload` holds
them across a reload.

There is a second reading worth putting to the working side of this.
mimid's agent already keeps every outgoing Commit in its outbox and
sends the same bytes again after a crash
(`docs/design/agent-frontends.md` §3 step 10), which is the flow emls's
echo-following model is built for. If mimid followed the echo rather
than merging a reconstructed pending Commit, §4.3 would stop being a
blocker and become an interface question instead. That is a change to
how mimid's member works, not a workaround inside a backend, so it is
not one to make quietly.

**Mark took that reading on 2026-12-27.** What it costs is §5b; what
is left of §4.3 as a requirement on emls is nothing.

### Not a gap, but a constraint on which layer to build over

`emls-driver` is async, and `mimi-mls` is synchronous and pure
(`AGENTS.md`, crate map). The backend therefore sits on the sans-IO
`emls` core and its `prepare_*` → `Transaction`/`Changes` model,
applying changes to the caller's SQLite transaction itself, rather than
on `Driver`. This is the layer §2 of this note already judged to fit
mimid's shared transaction well; it is recorded here so the choice is
not rediscovered.

## 5b. Echo-following: the decision, and what it costs mimid

Mark decided on 2026-12-27 that mimid follows the delivery service's
echo of its own Commit rather than merging a pending Commit rebuilt
from the store after a reload. `emls-pzqw.20` is therefore not a
requirement on emls and §4.3 is closed.

### What the decision does and does not change

It does **not** remove the pending-Commit surface. `MlsMember`'s
`has_pending_commit`, `pending_view`, `pending_ratchet_tree`,
`merge_pending_commit` and `clear_pending_commit` all stay. What
changes is how long they must hold: **within one process run only**,
between building a Commit and merging it, rather than across a reload.
emls's public `StagedCommit`, `Group::prepare_stage`, `Group::merge`
and `Group::prepare_merge` already satisfy that, and what emls persists
— the private `UnmergedCommit` of confirmation tag, seed and echo key —
is exactly what following the echo needs.

The hub needs nothing. `Observer`'s `pending_commit` is a plain
in-memory field, its only constructor is `Observer::from_group_info`,
and `Observer::clear_pending_commit` takes no `Store`: the hub never
reloads a pending Commit, and never did. The whole cost is in
`mimid-agent-core`.

### That the echo path works at all, and what it costs

**Corrected 2026-12-27**, after a check with more than one member in
the group. The first check recorded here used a single-member group:
alice alone, adding bob, dropping the staged Commit, and taking the
same Commit back off the wire. It passed, but it proved less than it
looked. Alice was the only pre-existing member, so the Commit's
UpdatePath had no recipients and nothing had to be decrypted.

With a second member present the result reverses. Alice and bob in a
group, alice rekeys, and alice takes her own Commit off the wire:

| State of alice's group | `Member::process` of her own Commit |
|---|---|
| the pending Commit kept | accepted, epoch 1 → 2 |
| the pending Commit cleared | refused, "the Commit is invalid" |

OpenMLS's reason is exact: "created by this client but does not match
the pending commit". A Commit's UpdatePath is encrypted to the *other*
members, never to the committer, so a member can only apply its own
Commit from secrets it kept. **Following one's own echo needs retained
secrets; it is not a way of avoiding them.**

That is what emls's `UnmergedCommit` seed is for, and why its
`restart.rs::staged_commit_survives_restart` passes: emls keeps the
seed and re-derives the path. So the decision stands — but it stands on
that emls test, not on anything OpenMLS can show. There is no way to
model a reloaded emls group on OpenMLS: `clear_pending_commit` drops
the seed as well, and OpenMLS cannot hold a seed without the staged
Commit.

That test carries the weight, so what it does matters. Confirmed with
the emls session on 2026-12-27: it builds three members (alice, bob and
carol), has bob commit and restart through `Group::from_parts` over the
stored bytes alone, so no in-memory state and no `StagedCommit`
survives, then feeds bob his own echo. It ends by asserting that all
three agree on the epoch, on the `epoch_authenticator` and on a 32-byte
export, for both wire formats. It is a populated group, which is the
case that matters here.

The practical consequence is for the seam, not for the decision, and
the emls session has confirmed each part of it from the code:

- A reloaded group does **not** look empty. It holds the
  `UnmergedCommit` part until the echo arrives, and that part is the
  signal. The predicate is available without any new emls API:
  `emls::state::PartKey::UnmergedCommit` is public and the backend's
  own store answers whether it holds that part, which is what emls's
  own `restart.rs` asserts on from outside the crate. There is no
  accessor on `Group`; `state.unmerged` is `pub(crate)`.
- `Group::merge` and `prepare_merge` both take `StagedCommit` by value,
  and `StagedCommit` has private fields, no public constructor and no
  codec, so it cannot be persisted or rebuilt. After a reload there is
  no merge.
- Neither the next-epoch tree nor the added leaves can be had: they are
  private fields of the `StagedCommit` that is gone. Following the echo
  is the only route to that epoch.

So the seam needs three states, not a boolean, and they map exactly:

| Seam state | Backend condition |
|---|---|
| staged and mergeable | the in-memory `StagedCommit` is held |
| unmerged, echo only | the store holds `PartKey::UnmergedCommit`, no `StagedCommit` |
| nothing | neither |

§5b's list below is therefore ordered wrongly: the seam contract comes
first.

`Agent::merged_already` and the `commit_accepted` path already treat
"its stored copy went through `Member::process`, which merged it" as a
live outcome (bead mimid-hehk.90) — on OpenMLS that works because the
pending Commit is still there to match. Echo-following makes it the
ordinary path after a reload, for a backend that kept the seed.

### What mimid must change

0. **The seam contract, first.** What a backend reports after a reload
   when it holds an unmerged Commit it can only reach by the echo.
   Until that exists the agent cannot distinguish it from a Commit it
   can merge, and the rest of this list cannot be written. Bead
   `mimid-xhtb.10.3`, which was filed as a follow-up and is in fact a
   prerequisite.
1. **The order inside `Agent::receive_inner`.** It runs `finish_outbox`
   before the fetch, on the stated invariant that "a Commit of this
   device is merged before later Messages need its epoch". Under
   echo-following the merge cannot happen at `finish_outbox` time: the
   echo arrives in the fetch, which is after. Recording the hub's
   acceptance and merging the Commit become two phases of one
   `receive_inner` pass. This is the structural change and the reason
   the decision was Mark's.
2. **`Agent::commit_accepted`.** It calls `merge_pending_commit` today.
   After a reload there is nothing pending and the epoch has not moved,
   so `merged_already` is false and it errors. It must leave the entry
   open until the echo lands.
3. **The two own-message caches must stop suppressing the echo while a
   Commit's outbox entry is open.** Both survive a restart today:
   `State::own_ids` is serialized in the `agent_state` row, and
   `State::sent` is restored into the provider's `Sent` digest cache.
   `build_commit` saves the digests in the same transaction as the
   outbox entry, so the suppression is durable exactly when the entry
   is. For a Commit that pairing has to invert.
4. **`Agent::pending_commit_users`** (bead mimid-hehk.257) is
   documented to name a pending Commit's added users after a restart,
   and reads them from the group. It must read them from the outbox
   entry instead.
5. **`member_pending_tree::pending_commit_added_survives_a_reload`**
   asserts the current behaviour and changes with it.

Not affected: `Agent::build_commit`'s `pending_ratchet_tree` call,
which is inside the same transaction that stages the Commit, and every
`merge_pending_commit` in a test that stays within one run.

## 6. Recommendation

**Superseded by §5a and §5b: every blocker below is gone — six
closed in emls, and the persistable staged Commit answered by mimid's
move to echo-following. What now gates the backend is mimid's own work
(`mimid-xhtb.10`, `mimid-4ces`), not emls.** The recommendation as
written on 2026-12-17 was:

**Proceed with `mimid-xhtb.2`, the library-neutral interface and OpenMLS
port, but do not start `mimid-xhtb.3` as a drop-in emls port yet.** emls
is a strong RFC 9420 core and its `Changes`/prepare/transaction model
fits MIMID's shared SQLite transaction unusually well. It is not yet a
backend for MIMID's full draft surface.

The emls backend is blocked on, or must explicitly budget for:

- external Commit AppDataUpdate by value;
- arrival-ordered, all-or-fail cached-proposal Commits;
- a persistable/controllable staged Commit;
- a forward-secret erase operation;
- an own-message outcome;
- replacement or configuration of the extension semantics in §4.6;
- the wire-codec bridge in §4.7.

The first five are emls API gaps; the last two are MIMID compatibility
work. Some can be emulated in `mimi-mls` (at the cost of precomputed
state, placeholder components, custom handlers, and a wire reader), but
together they are larger than the rest of the backend. If emls cannot
close them, `mimid-xhtb` should be re-scoped: either MIMID accepts a
reduced emls backend (no open join/did:webvh/leave/reload parity), or it
funds an emls compatibility layer in `mimi-mls`.

`mimid-xhtb.2` remains worthwhile on its own. It should include the
hooks in §5 so that the OpenMLS port does not freeze an interface that
emls cannot implement.