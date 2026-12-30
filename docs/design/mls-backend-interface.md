# The MLS backend interface (bead mimid-xhtb.2)

How `mimi-mls` stops being an OpenMLS wrapper and becomes a crate with a
named MLS contract that more than one engine can satisfy. The coverage
inventory that this design answers is
[emls-backend-coverage.md](emls-backend-coverage.md) (bead mimid-xhtb.1);
the epic is mimid-xhtb.

## 1. What the interface is for

Three purposes, in the order that decides design arguments:

1. **A differential oracle.** Drive the same sequence through two
   independent engines in one test and compare what they produce.
   AGENTS.md already asks for independent oracles, and the epic asks to
   "run the fixture and interop tests against both".
2. **Showing where mimid depends on OpenMLS rather than on the drafts.**
   A divergence is a bug in one engine or a decision bead, per AGENTS.md.
3. **Leaving the door open** to moving off the patched OpenMLS fork.

Purpose 1 is the one that chooses the shape, and it is the one most
easily lost: a backend chosen by `cfg` cannot be compared with another in
the same process.

## 2. Shape: a defaulted type parameter, not a cfg alias

```rust
pub struct MemberOf<B: Mls> { /* ... */ }

/// The member every caller means, on the backend this build chose.
pub type Member = MemberOf<DefaultBackend>;
```

`DefaultBackend` is picked by a cargo feature (OpenMLS today). A type
alias resolves for associated functions as well as in type position, so
`Member::create(..)`, `Member::load(..)` and every signature naming
`Member` keep compiling unchanged: the 76 files outside `mimi-mls` are
untouched. A test writes `MemberOf<OpenMls>` and `MemberOf<Emls>` side by
side in one binary.

Rejected, and why:

- **`cfg`-selected module or type alias only.** The smallest change, and
  the one first proposed here. It forecloses purpose 1: one build holds
  one engine, so "run against both" degrades to two runs compared by
  eye, which is exactly the comparison a differential test exists to
  replace. Rejected on 2026-12-25 after Mark asked what the right thing
  was rather than the cheap one.
- **`Box<dyn Mls>`.** Allows both engines in one build, but puts
  a vtable on every group operation in the shipping build and makes the
  associated types below impossible without boxing each one too.
- **Generics with no default parameter.** Correct and explicit, but the
  parameter leaks into the agent, the hub and ~76 files for no gain: no
  caller outside the oracle tests ever wants to name an engine.

A consequence to accept deliberately: two engines in one build means both
dependency trees in that build. Only the oracle tests enable the second
feature, so a shipping build still links one engine.

## 3. The contract

MIMI is always MLS, so this is not an abstraction over group messaging:
it names which MLS library holds the group, and nothing more. The
currency across the seam is `mimi-mls`'s own wire types, whose names
already mirror RFC 9420 and the drafts as AGENTS.md requires: Welcome,
GroupInfo, KeyPackage, Commit, proposals, epochs, leaves, ratchet trees.
Neither side invents neutral vocabulary for them.

Three traits, because the engine owns exactly three things, named
together by one `Mls` trait that carries them as associated types:

| Trait | Owns |
|---|---|
| `MlsState` | The group's stored state: `put`, `erase`, `replace` and version checks for one owner, written inside a transaction the caller already holds |
| `MlsMember` | Being a member: create, load, join by Welcome and externally, propose, commit, process, send, and the pending Commit |
| `MlsObserver` | Following a room without being in it: staging, merge, external-receiver open, GroupInfo reconstruction, proposal audits |

### What deliberately stays mimid's own code

Everything that is the spec rather than the engine stays where it is, on
either backend, and gets no trait:

- `label.rs`: SignWithLabel, VerifyWithLabel, EncryptWithLabel, AEAD,
  hash and random. RFC 9420 labelled crypto over suite 1, the same
  computation whoever holds the group.
- `wire/`: the MIMI messages themselves, which embed MLS structures
  without a length prefix, and the few header fields mimid routes on.
  The embedding is MIMI's own invention, so finding where an embedded
  MLSMessage ends is MIMI's problem and stays here.

  **Not** the MLS structures inside it. This bullet used to claim them
  too -- "the drafts written out; an engine does not get to have an
  opinion about them" -- and decision mimid-1wgh.405 reversed that on
  2026-12-30: mimid parses MIMI's wire format, emls parses MLS. emls
  already has the full RFC 9420 proposal select with a registry for
  unknown types, `emls-extensions`, `emls-semiprivate` and
  `emls-ratchet-tree-options`, and its `Decode` consumes exactly one
  value and advances the reader, which is what the unprefixed
  embedding needs. `app_data_dictionary` had already gone this way:
  `Cargo.toml` takes it from `emls-extensions` so that mimid is not
  its own oracle for the draft its differential tests check it
  against. The rest follows, in bead mimid-xhtb.11.6.

  The same reversal answers the qualification this bullet carried.
  `opaque_wire_type!` builds the decoders of `KeyPackageRef`,
  `ProposalRef` and `SignaturePublicKey` around
  `decode_canonical::<T, R>` with an OpenMLS `T` as the canonicality
  oracle, and the open question was what that `T` becomes when OpenMLS
  goes. It becomes emls's type: there is no third answer to look for.
- `didwebvh.rs`, `x509.rs`, `media_type.rs`: the credential rules and
  the did:webvh log cache, which read leaves the engine produced but
  decide nothing an engine knows about.

Three behaviours do belong in the traits, because the inventory found the
two engines disagree and mimid's answer must hold on both:

- **Cached proposals** commit in the order the caller gives, and one
  invalid proposal fails the whole Commit, keeping decision
  mimid-1wgh.4.65 true on either engine.
- **A pending Commit is a persisted object**, with its added identities,
  its next tree, a merge, a clear, and "none" after a restart.
- **Component application is per operation**, taking the caller's
  `FnMut`, because mimid's apply closure borrows caller state and cannot
  be a registry of `'static` handlers.

Required-component GREASE, SafeAAD item membership, wire-format
enforcement and malformed leaf lists are arguments to the calls above,
not a policy object: they are mimid's readings of the drafts, each with
its decision bead, and an engine that disagrees is told what to do rather
than asked.

### Storage is the deepest tie

The agent's journal, outbox and records share one SQLite connection and
one transaction with the MLS state, which is what lets a sync's records
and its acknowledgement commit together (bead mimid-hehk.30). So
`MlsState` is written as "the caller holds a transaction; the backend
writes inside it", which both engines satisfy from opposite directions:
OpenMLS writes through the shared connection, and emls hands back
`Changes` for the caller to apply. The trait must not be shaped as
"return the changes", or OpenMLS cannot implement it, nor as "take this
connection", or emls cannot.

`rusqlite` in the public API stays. It is mimid's own choice of database,
settled by bead mimid-hehk.18, not an engine's type leaking out.

## 4. Order of work

Staged, each stage leaving main green and gated (Mark, 2026-12-25):

0. **The codec boundary.** `mimi-mls` stops re-exporting OpenMLS's
   pinned `tls_codec` and names its own surface; the call sites outside
   move onto it. Done first because it is the one piece of the interface
   that is visible outside the crate, and because leaving it would bake
   an OpenMLS-shaped codec into everything built on top (inventory §4.7).
1. **`MlsState`**, with OpenMLS's storage ported to it: the
   transaction contract the other two stages write through.
2. **`MlsMember`**, the largest: 54 public methods over 4,326 lines,
   KeyPackage creation and the identity's keys among them.
3. **`MlsObserver`**, 30 methods over 1,729 lines.

OpenMLS stays the default throughout and every existing test passes at
every stage. No emls implementation in this bead: if emls lacks
something, the gap is filed in the emls repo rather than emulated here
(bead mimid-xhtb.3 carries the backend itself).

## 5. Stage 2: what `MlsMember` must expose

Taken from the call sites rather than from the public API: `Member`'s 54
public methods reach the library at 70 places, through 19 group
operations and three constructors. Everything else in those 4,326 lines
is mimid's own policy and stays.

**Constructors.** Create a group, join one by Welcome, join one by
external Commit, and load one that is already stored. External join
carries by-value AppDataUpdate proposals (emls-pzqw.18, closed).

**The group's current state**, all read-only: group id, epoch, own leaf
index, own leaf, is-active, members, extensions, the epoch
authenticator, the exported ratchet tree, the ciphersuite, the group's
configuration, and the public group a non-member reconstruction needs.

**Changing the group.** Commit, with by-value adds, removes and
AppDataUpdates, with cached proposals included by reference in the
caller's order and the whole Commit failing if one is invalid
(emls-pzqw.19, closed; decision mimid-1wgh.4.65). Propose, and process
an incoming message. Each takes the caller's component closure.

**The pending Commit, as a persisted object**: whether one exists, the
identities it adds, merge it, clear it, and merge a staged Commit that
is not the pending one. OpenMLS's commit builder replaces a pending
Commit without a word (bead mimid-hehk.90), so refusing that is mimid's
check above the trait, not the library's.

**The proposal store**: list the cached proposals, store one, remove one
by reference.

**SafeAAD**: set the items the next message carries, or clear them.

### The library materializes its own leaves

`identity.rs` builds OpenMLS's `Capabilities` and
`Extensions<LeafNode>` directly, and `crate::wire` has no neutral
equivalent, so mimid's policy code speaks the library's types at exactly
the point a leaf is made. Two ways out, and the choice matters more than
any signature below:

- **The library materializes them** from what mimid asks for in MLS
  terms: which credential types, which extension and component ids,
  which wire formats, which `app_data_dictionary` entries. mimid keeps
  deciding what goes in a leaf; the library decides how to hold it, and
  mimid never names the result except as an opaque associated type
  passed straight back. Chosen.
- **mimid encodes them** and hands over bytes the library parses. True
  to "sign the exact bytes as received", but it makes `check_leaf` parse
  back what it just wrote, and every operation pays a round trip to move
  structures that never leave the process.

### mimid reads the library's leaves, and that is the real interface

Counting the operations undercounts the work, because the group handle
is the small part. Across `member.rs`, `didwebvh.rs`, `observer.rs` and
`identity.rs` there are 13 references to `MlsGroup` and 105 to
`LeafNode`, 99 to `Credential`, 19 to `PublicGroup` and 12 to
`StagedCommit`: mimid's validation walks the library's tree itself.
`check_staged_leaves`, `check_proposal_leaf`, `check_leaf`,
`check_credential` and the whole `didwebvh.rs` bridge are mimid's policy
written against OpenMLS's object model, and no list of group operations
moves them.

One function is the hinge. `didwebvh::resulting_leaves` takes a
`StagedCommit` and a `PublicGroup` and returns the leaves of the epoch
that Commit leads to, as `ResultingLeaf { leaf, index, replaces, changed }`;
everything downstream consumes that and not the group. So **the backend
computes the resulting leaves** and returns them as neutral views, and
mimid's policy over leaves stops naming the library at all. The
alternative, carrying `StagedCommit` and `PublicGroup` as opaque
associated types, needs a dozen tree-walking methods and leaves every
check written against trait generics for no gain.

The view is small, and `crate::wire` already has most of it: a leaf is
its signature key, its encryption key, its credential as
[`wire::Credential`] (type plus content, which is all `check_credential`
and the did:webvh rules read), its `app_data_dictionary` as
[`wire::AppDataDictionary`], which already has the `get` and `entries`
that `check_leaf` wants, and the capability lists. `mls_didwebvh::rules::Leaf`
is already an abstract leaf, so the rules layer needs no change: only
mimid's bridge to it does.

Two consequences for the shape:

- `Identity` becomes generic in the same change. It holds a
  `StoreOf` and hands out a provider of its own, so `MemberOf<B>`
  cannot take a `&Identity` that names one backend.
- The switchover is not divisible into read-only and mutating halves.
  Once `MemberOf<B>` holds `B::Group`, that handle is opaque, so every
  one of the 70 touch points moves together.

So stage 2 lands as two commits (Mark, 2026-12-25), split where the
contract ends rather than inside the switchover:

- **2a**, the contract: the neutral leaf views, `MlsMember`, the OpenMLS
  implementation of both, and tests that drive it through real groups.
  It lands code nothing calls yet, which is the price of reviewing the
  contract on its own and of proving it is satisfiable before 3,000
  lines move onto it.
- **2b**, the switchover: `Member` becomes `MemberOf<B>`, `Identity`
  becomes `IdentityOf<B>`, the aliases keep the 76 outside files
  unchanged, and the policy code moves onto the views.

### What writing the implementation changed

Six things in the contract above were wrong until OpenMLS was made to
satisfy it, which is the argument for landing 2a before 2b:

- **A Commit covers the whole proposal store.** `commit` took a list of
  `ProposalRef`s to cover, which neither side does: OpenMLS commits the
  store, and mimid chooses by removing from the store first
  (`discard_proposals_not_held`, `discard_own_proposals`). The argument
  is gone and the curation is written into the contract.
- **An external Commit takes no list of members to remove.** RFC 9420
  §12.2 allows it one Remove, of an earlier leaf of the joiner, which
  only the library can find because only it has the tree. `Member::join_external`
  never took such a list either; the trait had invented one.
- **`Mls` does not name a member type yet.** Adding
  `type Member: MlsMember` made the storage-only backend in
  `backend.rs`'s tests — the one that proves `MlsState` is a seam and
  not OpenMLS under another name — have to stub all forty methods to
  satisfy a bound nothing reads. It arrives in 2b with `MemberOf<B>`,
  which is the code that needs it.
- **`LeafView` is implemented on OpenMLS's `LeafNode` itself**, which
  the orphan rule allows because the trait is this crate's. A newtype
  would have to be stored somewhere to be borrowed as `&dyn LeafView`,
  so walking a tree would cost a `Box` per leaf.
- **`external_senders` reads as encoded bytes** and writes as parts.
  OpenMLS keeps that type's accessors private, which is why
  `didwebvh.rs` hand-parses a length prefix today; reading them back
  through `wire::ExternalSender` ends that, and the asymmetry is
  honest because building one and reading one are not the same problem.
- **A leaf's `encryption_key` is not on the view.** No consumer needs
  the octets: `Observer` compares keys for RFC 9420 §7.2's uniqueness
  rule, `member_encryption_keys` takes them from the group's member
  listing, and the one place that deletes a key pair is inside the
  backend. OpenMLS keeps them private on a LeafNode, so putting them
  here would mean re-encoding a key to read it back.

### Each type takes the part of the library it uses

Stage 2b gives `Mls` the two associated types the switchover needs,
`Signer` and `Member`, and at that point `StoreOf<B: Mls>` becomes
`StoreOf<S: MlsState>`.

The reason is a test. `backend.rs` proves the store seam with a state
that holds no MLS state at all, so that `StoreOf` is shown to serve
something other than OpenMLS. Under `StoreOf<B: Mls>` that fixture
would have had to name a member type, and so to stub every method of
`MlsMember` to satisfy a bound no store ever calls — rising again at
stage 3 with the observer.

The bound was the error, not the fixture. A store touches a library's
state and nothing else; a library's members and its signer are nothing
to it. So each generic type now takes the part of the library it uses:
`StoreOf<S: MlsState>`, and `MemberOf<B: Mls>` and `IdentityOf<B: Mls>`,
which need a member and a signer as well as a state. `Store` stays one
alias, `StoreOf<<DefaultBackend as Mls>::State>`, so no caller outside
the crate sees the change.

The cost is that `Mls` is no longer the single bound that reaches
everything: code generic over a whole library writes `B: Mls` and code
generic over storage writes `S: MlsState`, and a reader must know which
it is looking at. In exchange, a library's storage can be written and
tested before its members exist — which is the order the emls backend
will actually be built in (bead mimid-xhtb.3).

### `GroupView`: the checks are about leaves and the context

Porting `Member`'s body revealed that the deep tie is not `MlsGroup`
but `PublicGroup`: thirteen free functions across `member.rs` and
`didwebvh.rs` take one, and `self.group.public_group()` is the single
most common call in `member.rs`.

What those functions ask of it is small — a leaf by index, the leaves,
the GroupContext's `app_data_dictionary`, one extension body — because
mimid's checks are about leaves and the context, and the rest of a
group is the library's business. `required_lists`, for one, needs
nothing but `AppData`.

So `GroupView: AppData` carries exactly that, and `MlsMember::group()`
returns one. It replaces four methods that stage 2a had put on
`MlsMember` directly (`leaves`, `group_app_data`, `group_app_data_ids`,
`group_extension`), which were the same reading made twice.

Keeping it off `MlsMember` is what makes it reusable: three different
things have a group view and only one of them is a member — the group a
member holds, the group an `Observer` follows without being in it, and
the tree a joiner checks before it is a member. A check written against
`GroupView` runs over all three, which is most of what stage 3 needs
before it starts.

### `StagedView`: one walk, not a method each

The staged Commit went the other way. Stage 2a gave `MlsMember` three
methods over one — `staged_leaves`, `staged_app_data`,
`staged_removes` — and every caller wanted several at once: the
did:webvh rules want the resulting leaves, the record the Commit sets
and the leaves it removes together, and each method made the backend
walk the Commit again. They are now one `StagedView`, a plain struct
of what mimid's rules read out of a Commit that is not yet merged.

It is a struct and not a trait because none of it is a question the
library answers lazily: the backend walks the Commit once and hands
back four values. A trait here would buy nothing but indirection.

`StagedView` describes the Commit alone. Every rule that compares it
with the group before it — and most do — still takes that group's
`GroupView`, because a leaf the Commit removes is not in the view: it
is in the tree the view was built from.

This is what let `didwebvh.rs` stop naming `StagedCommit`. Four rule
functions (`check_staged`, `plan`, `required_removes`,
`removes_without_app_data_update`) take a `StagedView`, and
`didwebvh`'s copy of `resulting_leaves` — the duplicate noted above —
is gone, leaving the backend's as the one implementation.

One derivation changed in the move, and it is the only place in this
stage where the new code is not a transcription of the old.
`required_removes` builds its set of vouching SCIDs from the
committer's leaf plus **the new leaf of each Update proposal**. A
`StagedView` has no proposals, so that reads "a leaf the Commit
changes that was already in the tree, other than the committer's" —
equal to the old set because RFC 9420 §12.1.2 forbids a committer an
Update of itself, so the committer's own changed leaf is always its
UpdatePath leaf, and §12.2 forbids an Update and a Remove of the same
leaf, so no Update's leaf vanishes from the view. The
Update-proposal path is the one
`the_update_proposal_fallback_commits_with_a_pending_group_context_extensions_proposal`
in `tests/didwebvh_appdata.rs` exercises, where the vouching SCID comes
from another member's Update and not from the committer.

### `ContextView`: a context is not a group

`check_staged` needs the `external_senders` of the GroupContext the
Commit leads to, which `AppData` does not carry and `GroupView` could
not supply, because the context a Commit leads to has no tree. So
`ContextView: AppData` holds what a GroupContext answers — its
dictionary, its `external_senders`, one extension body — and
`GroupView: ContextView` adds the tree. Three things are contexts
without being groups: the context a staged Commit leads to, the
GroupInfo a joiner checks, and extensions mimid has just built.

`external_senders` hands back TLS-encoded bytes rather than a parsed
sender because OpenMLS keeps an `ExternalSender`'s credential and
signature key private, which is why `didwebvh.rs` already read the
credential type out of the encoding. The seam did not make that worse;
it moved the serialization the parser was already doing behind the
trait.

### What the field flip found

Stage 2b made `Member.group` an `OpenMlsMember` and moved its 72 call
sites onto the trait. Four of them were wrong, and each was wrong in a
way only this step could show: stage 2a wrote the implementation beside
the code it would replace, so nothing exercised it.

1. **`forget_later_epochs` was a stub.** It cleared the pending Commit
   and reloaded the group. `Member::forget_later_epochs` also deletes
   the epoch key pairs, deletes each own leaf node's key pair and
   overwrites the `init_secret` with fresh randomness. Had the flip
   landed as written, mimid would have gone on answering "forgotten"
   while leaving the key material in the store. The real body, and the
   `forget` module it needs, now live in the backend.
2. **The leaf lifetime policy was never set.** `Member::from_group`
   applied `LeafNodeLifetimePolicy::Skip` to every group it built or
   loaded (decision mimid-1wgh.4.56), because OpenMLS does not store
   the policy. None of the backend's four construction paths did. They
   now all funnel through one `OpenMlsMember::from_group`, which is the
   only place a group is wrapped.
3. **`committed()` used `into_contents`, not `into_messages`.** Its
   type says each field is a TLS-encoded `MLSMessage`; `into_contents`
   hands back the bare Commit, Welcome and GroupInfo. Every Welcome the
   backend produced was missing its four-byte header. Caught by a store
   test that strips that header before parsing.
4. **`wire_proposal_ref` hashed the wrong thing.** It recomputed the
   reference from the serialized `Proposal`, with a comment claiming
   that is what RFC 9420 §5.2 defines. §5.2 hashes the proposal's whole
   `AuthenticatedContent`. The references mimid handed the hub would
   have matched nothing. The queued proposal's own
   `proposal_reference_ref()` is public after all, so it is now read,
   not recomputed.

Two of the four are the same mistake: a method written to the shape of
the signature rather than to the behaviour of the code it replaces. The
cheap guard, for stage 3 and for emls, is to port the body first and
let the old call site be the test.

The flip also needed five things the inventory had missed, each of
which is in the trait now: `GroupView::encryption_keys` (the octets are
private on a `LeafNode` and public in the member listing, and the one
caller compares them across restarts, so a per-process token would say
every leaf had changed), `CachedProposal::app_data`,
`MlsMember::pending_ratchet_tree`, a `credential` argument on `commit`
for the UpdatePath rotation of
draft-atwood-mls-didwebvh-credential-01, and `ProposalSpec::credential`
in place of a whole `LeafSpec`, which carries the credential alone so
that a credential change does not also mint the leaf a fresh GREASE
component.

Two shapes changed under the same pressure. `AppDataOp` gained
`Conflict`, because `Update` and `Remove` keyed by component id cannot
say "this Commit holds both for one component", which
mls-extensions-11 §4.7 forbids and mimid must refuse rather than
silently reduce to the last proposal; the merge that builds these is
now one function, `AppDataOp::merge`, shared by the incoming and
outgoing directions. `StagedView` gained `epoch`, `adds`, `path_leaf`
and `self_removed`, which `summarize` needed; `adds` is separate from
the no-index entries of `leaves` because an external Commit's joiner
has no Add proposal, and `self_removed` is computed from `removes` and
the reader's own leaf rather than taken from the library, because an
observer has no leaf of its own and the library's answer is about the
group the staging ran against.

`MemberError::InvalidCommit` is new, and it is the one place the
interface had to grow a signal rather than a getter. The out-of-sync
rule (decision mimid-1wgh.4.60) turns on whether a refusal happened
after MLS authenticated the message, and mimid used to read that off
OpenMLS's `ProcessMessageError::InvalidCommit`. The backend now makes
that distinction itself, and `MemberError::after_authentication()`
states the rule once: `Decode`, `UnexpectedMessage` and `Process` are
the only refusals a message can reach before its signature is checked.

### `WelcomeView`: refuse before the write

`join_welcome` was the interface's one wrong contract. Its signature
handed back a joined group, so there was no instant at which mimid
could judge the tree and the GroupContext and decline — and decision
mimid-krmn.10 requires that a group mimid refuses is never stored, so
that no half-joined group survives a crash. `member.rs` got this right
only by staging the Welcome itself and never calling the trait.

It takes a `check` now, as `commit` and `process` take their closures,
and `check` returns a value rather than `()`: the caller computes what
it needs from the view and gets it back with the group. mimid's one
caller uses that for the inviter, which only this view can name,
because the inviter is the leaf that signed the GroupInfo and is gone
once the Welcome is consumed.

The staging, the tree verification, the Welcome error mapping and the
last-resort KeyPackage dance all moved into the backend, which is
where they belonged: every one of them is a fact about how OpenMLS
stages a Welcome. The same view serves `inspect_welcome`, the
read-only path behind `welcome_sender`, `welcome_group_id` and
`welcome_details`, because the questions a client asks before
accepting an invite are the questions mimid asks before joining; only
the outcome differs.

The test for the contract is at the trait, not through `Member`: a
caller that refuses, then the assertion that no group loads *and* that
the same Welcome still joins afterwards. The second half is the one
that matters, because it proves the refusal consumed nothing — the
KeyPackage the Welcome was addressed to is still usable. `Member`'s
own test could not say whether the property came from the interface or
from the caller staging the join itself.

### `ProposalKind`: a proposal is one thing

`MlsMember::store_proposal` consumes the processed message, and mimid
checks a proposal's leaf and its did:webvh rules and drops a duplicate
*before* it stores one, so the interface had to grow a way to look
first: `MlsMember::proposal`, which hands back the same
`CachedProposal` a stored proposal reads as. One shape, so one set of
rules reads both, and `check_proposal_leaf` and
`didwebvh::check_proposal` now take it instead of OpenMLS's
`QueuedProposal` and `Proposal`. `didwebvh.rs` names no OpenMLS
proposal type at all.

Making one view serve both reshaped `CachedProposal`. It had three
loose options beside each other — `removes`, `leaf`, `app_data` — of
which `leaf` had no caller at all, and which could be set in
combinations that mean nothing. They are one `kind` now, a
`ProposalKind` whose variants are the proposals RFC 9420 §12.1 and
mls-extensions-11 define, each carrying what the rules read from it:
an Add's and an Update's leaf, a Remove's index, an AppDataUpdate's
component *and operation*, a GroupContextExtensions proposal's
`external_senders`. `removes()` and `app_data_component()` stay as
methods on `CachedProposal` because the first needs the sender: a
SelfRemove removes the sender's own leaf, which the kind does not
know.

The test for it is the echo — alice's own proposal, stored by the
library when she made it, coming back from the hub — because that is
the case the duplicate check exists for, and it also pins the two
facts the caller depends on: the view's reference is the stored one's,
and the library will happily store a second copy if asked. A Commit
over two copies would reference one AppDataUpdate and apply it twice.

### `ExternalJoinView`: a plan, not a check

The external join could not take a `check`, because mimid does not
only judge the group it is joining: it *adds* AppDataUpdates the
caller never asked for, the did:webvh record a joining device must
set, and it builds the joiner's own leaf and validates it against the
group's required lists before it goes on the wire. So `join_external`
takes a `plan` that answers with proposals and a value, and the
backend appends those proposals to the caller's before building.

Porting it proved the method, which is the point: it had an
implementation and no caller, exactly the state the four defects above
were in. It was missing five things the live path does — the
ciphersuite check, the `GroupAlreadyExists` check that stops
`finalize` writing over a stored group (bead mimid-hehk.122), the
whole tree inspection, the joiner's own leaf parameters (so every
external join would have produced a leaf with default capabilities and
no `app_data_dictionary`), and `Merge` rather than `Commit` for a
storage failure. None of that was visible while nothing called it.

`inspect_tree` is gone: the backend builds the scratch `PublicGroup`
now, because reading the group a GroupInfo describes is the library's
business, not mimid's. The second tree build is still there and still
a ponytail, for the same reason as the Welcome path: the external
commit builder exposes nothing.

`OpenMlsMember::from_mls_group` is deleted, and `member.rs` no longer
names `MlsGroup` at all.

## 6. Stage 3: `MlsObserver`

An observer is a non-member's view of one group, which the hub and
followers keep. Its errors are `ObserverError`, not `MemberError`: the
two roles refuse different things, and one shared vocabulary would
have to carry a member's Commit, send and out-of-sync failures into
code that cannot reach them. A lossy `From` between the two was the
alternative, and was rejected.

Almost all of an observer's *reading* needed no new surface.
`GroupView`, `ContextView` and `AppData` already answer every question
its rules ask, and `PublicGroup` already implemented them for stage 2.
So `MlsObserver` adds only what a non-member does differently: build
from a GroupInfo, validate without being able to decrypt, and propose
as an external sender.

`Watch<'a, S>` is `Session<'a, S, ()>`: an observer holds no signing
key, and a type alias says so without a second struct or a churn of
field accesses.

### `from_group_info`: refuse after the write, promise before it

This is the mirror image of the Welcome and external-join paths.
Those could check before the library stored anything; here
`PublicGroup::from_external` stores as it builds, so the OpenMLS
backend writes, runs the caller's `check`, and deletes again on a
refusal. The trait promises the caller an end state — nothing stored
if `check` refuses — and leaves the route to the backend. A library
that can expose a tree before committing it simply checks first.

### What the observer port found

No defect of the kind stage 2 turned up, because the methods being
ported all had live callers already: that is the whole argument for
porting a body rather than writing to a signature. What it did turn
up was missing *detail* in the seam, each caught by a test:

- `CachedProposal` had no `inline` flag. A Commit carries a proposal
  inline or by reference (RFC 9420 §12.4), and OpenMLS gives an inline
  one an internal hash that is not a ProposalRef. The first port
  reported every proposal as referenced, and
  `two_record_changes_compose_in_one_commit` failed on exactly that.
- `ProposalKind::Add` carried no KeyPackageRef, which a hub reports so
  a client can match the Add to the KeyPackage it published.
- `ProposalKind::Other` collapsed PreSharedKey, ReInit, ExternalInit,
  `app_ephemeral` and unknown types into one case. mimid's *rules* do
  not read them, but a hub's report names them, so `Other` now carries
  the `proposal_type` and the report maps the number.

Deleted as dead once the port landed: `Observer::validate`, the
observer's `to_wire`, `member::convert_sender`, and
`SharedError::Encode` and `SharedError::UnexpectedMessage`, whose only
constructor was `convert_sender`.

### Stage 3b: the two functions stage 3 left (bead mimid-xhtb.8)

Stage 3 left `check_stored_proposals` and `group_info` reading
OpenMLS's own data model through an `OpenMlsObserver::public()` hatch,
because each needed new seam surface rather than a mechanical port.
Both are done and the hatch is gone.

**Keys the uniqueness walk compares.** RFC 9420 §12.2 compares three
sets against each other: signature keys, encryption keys and init
keys. A leaf answers for the first; neither of the others could be
asked of `LeafView`, and the reason is the one
`GroupView::encryption_keys` already records — OpenMLS keeps an
HPKE key behind a type whose accessors are `pub(crate)`, and gives up
the octets only where it builds a value of its own. So the octets are
*owned* by the proposal view rather than borrowed from a leaf:
`ProposalKind::Add` now carries an `AddedKeyPackage` (leaf, reference,
`init_key`, `encryption_key`) and `Update` carries its leaf's
`encryption_key` beside the leaf. A KeyPackage *view* trait, which the
bead proposed, would have bought nothing: two of its four answers have
to be owned values anyway.

The walk's three sets are now `HashSet<Vec<u8>>` over octets, which is
what the rule means: an init key and an encryption key are both HPKE
public keys, and §12.2 compares them with each other.

The octets come out of OpenMLS through a TLS round trip, marked
`ponytail:` with bead mimid-ksrh as its upgrade. That round trip is
the one place this change could have failed silently: a length prefix
left on would make every comparison miss and the rule pass whatever it
was given, with no test failing. `a_leaf_encryption_key_is_bare_octets`
guards it against the KeyPackage's `init_key`, which OpenMLS hands
over through a public accessor, so the oracle does not share the path
under test.

**A GroupInfo's extension list.** `wire::GroupInfoExtensions` holds the
encoded `Extension extensions<V>` of a GroupInfo and answers one
question beyond its codec: `with_ratchet_tree`, which appends the
extension last, where ratchet-tree-options-02 §4 puts it. It builds
the new list by bytes — a `<V>` vector is framed exactly as
`opaque<V>` is — and then decodes it again, so the existing strict
decoder is what rejects a second `ratchet_tree` extension or tree
bytes that are not a tree. `wire::GroupInfo` now also answers
`extensions()`, which let `verify_group_info` drop a second decode of
a GroupInfo that `wire::GroupInfo` had already decoded canonically.

This is `wire` keeping its qualification from §3: the type is mimid's
own and holds only bytes, but its decoder still uses an OpenMLS type
as the oracle that the encoding is canonical, exactly as
`KeyPackageRef`, `ProposalRef` and `SignaturePublicKey` do.

### Stage 3c: the external sender's proposals (bead mimid-xhtb.9)

`propose_app_data_update` and `propose_remove` built an external
sender's proposal with OpenMLS directly. They now go through
`MlsObserver::external_proposal`, which takes an `ExternalProposalSpec`:
the sender index, the key pair as octets, the `authenticated_data` and
an `ExternalProposalKind`.

A trait method rather than a view, because this is the library *doing*
something and not mimid reading something. The signing key arrives in
the spec rather than in a `Watch`, because `Watch` is a `Session` whose
signer is `()`: the role holds no key, and an external sender's key is
not the observer's but one mimid is acting with. It is octets rather
than `MlsMember::Signer`, the associated type a member signs through,
because that key reaches mimid from its own configuration and never
passes through a library, so there is no library value to hand over.

mimid keeps the two things it already knew how to do: resolving the
`external_senders` entry, and building the empty SafeAAD
(mls-extensions-11 §4.9). The public half of the key pair goes in the
spec for that reason — mimid has already resolved the index, and a
library that resolved it again could resolve it differently, which
would sign under a sender mimid did not mean.

The AppDataUpdate operation crosses as `(ComponentId, &AppDataOp)`, the
same vocabulary `ProposalSpec::app_updates` already uses for a member's
outgoing proposal, so the backend's mapping of `Update` to its single
update and of `Conflict` to `InvalidAppDataUpdate` is the one that was
already there.

The same change dropped `LeafNodeIndex` from `observer.rs`, which was
the last OpenMLS type there that the generics stage would *not* have
parameterized: the seam spells a leaf index `u32` everywhere, so
nothing else would have taken it. One of its uses was load-bearing —
the GroupInfoTBS `signer` field (RFC 9420 §12.4.3) was TLS-encoded
through the library's `Serialize` and is now written as
`u32::to_be_bytes`. Four tests fail if that byte order is wrong, which
was checked by making it wrong.

### What is left in `observer.rs`

One OpenMLS dependency remains, and it is not a hole in the seam: the
pending Commit is held as OpenMLS's `StagedCommit` rather than as the
trait's own `Staged` type, and three calls read it directly
(`update_path_leaf_node`, `epoch`, `group_context().extensions()`).
`StagedView` already answers all three (`path_leaf`, `epoch`,
`context`), so this is the generics stage's work: it is the type
parameter that has not arrived yet, not a question the interface has
failed to answer.

`member.rs` names `StagedWelcome`, `PublicGroup` and `RatchetTreeIn`
in one place still: the two previews that read an *unverified*
GroupInfo (`welcome_group`, `group_info_details`) rather than a staged
Welcome, and so hold the library's own `GroupContext`. They store
nothing and judge nothing; they exist to show a user what an invite
claims to be.

## 6a. A pending Commit is three states, not a boolean (bead mimid-xhtb.10.3)

A Commit's UpdatePath is encrypted to the *other* members and never to
the committer, so a member applies its own Commit only from secrets it
kept when it built it. Measured on OpenMLS with two members: with the
pending Commit kept the echo of one's own Commit is accepted and the
epoch moves; with it cleared the echo is refused as invalid. Following
one's own echo therefore needs retained secrets rather than replacing
them (decision mimid-1wgh.391, `docs/design/emls-backend-coverage.md`
§5b).

Backends keep different things, and the difference is not "does a
Commit wait" but "what can be done with the one that waits":

| `PendingCommit` | Backend condition | `pending_view`, `pending_ratchet_tree` | `merge_pending_commit` |
|---|---|---|---|
| `None` | nothing waits | `None`, refuses | refuses |
| `Staged` | the staged Commit with its next epoch | the next epoch | merges |
| `EchoOnly` | the Commit's secrets, no staged epoch | `None`, refuses | **refuses** |

`EchoOnly` is reached only by processing the delivery service's echo of
the Commit through `MlsMember::process`. OpenMLS never reports it: it
stores the staged Commit, so a reload finds it whole. emls reports it
after a reload, because what it persists is `UnmergedCommit` — the
confirmation tag, the seed and the echo key — while its `StagedCommit`
has private fields, no public constructor and no codec, and so cannot
be rebuilt. The backend's own store answers the question:
`emls::state::PartKey::UnmergedCommit` is public, which is what emls's
`restart.rs` asserts on from outside the crate.

The reason this is a three-state enum and not a second boolean is that
the two existing callers want different questions, and a boolean let
them share an answer that is wrong for one of them:

- `Member::commit` refuses while a Commit waits (bead mimid-hehk.90).
  It wants `is_waiting`: a Commit reachable only by its echo is still
  outstanding, and building over it would strand it.
- `Member::merge_pending_commit` wants `is_mergeable`. In `EchoOnly` it
  refuses rather than succeeding quietly, because succeeding would
  record an epoch the group is not in — which is the failure bead
  mimid-hehk.90 was filed for.

`Member::has_pending_commit` keeps its name and means `is_waiting`, so
the agent's existing accounting is unchanged and correct for either
backend. Nothing in the workspace can produce `EchoOnly` until the emls
backend lands, so its contract is tested on the type and its absence is
tested on the group (`member_pending_tree`).

## 6b. Both backends are compiled, and the feature that said so is gone (bead mimid-xhtb.3.1)

The `emls` feature on mimi-mls was additive, as every cargo feature
must be: it compiled `backend::emls` beside `backend::openmls` and left
`DefaultBackend` naming OpenMLS. Turning it on in a build that wanted
OpenMLS must not take OpenMLS away, and with features that is not a
choice the author gets to make.

The feature is gone as of 2026-12-30, and emls is a plain dependency.
Decision mimid-1wgh.405 made emls the parser for every MLS structure
mimid reads; `wire` reads them, and `wire` is in every build and cannot
be feature gated, so emls is in every build. A feature that could not
be turned off is a lie, so it went rather than stayed. What section 2
accepted as the cost of the oracle tests -- both dependency trees in
one build -- is now simply the cost, paid by every build. It is a small
one: emls pulls emls-codec, emls-crypto's traits, thiserror and subtle,
and no crypto backend, since emls-crypto-rustcrypto is a separate crate
mimi-mls does not take.

What this still does not do is run mimid *on* emls, and the obstacle is
not the seam. `wire`'s codecs, `label`, `identity` and `didwebvh` still
name OpenMLS directly. Those are the parts of mimi-mls that are the
spec rather than the library, and section 3 says they should name no
library at all. In `wire` those uses are lighter than the count
suggests, as section 6d records: the wire types hold bytes, not library
values, and OpenMLS is the validator rather than the representation.
Until they are moved, choosing emls would choose a backend for the
group while the codecs, the labelled crypto and the credential rules
around it stayed on OpenMLS, which is not a second implementation of
anything -- it is one implementation wearing two names, and a
differential test over it would prove nothing.

This section used to end "that move is not in bead mimid-xhtb.3's plan
and has no bead yet". It has one: mimid-xhtb.11.6, which unwinds `wire`
onto emls's types and is what .405 asks for. `backend/emls.rs` already
pairs eight wire types with their emls counterparts in its `proved_by!`
map, written for the differential tests; .405 turns that map from a
list of things to compare into the list of things to replace.

`backend::emls` also carries the one agreement the two libraries must
already keep -- the code point of RFC 9420 suite 1, which mimid fixes
and which a KeyPackage written by one backend and read by the other
must agree on -- asserted on the code point rather than on the
constant's name, which the two spell differently.

## 6c. emls's state is a part table, and mimid keeps three of its rules (bead mimid-xhtb.3.2)

OpenMLS brings its own SQLite storage, so section 4's `MlsState` for it
is mostly a matter of handing `openmls_sqlite_storage` the caller's
connection. emls brings none: it is sans-I/O, computes a new state and
a `Changes` naming the parts that differ, and the caller writes them.
So mimid writes the schema — two tables, `emls_group_parts` keyed
`(owner, group_id, part)` and `emls_key_packages` keyed
`(owner, reference)` — and `EmlsState::apply` is the whole storage
layer. It runs each statement on the caller's connection and opens no
transaction, as section 4 requires of both backends.

That makes mimid responsible for three rules emls states but cannot
enforce, because emls cannot see the store:

1. **An erased part is deleted.** `Changes::erase` is forward secrecy,
   not housekeeping.
2. **A new group's ID must be free** (RFC 9420 §12.4.3.1): changes with
   no `base_version` are a whole new group, and this owner must hold no
   parts under that ID.
3. **A write names the version it was prepared from.** Two operations
   prepared from one state and both written would have the second undo
   the first, and the group's next message would reuse a key and a
   nonce. A mismatch is `VersionConflict`, reached as the source of
   `Error::StoreWrite`.

Rule 3 is only as atomic as the caller's transaction: the check and the
writes are one unit when the caller has one open, which is why
`StoreOf`'s callers do. On the OpenMLS side there is no counterpart,
because OpenMLS's storage holds no version and offers no such check,
which is itself a difference worth knowing before the differential
tests run.

The tests for this do not write out an expected table. They apply the
same `Changes` to the SQL store and to a `BTreeMap` through emls's own
`Changes::apply_to`, which is how emls documents a part store, and
require the two to agree. A rule mimid gets wrong shows up as a
difference from emls's own answer, and so does a rule emls changes
under us.

## 6d. A wire type holds bytes, so a second library only has to agree (bead mimid-xhtb.3.3)

`wire`'s types hold `bytes: Vec<u8>`, the exact encoding they were
decoded from, plus the fields mimid reads out of it: `Welcome` keeps
its `new_member_refs`, `GroupInfo` its extensions and whether a ratchet
tree is among them, `MLSMessage` its wire format, content type, group
ID and the rest, and the `opaque_wire_type!` newtypes keep nothing but
the bytes. None of them holds a library's value. A library appears in
two jobs instead: as the decoder that proves the bytes canonical, and
as the thing that pulls those extracted fields out.

That is why a second library needs no second set of wire types.
`backend::emls::codec::ProvedBy` pairs a wire newtype with the emls
structure for the same RFC 9420 definition — eight so far: MLSMessage,
KeyPackage, Welcome, GroupInfo, Credential, Capabilities,
ExternalSender, RequiredCapabilities — and `canonical::<W>(bytes)` puts
the bytes to emls and asks the same question `decode_canonical` asks
OpenMLS. emls answers it itself: `decode_from_read` re-encodes every
value and refuses input its encoding does not reproduce.

The byte budget is the input's own length. `emls_codec` offers a
compile-time bound (`TlsValue`) and a run-time one
(`read::decode_from_read`); AGENTS.md asks for a limit computed from
what it guards rather than a fixed number, and here that is the bytes
in hand.

What this buys now is evidence. The mlswg vectors in
`tests/fixtures/mlswg` come from the working group, outside both
libraries, so neither is the other's oracle: `tests/wire_emls.rs` puts
all 21 of them to emls — three ciphersuites of KeyPackage, Welcome,
GroupInfo, three PublicMessages and a PrivateMessage, framed and
unframed — and emls accepts every one as exactly one canonical value,
agreeing with OpenMLS throughout. It refuses every truncated prefix,
refuses a trailing byte, and refuses a Welcome offered as a KeyPackage,
so the pairings are checked by the vectors rather than taken on trust.

What it does not buy is a production path: `wire` still calls OpenMLS,
because the field extraction in job two has not moved. That is bead
mimid-xhtb.11, and this section is why it is a smaller job than its
file counts suggest.

## 6e. The views over emls are a projection, because emls keeps no bytes (bead mimid-xhtb.3.4.1)

The OpenMLS backend implements `LeafView`, `GroupView`, `ContextView`
and `CredentialView` on OpenMLS's own types, borrowed out of the group.
§5 argued for that: a wrapper would have to be stored somewhere to be
borrowed, and the tree is walked as `&dyn LeafView`, so a newtype would
mean a Box per leaf for nothing.

That is not available over emls, and exactly one method is the reason.
`CredentialView::credential_content` returns the credential's bytes *as
received*, because mimid signs and hashes what it was given and never a
re-encoding (AGENTS.md). OpenMLS has those bytes to hand back: its
`Credential` is a type code and an opaque `serialized_content` it never
looks inside, which is also why it needs every credential, known type
or not, to be a type code followed by an `opaque<V>`. emls keeps the
decoded value instead — a `Credential` enum of `Basic`, `X509` and
`Other` — and neither its `LeafNode` nor its `PublicTree` retains the
encoding any of them came from. There are no received bytes here to
borrow, and a re-encoding cannot be returned as `&[u8]` from `&self`
because it is a temporary. Something must own it.

So `backend::emls::view` owns it: `Leaf`, `Context` and `Group`, built
in one pass over the tree and the GroupContext extensions, each holding
what the traits answer. The cost is a copy per view rather than a copy
per call, on values that are built, read and dropped inside one check.

### What the guarantee becomes

It changes shape, and the change is the whole of what was decided here.
On OpenMLS it is *we kept the bytes*. On emls it is *the decoder
refuses anything else*. emls's `messages` module states its decoding is
lossless — re-encoding any value it decoded yields exactly the input
bytes — and names computing signatures and hashes over received
structures by re-encoding as what that property is for. It is not only
prose: every value read through `emls_codec`'s `read` is re-encoded
during decoding and refused if the encoding does not reproduce the
input, which §6d put to all 21 working-group vectors.

Two consequences mimid depends on, both pinned by tests beside the
code: a credential emls decoded re-encodes to the bytes it was decoded
from, and a credential emls would read differently from OpenMLS is one
it refuses rather than one it reports differently.

Mark decided this on 2026-12-27, against two alternatives. Changing the
trait to return `Vec<u8>` would put an allocation on every call of the
OpenMLS path, which has none today, and would weaken a contract that is
exact for the shipping backend in order to accommodate the other one.
Asking emls to retain each credential's encoding would cost memory on
every leaf of every group, in every program using the library, to serve
one mimid method.

### One path for all three variants

`credential_parts` re-encodes the whole credential and reads it as
OpenMLS models one: two bytes of type code, then an `opaque<V>` body.
That is not a shortcut around emls's three variants — it is the only
way the two backends can be held to the same answer, since OpenMLS has
no other model of a credential and `credential_content`'s contract is
written in its terms. For `basic` the body is `identity<V>`, so the
content is the identity; for `x509` it is `Certificate chain<V>`, so
the content is the chain without its own length, which is what
`x509::X509Credential::from_content` parses. Two tests decode the bytes
emls wrote with OpenMLS and require the same content back, so the
claim is checked against OpenMLS rather than against this reasoning.

An empty content is the fail-closed answer in two cases, both tested: a
credential too large to re-encode, which one emls decoded cannot be,
and a credential whose body is not an `opaque<V>`. The second is
reachable only through an add-on credential type whose registered emls
parser reads some other shape — and such a credential is one OpenMLS
could not have read at all. mimid registers no such parser today, so
emls refuses a `did_webvh` credential outright rather than reaching
this branch; giving it one is part of bead mimid-xhtb.11, and that is
where the two libraries' readings of an add-on credential's body have
to be lined up.

### Where the two still differ

`ContextView::group_extension` is defined for the extensions mimid
encodes itself, and OpenMLS can only answer for those: it hands back an
`Extension::Unknown` body and has parsed everything else into a type of
its own. emls keeps every extension's `extension_data` opaque, known
types included, so it answers for more extension types than OpenMLS
does. Inside the contract's stated scope the two agree, and mimid's one
caller asks for `required_wire_formats`, which neither library knows.

## 7. Limitations

- Nothing here is proven until a second backend exists: a contract with
  one implementation is a description of that implementation until
  another one meets it. The guard against that is the inventory, which
  was written from emls's API rather than from OpenMLS's.
- The interface says nothing about an engine's internal concurrency, and
  mimid does not need it to: every call is made under the agent's write
  gate or the hub's per-room turn.
