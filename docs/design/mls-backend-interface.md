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
- `wire/`: the message types and their codecs, including the
  SemiPrivateMessage, ratchet-tree-options and `app_data_dictionary`
  shapes. These are the drafts written out; an engine does not get to
  have an opinion about them. One qualification, found while porting the
  store: the types are mimid's own, each holding `bytes: Vec<u8>`, but
  `opaque_wire_type!` builds the decoders of `KeyPackageRef`,
  `ProposalRef` and `SignaturePublicKey` around
  `decode_canonical::<T, R>` with an OpenMLS `T` as the oracle that the
  encoding is canonical. Nothing about the types changes with the
  backend; those three decoders need a canonical check that does not
  name OpenMLS, which is a stage 2 question and not a store one.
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

## 5. Limitations

- Nothing here is proven until a second backend exists: a contract with
  one implementation is a description of that implementation until
  another one meets it. The guard against that is the inventory, which
  was written from emls's API rather than from OpenMLS's.
- The interface says nothing about an engine's internal concurrency, and
  mimid does not need it to: every call is made under the agent's write
  gate or the hub's per-room turn.
