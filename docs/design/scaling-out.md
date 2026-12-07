# Scaling out: room-family shards

Design note, 2026-12-06. Not built, and not needed for a reference
implementation. It records how mimid would grow past one host, so that
work done meanwhile does not close the door. Bead mimid-1wgh.6.96.

## What can be split, and what cannot

MIMI between providers is HTTPS: each operation is a POST of a binary
body to a path that names what it is about (`/v1/update/{roomId}`,
`/v1/submitMessage/{roomId}`, `/v1/notify/{roomId}`,
`/v1/keyMaterial/{user}`), authenticated per request by an RFC 9421
signature or a client certificate. Nothing ties one request to the
next, so a front tier can terminate TLS, authenticate the provider and
apply admission (decision mimid-1wgh.361) on any number of hosts.

MLS is not a transport; it is a message format and a state machine each
member runs. The hub's part has one hard rule: within a room everything
is ordered, and the first valid Commit for an epoch, in the hub's order,
wins (protocol-07 §5.3). So every request for one room must be decided
by one owner at a time. Rooms are independent of each other, which is
what makes them the unit of sharding. Since mimid-1wgh.6.85 the hub
already works this way inside one process: one lock per room.

## The shape

- **Front tier, stateless.** TLS, provider authentication, admission,
  the directory. Any number of copies.
- **Hub tier, sharded by room family.** A room family is a room and its
  parent-dependent rooms: room-policy-04 §5 puts a parent-dependent
  room "always ... on the same Hub as the parent room", and its subset
  and cascade rules (decision mimid-1wgh.362) are checked across the
  family, so the family is the unit that moves. N hub hosts each hold M
  families.
- **Follower tier, sharded by user.** KeyPackages, consent and each
  user's delivery queue are per user; `keyMaterial` names the user in
  its path. It scales apart from the hub tier.
- **Fanout** goes with the room shard that produced the message, one
  worker per destination domain (decision mimid-1wgh.359).

## Placing families: a directory, packed by load

Families are placed by a routing table, room family to hub host, that
the front tier consults with the room ID from the path. A hash of the
room ID would be simpler, but a hash cannot pack and cannot move one
family on its own.

Pack by load, not by size: a large silent room costs little and a
small busy one a lot. A family's weight is roughly its Commit rate plus
its message rate times its fanout destinations, with member count as a
second weight for memory and Commit cost. The weights come from
measuring each family (a future admin view), and the packing is a
knapsack over hub hosts, redone when the weights drift.

## Moving a family

Rebalancing means migrating live rooms: hold the family's room locks,
hand its state to the new host (each room's MLS group snapshot, its
stored history and request record, its fanout outbox), change the
routing entry, release. Peers see nothing: they address a room by its
URI and the provider's public domain does not change, since the shards
sit behind one name. A hub whose domain changed would break every
peer's view of its rooms; that is the reason the shards must stay
behind one domain.

## On managed services

Mark 2026-12-06: at that scale the hub hosts would not each carry a
SQLite file; they would lean on managed queues, caches and databases
(SQS, Valkey, RDS or DynamoDB), which turns them into thin, CPU-bound
workers and moves the cost into those services. The protocol's rules
map onto them closely:

| MIMI need | Managed fit |
|---|---|
| The first valid Commit per epoch wins (protocol-07 §5.3) | A conditional write, "insert (room, epoch) if absent": the ordering rule is a compare-and-set, durable when it succeeds, so "accepted means durable" comes with it |
| Per-(room, destination) ordered fanout | A FIFO queue whose message group is room plus destination: ordered within a group, groups in parallel, dead-letter queues for a peer that is down |
| A room family's owner, and moving it | A lease in a cache or the database; a move is a lease handed over |
| The agent's live stream | Publish-subscribe on the user's channel, so a connection can land on any front host |
| One fixed-membership room per set of users (room-policy-04 §5) | A unique key: one conditional insert |
| Room summaries for the cross-room rules (decision mimid-1wgh.362) | A small shared read from the cache or the database |

What stays hard either way: one room is still one ordered stream,
retention is where the bill grows, and a room's ordering point lives in
one region.

## Limits

- One room cannot be split. Its ceiling is what one host can do for it;
  measured 2026-12-06 (mimid-1wgh.6.85), a 1024-member room's Commit
  takes about 27 ms median on one host, which is ample for chat.
- One rule is global: room-policy-04 §5 allows one fixed-membership room
  per set of users. Across hubs that needs a small shared index, or a
  placement rule that puts such rooms by their user set.
- The agent's live stream is a long-lived WebSocket, not REST: each
  user's connection must reach that user's follower shard, or pass a
  publish-subscribe layer.

## Uncertainties

- How to hand over a room's MLS group snapshot between hosts without a
  window in which neither owns it, and what a request arriving in that
  window is answered (a 429 with a short Retry-After, as decision
  mimid-1wgh.361 answers overload, is the likely answer).
- Whether the follower tier's per-user state can be moved the same way
  without the user's agent noticing more than a reconnect.
