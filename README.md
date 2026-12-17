# mimid

A Rust reference implementation of IETF MIMI (More Instant Messaging Interoperability) over MLS (RFC 9420). It implements the latest MIMI drafts as written, with enough product around them to be a usable chat system. It is a work in progress, not ready for production use.

mimid has three programs:

- `mimid`, the provider server: accounts, the hub and follower roles, attachment storage and the live stream its users' agents connect to;
- `mimid-agent`, the client daemon: MLS keys and rooms for one user on one device, or for several users of one provider, a local JMAP Chat endpoint and an optional IRC server;
- `mimid-irc`, the IRC front end as a separate program, for when IRC should be supervised apart from the agent.

mimid ships no UI of its own (decision mimid-1wgh.38): use a standard JMAP Chat client or a stock IRC client.

## Choose your guide

| You want to | Read |
|---|---|
| Use mimid: run your agent, connect a chat client, manage app passwords, rooms and devices | [docs/agent.md](docs/agent.md) |
| Install the binaries and get a server, an agent and optionally `mimid-irc` running | [docs/installing.md](docs/installing.md) |
| Operate a provider: configuration, federation, TLS, retention, admission, admin commands, backups | [docs/operating.md](docs/operating.md) |
| Develop mimid or another implementation: architecture, drafts, crates, build and test, design notes, interop tools | [docs/development.md](docs/development.md) |

Before federating a provider with anyone, read [Known weaknesses and gaps](docs/operating.md#known-weaknesses-and-gaps). In particular, provider authentication has not been deployed or tested with another implementation, a BasicCredential's only authority is its provider, and peers come from configuration rather than DNS discovery.

The main operational limits are a 4 MiB provider request/response cap, which bounds room size ([room size](docs/operating.md#room-size)), seven days of message retention by default ([message retention](docs/operating.md#message-retention)), and deletion of every uploaded attachment after 30 days by default (`blob_lifetime_secs` in [docs/operating.md](docs/operating.md#top-level-keys)).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Versions before the relicensing were published under AGPL-3.0-only.
