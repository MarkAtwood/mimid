# Installing mimid

This guide builds the three binaries from source and gets a minimal system running: one provider, one user's agent, and optionally the IRC front end in its own process. It is for the person installing the software. After this:

- the user of the agent follows [agent.md](agent.md) for clients, app passwords, rooms and the agent's configuration;
- the provider's operator follows [operating.md](operating.md) for every server setting, federation, TLS, retention and the admin commands;
- a developer starts at [development.md](development.md).

The supported distribution is OCI images for the three programs; no native OS packages, installer or service units are planned. The images are not published yet: until they are, build from source as below. There is no minimum supported Rust version: mimid builds with the latest stable Rust only.

## Build and install the binaries

From the repository root:

```sh
cargo build --release --workspace
```

The programs are:

| Binary | What it runs |
|---|---|
| `target/release/mimid` | The provider server and its `mimid admin` client |
| `target/release/mimid-agent` | The agent for one user or several users of one provider, and its command-line management commands |
| `target/release/mimid-irc` | The IRC front end outside the agent's process |

Copy them to a directory on `PATH`, for example:

```sh
install -d ~/.local/bin
install -m 0755 target/release/mimid target/release/mimid-agent target/release/mimid-irc ~/.local/bin/
```

The examples below assume `mimid`, `mimid-agent` and `mimid-irc` are on `PATH`.

## 1. Start the provider

Write a server configuration. [operating.md](operating.md#example-one-provider) has a complete one-provider example; its [Starting](operating.md#starting) and [The configuration file](operating.md#the-configuration-file) sections explain the required keys. Then run:

```sh
mimid <server.toml>
```

To create the account and token below, the configuration needs `local_listen`, which `mimid admin` uses. Set `local_token` as well on a host where other people have shells.

Make the user's account and a live-stream token on the server host:

```sh
mimid admin server.toml add-user mimi://a.example/u/alice
mimid admin server.toml token mimi://a.example/u/alice | jq -r .token > server-token
chmod 600 server-token
```

`mimid admin ... token` prints a JSON object, `{"token": "..."}`. The agent's `token_file` must hold the bare token; whitespace around it is ignored. `mimid admin` needs the running server's `local_listen`, and its `local_token` if it has one. All admin commands are in [operating.md](operating.md#the-admin-commands).

## 2. Start the user's agent

Give the user a configuration file. The required shape is:

```toml
server_url = "https://mimi.a.example"
user_uri = "mimi://a.example/u/alice"
token_file = "/home/alice/.config/mimid-agent/server-token"
state_dir = "/home/alice/.local/state/mimid-agent"
listen = "127.0.0.1:8484"
```

Put the token made above in `token_file`. The full configuration reference, including `[jmap]`, `[irc]`, TLS and multi-user operation, is in [agent.md](agent.md#the-configuration-file); [its example](agent.md#example) is a complete one-user file. Then run:

```sh
mimid-agent <agent.toml>
```

On first start the agent creates `state_dir` and writes its own local-client token, `<state_dir>/agent-token`, mode 0600. This is not the server token. A JMAP Chat client connects to `http://127.0.0.1:8484/.well-known/jmap` with that token as `Authorization: Bearer <token>`; an IRC client sends it as the server password (`PASS`). For TLS listeners, app passwords and client setup, see [agent.md](agent.md).

For an IRC client, the agent can make a per-device app password and print the client's settings, including a QR code for Goguma when a TLS listener is configured:

```sh
mimid-agent <agent.toml> setup goguma phone
```

The client name may be `goguma`, `weechat`, `irssi`, `hexchat`, `halloy`, `thelounge` or `generic`; the device name is the app-password name to make.

To connect that client to the agent itself, add an empty `[irc]` table to the configuration and restart: it listens on `127.0.0.1:6667` by default. A client on another device needs `[tls]` and `[irc] listen_tls` as well; [agent.md](agent.md#irc) has both. `setup` makes the app password and prints the settings; it does not start a listener.

## 3. Optional: run IRC in its own process

The agent's `[irc]` server is enough for most setups. To run IRC as `mimid-irc` instead, turn on the agent's front-end socket:

```toml
[frontend]
enabled = true
```

`[frontend]` needs an agent restart. Then give `mimid-irc` its own configuration and state directory, pointing `socket` at the agent's `<state_dir>/frontend.sock` and `credential_file` at the agent token or an app password, and run:

```sh
mimid-irc <mimid-irc.toml>
```

Its configuration, credentials, TLS files and multi-instance rules are in [agent.md](agent.md#irc-out-of-the-agents-process-mimid-irc). The agent must be running when `mimid-irc` starts; afterwards either may restart on its own.

## Supervision and files

No service unit is supplied. Run each program under the supervisor of your choice: SIGINT and SIGTERM stop all three, SIGHUP reloads `mimid-agent` and `mimid-irc`, and the state directories must be private. `mimid` has no configuration reload; do not send it SIGHUP. See [Starting and stopping](agent.md#starting-and-stopping) and [Stopping](operating.md#stopping) for the signal behaviour, [Files](agent.md#files) for the agent's state, and [Files](operating.md#files) for the server's database, blobs and secrets. Back up the server's database and blobs together, and an agent's `mimid.sqlite` files with that agent stopped.
