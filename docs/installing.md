# Installing mimid

This guide covers the local OCI image build for testing and the source build that gets a minimal system running: one provider, one user's agent, and optionally the IRC front end in its own process. It is for the person installing the software. After this:

- the user of the agent follows [agent.md](agent.md) for clients, app passwords, rooms and the agent's configuration;
- the provider's operator follows [operating.md](operating.md) for every server setting, federation, TLS, retention and the admin commands;
- a developer starts at [development.md](development.md).

The chosen supported distribution is OCI images for the three programs; no native OS packages, installer or service units are planned. **The images are not published yet.** Until they are, the supported path is the source build below; the local image build is here for testing and release preparation. There is no minimum supported Rust version: mimid builds with the latest stable Rust only.

## OCI images: local build only

Nothing in this section is a `podman pull` or `docker pull` instruction: no image or tag has been pushed.

### Names, tags and platforms

The chosen registry is GitHub Container Registry, in the `ghcr.io/markatwood` namespace. These are the chosen names for future publication; this repository has not pushed any image under them.

| Image | Program |
|---|---|
| `ghcr.io/markatwood/mimid` | provider server and admin client |
| `ghcr.io/markatwood/mimid-agent` | user agent |
| `ghcr.io/markatwood/mimid-irc` | IRC front end |

A release from package version `X.Y.Z` will be tagged `vX.Y.Z`, and each build will also be tagged `sha-<full git commit>`. Both identify immutable source and version inputs; neither is moved. There is no `latest` tag in this policy, so a command always names what it runs. Local builds use `localhost/mimid:dev`, `localhost/mimid-agent:dev` and `localhost/mimid-irc:dev`.

The intended release platforms are `linux/amd64` and `linux/arm64`, as a multi-architecture manifest per image. The Containerfile's base references are multi-platform indexes. A local build without `--platform` builds the host architecture; the smoke script does not claim to test another one. Producing and pushing the release manifests is a separate, not-yet-done release task.

### Build the three images

From the repository root, with Podman:

```sh
rev=$(git rev-parse HEAD)
for target in mimid mimid-agent mimid-irc; do
  podman build -f Containerfile \
    --target "$target" \
    --build-arg IMAGE_VERSION=0.1.0 \
    --build-arg IMAGE_REVISION="$rev" \
    -t "localhost/$target:dev" .
done
```

With Docker, use `docker buildx build --load` in place of `podman build`; with Buildah, use `buildah bud --layers`, so the second and third builds reuse the builder. The other arguments are the same. The build targets share one builder stage, which compiles all three binaries once and reuses it for the three small runtime images.

The Containerfile uses a digest-pinned Rust 1.100.0/bookworm builder and a digest-pinned distroless `cc-debian12:nonroot` runtime, and builds with `cargo build --release --locked`. It copies only the manifests, lock file, license, notice and crate sources. It has no token, password, configuration, state or private-key input, and the final images contain no shell or package manager. Their default user is UID/GID 65532 (`nonroot`).

The first build downloads the base images and Cargo dependencies. After that, an offline rebuild uses the same command with `--network=none` and the engine's never-pull option (`--pull=never` for Podman, `--pull=false` for Docker Buildx, `--pull-never` for Buildah). Cargo's registry and git caches are build-cache mounts, not image layers.

### Smoke-test them

The programs take configuration paths, not `--help`. Their smoke check is a no-argument run, which prints usage and exits nonzero without opening state or a listener:

```sh
./tools/oci-smoke.sh podman   # Podman and Buildah builds
# ./tools/oci-smoke.sh docker # Docker buildx builds
```

The script checks that every image's configured user is 65532, runs it with networking disabled, and requires the expected usage line. A successful service start with no configuration would fail the test.

### Run a locally built image

The entrypoint is the program itself. Pass the configuration path and mount every file that configuration names; no configuration, token or state is baked in. A local Linux example for `mimid`, with rootless Podman and host networking so a loopback listener in the file stays on the host's loopback:

```sh
install -d -m 0700 "$HOME/mimid-oci/server"
cp server.toml "$HOME/mimid-oci/server/config.toml"
# In that copy, use container paths, for example:
#   database = "/var/lib/mimid/mimid.sqlite"

podman run --rm --network=host \
  --userns=keep-id --user "$(id -u):$(id -g)" \
  -v "$HOME/mimid-oci/server:/var/lib/mimid" \
  -v "$HOME/mimid-oci/server/config.toml:/etc/mimid/server.toml:ro" \
  localhost/mimid:dev /etc/mimid/server.toml
```

Here `--user` is the non-root host user, mapped by `--userns=keep-id`, so the bind-mounted state and configuration stay accessible and the process does not run as container root. With Docker, omit `--userns=keep-id`. On an SELinux host, add `,Z` to the bind mounts. In a bridge network instead of `host`, set the program's listen address to `0.0.0.0` and publish only the intended ports; that exposes the service beyond loopback, so configure authentication and TLS as the program's documentation requires.

The other two have the same shape. Put each configuration's `state_dir`, `token_file`, `socket` and `credential_file` at the container paths in its mounts:

```sh
# mimid-agent: agent.toml sets
#   state_dir = "/var/lib/mimid-agent"
#   token_file = "/run/secrets/mimid-agent-token"
podman run --rm --network=host \
  --userns=keep-id --user "$(id -u):$(id -g)" \
  -v "$HOME/mimid-oci/agent:/var/lib/mimid-agent" \
  -v "$HOME/mimid-oci/agent.toml:/etc/mimid-agent/agent.toml:ro" \
  -v "$HOME/mimid-oci/server-token:/run/secrets/mimid-agent-token:ro" \
  localhost/mimid-agent:dev /etc/mimid-agent/agent.toml

# mimid-irc: irc.toml sets
#   state_dir = "/var/lib/mimid-irc"
#   socket = "/run/mimid-agent/frontend.sock"
#   credential_file = "/run/mimid-agent/agent-token"
podman run --rm --network=host \
  --userns=keep-id --user "$(id -u):$(id -g)" \
  -v "$HOME/mimid-oci/irc:/var/lib/mimid-irc" \
  -v "$HOME/mimid-oci/irc.toml:/etc/mimid-irc/irc.toml:ro" \
  -v "$HOME/mimid-oci/agent:/run/mimid-agent" \
  localhost/mimid-irc:dev /etc/mimid-irc/irc.toml
```

The default image user also works: prepare the mounted files for UID/GID 65532, for example with `podman unshare chown -R 65532:65532 <directory>`, and omit `--userns` and `--user`. The directories must remain private; the programs refuse state that other users can reach.

The container examples use host networking for simplicity. They do not change the configuration guidance: `mimid` uses [operating.md](operating.md), `mimid-agent` uses [agent.md](agent.md), and `mimid-irc` uses [agent.md's IRC section](agent.md#irc-out-of-the-agents-process-mimid-irc).

## Build and install the binaries from source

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
