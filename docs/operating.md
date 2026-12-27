# Running the mimid server

This is the operator's guide to `mimid`, the provider server. [installing.md](installing.md) builds the binaries and starts a first server; [agent.md](agent.md) is the guide for the users running `mimid-agent` and `mimid-irc`; [development.md](development.md) is for work on mimid itself.

mimid is a work in progress and not ready for production use. Read [Known weaknesses and gaps](#known-weaknesses-and-gaps) before you federate with anyone.

## Known weaknesses and gaps

### Deliberate weaknesses

These are deliberate in the current version:

- **Provider authentication is partial.** Providers prove who they are with RFC 9421 request signatures, under keys configured per peer or published in DNS at `<selector>._mimi.<domain>` (draft-atwood-mimi-provider-auth-00; `[provider_auth]` in the configuration; `mimid admin <config> provider-key` prints this server's key and its DNS record). DNS keys are looked up with DNSSEC validation, so the resolvers in `dns_servers` must pass DNSSEC records through. A peer's TLS client certificate authenticates it when its path validates against a CA configured in `pkix_anchors` and it names the peer's domain as a SAN dNSName, or when it matches DNSSEC-secure TLSA records the peer publishes at `_mimi._client.<domain>` (DANE; on unless `dane = false`; usages DANE-EE and DANE-TA only); the certificate reaches mimid from its own TLS listener (`[tls]`) or from a trusted proxy (`[trusted_proxy]`). mimid presents its own client certificate only to the peers named with `client_certificate = true` (or given their own `identity`); setting `[peer_tls.identity]` alone presents it to nobody, because offering a certificate a peer does not trust kills the handshake before HTTP and hides the signature that would have worked (decision mimid-75nk.14). A peer set to `observe` is let through unauthenticated. protocol-07 requires mutually authenticated TLS; mimid has both halves, but they haven't been deployed or tested with a peer yet, so it doesn't claim conformance.
- **BasicCredential by default.** A client's credential is a BasicCredential holding its user's MIMI URI, so the user's provider can claim any identity for its own users; mimid offers them no protection against a malicious provider. In the terms of draft-barnes-mimi-identity-arch-04 §6: the end-to-end protocol is MLS (RFC 9420); there is no revocation; and the only authority behind such a leaf is, implicitly, the provider of the URI's domain. The credential-to-domain rule is open in mimi-protocol#159. A user can instead use a did:webvh credential (draft-atwood-mls-didwebvh-credential; `[did_webvh]` in the agent's configuration): the user's own keys sign the log that authorizes each device, members pin the user's DID on first sight and flag a change, and a revoked device is removed from every room. That protects against the provider only from first contact on.
- **Peers come from configuration**, not DNS discovery.

### Known gaps

Not deliberate; each is being fixed:

- Two devices of one user can't share a group with stock mls-rs, which refuses two leaves with the same BasicCredential. Epic mimid-4lp4.
- A user's new device joins only rooms another device of the user accepted, and only after that device has synced once since accepting; the record is the Chat's `privateMetadata` on the user's server (decision mimid-1wgh.63).
- Leaving a room removes all of the user's devices from it; leaving on one device only is not offered. Bead mimid-pv2k.
- A member removed because its app lacks AppDataUpdate gets an in-chat notice, but this is not yet tested end to end through a hub. Bead mimid-4lp4.4.
- The server deletes every uploaded attachment 30 days after upload (`blob_lifetime_secs`), whether or not anyone has fetched it, since it can't read the messages that name it. Decision mimid-1wgh.67.

## Starting

```sh
mimid <config.toml>
```

The one argument is the configuration file. `mimid` reads it, opens the database, binds its listeners and logs `mimid listening` (event `server_listening`) once it serves. Any error in the configuration stops it before it binds anything.

Opening the database also moves any device bound before commit 90849d97 to the client ID it has now. Its row, KeyPackages and claims move, and the live stream's `ListClients` lists it under the new ID only. Until it moves, such a device cannot create a room. The move is logged once as `store_client_ids_moved`, with the count; a later start finds nothing to move.

Environment variables:

| Variable | Values | Default | Meaning |
|---|---|---|---|
| `RUST_LOG` | a `tracing` filter, such as `info` or `mimid_server=debug,info` | `info` | Which log events are written. The WebSocket layer is always capped at `debug`: its TRACE frames carry the live stream's bearer token, so `trace` does not write them. |
| `MIMID_LOG_FORMAT` | `text` or `json` | `text` (also when unset or empty) | The format of the log on standard output. `json` writes one JSON object per line, with the event's stable name in `event`, and `level`, `target`, `message`, `fields` and `spans`. Any other value stops `mimid` at startup. |

The text format does not show event names; use `json` if you need them, for example to alert on `shutdown_grace_expired` or `welcome_too_large`.

Twenty-one events are rate limited, because they fire once per item on a path whose volume a sender or a peer decides: `accept_failed` (WARN: the protocol listener could not accept a connection for a reason other than that connection's, most often because the process is out of file descriptors; it waits a second, or until one of its connections ends, before accepting again), `fanout_delivery_refused`, `catch_up_refused`, `group_info_too_large`, `welcome_too_large`, `did_webvh_log_rewritten` (WARN: a `did_webvh` credential's log differs in an earlier entry from one already verified for its SCID and ending in the same entry), `fanout_sequence_ignored` (WARN: a peer hub's `mimi-fanout-sequence` header does not parse, so the delivery is taken as if it had none and its position is not compared), `fanout_outbox_full` (WARN: a destination is at its [outbox cap](#the-fanout-outbox-cap), so a fanout was kept for catch-up but not queued for it; the line names the `domain`), `fanout_outbox_near_full` (WARN: a destination has [nearly reached its outbox cap](#the-fanout-outbox-cap)), `rate_limited` (INFO: a stream call was over its account's rate limit; the limiter spares the database, not the log), `fanout_group_mismatch` (WARN: a fanout names another MLS group than the room's), `catch_up_did_not_advance` (WARN: the room's hub answered a catch-up without passing what was asked for), `catch_up_failed` (WARN: a catch-up could not be filled and stays recorded for the next probe), `catch_up_out_of_window` (INFO: a catch-up reached further back than the hub holds; written before the requester's entitlement is checked, so anyone who can reach the hub can drive it), `abuse_report_refused` (INFO: room policy refuses the reporter, or a reported message does not verify), `abuse_report_policy_unusable` (WARN: a report arrived for a room whose policy state will not load, so the report is refused; the broken state is the room's and not the report's, so without this window every report sent to that room would write the line again), `abuse_report_extension_dropped` (INFO: a report's unverified-messages component is malformed and dropped), `abuse_report_accepted` (INFO: a report was accepted and no action taken), `identifier_query_not_found_as_404` (WARN: a peer answered `notFound` with HTTP 404, read as a `notFound` answer), `key_material_peer_divergence` (WARN: a keyMaterial answer departs from protocol-07 §5.2 and is relayed as sent), and `peer_provider_failed` (ERROR: a peer could not complete a request the hub proxied). Each keeps the level and the name it had, so an alert on one goes on working, but at most one line per minute per event is written, and that line carries `suppressed`, how many of that event were left out of the log since the previous line of it. A refusal of another of the twenty is logged at once: the minute is per event. Every one of them is counted in the metric `mimid.refusals`, by `event`, whether or not its line was written, so with a collector the count is exact even where the log is thinned. When the refusals stop, the count of the last minute is in the metric only.

With a `[telemetry]` table, spans, the log events that `RUST_LOG` keeps, and metrics also go to an OpenTelemetry collector (see [telemetry](#telemetry)).

## Stopping

SIGINT and SIGTERM do the same thing. On either signal `mimid`:

1. stops accepting connections;
2. ends every open live stream at once;
3. gives the requests in flight, the local control listener and the database 10 seconds to finish;
4. exits. Whatever is still running after the 10 seconds is abandoned, and `mimid` logs `shutdown_grace_expired` at WARN before it exits.

Other details:

- A signal that arrives while `mimid` is still starting is kept, and `mimid` stops as soon as it serves. A signal that arrives while the configuration file is still being read kills the process.
- The fanout worker, which delivers to peers, is abandoned mid-request. The delivery is sent again on the next start.
- With `[tls]`, `mimid` stops accepting connections but does not wait for HTTPS connections already in flight.
- Signals are handled on Unix only.
- SIGHUP is not handled. Unlike `mimid-agent` and `mimid-irc`, `mimid` has no configuration reload; on Unix the default SIGHUP action terminates it. A supervisor must not send SIGHUP to it meaning "reload".

## State dump and debug log

Two more signals ask `mimid` about itself without stopping it. Both are handled from the start of the process; until then (while the binary is still being loaded) each would end it.

| Signal | What `mimid` does |
|---|---|
| SIGUSR1 | Logs its state as one INFO event, `state_dump`: `uptime_secs`, `peers` (configured), `peers_skewed` (peers whose clock is out of range now), `local_accounts`, `hub_rooms` (rooms hosted here), `hub_events` and `follower_events` (events kept in the two logs). The database counts are absent, with `serving` false, until the database is open; a query that fails leaves its count out and puts its error in `query_error`. Counts only: no token, no user, no room. The number of open live streams is not included: nothing can read it yet. Nor is the depth of the fanout queue; `views outbox` shows it (see [the admin commands](#the-admin-commands)). |
| SIGUSR2 | Switches the log to `debug`, and back to `RUST_LOG`'s filter on the next SIGUSR2, logging `log_level_changed` (INFO) with `level` (`debug` or `configured`) and `filter`, the filter now in effect. The WebSocket layer stays capped at `debug` either way, and the OpenTelemetry export keeps the filters it started with. A restart goes back to `RUST_LOG`. |

`mimid-agent` handles both the same way, with the same event names.

```sh
kill -USR1 "$(pidof mimid)"
```

## The configuration file

The file is TOML. Parsing is strict:

- An unknown key, in any table, is an error.
- A missing required key is an error.
- A malformed domain, address or URL is an error.

Put every top-level key before the first `[table]` line. In TOML, a key after `[peers]` belongs to `[peers]`, so a `local_listen = ...` line written after `[peers]` is read as a peer named `local_listen` and refused.

Value forms used below:

- **domain**: a DNS name in lowercase ASCII, labels of letters, digits and `-`, no trailing dot, at most 253 octets (63 per label). `B.example`, `b.example.` and `mimi://b.example` are refused.
- **base URL**: `http://host[:port]` or `https://host[:port]`, with no path, query or user name. A single trailing `/` is accepted and dropped. `http://127.0.0.1:9080` is fine; `http://127.0.0.1:9080/mimi` and `127.0.0.1:9080` are refused.
- **socket address**: an IP address and a port, `127.0.0.1:8080` or `[::1]:8080`. A host name such as `localhost:8080` is refused.
- **path**: a file system path, as a string.

### Top-level keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `domain` | domain | required | This provider's domain, as in `mimi://<domain>`. User URIs of this provider are `mimi://<domain>/u/<id>`. |
| `listen` | socket address | required | Where the listener binds: the MIMI protocol routes and the live stream users' agents connect to. It speaks plain HTTP, or HTTPS with `[tls]`. |
| `base_url` | base URL | required | The public URL other providers and agents use to reach this server. The directory document at `/.well-known/mimi-protocol-directory` and the URLs of uploaded attachments are built from it. Peers sign requests to this URL, so it must be the URL they actually use. |
| `database` | path | required | The SQLite database file. It is created if missing. See [Files](#files). |
| `allow_world_access_to_state` | boolean | `false` | Start with a database file or blobs directory that every user of the host can reach. Without it such a file or directory is refused. See [Files](#files). |
| `max_key_packages` | integer, 0 or more | `97` | The most KeyPackages the server stores per account, stated to agents in the live stream's `ProviderHello` as `maxKeyPackages`. |
| `reuse_last_resort_key_packages` | boolean | `false` | `false` hands out a client's last-resort KeyPackage once, as protocol-07 §5.2 requires; the client is then reported as out of key material until it publishes more. `true` hands it out, and keeps it, in every keyMaterial answer in which the client has no other usable KeyPackage, as mls-extensions-11 §6.4 allows and draft-atwood-jmap-chat-mimi-00 permits. |
| `local_listen` | socket address | none | The address of the local control listener, which `mimid admin` talks to. It must be a loopback address, or `mimid` refuses to start. Without it there is no local control listener and `mimid admin` does not work. `mimid admin` connects to it directly and ignores `HTTP_PROXY`, `ALL_PROXY` and the other proxy variables, so `local_token` does not leave the host. |
| `local_token` | string, at least 32 visible ASCII characters | none | The bearer token every call to the local control listener must carry. Without it, any process on the host can use the listener. A web page in a browser there cannot: the Host and `Origin` checks below refuse what a browser sends, a blind cross-site `POST` included. Set it on every host where other people have shells; `mimid` logs `local_listen_without_token` at WARN when it starts without it. |
| `require_franking` | boolean | `false` | Refuse to host a room that does not require franking (`frank_aad`). |
| `require_room_policy` | boolean | `true` | Refuse to host a room without a `base_room_policy`. In a room without one, every participant holds every capability. Set it to `false` to host such open rooms. It applies only to rooms this provider hosts. |
| `peer_clock_tolerance_secs` | integer, seconds | `5` | How far a configured peer's clock (its HTTP `Date` header) may be from this server's before `mimid` logs a warning. No request is refused for clock skew. A warning about the same peer is repeated at most every 10 minutes. |
| `max_name_octets` | integer, octets | `1024` | The longest name accepted: role names, room names, room subjects and moods. |
| `max_description_octets` | integer, octets | `4096` | The longest description accepted: role descriptions, room descriptions and abuse report notes. |
| `max_uri_octets` | integer, octets | `2048` | The longest URI accepted: participant list users, room metadata URIs, a base policy's `parent_room`, and the URIs in identifierQuery, consent and keyMaterial requests. |
| `blob_lifetime_secs` | integer, seconds, at least 3600 | `2592000` (30 days) | How long an uploaded attachment is kept. Every upload is deleted this long after it was uploaded, whether or not anyone fetched it, because the server cannot read the messages that refer to it. The live stream's `ProviderHello` reports it as `assetLifetime`. A value under 3600 is refused. |
| `catch_up_probe_secs` | integer, seconds, or `0` | `900` (15 minutes) | How often the server asks the hub of each room its users follow whether any fanout followed the last it holds, so that fanout missed just before a room went quiet is found and fetched; the first probe is at start. A probe first retries a room's recorded gap whose fill failed. Each costs one request per followed room, one room at a time per hub. `0` turns the probe off: a gap that later fanout reveals is still filled, but a fill that failed is not tried again. |
| `message_retention_secs` | integer, seconds, at least 3600, or `"unlimited"` | `604800` (7 days) | How long a message is kept after the hub accepted it. See [Message retention](#message-retention). A value under 3600 is refused. |
| `client_idle_unbind_secs` | integer, seconds, at least 86400, or `"unlimited"` | `7776000` (90 days) | How long a client's signature key may be idle before it is unbound from its account. See [Idle clients](#idle-clients). A value under 86400 is refused. |

The three `max_*_octets` keys are mimid's own policy; the drafts set no limit for these fields. A longer value is refused.

### `[peers]`

The peer providers this server talks to. Peers are found only here, not through DNS. Each key is a peer's domain and each value is the base URL used to reach it.

```toml
[peers]
"b.example" = "https://mimi.b.example"
"c.example" = "http://127.0.0.1:9080"
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| any domain | base URL | none (the table is optional and empty by default) | The peer's base URL. mimid fetches the peer's directory from `<url>/.well-known/mimi-protocol-directory`. |

Rules:

- This provider's own domain may not appear.
- Fanout (`/notify`) is accepted only from domains listed here. Other providers get `403`.
- Only listed peers are checked for clock skew.

### `[franking]`

How the hub treats an unfranked message in a room that requires franking (one whose `app_components` lists `frank_aad`), by the domain of the provider that relayed it ([peer-posture.md](design/peer-posture.md) §4; decision mimid-1wgh.371).

```toml
[franking]
default = "learn"            # require | learn | allow

[franking.peers."peer.example"]
mode = "require"
```

| Mode | An unfranked message from a peer not yet seen franking | from a peer seen franking |
|---|---|---|
| `require` | refused (`notAllowed`) | refused |
| `learn`, the default | accepted, logged as `wrong` | refused, logged as `downgrade` |
| `allow` | accepted, logged as `wrong` | accepted, logged as `wrong` |

A peer is *seen franking* (pinned) the first time it relays a message with a frank, and stays pinned across restarts until `mimid admin peers forget` clears it. This server's own users are always `require`. A message with half a frank (the frank but not its tag, or the other way round) is refused in every mode. A change takes effect at restart.

`learn` changes what an unconfigured server does: before it, an unfranked message in a franked room was refused from every peer. `unfranked_peers`, the list that did this before, is read for one release as `mode = "allow"` for each listed domain that `[franking.peers]` does not name, and `mimid` logs `franking_legacy_key` at start; move the domains to `[franking.peers]`.

What a peer does that is wrong or surprising is logged as `peer_deviation` (INFO for surprising, WARN for wrong and downgrade), at most once a minute for each peer and kind with the count of those not logged, counted as `mimid.peer_deviations` (by kind, class and peer, unconfigured peers as `other`), and kept in the database's `peer_observation` table, which `mimid admin peers` lists.

### `[provider_auth]`

How peers prove which provider they are, and how this server proves its own identity. Without the table, every provider is held to `enforce` with no configured keys, DNS keys and DANE on.

mimid signs every request it sends to a peer with its own Ed25519 key (RFC 9421 HTTP message signatures). `mimid admin <config.toml> provider-key` prints its public half and the DNS record to publish for it.

Set `key_file` and mimid signs with the 32-byte seed in that file — 32 raw octets or 64 hex characters, whitespace trimmed — and never writes it to the database, so you hold, back up and rotate the provider's identity with ordinary file tools. Leave `key_file` unset and mimid makes a key on first start and keeps it in the database. The file follows the database's mode rule: one others can reach (0o007) is refused unless `allow_world_access_to_state` is set, with the path, its mode, `chmod o-rwx <path>` and the setting in the error; one only its group can reach (0o070) is read with a warning, `provider_auth_key_file_group_access`; and the override reads a world-accessible one with `provider_auth_key_file_world_access`.

Either way `mimid admin <config.toml> provider-key --private` prints the seed as hex. Treat its output as you would a TLS private key: anything holding it can sign requests as this provider. It cannot read any message — this key authenticates provider-to-provider requests and is not MLS key material.

To move a provider to a new host, keeping its identity and so its rooms: take the seed with `provider-key --private` on the old host, write it to a file mode 0600 on the new one, point `key_file` at it, and leave the published `<selector>._mimi.<domain>` record alone. Check `provider-key` reports the same `publicKey` on both before cutting over.

On each request to a protocol endpoint (`/v1/...`), mimid tries these mechanisms, and the first that succeeds authenticates the peer named in the `From` header:

1. a request signature with a key configured for that peer (`keys`);
2. a request signature with a key published in DNS at `<selector>._mimi.<domain>` (`dns_keys`);
3. the peer's TLS client certificate against TLSA records at `_mimi._client.<domain>` (`dane`);
4. the peer's TLS client certificate against configured CA files (`pkix_anchors`).

If none succeeds, the peer's mode decides: `enforce` refuses the request with `403`; `observe` logs the failure and lets the request through unauthenticated. Agents on the live stream are not affected; they authenticate with bearer tokens.

A client certificate reaches mimid only through `[tls]` or `[trusted_proxy]`. Without one of them, only request signatures can authenticate a peer.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `mode` | `"enforce"` or `"observe"` | `"enforce"` | The mode for every provider without a `mode` of its own. `observe` lets unauthenticated requests through; it is meant for rollout and testing only. |
| `selector` | string | `"mimid1"` | The `keyid` of this server's own request signatures, and the selector of its DNS key record, `<selector>._mimi.<domain>`. |
| `key_file` | path | unset | A file holding this server's request-signing key: the 32-byte seed as 32 raw octets or 64 hex characters. Held to the database's mode rule (world access refused unless `allow_world_access_to_state`, group access warns). When set, the key is never written to the database. When unset, mimid makes one on first start and keeps it there. |
| `dns_keys` | boolean | `true` | Look up peers' signing keys in DNS. Lookups validate DNSSEC. |
| `require_dnssec` | boolean | `false` | Refuse a DNS key whose record is not DNSSEC-secure. |
| `dns_servers` | list of IP addresses | `[]` (the system's resolvers) | The resolvers used for DNS keys and TLSA records. They must pass DNSSEC records through; some cloud resolvers, such as AWS's VPC resolver, do not. |
| `dane` | boolean | `true` | Check peers' client certificates against DNSSEC-secure TLSA records at `_mimi._client.<domain>`. Only the DANE-EE and DANE-TA usages are accepted. |
| `pkix_anchors` | list of paths | `[]` | PEM files of CA certificates trusted for client certificates from any peer, such as a federation's CA. Not a Web PKI root store. A certificate must name the peer's domain as a SAN dNSName. The files are read at startup; a file that cannot be read stops `mimid`. |

If `dns_keys` and `dane` are both `false`, mimid builds no DNS resolver. If they are on and no resolver can be built, mimid logs `provider_auth_dns_unavailable` and runs with both off.

At startup mimid logs `provider_auth_configured` at INFO with the mode, the selector, its public key and the counts of configured peers and anchors.

#### `[provider_auth.peers."<domain>"]`

Settings for one peer. The domain may not be this provider's own.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `mode` | `"enforce"` or `"observe"` | the `[provider_auth]` `mode` | This peer's mode. |
| `keys` | table of selector = key | `{}` | Request-signing keys trusted for this peer, by selector (`keyid`). Each key is a 32-byte Ed25519 public key in standard base64, as `mimid admin ... provider-key` prints it in `publicKey`. A malformed key is a configuration error. |
| `pkix_anchors` | list of paths | `[]` | PEM CA files trusted for this peer's client certificates only. |

Either form works:

```toml
[provider_auth.peers."b.example"]
mode = "enforce"
keys = { "mimid1" = "JrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=" }

# or, for several peers at once:
[provider_auth.peers]
"c.example" = { mode = "observe" }
```

Limits of provider authentication:

- A signature without a `nonce` can be replayed for up to 5 minutes. mimid's own signatures carry a nonce, and a signature with one is refused the second time. Seen nonces are kept in memory, so a restart forgets them.
- A signature is accepted up to 60 seconds in the future and 5 minutes in the past.
- A peer in `observe` mode is let through unauthenticated.
- With BasicCredential, a provider can claim any identity for its own users. Provider authentication does not change that. mimid does not protect against a malicious provider.

### `[tls]`

With this table, `mimid` serves HTTPS on `listen` itself and asks each client for a certificate, without requiring one. The certificate, if any, goes to provider authentication (DANE and PKIX). Without the table, `listen` speaks plain HTTP, and TLS is expected to end in a proxy in front.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `cert` | path | required in the table | PEM certificate chain, leaf first. |
| `key` | path | required in the table | PEM private key. |

The files are read at startup; a file that cannot be read, or a key that does not fit the certificate, stops `mimid`. The local control listener stays plain HTTP on loopback either way.

### `[trusted_proxy]`

A proxy in front of `mimid` that ends TLS and forwards the peer's client certificate in a header. mimid takes the header only from the listed addresses and removes it from every other request, so a peer cannot claim a certificate it did not present.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `addresses` | list of IP addresses | required in the table | The proxy's addresses, as `mimid` sees the TCP peer. |
| `header` | string | `"x-client-cert"` | The header that carries the leaf certificate as base64 DER. An invalid header name stops `mimid` at startup. |
| `client_address_header` | string | unset | The header the proxy forwards the client's address in, such as `X-Forwarded-For`. mimid reads only its last value, the one the proxy appended, and only from the listed addresses. Unset, the proxy is not trusted for addresses, and requests through it are not limited by source address (see [limits before authentication](#limits-before-authentication)). An invalid header name stops `mimid` at startup. |

Only the leaf certificate arrives through a proxy, so intermediate CA certificates must be in the trust configuration (`pkix_anchors` or the TLSA records). For Caddy, the forwarding is `header_up X-Client-Cert {http.request.tls.client.certificate_der_base64}` with `client_auth { mode request }`.

### `[peer_tls]` and `[peer_tls.identity]`

TLS toward peers, when `mimid` connects to their `https` base URLs.

`[peer_tls]`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `roots` | list of paths | `[]` | PEM files of CA certificates trusted for peers' server certificates, in addition to the system's: for requests to peers, and for the asset fetches the hub makes from peers' asset hosts (proxyDownload and a local user's `FetchAsset`). |

`[peer_tls.identity]` (optional): this provider's client certificate. Naming it here presents it to nobody.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `cert` | path | required in the table | PEM certificate chain, leaf first. Its SAN dNSName should be this provider's domain. |
| `key` | path | required in the table | PEM private key. |

`[peer_tls.peers."<domain>"]` (optional) says which peers it goes to. The domain must also be in `[peers]`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `client_certificate` | bool | `false` | Present `[peer_tls.identity]` to this peer. |
| `identity` | table | none | A `cert`/`key` pair for this peer alone, instead of `[peer_tls.identity]`, for a peer that trusts a different CA. Presented whether or not `client_certificate` is set. |

Turn `client_certificate` on only after the peer has confirmed it trusts your issuer. Offering a client certificate a peer does not trust is worse than offering none, and the failure looks like the peer being down. A peer that asks for a client certificate without requiring one — a common configuration — rejects an untrusted one at the TLS layer, so the handshake dies before any HTTP request is sent and the RFC 9421 signature that would have authenticated you is never seen. On a live host on 2026-11-22, `[peer_tls.identity]` turned a working peer into `tlsv1 alert unknown ca` on every request, and removing it restored `200`. The setting is per peer for that reason (bead mimid-75nk.14).

If `[peer_tls.identity]` is set and no peer asks for it, `mimid` logs `peer_tls_identity_unused` at WARN at startup. The startup event `provider_auth_configured` carries `client_certificate_peers`, the number of peers it is presented to.

protocol-07 calls for mutually authenticated TLS between providers. mimid has both halves (`[tls]` or `[trusted_proxy]` inbound, `[peer_tls.identity]` outbound), but they have not been deployed or tested with another implementation, and mimid does not claim conformance to that part of protocol-07.

### `[wire_profiles]`

The encoding a peer speaks for the update requests and responses that mimi-protocol issue #190 extends. Each key is a peer's domain, which must also be in `[peers]`; each value is a profile name.

| Value | Meaning |
|---|---|
| `"draft07"` | protocol-07 as published. The default for every peer not listed. |
| `"extensions190"` | protocol-07 with the #190 extension points (mimi-protocol draft PR #220). |

```toml
[wire_profiles]
"b.example" = "extensions190"
```

### `[telemetry]`

OpenTelemetry export over OTLP/HTTP with protobuf bodies. Off when the table is absent.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `endpoint` | string | required in the table | The collector's OTLP/HTTP base URL, such as `http://127.0.0.1:4318`. `/v1/traces`, `/v1/logs` and `/v1/metrics` are appended. It is not checked when the file is parsed; an endpoint the exporter cannot use stops `mimid` at startup ("starting telemetry"). |
| `service_name` | string | `"mimid"` | The `service.name` resource attribute. `service.instance.id` is always this provider's domain. |
| `traces` | boolean | `true` | Export spans. |
| `span_level` | string | the log's own filter | The filter the exported spans follow, in `RUST_LOG` syntax (`"debug"`, `"info,mimid_server=debug"`). Set it to send the collector spans the terminal log does not print. A value that is not a filter stops `mimid` at startup ("[telemetry] span_level is not a filter"). It does not affect the log records, which always follow `RUST_LOG`. The WebSocket layer is capped at `debug` here too, so `trace` does not export its TRACE frames, which carry the live stream's bearer token. |
| `logs` | boolean | `true` | Export the log events that `RUST_LOG` keeps, as log records. |
| `metrics` | boolean | `true` | Export metrics. |
| `metrics_interval_secs` | integer, seconds | `60` | How often metrics are exported. |

No trace context is sent to or accepted from peers. If telemetry cannot be flushed at shutdown, `mimid` logs `telemetry_flush_failed`.

`mimid-agent` takes the same table; see [the agent's guide](agent.md#telemetry).

Which spans you get depends on the span filter: `span_level` when it is set, and otherwise `RUST_LOG`. With neither set the filter is `info`, and the spans at INFO are:

| Span | Opened for | Fields |
|---|---|---|
| `provider_auth` | every `/v1/` request carrying a `From` header | `peer`, `endpoint`, `outcome` (`authenticated`, `refused` or `observed`), then `mechanism` or `reason` |
| `protocol_request` | every `/v1/` request that reaches its handler | `endpoint`, `peer`, and the path value under its own key (`room_id`, `target_user`, …) |

At DEBUG there are more, two of them the hops a message takes. Besides `peer_call`, which each call to a peer opens, and `asset_fetch` (a user's attachment fetch, with `room_id`):

| Span | Opened for | Fields |
|---|---|---|
| `http_request` | every request | `method`, `route`, `status`, `elapsed_ms` |
| `fanout_attempt` | each attempt to deliver one fanout row, to a peer or to this provider's own accounts | `room_id`, `domain`, `id`, `fanout_seq`, `attempts` |
| `store_fanout` | each body of FanoutMessages arriving, from `/notify` or from this provider's own hub | `room_id`, `from`, `fanout_seq`, `messages` |

Neither of the two carries the message's own ID: the hub does not decrypt, so it never sees one. A trace that follows one message across providers joins the agents' `msgid` to these by room and by `fanout_seq` (the agent's spans are in [the agent's guide](agent.md#telemetry)).

To send the DEBUG spans to the collector without making the log noisy, set `span_level` rather than `RUST_LOG`:

```toml
[telemetry]
endpoint   = "http://127.0.0.1:4318"
span_level = "info,mimid_server=debug"
```

A request refused by provider authentication never reaches a handler, so its only span is `provider_auth`.

### `[did_webvh]`

The code points of draft-atwood-mls-didwebvh-credential-01, which IANA has not assigned. The hub uses them to apply the draft's rules to KeyPackage uploads and keyMaterial answers. Every member of a room must use the same values, so the agents' `[did_webvh]` settings must match the server's.

The table is optional. If it is present, both keys are required.

| Key | Type | Default (without the table) | Meaning |
|---|---|---|---|
| `credential_type` | integer, 16 bits | `0xf013` | The `did_webvh` credential type: -01's interim private-use value, until IANA assigns one. -01 says never to use 0x0008, -00's suggested value, which mimid built before this default changed sends by default: a server or agent of that build does not recognise this one's `did_webvh` credentials, nor this one its, unless one side sets `credential_type` to the other's value. 0x0000 to 0x0002 and the GREASE values (0x0A0A, 0x1A1A, ... 0xEAEA) are refused. |
| `heads_component` | integer, 16 bits | `0xf013` | The `app_data_dictionary` component that carries the `did_webvh_heads` record. 0xF013 is in the private-use range: -01's interim value. 0x0000 to 0x0005 and the GREASE values below 0x8000 are refused. |

The key `heads_extension_type` of earlier versions is gone and is refused as unknown.

### Idle clients

Every KeyPackage upload or external join with a new signature key binds that key to the account as a client, and each bound key counts toward `maxClients` and gets KeyPackages handed out for it. Clients that no longer exist, such as reinstalled apps, would otherwise pile up. Once an hour, `mimid` unbinds every key that has been idle for `client_idle_unbind_secs`, as if the user had destroyed its Client record: its KeyPackages are deleted and the account's Client records no longer list it. A key is idle when, for the whole period:

- it had no KeyPackage on the server: none stored that had not expired, and none handed out to an invitation; and
- the server saw it do nothing. Activity is what the server can tie to one key: a KeyPackage upload with the key, an `Update` on the live stream the hub accepted whose Commit carries the key in its UpdatePath leaf, and a `FetchGroupInfo` signed with the key that the hub answered.

Sending messages (`Send`) is not activity, because the server cannot see which client sent an encrypted message. A client that only sends messages and keeps no KeyPackage on the server is unbound after the period; its next KeyPackage upload or external join binds it again. Unbinding a key does not remove its client from any room.

With `client_idle_unbind_secs = "unlimited"` no key is unbound for being idle. Each unbinding is logged as `client_unbound_idle`.

### Message retention

`mimid` keeps each message, its users' stored Messages and the events of the rooms it hosts as hub, for `message_retention_secs` after the hub accepted it, and then deletes it. The shortest accepted value is one hour (`3600`); `"unlimited"` keeps everything.

```toml
message_retention_secs = 604800       # the default, 7 days
# message_retention_secs = "unlimited"
```

The live stream's `ProviderHello` reports the value as `messageRetention`, and leaves it out when it is unlimited. A sweep runs every 10 minutes and deletes expired rows 500 at a time, so a large backlog never holds the database for long; each sweep that deletes anything logs `message_sweep`.

- The server cannot read messages, so it cannot keep some and drop others: every message, Commit and Welcome is deleted on the same schedule.
- The same sweep deletes each fanout this server, as hub, queued for a provider and could not deliver within the retention, counted from when it was queued, and counts them in `message_sweep` as `outbox` (bead mimid-hehk.303). A provider down for longer than the retention gets none of them from the queue; when it is back it asks catch-up for the gap, which serves what the room's kept fanout still holds. With `"unlimited"` the queue is kept until delivered or refused.
- The same sweep deletes each record of a KeyPackage handed out to a requester (a claim) once it is older than both the retention and the longest KeyPackage lifetime (365 days and one hour), unless a stored Welcome names that KeyPackage, and counts them in `message_sweep` as `claims` (bead mimid-hehk.304). A claim shows its Welcome to the user and stops a claimed KeyPackage being uploaded and handed out again; by then the KeyPackage has expired, and a Welcome sent in answer has been deleted with the messages, unless it is still stored, which keeps its claims until it expires itself. With `"unlimited"` claims are kept until their user's account is deleted, so with `reuse_last_resort_key_packages` each claim of a last-resort KeyPackage adds a row for good.
- The same sweep closes each room this server hosts that has had no event for the retention and that nobody is left in who could commit (its pending proposals remove every member) or that only its creator is in, and logs `room_closed_idle` for each (bead mimid-hehk.302). Unlike `close-room`, this automatic close deletes the room's rows and keeps only a tombstone for its room ID, so the ID cannot be created again (bead mimid-hehk.335): the room's log, pending proposals, fanout, its users' Chats and stored Messages, and the accepted-request replay rows go. A user's self room is kept. With `"unlimited"` no room is closed this way.
- A device that is offline longer than the retention misses messages, and the Commits among them, for good. `mimid-agent` then rejoins its rooms by external Commit, where room policy lets it, and shows one notice in the room saying which messages could not be delivered; otherwise it leaves the room, which then needs a new invite. The messages sent while it was away are lost to that device.
- A Welcome deleted before its user's device fetched it is lost; the inviter has to invite again.
- A request the hub accepted longer ago than the retention is no longer recognised as a repeat by the hub; the server's own record of accepted requests, kept 30 days, still answers a user's repeat.
- Rows an operator deletes by hand from `follower_event` or `room_event`, with the sqlite3 CLI and the server running or not, are handled the same way as expired ones: agents then get `cannotResume` on the live stream and recover as above.

### Rooms an account is alone in

A user may be the only member of at most as many rooms this server hosts as they share with someone else, plus 16 (bead mimid-hehk.302). A `CreateRoom` past that is refused with `overQuota` and logged at DEBUG; the user's other requests, and other users, are not affected. A room counts as shared as soon as another user's device is in its group, and stops counting against the cap from then on. There is no setting: the cap follows each account's rooms. The 16 leave room for the user's self room and rooms made and not yet joined by anyone else; idle rooms the user is alone in are closed after the retention ([Message retention](#message-retention)), which frees their places.

### The fanout outbox cap

As hub, `mimid` queues each accepted message, Commit and Welcome for every provider with members in the room, and retries a provider that does not answer until it does. Between attempts it waits a delay drawn at random from the upper half of a ceiling that starts at one second and doubles with each failure up to five minutes (thirty seconds for a provider that keeps failing and is paused; see [Fanout to a peer that fails](#fanout-to-a-peer-that-fails)), so providers that failed together, after a network fault or a restart, are not all retried at the same moment; a provider's `Retry-After` is waited out when it is longer, up to a day. A provider that is down, slow, or not in `[peers]` (whose queue is parked: kept and never sent) would otherwise make the queue grow until the disk is full. So each destination's queue has a cap, worked out as the server runs (bead mimid-hehk.303): the space free on the filesystem holding the database, divided by the number of providers other than this one with fanout queued, in octets of queued fanout, and that share divided by 512 in queued fanouts (512 octets is what a queued row takes besides its body, rounded up). A queue that is empty takes a fanout whatever its size. As the queues grow the free space shrinks, so together they stop at about half of what was free, and the rest stays for the logs and everything else on the disk; a provider whose queue drains leaves its share to the others. A queue is also dropped from the front as it ages: what a provider has not taken within `message_retention_secs` is deleted ([Message retention](#message-retention)).

You may set fixed ceilings under that share, per destination:

```toml
[fanout_outbox]
# max_rows  = 1000000      # no ceiling by default: the share alone caps a queue
# max_bytes = 1073741824   # likewise; 1 GiB here
warn_percent = 80          # the default: warn at 80% of either cap
```

Any key may be left out. `max_rows` must be at least 1, `max_bytes` at least 4194304 (4 MiB, the largest request the server takes), and `warn_percent` from 1 to 100; another value stops `mimid` at startup. The cap in force is the lower of the ceiling and the share. If the free space cannot be read, the cap is 0, so fanout to a provider with anything queued is shed, and `outbox_free_space_unknown` is logged (WARN).

When a destination is at its cap, a new message to its rooms is still accepted, and still queued for every other destination: one provider being down does not stop the room for the others. For the full destination the fanout is *shed*: it is kept, as every fanout is, for that provider to fetch by catch-up, but not queued. Each shed is logged as `fanout_outbox_full` (WARN, rate limited, see [Starting](#starting)) with the room, the `domain`, the room's `fanout_seq`, and the destination's `queued_rows` and `queued_bytes`. Once deliveries take the destination below its cap, new fanout is queued for it again. The next one it receives has a later sequence than the last it holds; a `mimid` follower notices that, asks this hub for what it missed, and gets the shed fanout back, as long as `message_retention_secs` has not deleted it. What is lost:

- A provider that does not implement mimid's catch-up (any other implementation today) never gets the shed fanout.
- A Welcome shed for a provider that does not follow the room yet is lost to it, because it has no sequence to notice a gap in. The inviter has to invite again.
- Fanout older than `message_retention_secs` by the time the provider asks for it is lost; the provider records the gap as unfillable and tells its users.

Before that, when a destination's queued rows or octets reach `warn_percent` of its cap, the server logs `fanout_outbox_near_full` (WARN, rate limited like `fanout_outbox_full`) with the `domain`, its `queued_rows` and `queued_bytes`, its oldest row's age `oldest_age_ms`, and the limits. It warns once as the destination crosses the threshold, not again while it stays above, and again only after the destination has fallen more than 10 points below the threshold (under 70% by default) and crossed it once more, so a queue hovering at the threshold does not fill the log. Which destinations were warned of is kept in memory: after a restart, each still over the threshold is warned of once more. This is the time to act, by the steps below, while nothing has been shed yet.

This provider's own domain has no cap: its fanout is delivered inside the process, and catch-up could not recover it.

`mimid admin <config> views outbox` shows where each destination stands; see [the admin commands](#the-admin-commands). When a destination is near full or at its cap:

1. Look at `oldestAgeMs` and the `fanout_delivery_failed` lines naming it. A provider that has been failing for hours is down or unreachable; one with a young oldest row and many rows is up but slower than your traffic to it.
2. If it is not in `[peers]`, its queue is parked and will never drain: add it to `[peers]` and restart, or empty its queue.
3. If it is down for good, or you will not wait for it, empty its queue with `mimid admin <config> danger sql "DELETE FROM outbox WHERE domain = '<domain>'"`. Everything in it stays fetchable by catch-up for the retention period, as shed fanout does. Do not edit `outbox_depth`: triggers keep it, and the cap is checked against it.
4. If it is a large peer that is up and your rooms' traffic to it is simply more than the cap allows, raise or remove `max_rows` or `max_bytes` and restart, or free space on the disk, which raises every share at once.
5. If it is a `mimid` peer that comes back after an outage with a long queue, name it in `[fanout_batch] peers` (below) so the backlog goes many messages to a request.

### Fanout batches

protocol-07 lets a hub send several of a room's messages in one `/notify` request. A destination that takes them gets the queued messages of a room, oldest first, up to `max_messages` of them and `max_bytes` of body in one request. A provider that fell behind then catches up in tens of requests instead of one request per message: in the hub's load tool (`drain_backlog`, release build, ext4), a backlog of 3200 messages in 16 rooms took 18 to 28 s one per request and about 1 s in 64 requests.

This provider's own users always get batches, inside the process. A peer gets them only if it is named in `peers`, because a peer that reads only the first message of a request and answers success would lose the rest without any sign: Haven's `mimihubd` does exactly that, so never name a Haven peer. Name a peer only if it reads every message of a request and discards a message it already has, as `mimid` does. Each domain must also be in `[peers]`. Every peer not named gets one message per request, the same bytes as before.

```toml
[fanout_batch]
peers = ["b.example"]   # default: none
max_messages = 64       # the default
max_bytes = 1048576     # the default, 1 MiB; at most 4194304
```

A request that fails for now is retried as it was, the same messages, unless the peer's window has shrunk below it (see [Fanout to a peer that fails](#fanout-to-a-peer-that-fails)). A request the peer refuses outright is sent again at once, one message per request, so that only the message it refuses is dropped; the first such refusal from each peer is logged as `fanout_batch_refused` (WARN), and is a sign that the peer does not take batches and should be removed from `peers`. The batch's sequence numbers go in the `mimi-fanout-sequence` header as the first with a `last` parameter, for example `41;last=48`; only consecutive sequences share a request.

### Fanout to a peer that fails

As hub, `mimid` holds back from a peer that keeps failing, so that a peer that is down is not sent a request for every room each round, and a peer that has just come back is not handed its whole backlog at once (decision mimid-1wgh.366). Each peer has:

- **A breaker.** After `breaker_failures` requests in a row fail for now (no answer, `5xx`, `408` or `429`), nothing more is sent to that peer, from any room, for the backoff its failures have earned (two to four seconds after the third failure, doubling with each further one up to thirty seconds, not the five minutes of a row's own backoff, or the peer's `Retry-After` if longer; decision mimid-1wgh.372). The breaker opening is logged as `fanout_destination_paused` (WARN) with the `domain`, `reason` (`failures`, `budget` or `probe`) and `retry_in_ms`. Then a single message is sent as a probe, alone in its request. If the peer answers, the breaker closes, `fanout_destination_resumed` (INFO) is logged, and the peer's other rooms go on; if not, the breaker opens again for a longer backoff, so a peer down for long is probed every 15 to 30 seconds.
- **A reachability check**, while the breaker is open. Every ten seconds the peer's directory is fetched, unsigned (`GET /.well-known/mimi-protocol-directory`, five seconds at most). Once a check has found the peer down (no answer in time, or a status other than `200`), the first that finds it back sends the probe at once rather than at the end of its backoff, and is logged as `fanout_destination_reachable` (INFO) with the `domain`; each check is logged at DEBUG. A peer whose directory answers while its `/notify` fails is not probed early, and a peer that sent a `Retry-After` is not checked until it has run out. The cost of a peer that is down is one directory request every ten seconds besides its probes.
- **A batch window**, for a peer named in `[fanout_batch] peers`. Each failure halves the most messages a request to it may carry, and the breaker opening sets it to one; each success doubles it, up to `max_messages`. After an outage the peer gets 1, 2, 4, 8, ... messages a request until it is back to the limit. A request that failed is retried with no more messages than the window allows, so its retry may be the first part of it only.
- **A retry budget.** Each request that fails for now is a retry to come. In each window of `budget_window_ms`, a peer may have failures up to `budget_percent` of the requests sent to it, or `budget_min_retries` if that is more; the failure past that opens the breaker, as above, with `reason="budget"`. A peer that fails one request in three is so paused, though its failures never come three in a row.

The hub's own users are not held back: their delivery is inside the process. All of this is kept in memory: after a restart every peer starts afresh, at its full batch size.

```toml
[fanout_retry]
breaker_failures = 3        # the default; at least 1
budget_percent = 10         # the default
budget_min_retries = 10     # the default
budget_window_ms = 60000    # the default; at least 1
```

### Admission: when the server answers 429

A peer or a local user that sends more than the server can take, or one room busier than the rest, is answered `429 Too Many Requests` with a `Retry-After` in seconds, and on the live stream `rateLimited` with `retryAfter`, before the request is decoded, validated or written (decision mimid-1wgh.361). The limit is on delay, not size: requests queue during a burst, however large, and the server refuses only when the time they wait to be let in has stayed above `target_ms` for a whole `interval_ms`. It refuses until that queue has drained, so the delay of what it does take stays near the target.

There are three such queues. Each peer, by the domain it authenticated as, has `peer_in_flight` requests worked on at once and the rest waiting, on every protocol endpoint. Each local user's account has `account_in_flight` of its live stream requests worked on at once and the rest waiting, uploads apart (they have their own limit of four); so one account, a buggy client, a runaway bot or a stolen token, cannot fill the queues of every room it is in (bead mimid-1wgh.6.95). Each room has its writes (update and submitMessage, from peers and from this provider's own users alike) waiting for the room, one at a time. Rooms do not wait for each other. A peer refused for one room is welcome in its others.

```toml
[admission]
target_ms = 500        # the defaults
interval_ms = 2000
peer_in_flight = 32
peer_waiting = 4096    # ceiling on one peer's waiting requests
room_waiting = 1024    # ceiling on one room's waiting writes
account_in_flight = 8  # one local account's live stream requests at once
# account_waiting = 64 # ceiling on one local account's waiting requests;
                       # left out, computed (below)
retry_after_s = 2      # Retry-After is drawn from [2, 4) seconds

[admission.accounts]   # optional: other numbers of places, by user URI
"mimi://example.com/u/newsbot" = 64
```

Every key may be left out. The counts and `retry_after_s` must be at least 1. Each `[admission.accounts]` key must be a user URI of this server's domain; it gives that user's account its own number of places instead of `account_in_flight`, for a bot that posts to many rooms at once. A change takes effect at restart. The waiting ceilings refuse whatever the delay, as a guard on memory; they are set well above what the delay target lets queue. `Retry-After` is jittered, so the peers refused in one second do not all return in the same one.

A local user refused by its account's queue gets `rateLimited` with a jittered `retryAfter`, and no penalty box: mimid's agents wait as told, with jitter, and a client that does not is held to its few places anyway.

A local account holds at most two live stream connections per device (client) bound to its user, plus two for a device not yet bound, counted afresh at each hello (bead mimid-hehk.299). A hello past that is let in and the account's oldest connection is closed with `rateLimited` and a jittered `retryAfter`, so a device reconnecting from a new network is not locked out by its stale connection on the old one. With `account_waiting` left out, an account's waiting ceiling follows the same number: its connection cap times 16, the requests one connection may have outstanding, which is all its connections could have waiting anyway.

A peer that comes back before the `Retry-After` it was given is put in the penalty box: each early request is refused at once, with a `Retry-After` whose base doubles for each such violation, up to 600 seconds, until the peer waits as told. Violations are forgotten after ten minutes without one. Requests arriving within a second of a refusal are refused without counting, since they may have been sent before it arrived. Only an authenticated peer is boxed, never a `From` header that did not authenticate, so nobody can get a peer boxed by claiming to be it. A peer boxed after authenticating with a client certificate is refused before its request body is read.

A submitMessage sent again while the first copy's write is still on its way to disk (accepted, not yet committed) cannot be answered from the request log yet. It is answered `429`, or `rateLimited` on the live stream, with a `Retry-After` of 1 or 2 seconds, and the next try gets the first copy's answer (bead mimid-1wgh.6.94). That base is fixed, not in `[admission]`: it is about the time a commit takes, which is milliseconds.

Each refusal is logged at DEBUG and counted in the metric `mimid.admission.refusals`, by `queue` (`peer`, `claimed` for a peer that did not authenticate, `account` for a local user's account, `account_connections` for a local account's oldest connection closed past its connection cap, `room`, `retry` for a submitMessage sent again before its first copy committed, `peer_connections` for a boxed peer over its connections, and `source_connections`, `source_handshakes` or `source_bodies` for the limits below).

A local account's `FetchKeyMaterial` requests have a limit of their own besides, also answered `rateLimited`: see [Key material requests](#key-material-requests).

### Key material requests

Every `FetchKeyMaterial` on the live stream hands out one of each target client's KeyPackages and brings those clients closer to their last-resort one, so each local account may make only so many (bead mimid-e64f.21):

```toml
[key_material_rate]
burst = 30        # the defaults: 30 at once,
refill_ms = 1000  # then one more each second
```

The table may be left out; if it is given, both keys are required. Each account has a bucket of `burst` requests, refilled by one every `refill_ms` milliseconds. A request that finds it empty is answered `rateLimited`, with `retryAfter` the whole seconds until one is back, at least 1, not jittered, and is logged at INFO as `rate_limited`, rate limited like the events above. `burst = 0` sets no limit. The buckets are in memory, so a restart fills them again. A change takes effect at restart.

That limit is on the server's own accounts. A different one protects a local user's KeyPackages from other providers (bead mimid-7yn7.10). A `POST /keyMaterial/{targetUser}` that reaches a local user with clients is charged to two token buckets before any KeyPackage is claimed, one for its `(From domain, targetUser)` pair and one for its `From` domain alone, but only when its `From` domain is another provider's. A request whose `From` domain is this provider's is not charged to these buckets: the provider's own users are governed by the per-account live-stream limit above instead. A request from another provider that finds either bucket empty is answered `429 Too Many Requests` with `Retry-After`, the whole seconds until both have a token, at least 1, and nothing is claimed. The `From` domain is the room's hub, which is who sends the request, not necessarily the provider of the user named as `requestingUser`. These limits are separate from the consent decision and from provider authentication, which are unchanged.

```toml
[inbound_key_material_rate]
per_target_burst = 5         # the defaults
per_target_refill_ms = 720000  # then one every 12 minutes
per_from_burst = 60          # one provider, all target users
per_from_refill_ms = 60000   # then one every minute
```

Every key may be left out. The defaults are INVENTED, NOT FROM SPEC: protocol-07 §5.2 leaves the limit to the target provider. Haven's five requests an hour per provider and target user is the evidence for the per-target size, not a requirement. Five at once lets an inviter fetch a target's devices for a few rooms or retry a failed join; one every twelve minutes is five an hour sustained, slow enough for the target's agent to be told of each hand-out and publish replacements. An external provider is the `From` of every request through rooms it hosts, so its own bucket is larger: sixty at once, then one a minute, twelve times the per-target sustained rate. That total is what stops a provider rotating target users to get around the per-target limit. An operator serving a larger population raises it. A `burst` of 0 turns that bucket off; `refill_ms` is in milliseconds, and 0 is treated as 1. The buckets are in memory, so a restart fills them again. At most 10,000 buckets are kept per key space; a new key past that is refused until a full bucket can be dropped. A change takes effect at restart.

### Limits before authentication

Until provider authentication has checked a request, its `From` header is only a claim. mimid never limits or penalises by a claim, since anyone could get an innocent peer limited by writing its name. Before authentication it limits each source address, which the TCP connection proves (decision mimid-1wgh.365). An IPv6 source is its /64; an IPv4-mapped address is its IPv4 address.

- **Open connections:** a source with `source_connections` connections open has the next one closed as it is accepted, before any TLS or HTTP byte. The live stream's connections count too, so many agents behind one NAT address share the limit.
- **TLS handshakes:** with `[tls]`, a source that has started `source_handshakes` handshakes in the current `handshake_window_ms` has the next connection closed as it is accepted, before the handshake.
- **Bodies read before authentication:** a source with `source_bodies` `/v1/` request bodies being read or awaiting authentication has the next request answered `429` with a jittered `Retry-After`, before its body is read. Each body is already at most 4 MiB.

Closing at accept costs nothing beyond the accept; an answer would need the TLS handshake, the very thing being limited. A request over the body limit gets an answer because its connection is already up: `429`, not `503`, because the cause is that source's own requests, not the server as a whole.

Behind a `[trusted_proxy]`, every connection comes from the proxy, so its addresses are exempt from the connection and handshake limits; counting them would shut out everyone behind the proxy when one client misbehaved. The body limit then applies to the address the proxy forwards in `client_address_header`. Without that header, requests through the proxy are not limited by source, and the proxy must do it.

A peer in the penalty box whose request is a violation has the connection it came on closed once the refusal is written (on HTTP/2, `GOAWAY`). Until its violations are forgotten it may hold `boxed_peer_connections` connections, and a request on another is refused `429` and that connection closed. Behind a trusted proxy the connections are the proxy's, so neither applies; the peer's requests are still refused as the penalty box says.

Blocking a federated provider is the operator's decision, never made automatically: `blocked_peers` lists the domains whose every request is refused `403` (problem type `blocked-provider`) before its body is read. It refuses by the `From` claim, which harms only the blocked domain.

```toml
[admission]
source_connections = 256      # the defaults
source_handshakes = 128
handshake_window_ms = 10000
source_bodies = 64
boxed_peer_connections = 2
blocked_peers = []            # e.g. ["evil.example"]
```

The counts and the window must be at least 1, and `blocked_peers` may not name this server's own domain. A change takes effect at restart. The state is in memory, so a restart forgets it. `mimid admin <config> views peers` shows where each peer and each source stands; see [the admin commands](#the-admin-commands).

## Example: one provider

A provider behind a TLS proxy, with no peers yet, and the local control listener on for `mimid admin`.

```toml
domain = "a.example"
listen = "127.0.0.1:8080"
base_url = "https://mimi.a.example"
database = "/var/lib/mimid/mimid.sqlite"
local_listen = "127.0.0.1:8099"
# Replace with your own random value, for example from `openssl rand -hex 32`.
local_token = "replace-with-at-least-32-random-characters"
```

Every other key takes its default: `[provider_auth]` in `enforce` mode with DNS keys and DANE on, plain HTTP on `listen`, attachments kept 30 days, rooms required to have a room policy.

## Example: two federated providers on loopback

Two providers, `a.example` and `b.example`, on one host, each listing the other under `[peers]`. Plain HTTP, no certificates. This is a test setup.

`a.toml`:

```toml
domain = "a.example"
listen = "127.0.0.1:18401"
base_url = "http://127.0.0.1:18401"
database = "/var/tmp/mimid-a/mimid.sqlite"
local_listen = "127.0.0.1:18402"

[peers]
"b.example" = "http://127.0.0.1:18501"

[provider_auth]
mode = "observe"
dns_keys = false
dane = false
```

`b.toml`:

```toml
domain = "b.example"
listen = "127.0.0.1:18501"
base_url = "http://127.0.0.1:18501"
database = "/var/tmp/mimid-b/mimid.sqlite"
local_listen = "127.0.0.1:18502"

[peers]
"a.example" = "http://127.0.0.1:18401"

[provider_auth]
mode = "observe"
dns_keys = false
dane = false
```

The database directories must exist; the database files are created. `dns_keys = false` and `dane = false` stop mimid from looking up `a.example` and `b.example` in DNS, where they do not exist.

Start both, then make a user on each:

```sh
mkdir -p /var/tmp/mimid-a /var/tmp/mimid-b
mimid a.toml &
mimid b.toml &
mimid admin a.toml add-user mimi://a.example/u/alice
mimid admin a.toml token mimi://a.example/u/alice     # prints {"token":"..."}
mimid admin b.toml add-user mimi://b.example/u/bob
mimid admin b.toml token mimi://b.example/u/bob
```

### Moving the pair from `observe` to `enforce`

To make each provider check the other's request signatures:

1. Start both once, so each makes its signing key.
2. Run `mimid admin b.toml provider-key` and take `selector` and `publicKey` from its output. Do the same for `a.toml`.
3. In `a.toml`, replace the `[provider_auth]` table with:

   ```toml
   [provider_auth]
   dns_keys = false
   dane = false

   [provider_auth.peers."b.example"]
   keys = { "mimid1" = "<b.example's publicKey>" }
   ```

   and in `b.toml` the same with `"a.example"` and a.example's key. `mode` defaults to `enforce`.
4. Restart both.

## The admin commands

```sh
mimid admin <config.toml> <command> [argument ...]
```

`mimid admin` is a client of a running server's local control listener. It reads the same configuration file as the server and needs:

- `local_listen`: the listener's address. Without it, `mimid admin` fails with "the configuration has no local_listen".
- `local_token`, if the server has one. `mimid admin` sends it as a bearer token.

The whole file must parse, so `mimid admin` needs read access to it, including the `local_token` line.

`mimid admin` prints the server's JSON answer as it is, on one line, and exits 0. An error answer is printed as `Error: <status>: <problem body>` and the exit status is 1. The problem body is RFC 9457 JSON with `type` and `status` only; the reason is in the server's log.

| Command | Argument(s) | Prints | Errors |
|---|---|---|---|
| `hub-sender` | none | `{"signatureKey": <base64url>, "identity": "mimi://<domain>"}`: the hub's external-sender identity, which a client needs to build a room this hub hosts. | |
| `rooms` | none | `{"rooms": [<room summary>, ...]}`, every room hosted here and every room closed with `close-room`, ordered by room ID. A room the message sweep closed for being idle is not listed: only its tombstone remains (bead mimid-hehk.335). | |
| `room` | `<roomId>` | One `<room summary>`. | `404` `no-such-room` if the room is neither hosted nor closed here. |
| `close-room` | `<roomId>` | `{"roomId", "closedAt"}`, `closedAt` in milliseconds since the Unix epoch. Closes an abandoned room: one whose pending proposals remove every member, so that no member is left who could commit them. The server logs `room_abandoned` when a room becomes one. An operator's close keeps its rows, for `views room` and `dump`; it is listed by `rooms` with its `closedAt`; every later protocol request for it is answered as for a room this server does not host; nothing new is fanned out for it, while what was already queued is still delivered; it stays closed across restarts; and its room ID cannot be used for a new room. The message sweep's automatic close of an idle room differs: it deletes the room's rows and keeps only the tombstone (bead mimid-hehk.335; [Message retention](#message-retention)). There is no command to reopen either kind of closed room. | `404` `no-such-room` if the room is not stored here; `409` `room-not-abandoned` if a member is left who could commit, and nothing changes; `409` `room-closed` if it is closed already. |
| `drop-proposals` | `<roomId>` | `{"roomId", "epoch", "dropped"}`. Drops every pending proposal of the room's current epoch, so that the next Commit need not include them: the way out for a room whose pending proposals no Commit can carry, for example ones accepted before this server refused such proposals on arrival. Logs `pending_proposals_dropped` with the room, epoch and count. Members are not told: their clients still hold the dropped proposals, and a Commit that includes one is refused, so a client has to discard them before it can commit. mimid's own agent does so once a Commit of its own is refused: it asks the hub for the epoch's pending proposals and discards the ones no longer listed, so the first change a member of a room makes after a drop fails and the next one succeeds. A removal that was refused while the user's leave was pending can then be asked for again with `remove`. `dropped` is 0, and nothing changes, if none was pending. | `404` `no-such-room` if the room is not hosted here, a closed one included. |
| `remove` | `<roomId> <userUri>` | `{"result": "proposed"}`. The hub, as the room's external sender, proposes removing each of the user's clients and removing the user from the participant list. It takes effect when a member next commits; until then the user is still in the room. | `404` `no-such-room` or `not-a-participant`; `409` `proposal-refused`, also when the room's external senders do not name this hub, while the user's own leave is pending (use `drop-proposals` first if that leave cannot be committed), and when the removal would take a role below its minimum participants or active participants. |
| `ban` | `<roomId> <userUri>` | `{"result": "proposed"}`. As `remove`, except that the user stays in the participant list with role 1, the banned role of room-policy-04. | As `remove`. |
| `users` | none | `{"users": [{"user", "accountId", "createdAt"}, ...]}`, every account, ordered by user URI; `createdAt` in milliseconds since the Unix epoch. | |
| `add-user` | `<userUri>` | `{"user", "accountId"}`. Creates the account of a local user, `mimi://<domain>/u/<id>`. | `400` if the URI is not a user of this provider; `409` if the user has an account. |
| `token` | `<userUri> [name]` | `{"token": "<token>", "id", "name"}`, a JSON object, not a bare token. Issues a new bearer token for the user, named `name` if given (1 to 64 characters, no control characters; quote it in the shell if it has spaces). The token is shown once; the server does not store it in clear and does not log it. `id` is what `tokens` lists and `revoke-token` takes. Issue one token per device or program, so that one can be revoked alone. | `400` `bad-token-name`; `404` if the user has no account. |
| `tokens` | `<userUri>` | `{"tokens": [{"id", "name", "createdAt", "lastUsedAt", "revokedAt"}, ...]}`, every token of the user, valid and revoked, oldest first. Times are milliseconds since the Unix epoch; `lastUsedAt` is kept to the minute and is `null` for a token never used; `revokedAt` is `null` while the token is valid. The tokens themselves are never shown. | `404` if the user has no account. |
| `revoke-token` | `<id>` | `{"id", "result"}`, `result` `"revoked"`, or `"already-revoked"` for a token revoked before. The revocation holds at once: the next request with the token is refused, and its open live-stream connections close. | `404` `no-such-token` for an unknown id. |
| `user` | `<userUri>` | `{"user", "displayName", "attributes"}`: the user's display name (`null` if none) and attributes, an object of strings. Both are mimid's own, outside the drafts. | `404` `no-such-user` if the user has no account. |
| `set-name` | `<userUri> [name]` | As `user`, after setting the display name, or clearing it without `name`. | As `user`. |
| `set-attr` | `<userUri> <key> [value]` | As `user`, after setting the attribute `key` to `value`, or removing it without `value`. | As `user`. |
| `delete-user` | `<userUri>` | `{"user", "removed": {"tokens", "clients", "keyPackages", "blobs", "blobOctets", "keyPackageClaims"}, "left": {"hostedRooms"}}`. Deletes the user's account, its tokens, its clients, the KeyPackages they published, the claims made against those KeyPackages (bead mimid-hehk.304) and every attachment the user uploaded. It also deletes every row keyed to the user: follower memberships, Chats and their privateMetadata, Consent records and their destroyed records and pruning floor, consent requests and updates received for the user, accepted requests, and KeyPackage and Client change state (bead mimid-hehk.57). A new account created with the same URI inherits none of it. The rooms this provider hosts and the followed rooms' log stay: to take the user out of a room, use `remove` first. No other provider is told, and what a peer stored under the URI stays there. Other members' messages that link to the user's attachments at `/assets/<blobId>` keep the links, but the links stop working. | `404` `no-such-user` if the user has no account. |
| `consent` | none | `{"consent": [{"requester", "target", "room", "decision", "from", "receivedAt"}, ...]}`, the consent entries other providers sent: held requests first (`decision` is `null`), then updates (`"grant"` or `"revoke"`). `room` is `null` for any room. | |
| `provider-key` | none | `{"selector", "publicKey", "dnsName", "dnsTxt"}`: this server's request-signing selector, its Ed25519 public key in standard base64, the DNS name to publish it at (`<selector>._mimi.<domain>`), and the TXT record (`v=MIMI1; k=ed25519; p=<key>`). The record format is provisional. | |
| `provider-key --private` | none | `{"selector", "privateKeyHex", "publicKey"}`: the 32-byte signing seed as hex, for backing up or moving this provider's identity. Logs `provider_key_exported` with the selector, never the key. Anything holding the seed can sign as this provider; it reads no message. | |
| `dump tables` | none | Every table of this provider's database, its row count, and whether it holds key material. | |
| `dump` | `<table> [--to <file>]` | The table's rows, each an object of its columns. A table holding key material (`hub_secret`, `token`, `provider_signing_key`) is served only with `--to`, to a new file readable by its owner alone; an existing path, a symlink included, is refused. The accounts and their bearer tokens are the tables `account` and `token`; before migration 0026 they were `jmap_account` and `jmap_token`, so a script that dumps those names needs the new ones. | `404` `no-such-table` for an unknown table. |
| `danger sql` | `<statement>` | `{"rows", "rooms", "warnings"}`. Runs the SQL statement (the words after `sql`, joined by spaces) against this provider's database in one transaction, with every hub write held back while it runs, then rebuilds every hosted room from what the database now says, before the hub serves another request, so a running server is not left disagreeing with its own database. `rows` is the number of rows it changed, `rooms` the number of rooms the hub holds afterwards, and `warnings` a line for each table it names whose contents another provider or user relies on, saying what changing it costs (`outbox_depth`, `room_event`, `room_fanout`, `accepted_request`, `key_package_claim`, `provider_signing_key`, `hub_secret` among them). The statement is never logged, since it may carry a key: it runs on a connection of its own with sqlx's statement logging off, so neither `RUST_LOG=sqlx=debug` nor a slow statement's warning shows it; `admin_statement_ran` logs the counts. The answer is not secret: it carries only `rows`, `rooms` and `warnings`. The statement can still change or destroy the database, so the agent's JMAP system Chat refuses `admin danger sql` before execution (`Command::allowed_in_system_chat`, INVENTED, NOT FROM SPEC, decision mimid-1wgh.386), while IRC and the front-end socket run it with the operator warning. There is no undo. | `500` `internal-error` if the statement fails, or if the rooms do not rebuild afterwards; in the second case the statement has been committed. The answer's `detail` says why. The log's `local_store_failed` event carries only SQLite's error code (`sqlite_code`) for a statement the database refused, because SQLite's message quotes the statement. |
| `views room` | `<roomId>` | `{"room", "nextFanoutSeq", "events": [{"kind", "stored", "firstSeq", "lastSeq", "firstAcceptedAt", "lastAcceptedAt"}, ...], "fanoutSeqKept": {"first", "last"}, "destinations": [{"domain", "stored", "runs": [{"firstSeq", "lastSeq"}, ...], "contiguous"}, ...]}`: what the hub's log of the room holds, by kind, and for each destination provider the fanout stored for it and the runs of fanout sequences it took part in. `fanoutSeqKept` is the range retention has left, below which a catch-up is refused as out of window. A destination whose runs are not `contiguous` either was out of the room for the sequences between, or they were swept with their events; the view cannot tell which. | `404` `no-such-room` if the room is not stored here. |
| `views retention` | none | `{"hubLog": {"events", "oldestAcceptedAt", "newestAcceptedAt"}, "followerLog": {"events", "oldestHubTimestamp", "newestHubTimestamp"}}`: how far back the hub's log and the follower's log reach ([Message retention](#message-retention)). Times are milliseconds since the Unix epoch, `null` for an empty log. | |
| `views followers` | none | `{"followers": [{"room", "hub", "firstSeen", "events", "oldestHubTimestamp", "newestHubTimestamp", "swept", "highestFanoutSeq", "gapFrom", "gapUnfillable"}, ...]}`, ordered by room ID: each room this server follows, its hub's domain, the events kept for it and how many retention has swept, the highest fanout sequence held, the first sequence known to be missing (`null` with no gap), and whether the hub has said that range is older than it keeps. | |
| `views outbox` | none | `{"now", "limits": {"maxRows", "maxBytes", "warnPercent"}, "destinations": [{"domain", "own", "queuedRows", "queuedBytes", "oldestEnqueuedAt", "oldestAgeMs", "nearFull", "atCap", "shedRows", "lastShedAt"}, ...]}`: the [fanout outbox](#the-fanout-outbox-cap) per destination, ordered by domain, for every destination with fanout queued or ever shed. `limits` is the cap in force now, the lower of the `[fanout_outbox]` ceilings and each destination's share of the free space, so it moves as the disk fills and as destinations come and go. `own` is this provider's own domain, which is never near full or at its cap. `nearFull` is true when the destination's queued rows or octets have reached `warnPercent` of its cap, at the cap included; it reads the queue as it is now, without the hysteresis of the warning. `atCap` is true when the destination takes no further fanout. `shedRows` counts the fanouts shed for it since the database was made, and `lastShedAt` is when the last was. Times are milliseconds since the Unix epoch by the server's clock; `oldestEnqueuedAt` and `oldestAgeMs` are `null` with nothing queued. | |
| `peers` | none | `{"peers": [{"peer", "franking", "pinned", "observations": [{"kind", "class", "firstSeen", "lastSeen", "count"}, ...]}, ...]}`: each peer with an observation, a `[franking.peers]` entry or a pin, its franking mode, whether it was seen franking, and what it was seen doing ([`[franking]`](#franking)). A pin is the observation of kind `franks`, class `pin`. Times are milliseconds since the Unix epoch. `count` lags by what was observed since the last `peer_deviation` line of that peer and kind. | |
| `peers forget` | `<domain> [<kind>]` | `{"removed": <rows>}`. Clears the peer's observations of `kind`, or all of them, its pin included (`franks` is the pin alone). | |
| `views peers` | none | `{"now", "windowS", "limits": {"sourceConnections", "sourceHandshakes", "handshakeWindowMs", "sourceBodies", "boxedPeerConnections"}, "blocked", "peers": [{"domain", "blocked", "violations", "inPenalty", "penaltyEndsAt", "penaltyRemainingMs", "connectionCap", "refusals", "connections"}, ...], "sources": [{"source", "connections", "bodies", "refusals"}, ...]}`: [admission](#limits-before-authentication) as it stands. `peers` lists, by domain, each peer that authenticated and was refused at least once, holds a connection, or is in `blocked_peers`; a domain that was only claimed is never listed. `violations` counts its violations not yet forgotten; `inPenalty` is true until `penaltyEndsAt` (milliseconds since the Unix epoch, `null` outside a penalty); `connectionCap` is the number of connections it may hold while it has violations on record, else `null`; `refusals` counts its refusals in the last `windowS` (60) seconds; `connections` its connections open. `sources` lists each source address with a connection open, a body being read or a refusal in the window. The state is in memory and starts empty at each restart. | |

A room summary is `{"roomId", "groupId", "epoch", "members", "participants", "roles", "closedAt"}`. `groupId` is base64url without padding. `members` is a list of `{"leaf", "identity"}`. `participants` is a list of `{"user", "role"}` and `roles` a list of `{"index", "name"}`; each is `null` when the room has no such component or it does not decode. Identities, users and role names are JSON strings when they are UTF-8, else `{"base64url": ...}`. `closedAt` is `null` for a room hosted here, and for a closed room when it was closed, in milliseconds since the Unix epoch; a closed room's summary is of the state it was closed in. Only a room closed with `close-room` has such a summary: one the message sweep closed for being idle keeps only its tombstone, which has no state to summarize (bead mimid-hehk.335).

`remove`, `ban`, `close-room` and `drop-proposals` are operator powers outside the drafts: room-policy-04 gives only the room's own roles the right to remove or ban, and protocol-07 has no way to close a room or withdraw a proposal the hub accepted.

Room IDs and user URIs are percent-encoded by `mimid admin`; pass them as they are, for example `mimid admin a.toml room mimi://a.example/r/one`.

To put a user's token in a file for `mimid-agent`, which wants the bare token:

```sh
mimid admin a.toml token mimi://a.example/u/alice | jq -r .token > alice.token
chmod 600 alice.token
```

The local control listener also has `POST /local/v1/rooms`, a room creation route for testing, which `mimid admin` does not call.

An agent of several users on the same host enrols them through this listener itself: with `[provider] admin` set to `local_listen` (and `admin_token_file` holding `local_token`, if set), `mimid-agent <config> users add <name>` makes the account and a live-stream token named `mimid-agent`, so neither `add-user` nor `token` is run by hand, with the agent running or stopped: a running agent is asked for the rest and starts the user at once, and `users disable` stops a user and closes its connections without a restart. `users remove` takes a user out of every room and then deletes the account through this listener, closing the rooms hosted here that nobody is left in; run it instead of `delete-user` for such a user, since an account deleted first leaves the user's device a member of every room. See [the agent's guide](agent.md#enrolling-users). Such a token is listed and revoked like any other, with `tokens` and `revoke-token`.

The same commands are available inline to an operator of that agent, as `admin <command> [argument ...]` in IRC's `*mimid`/`MIMID`/`SQUERY` service and in JMAP's system Chat (design: [multi-user-agent.md §6](design/multi-user-agent.md)). The agent uses one shared handler and `[provider] admin`; the words are the CLI's, so `admin token <userUri>`, `admin provider-key --private`, `admin rooms` and the rest mean what they mean here. Only a user with the operator flag may run them, and a non-operator is refused before the admin API is called. A command whose answer is secret is refused in the system Chat before execution, because its answer is a stored notice: `token`, `provider-key --private`, and a `dump` of a key-material table (`hub_secret`, `token`, `provider_signing_key`). `danger sql` is refused there too, although its answer is only counts, because its arbitrary SQL has irreversible side effects (`Command::allowed_in_system_chat`, decision mimid-1wgh.386). On IRC and over the front-end socket secret answers are shown once, to the operator's connection only, and `danger sql` runs with the operator warning; the command's statement is not logged for `danger sql`, and no answer is logged. See [the agent's guide](agent.md#the-operators-admin-commands).

## Files

- **The database** (`database`). `mimid` creates it with mode 0600. An existing file that others can read, write or execute (any of the mode bits 0o007) is refused, with the path, its mode and the command that fixes it, `chmod o-rwx <path>`; set `allow_world_access_to_state = true` to start anyway. One that only its group can reach (0o070), as a container volume owned by `root:<group>` or a umask of 002 leaves it, is opened with a warning, `store_database_group_access`. SQLite's `-wal` and `-shm` files next to it get the same mode. It holds, unencrypted:
  - the hub's signing and franking keys;
  - this server's request-signing key;
  - accounts (bearer tokens are not stored in clear);
  - a row for each uploaded attachment: its uploader, media type, size and upload time (the octets are in `blobs/`, below);
  - the rooms hosted here, the delivery queue to peers (each peer's share of the free space at most, and nothing older than `message_retention_secs`), received consent entries, a record of each KeyPackage handed out (kept the longer of `message_retention_secs` and the longest KeyPackage lifetime, longer while a stored Welcome names it), and a record of accepted requests, kept 30 days, so a client that lost an answer can repeat a request and get the same answer.

  Back it up as a secret, and keep its directory private.
- **The blobs directory**, `blobs` in the database's directory. `mimid` creates it with mode 0700 and each file in it with mode 0600, and holds it to the database's rule: a directory others can reach is refused unless `allow_world_access_to_state` is set, and one its group can reach is opened with a warning, `store_blobs_group_access`. Each uploaded attachment is one file named by its blob ID, at most 16 MiB (at most 512 MiB and 4096 attachments per account). The octets are what the client uploaded, which for `mimid-agent` is ciphertext. A file is deleted once its modification time is `blob_lifetime_secs` old; `mimid` sets that time to the upload time, so a copy or restore that does not keep modification times gives the attachments a new lifetime, and one that sets them later than they were keeps them longer. A file named `.<blobId>.tmp` is an upload in progress or one a crash interrupted, and goes the same way. Files with other names are left alone. One database per directory: two servers whose databases share a directory share `blobs/`, and each deletes the other's expired files.

  Back the directory up with the database. A database restored without it serves `404` for every attachment, and the next sweep drops their rows; files restored without their rows are never served, and are deleted when they expire. Attachments stored in the database by a version before this layout were discarded when it upgraded.
- **The request-signing key file**, `[provider_auth] key_file` when set. It holds the provider's identity and is held to the database's rule: mode 0600 says nothing, group access (0o070) warns, and world access (0o007) is refused unless `allow_world_access_to_state` is set. Back it up as a secret.
- **Certificate and key files** named in `[tls]`, `[peer_tls]`, `[peer_tls.identity]` and `pkix_anchors`. They are read once, at startup.
- **The configuration file**, which may hold `local_token`. Make it readable only by the account that runs `mimid` and `mimid admin`.

An attachment is served at `/assets/<blobId>` to anyone who knows its ID. The ID is 128 random bits; it is the only protection. `mimid-agent` encrypts attachments before it uploads them; the server cannot check what another client uploads.

## What the listener serves

On `listen`:

- `/.well-known/mimi-protocol-directory`: the protocol-07 directory document;
- `/v1/...`: the MIMI protocol endpoints, where provider authentication applies;
- `/mimid/live`: the live stream, a WebSocket and the only way this provider's users' agents reach it (decision mimid-1wgh.177), with bearer tokens from `mimid admin token`. It needs no client certificate. A quiet connection is sent a WebSocket Ping every 32 to 48 seconds, and one that has sent nothing at all for two minutes is closed at the next Ping due, between 120 and 168 seconds after it was last heard, so a carrier a middlebox has reaped is noticed without waiting for the next request (decision mimid-1wgh.133). That is the keepalive pair the server states, `minIntervalSeconds` 30 and `maxIdleSeconds` 120; an agent may state its own pair in its hello, and is then probed on that one. The rules are in [binary-live-stream.md §13](design/binary-live-stream.md#13-keepalive). There is no setting for the server's pair;
- `/assets/<blobId>`: attachments.

Every connection accepted on `listen` and `local_listen`, with `[tls]` or without, has Nagle's algorithm off (`TCP_NODELAY`): the live stream writes small frames back to back, and with it on the second waits for the agent's delayed ACK of the first, about 40 ms on Linux (bead mimid-6z9i). Requests to peers already had it off, as reqwest's default.

There is no JMAP endpoint on the server any more: `/.well-known/jmap` and `/jmap/...` answer `404`. The agent serves JMAP Chat to its own clients locally (see [agent.md](agent.md)). A configuration file that still has `live_stream` is refused at start as having an unknown key; remove the line.

On `local_listen`, loopback only: `/local/v1/...`, the routes `mimid admin` uses. A request there must name the listener by a loopback name and its port in `Host` (`127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>`), or it is `421 Misdirected Request`, before `local_token` is checked: a web page that points its own name at 127.0.0.1 (DNS rebinding) sends its own name and is refused. `mimid admin`, `curl http://127.0.0.1:<port>/...` and any client given the listener's address send such a Host already; through an SSH tunnel, forward the same local port number, since a client of `localhost:9000` sends that as its Host. A request that carries an `Origin` header, whatever its value, is then `403 Forbidden` (`cross-origin`), also before `local_token` is checked: a browser sends `Origin` on every cross-site `POST`, which a page may send to loopback blind, without reading the answer, and which would otherwise run without `local_token`. `mimid admin`, `curl` and `mimid-agent users` send none; a tool of your own must not either.

### Room size

One provider sends another at most 4 MiB in a request or response body (`MAX_BODY_LEN` in `mimid-server`). A Welcome to a new member and a GroupInfo answer each carry the room's whole member tree, so the tree must fit that cap. Measured with `crates/mimid-server/tests/hub_welcome_tree.rs` at 65 and 257 leaves (BasicCredential, X25519 and Ed25519), the tree grows by 246 octets per leaf; with every parent node filled in (about 70 octets more each) it is nearer 315. 4 MiB is then about 13,000 to 17,000 leaves. Each device of a member is a leaf, so at three devices per member a room tops out at roughly 4,000 to 5,500 members, and fewer with did:webvh credentials, whose leaves carry the user's DID log. The hub refuses an add whose Welcome or GroupInfo could not reach the new members (`welcome_too_large` in its log). Mark's decision of 2026-11-21 keeps the 4 MiB cap; the gap in the drafts is noted for the working group in bead mimid-3hoq.

## The user's side: `mimid-agent` and `mimid-irc`

The server serves no user's plaintext. Each user runs `mimid-agent` on their own device, which serves JMAP Chat and, with `[irc]`, IRC (see [agent.md](agent.md)). The agent's IRC server can also run as a program of its own, `mimid-irc <mimid-irc.toml>`, beside the agent and with the same user's account: the agent turns on `[frontend]`, and `mimid-irc` connects to `<agent state_dir>/frontend.sock` with the agent token or an app password, keeps its names and Web Push subscriptions in its own `state_dir`, and serves IRC from its own listeners and certificate files. Nothing changes on the server for either. The configuration, running more than one, and what `REHASH` reads are in [agent.md](agent.md#irc-out-of-the-agents-process-mimid-irc). One `mimid-agent` can also run several users of this provider, each a row of its database with the live-stream token `mimid admin ... token` issued for that user ([agent.md](agent.md#several-users)); to the server each is an ordinary account with its own live stream. The users' writes to that one database wait for each other in one queue inside the agent, in the order they came, and a user catching up a backlog yields to a waiting user after the message under way ([multi-user-agent.md §5.1](design/multi-user-agent.md#51-the-write-gate)). The queue is the agent process's own: `mimid-agent ... dump` reads from a process of its own, which in the write-ahead log waits for no writer, `danger` refuses while the agent runs, and any other process that writes the file, `users remove` among them, meets the agent's writers in SQLite's busy timeout of 10 seconds, as before. Such an agent caps each user's open IRC connections, JMAP WebSockets and EventSource streams at 16 together (`connections_per_user` sets another number), refusing one more (IRC `ERROR`, JMAP `429` with `Retry-After: 30`) and logging `agent_connection_cap_reached` at WARN, rate limited; the other users are unaffected ([agent.md](agent.md#several-users)). An agent reaching a server whose certificate a private CA issued names that CA in its own `[server_tls] roots` ([agent.md](agent.md#server_tls)).
