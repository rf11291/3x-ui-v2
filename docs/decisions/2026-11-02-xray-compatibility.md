# Xray 26.10.31 compatibility

Status: implemented

## Version contract

Release archives, Docker images and the real-core CI tests read
[`config/xray-version`](../../config/xray-version). The Go dependency is pinned
to the same upstream commit, `a4a3dff5b20c2faae567b742c172c7b95e75c083`.
Upstream's `v26.10.31` tag is incompatible with its unversioned Go module path
and has no matching `v1.261031.0` tag, so Go resolves the commit to
`v1.260327.1-0.20261031132019-a4a3dff5b20c`. It requires Go 1.27.

## Legacy Shadowsocks 2022 keys

The old sing-shadowsocks implementation accepted base64 keys longer than the
cipher's key length, deriving `SHA256(decodedKey)[:keyLength]`. Xray 26.10.31
requires an exact length. Simply truncating the original key changes the secret.

[`xray/shadowsocks.go`](../../xray/shadowsocks.go) applies the legacy derivation
when generating runtime configurations, dynamic API requests and subscriptions.
AES-128 uses 16 bytes; AES-256 and ChaCha20 use 32. AES identity chains normalize
each component independently. Exact keys, ordinary Shadowsocks passwords and
invalid inputs remain unchanged; Xray remains responsible for validation.
Database values remain intact, so older cores can still use the same settings.
This boundary also prevents generated subscription keys diverging from the server.

Dynamic SS2022 users use the `shadowsocks_2022.Account` protobuf, with the email
on `protocol.User`. Sending `ServerConfig` as a user account is invalid.

## Updating the external core

[`web/service/xray_update.go`](../../web/service/xray_update.go) downloads to a
private staging directory on the binary's filesystem, checks HTTP status, extracts
only the executable, and runs `xray run -test` before stopping the current core.
Preflight uses the active asset directory and a private temporary config; it does
not overwrite `config.json` or return Xray's potentially secret-bearing output.

Process shutdown waits for exit, allowing reliable file replacement on Windows
and releasing listeners before restart. The old binary is retained until the new
core answers the stats API. Startup failure restores the old binary and generated
configuration. A manually stopped core remains stopped. Filesystem rollback
failure retains the recovery binary and reports its location. Configurations with
no API inbound can only be checked for early process exit.

## Subscription clients

Node addresses use the request's server host (or `X-Forwarded-Host` behind a
proxy), never `X-Real-IP`, which identifies the visiting client. Panel share
links and subscription endpoints use the same host resolver. Normal subscription
generation keeps its fallback address local to each request to prevent concurrent
requests from mixing node addresses. An explicit inbound/external-proxy address
continues to take precedence where supported by the existing generators.

Clash's VLESS `encryption` field carries the Xray encryption string;
`packet-encoding` controls UDP framing and cannot substitute for encryption.
REALITY entries advertise `support-x25519mlkem768: true` for the bundled core.
Mihomo otherwise strips hybrid key shares for compatibility with old REALITY
servers, which can make authentication fail against current TLS targets.
Revisit this flag if support for older external cores becomes a requirement.

Clash subscriptions are standalone profiles: loopback HTTP/SOCKS on port 7890,
rule mode, and loopback DNS on port 1053 using redir-host and HTTPS resolvers.
Normal DNS uses the PROXY group. IP bootstrap resolvers and separate, direct
proxy-server resolvers avoid depending on a working proxy to resolve its own
server. Local names and private IPv4 networks
go direct; other traffic uses the existing selectable PROXY group. The profile
does not require GeoIP/rule downloads, a controller API, or TUN privileges.
GUI clients may override local ports and DNS with their application settings.

YAML parsing alone does not verify these settings. Acceptance includes an HTTPS
request through both an Xray client built from the ordinary subscription and
Mihomo started with the complete, unmodified subscription, plus a query through
its DNS listener. Testing an extracted node inside a replacement client config
does not verify that the subscription itself is runnable. Test the fingerprint too:
fingerprint/target incompatibility can prevent a handshake despite a valid
configuration. Keep the generator faithful to explicit fingerprint settings;
repair incompatible deployment settings separately after a connection test.

## Vision padding seeds

The old Rand button generated four independent values, including zero random
ranges and a padding base smaller than the content threshold. These settings
pass Xray's configuration preflight but can panic `XtlsPadding` during TLS
traffic. A running panel is not sufficient evidence of a healthy core: its
monitor can restart the child process after such a crash.

[`xray/vision.go`](../../xray/vision.go) replaces unsafe seeds with Xray's
`[900,500,900,256]` defaults at the runtime configuration and dynamic API
boundaries. It covers inbound/outbound defaults and per-user overrides while
preserving safe custom seeds, inheritance and stored configuration. Both random
ranges must be positive; the long-padding base must cover every content length
below the threshold, and the signed 32-bit arithmetic must not overflow.
The UI random generator now satisfies these constraints too.

This does not disable Vision or splice. Isolated tests reproduced the crash with
splice disabled and eliminated it by correcting the seed alone. Revisit this
guard if upstream adds equivalent validation or changes the padding formula.

## Verification and scope

The release checks are `gofmt`, `go vet ./...`, staticcheck, and
`go test -race -shuffle=on ./...`. Set `XRAY_TEST_BINARY` to an official 26.10.31
executable to enable the integration tests; optionally set
`XRAY_LEGACY_TEST_BINARY` to 26.4.25 for the old-client key compatibility check.

Tests cover key derivation and idempotence, subscription consistency, upgrade
failure/rollback paths, VLESS traffic and counters, SS2022 dynamic users and
encrypted transfer, and REALITY/Vision HTTP/2 transfers against a local TLS 1.3
target, including a legacy seed that otherwise crashes the core.
Only loopback listeners and synthetic credentials are used. Current deployed
configuration also passes 26.10.31 preflight after runtime normalization.

Remote provider connectivity and the user's deployed REALITY clients are not
covered by these tests. Upstream MPTCP, Freedom final rules and TLS/REALITY
validation defaults remain in force. MASQUE/XDRIVE UI controls are outside this
compatibility release. Revisit the normalizer when legacy inputs are no longer
supported or upstream changes its key semantics.
