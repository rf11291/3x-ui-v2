# v2.10.0 single-client export and TLS rotation

Status: implemented

The authenticated panel injects the subscription package's renderer at startup. It checks ownership and selects a client on a specific inbound, independently of subscription IDs and whether the public listener is enabled. The existing full subscription and single export use the same protocol mapping. An explicit endpoint index addresses the original external proxy list even when earlier entries cannot be represented. Never fall back to another client's credentials or the origin of an unsupported external proxy.

The XHTTP mapping adapts MHSanaei/3x-ui internal/sub/clash_service.go at 2dbb8729 under GPL-3.0. The integration contract is an actual transfer through the generated proxy with Mihomo 1.19.35 and Xray 26.11.9. Update both the binary pin and the Go module together. Preserve the legacy key derivation documented in the [earlier compatibility note](2026-11-02-xray-compatibility.md).

The panel and subscription servers each own an atomic certificate pointer. A TLS listener starts only with a valid pair, and failed rotations preserve that pointer. The polling job belongs to the listener context. SIGHUP still restarts servers and SIGUSR1 still restarts Xray. Neither is a certificate refresh signal. A different file path or switching TLS on or off requires a listener restart.
