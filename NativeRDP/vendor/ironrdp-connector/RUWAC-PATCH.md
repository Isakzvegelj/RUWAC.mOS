# GNOME connection compatibility

Pinned IronRDP connector 0.10.0, MIT OR Apache-2.0. Archive identity and shipped file hashes are recorded in UPSTREAM.json.

The connector's `smartcard` feature enables SSPI smart-card support and the upstream smart-card CredSSP branch. RUWAC uses password credentials and leaves this feature off. A connector built without it rejects smart-card credentials explicitly. The password CredSSP implementation is preserved.

The connector selects SSPI 0.22 and Picky 7.0.0-rc.26 to resolve the patched
curve25519-dalek release. CredSSP request sizing can now return an error.
Both connector and test-peer callers propagate that error before advancing
their output buffers. The local SSPI and Picky copies update their exact RSA
and PKCS#1 pins to the stable releases for RUSTSEC-2023-0071. Both copies
retain their upstream licenses and archive provenance. The DNS-SD copy
uses `pin-project-lite` projections for RUSTSEC-2026-0441.

RUWAC answers connect-time Bandwidth Measure Stop with measured elapsed time and byte count, following MS-RDPBCGR 2.2.14.2.2. A Stop without Start is rejected; measurement state resets per connection. Continuous measurement remains the active-session layer responsibility.

Optional configuration advertises the Graphics Pipeline only with 32-bit GNOME graphics enabled. Standard/Windows RDP retains its original negotiation. For an authenticated GNOME same-endpoint enhanced redirection, a separate opt-in branch negotiates RDSTLS and the redirected session ID. RUWAC completes the bounded RDSTLS exchange under verified TLS before resuming the existing connector. It forwards the server-issued opaque encrypted handover credential; the original service password and separately saved Linux password are not substituted. Original endpoint trust and the authenticated leaf must both match. Arbitrary redirected destinations are refused.

Negotiation routing tokens and Client Info are omitted from debug diagnostics. GNOME code was inspected for protocol behavior; no GPL source was copied. Replace these adapters with upstream components when equivalent acceptance evidence exists.
