# Native Mac engineering contract

This contract applies the primary RUWAC engineering rules from [the pinned public source](upstream.json). It is usable from a local clone. The local [feature register](features.json) carries primary C01–C11 identifiers and Mac extension IDs, test references, evidence boundaries and pending checks.

## Common invariants

- The daemon owns terminal processes and canonical state independently of GUI lifetime. Closing, splitting, moving or replacing a view preserves the existing PTY unless explicitly asked to terminate the session. Saved history is inert. Stable typed identities select sessions, windows and panes. Display names never authorize operations.
- Protocol v0 uses one 4-byte unsigned big-endian frame size followed by UTF-8 JSON. Requests and ordinary responses cap at 1 MiB. Validate the version, request ID and exclusive result/error outcome. Large renders require the advertised limits and explicit opt-in. Keep literal input and Enter separate, validate targets and retain retry semantics for idempotent requests.
- SSH uses configured OpenSSH credentials and checked host identities. Keychain values remain scoped to endpoints and distinct authentication stages. RDP certificate trust is bound to its endpoint. RDP input and automatic clipboard ownership follow the focused connection.
- SFTP resume revalidates the original host, source and retained prefix. Staged rsync replacement protects the original destination and supports recovery after interruption. Refused and paused operations retain ownership boundaries.
- Discover actual capabilities before relying on optional APIs. Preserve older compatible engines. Send an incompatibility report to the primary project with the upstream revision, sanitized reproduction and the affected feature IDs.
- Do not alter test expectations to make a regression pass. Preserve material warnings and security findings. Review dependency changes with locked versions, licensing and advisory evidence.

## Verification and exact receipts

The primary receiver, provenance record and privacy regression cases travel in this checkout. The Mac adapter exercises selected common protocol cases against real PTYs in a private daemon. It checks 100 TUI startups at four injection delays, exact byte delivery and terminal restoration after detach or SIGTERM. It also checks daemon shutdown when the requesting client disconnects before reading the reply. A separate primary focus fixture tests two actual TUI clients, stable selections, shared sizing, and scoped request replay. The Mac fixture runner builds all Rust test suites, the CLI and the two native transport helpers, then generates the Xcode project and runs its native tests with authenticated loopback endpoints. It separately executes the packaged CLI, both transport helpers and the provider launcher against their fixtures. Provider commands are generated stand-ins. Live installs or authentication require a named, authorized test account.

`scripts/verify-macos.py` accepts an unused absolute evidence path outside the source checkout. Optional `--swift-packages` uses an existing SwiftPM cache without altering version resolution. Optional `--older-engine` and `--previous-engine` accept separately verified binaries for compatibility lanes. Use `--expect-arch` to require the named executing architecture. The time-sensitive Rust PTY fixtures use the verifier’s Python interpreter. Common dependencies come from the existing Cargo and SwiftPM locks.

The JSON receipt binds the Git commit and tree, source archive, exact upstream version and Git commit, contract revision, native port/Apple versions, test commands completed, hashes of logs, app executable and helpers, and the development archive. It records which architecture actually ran and which slices were built. “Universal” establishes slice presence. Physical display, native Finder and dialog interaction, accessibility, signed installation and external-server checks retain their own acceptance records. Native printing is outside RUWAC's terminal and remote workspace interface.

GitHub checks are `Public source checks`, `macOS verification (arm64)`, `macOS verification (x86_64)`, and the separate `Dependency advisories` job. Required checks should protect `main` where repository settings permit. Keep the known dependency findings visible. Hosted runs use no private credentials or production hosts and upload only their verification receipts. Keep local raw diagnostics to the operator that owns the machine.

## Distribution

The verifier creates and re-opens an ad-hoc development archive. A normal user installation has separate Developer ID, notarization, Gatekeeper, signed archive and Homebrew acceptance. Preserve the existing cask and distribution identities until their verified replacement. Repository-only verification changes preserve the application version and build number.
