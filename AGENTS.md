# RUWAC.mOS engineering instructions

This repository is the native macOS client. The local [contribution guide](CONTRIBUTING.md), [engineering contract](engineering/README.md), and [feature register](engineering/features.json) apply to all contributors.

- Preserve daemon-owned processes, persistent identities, saved endpoints, credential and trust boundaries, and reusable native views. Build with the pinned dependency lockfiles.
- Keep the headless engine independent of AppKit, SwiftUI and RDP dependencies. Keep the application and native helper interfaces compatible with the documented protocol.
- Preserve the protected test expectations. Use generated endpoints and files for routine tests, and get authorization before testing a real remote account. Report fixture, physical-device and external interoperability evidence separately.
- Use the repository scripts to verify the committed source snapshot and produce an exact artifact receipt. Include failing checks and untested environments in review notes. Keep logs containing private data off GitHub.
- Follow the existing native version lineage and approved release controller. Changes confined to engineering documents, tests and infrastructure have no application-version increase.
- Keep source publication and the test workflow independent of signing, notarization, Homebrew and store distribution. Preserve the existing bundle identifier and signing identity.
