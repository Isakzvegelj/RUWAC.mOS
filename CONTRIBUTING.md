# Contributing to RUWAC.mOS

Make one focused change per pull request. Describe what a user sees, the relevant feature IDs, and what was verified. Identify generated fixtures, native UI behavior, separate external application handoff, and real-host checks individually. Preserve existing history and merge upstream work without force-pushing away another contributor's changes.

## Before editing

Read [the engineering contract](engineering/README.md) and [the feature register](engineering/features.json). They include the applicable common rules, mapped tests, and current acceptance limits. The [upstream record](engineering/upstream.json) identifies the exact primary Git revision from which those rules and shared fixtures were inherited.

Build output belongs outside the checkout. Use macOS with Xcode supporting Swift 6 and its Metal Toolchain, XcodeGen, Python 3.10+, a current stable Rust toolchain, and rsync 3.4 or later. Native Apple silicon or Intel runs use the matching Rust target. An optional universal build needs both Rust targets.

## Run verification

Commit the candidate first. Verification builds a frozen archive of that commit, including the tests and lockfiles.

```sh
git diff --check
python3 -B scripts/public-files.py --tracked
python3 -B scripts/test-privacy-check.py
python3 -B scripts/verify-macos.py /absolute/path/to/new-evidence-directory
```

Add `--universal` to compile both slices while executing tests on the current Mac. A second native run is required for execution evidence on the other architecture. See [verification controls and receipt fields](engineering/README.md).

## Review boundaries

Authentication, credentials, host identity, PTY lifecycle, file replacement, RDP and clipboard routing, and release changes require maintainer review. Keep private profiles, keys, private infrastructure, credentials and raw evidence out of commits and tags. Use generated passwords and keys. CI runs on read-only permissions and uses no signing credentials.

When changing dependencies, update the lockfile, keep license notices and include the advisory/license results. Keep security findings visible. Architecture and fixture checks do not grant permission to publish a signed binary. Source previews and binary releases have separate workflows.

Allocate product versions through the approved 0rig controller. Preserve the Fedora base and Mac revision suffix, the independent Apple build number, and all existing release identities. Keep changes to engineering documents or verification unversioned at the application level.
