# RUWAC.mOS

A SwiftUI and AppKit desktop client for the persistent RUWAC Linux engine. It
uses the 0.4.85 source as its protocol reference. Open **Sample workspace** to
try the session, pane, and saved-output UI offline. To connect a machine, add
its SSH host or alias. The Linux host needs RUWAC on its executable path, and
OpenSSH needs a verified host key and working key authentication on the Mac.

- Browse sessions across engines, inspect panes and ended history, and attach
  to a window as a non-sizing terminal. Detaching closes the Mac SSH client.
- Create shells explicitly and use the host's terminal controls from the live
  view. Ordinary copy and paste are user actions. OSC 52 requests in terminal
  output do not access the Mac clipboard.
- Browse files and download regular files up to 32 MiB over the same SSH
  machine profile. The host needs Python 3. Web Preview uses a temporary
  loopback-only SSH forward for an HTTP service. The SSH server must permit
  local forwarding.
- Open Remote Desktop in a compatible client already installed on the Mac.

The current Mac target is a client. It depends on the Linux daemon for durable
PTYs, includes an external RDP handoff, and supports file browsing and download.
Embedded RDP, remote file editing and upload, provider image delivery, and
macOS-hosted RUWAC sessions need separate implementation and acceptance.

## Build

Build from a dedicated Mac build directory containing this folder's contents.
XcodeGen creates `RUWACMac.xcodeproj`. Open the `RUWACMac` scheme in Xcode or
run `xcodebuild test -project RUWACMac.xcodeproj -scheme RUWACMac`. SwiftTerm
1.18.0 is pinned and requires Xcode's Metal Toolchain. Its MIT notices are in
`App/Notices/SwiftTerm-LICENSE.txt` and are included in the app bundle.
For a locked build, copy `Package.resolved` to
`RUWACMac.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`
after generation and pass `-onlyUsePackageVersionsFromResolvedFile` to Xcode.

The first development build passed the protocol tests and a GUI smoke check of the demo snapshot, ended history, and the machine form on
Apple silicon. The Release bundle contains both `arm64` and `x86_64` slices.
Live SSH, Remote Desktop and web acceptance still need a disposable endpoint.

## Distribution

Install RUWAC on macOS Sonoma or later using Homebrew:

```sh
brew tap w3fans/ruwac https://github.com/w3fans/RUWAC.mOS.git
brew trust --cask w3fans/ruwac/ruwac
brew install --cask w3fans/ruwac/ruwac
```

On Homebrew versions without `brew trust`, skip that command. The signed and
notarized app is also available from the [GitHub releases page](https://github.com/w3fans/RUWAC.mOS/releases).

Build a Release app signed with Developer ID Application, notarize it, then
staple its ticket. `bash Distribution/package-app.sh <app> <output>
--distribution` verifies the identity, ticket, and Gatekeeper result and writes
the zip and SHA-256. `ruby Distribution/render-cask.rb` renders the cask from
the release version, checksum, download URL, and homepage. An ad-hoc-signed
local development package is available via the packaging script's default mode.
