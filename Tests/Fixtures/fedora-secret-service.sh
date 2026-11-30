#!/bin/bash
# Run once on an isolated Fedora fixture guest over verified SSH. Write only a JSON descriptor to stdout.
set -euo pipefail
umask 077
source /etc/os-release
test "$ID" = fedora
test "$(id -un)" = fixture
# A normal desktop keyring must not be used to seed acceptance fixtures.
test ! -e "$HOME/.local/share/keyrings/login.keyring"
runtime="/run/user/$(id -u)"
test -S "$runtime/bus"
export XDG_RUNTIME_DIR="$runtime"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus"
systemctl --user start gnome-keyring-daemon.socket
keyring_password=$(head -c 24 /dev/urandom | base64)
printf '%s' "$keyring_password" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
unset keyring_password
# The detached daemon can acquire its D-Bus name just after --unlock exits.
for attempt in {1..40}; do
    service=$(busctl --user --no-pager --timeout=1 status org.freedesktop.secrets 2>/dev/null) || true
    if [[ "$service" == *gnome-keyring* ]]; then break; fi
    sleep 0.125
done
[[ "$service" == *gnome-keyring* ]]
root=$(mktemp -d /tmp/ruwac-keyring-fixture.XXXXXXXX)
profile() {
    local filename=$1 account=$2
    printf '[remmina]\nname=Generated RUWAC keyring fixture\nprotocol=RDP\nserver=desk.example:3390\nusername=%s\ndomain=Example\npassword=.\n' "$account" > "$root/$filename.remmina"
}
profile valid fixture
profile missing fixture
profile other-account other
ln -s valid.remmina "$root/symlink.remmina"
password="$(head -c 24 /dev/urandom | base64) λ漢"
printf '%s' "$password" | secret-tool store --label='Generated RUWAC credential acceptance' \
  xdg:schema org.remmina.Password filename "$root/valid.remmina" key password
sha256=$(printf '%s' "$password" | sha256sum | cut -d' ' -f1)
printf '{"remoteDirectory":"%s","expectedSHA256":"%s"}\n' "$root" "$sha256"
