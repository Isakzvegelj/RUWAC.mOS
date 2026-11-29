#!/bin/sh
# OpenSSH calls this after host verification in explicit password mode.
set -eu
[ "${PPID:-}" = "${RUWAC_SSH_CLIENT_PID:-}" ] || exit 1
case "${RUWAC_SSH_KEYCHAIN_ACCOUNT:-}" in
  ""|*[!0-9a-f]*) exit 1 ;;
esac
[ "${#RUWAC_SSH_KEYCHAIN_ACCOUNT}" -eq 64 ] || exit 1
case "${1:-}" in
  ?*@?*"'s password: " | ?*@?*"'s password:") ;;
  *) exit 1 ;;
esac
exec /usr/bin/security find-generic-password \
  -s com.pzb.ruwac.mac.ssh -a "$RUWAC_SSH_KEYCHAIN_ACCOUNT" -w
