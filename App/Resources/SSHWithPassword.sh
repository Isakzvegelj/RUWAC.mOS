#!/bin/sh
# Only the SSH client owning this PID may obtain the endpoint's password.
# A ProxyJump client inherits the environment but has a different PID.
set -eu
export RUWAC_SSH_CLIENT_PID=$$
exec /usr/bin/ssh "$@"
