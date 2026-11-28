#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Phase 2 helper: start a throw-away unprivileged sshd on 127.0.0.1 for the
# UI prototypes. Prints shell variables (eval them):
#   SPIKE_DIR  SPIKE_PORT  SPIKE_KEY  SPIKE_KNOWN_HOSTS  SPIKE_SSHD_PID
# Stop it with: kill "$SPIKE_SSHD_PID"; rm -rf "$SPIKE_DIR"
# The known_hosts file starts empty, so the host key prompt is shown.
set -euo pipefail
export SSH_ASKPASS_REQUIRE=never

SSHD=${FERO_TEST_SSHD:-/usr/sbin/sshd}
[ -x "$SSHD" ] || { echo "no sshd at $SSHD" >&2; exit 1; }
D=$(mktemp -d "${TMPDIR:-/tmp}/feroshell-spike.XXXXXX")
ssh-keygen -q -t ed25519 -N '' -C host -f "$D/host" < /dev/null
ssh-keygen -q -t ed25519 -N '' -C user -f "$D/user" < /dev/null
cp "$D/user.pub" "$D/authorized_keys"
: > "$D/known_hosts"
PORT=$(( 20000 + RANDOM % 20000 ))
cat > "$D/sshd_config" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $D/host
AuthorizedKeysFile $D/authorized_keys
PidFile $D/sshd.pid
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
# A clean, history-free shell: tests type into it, so it must never be able
# to recall commands from the user's real history.
ForceCommand env HISTFILE=/dev/null PS1='spike\$ ' bash --noprofile --norc -i
EOF
"$SSHD" -D -e -f "$D/sshd_config" > /dev/null 2> "$D/sshd.log" &
PID=$!
for _ in $(seq 1 100); do
  (echo > "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break
  sleep 0.1
done
echo "SPIKE_DIR=$D"
echo "SPIKE_PORT=$PORT"
echo "SPIKE_KEY=$D/user"
echo "SPIKE_KNOWN_HOSTS=$D/known_hosts"
echo "SPIKE_SSHD_PID=$PID"
