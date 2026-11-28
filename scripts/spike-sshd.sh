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
SFTP_SERVER=$(ls /usr/lib/openssh/sftp-server /usr/libexec/sftp-server /usr/libexec/openssh/sftp-server 2>/dev/null | head -1 || true)
cat > "$D/shell.sh" <<'SH'
#!/bin/sh
# sshd passes the subsystem command with a trailing space.
case "$SSH_ORIGINAL_COMMAND" in
  *sftp-server*) exec @SFTP_SERVER@ ;;
  "") ;;
  # A command (exec request), such as a profile's tmux command.
  *) exec sh -c "$SSH_ORIGINAL_COMMAND" ;;
esac
exec env HISTFILE=/dev/null PS1='spike$ ' bash --noprofile --norc -i
SH
sed -i "s|@SFTP_SERVER@|$SFTP_SERVER|" "$D/shell.sh"
chmod 755 "$D/shell.sh"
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
# to recall commands from the user's real history. ForceCommand also catches
# subsystem requests, so let SFTP through to sftp-server.
Subsystem sftp $SFTP_SERVER
ForceCommand $D/shell.sh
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
