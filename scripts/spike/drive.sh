#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Phase 2: drive one prototype under Xvfb and take screenshots.
#
#   scripts/spike/drive.sh NAME BINARY OUTDIR
#
# NAME is egui or gpui. Needs Xvfb, xdotool, ImageMagick (import), sshd.
# Starts a throw-away sshd (scripts/spike-sshd.sh) whose shell is a clean,
# history-free bash, then types into the real window with xdotool, so every
# key goes through the toolkit's own keyboard handling.
#
# Environment:
#   ACCEPT_XY   "x y" of the host key dialog's Accept button (required)
#   PASTE_KEY   xdotool key for paste (default ctrl+v)
set -euo pipefail
NAME=$1 BIN=$(realpath "$2") OUT=$(realpath -m "$3")
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
: "${ACCEPT_XY:?set ACCEPT_XY to the Accept button position}"
PASTE_KEY=${PASTE_KEY:-ctrl+v}

eval "$("$HERE/../spike-sshd.sh")"
DISP=:$(( 90 + RANDOM % 9 ))
Xvfb "$DISP" -screen 0 1400x900x24 -nolisten tcp >/dev/null 2>&1 &
XPID=$!
export DISPLAY=$DISP
APID=
cleanup() {
  [ -n "$APID" ] && kill "$APID" 2>/dev/null || true
  kill "$SPIKE_SSHD_PID" "$XPID" 2>/dev/null || true
  rm -rf "$SPIKE_DIR"
}
trap cleanup EXIT
sleep 1

FEROSHELL_STATS=1 "$BIN" --host 127.0.0.1 --port "$SPIKE_PORT" --user "$(whoami)" \
  --key "$SPIKE_KEY" --known-hosts "$SPIKE_KNOWN_HOSTS" --window 900x560 \
  > "$OUT/$NAME-stdout.log" 2> "$OUT/$NAME-stats.log" &
APID=$!

win() { xdotool search --onlyvisible --pid "$APID" 2>/dev/null | tail -1; }
for _ in $(seq 1 100); do [ -n "$(win)" ] && break; sleep 0.2; done
W=$(win)
[ -n "$W" ] || { echo "no window" >&2; exit 1; }
# Without a window manager, some toolkits only draw after a configure or
# input event: nudge the window.
xdotool windowmove "$W" 0 0 windowsize "$W" 900 560 mousemove 450 300
xdotool windowfocus "$W" || true
sleep 3

shot() { # shot FILE [WxH]
  local geom=${2:-900x560}
  sleep "${SHOT_DELAY:-1.5}"
  import -window root -crop "${geom}+0+0" "$OUT/$NAME-$1.png"
  echo "shot $NAME-$1.png"
}
typeln() { xdotool type --delay 25 "$1"; xdotool key Return; }
rss() { ps -o rss= -p "$APID" | tr -d ' '; }

shot hostkey
# shellcheck disable=SC2086
xdotool mousemove $ACCEPT_XY click 1
sleep 2
if [ -s "$SPIKE_KNOWN_HOSTS" ]; then echo "host key recorded in known_hosts"; else echo "host key NOT recorded" >&2; fi
echo "rss_kb_connected=$(rss)" | tee -a "$OUT/$NAME-metrics.txt"

typeln "clear; sh $HERE/colours.sh"
shot colours

# Only the prototype's own processes: the screenshots are published.
typeln "htop -F feroshell"
SHOT_DELAY=3 shot htop
xdotool key F10
typeln "clear; vim -u NONE -N -c 'syntax on' -c 'set nu' $HERE/../../crates/spike-common/src/input.rs"
sleep 1
xdotool type "30G"
shot vim
xdotool key Escape; typeln ":q!"

typeln "clear; tmux -L spike$$ -f $HERE/tmux.conf new-session"
sleep 1.5
xdotool key ctrl+b percent; sleep 0.5
typeln "ls --color=always /"
xdotool key ctrl+b quotedbl; sleep 0.5
typeln 'echo cols=$(tput cols) lines=$(tput lines)'
shot tmux
xdotool windowsize "$W" 1200 720
sleep 1.5
typeln 'echo cols=$(tput cols) lines=$(tput lines)'
shot tmux-resized 1200x720
typeln "tmux -L spike$$ kill-server"
xdotool windowsize "$W" 900 560
sleep 1

typeln "clear; seq 1 3000"
sleep 1
for _ in $(seq 1 8); do xdotool click 4; sleep 0.05; done
shot scrollback

# Copy and paste: select "FEROSHELL-COPY-TEST" on screen and paste it back.
typeln "clear; echo FEROSHELL-COPY-TEST"
sleep 1
read -r CX CY CX2 <<< "${COPY_XY:-3 30 155}"
xdotool mousemove "$CX" "$CY" mousedown 1 mousemove $((CX + 40)) "$CY" mousemove "$CX2" "$CY" mouseup 1
sleep 0.3
xdotool key ctrl+shift+c
sleep 0.3
xdotool type --delay 25 "echo pasted:"
xdotool key "$PASTE_KEY"
xdotool key Return
shot copy-paste

# Heavy output: ~15 MB through the terminal. The shell runs on this
# machine, so a marker file tells us when `cat` has finished.
BIG=/tmp/spike-big.$$ MARK=/tmp/spike-done.$$
rm -f "$MARK"
typeln "clear; seq 1 2000000 > $BIG; ls -l $BIG"
sleep 3
START_LINE=$(( $(wc -l < "$OUT/$NAME-stats.log") + 1 ))
T0=$(date +%s.%N)
typeln "time cat $BIG; touch $MARK"
for _ in $(seq 1 600); do [ -e "$MARK" ] && break; sleep 0.5; done
T1=$(date +%s.%N)
sleep 1.5
tail -n +"$START_LINE" "$OUT/$NAME-stats.log" > "$OUT/$NAME-stats-cat.log"
echo "cat_wall_seconds=$(awk "BEGIN{printf \"%.2f\", $T1 - $T0}")" | tee -a "$OUT/$NAME-metrics.txt"
SHOT_DELAY=0.5 shot cat
echo "rss_kb_after_cat=$(rss)" | tee -a "$OUT/$NAME-metrics.txt"
rm -f "$BIG" "$MARK"

typeln "exit"
sleep 2
shot closed
echo "done: $OUT"
