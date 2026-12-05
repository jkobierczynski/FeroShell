#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Install FeroShell for the current user (no root needed):
#   ~/.local/bin/feroshell (and feroshell-worker, which runs each SSH
#   connection, and feroshell-viewer, the VNC/RDP viewer), a menu entry
#   and the icon.
# Uninstall with: ./install.sh --uninstall
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${XDG_BIN_HOME:-$HOME/.local/bin}
DATA=${XDG_DATA_HOME:-$HOME/.local/share}
APPS=$DATA/applications
ICONS=$DATA/icons/hicolor/512x512/apps

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$BIN/feroshell" "$BIN/feroshell-worker" "$BIN/feroshell-viewer" "$APPS/feroshell.desktop" "$ICONS/feroshell.png"
  echo "FeroShell removed. Settings and saved sessions are kept in ${XDG_CONFIG_HOME:-$HOME/.config}/feroshell."
  exit 0
fi

mkdir -p "$BIN" "$APPS" "$ICONS"
install -m 755 "$HERE/feroshell" "$BIN/feroshell"
install -m 755 "$HERE/feroshell-worker" "$BIN/feroshell-worker"
install -m 755 "$HERE/feroshell-viewer" "$BIN/feroshell-viewer"
install -m 644 "$HERE/feroshell.desktop" "$APPS/feroshell.desktop"
install -m 644 "$HERE/feroshell.png" "$ICONS/feroshell.png"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" 2>/dev/null || true
echo "FeroShell installed to $BIN/feroshell."
case ":$PATH:" in *":$BIN:"*) ;; *) echo "Note: $BIN is not on your PATH; the menu entry works anyway." ;; esac
