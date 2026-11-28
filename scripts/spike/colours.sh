#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Colour and text attribute test for the phase 2 prototypes.
printf 'TERM=%s\n' "$TERM"
printf '\033[1mbold\033[0m \033[3mitalic\033[0m \033[4munderline\033[0m \033[9mstrike\033[0m \033[7minverse\033[0m \033[2mdim\033[0m\n'
for c in 30 31 32 33 34 35 36 37; do printf '\033[%sm%s ' "$c" "$c"; done; printf '\033[0m\n'
for c in 90 91 92 93 94 95 96 97; do printf '\033[%sm%s ' "$c" "$c"; done; printf '\033[0m\n'
i=0
while [ $i -lt 256 ]; do
  printf '\033[48;5;%dm  ' $i
  i=$((i+1))
  [ $((i % 32)) -eq 0 ] && printf '\033[0m\n'
done
i=0
while [ $i -lt 96 ]; do
  r=$((255 - i * 255 / 95)); g=$((i * 510 / 95)); [ $g -gt 255 ] && g=$((510 - g)); b=$((i * 255 / 95))
  printf '\033[48;2;%d;%d;%dm ' $r $g $b
  i=$((i+1))
done
printf '\033[0m\n'
printf 'wide: 日本語テキスト | accents: ünïcödé ñ | box: ┌─┬─┐ │ ├─┼─┤ └─┴─┘ | arrows: ← → ↑ ↓\n'
