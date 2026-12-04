#!/usr/bin/env bash
# Installs the pinned dev tools from tools/versions.env into ./bin.
# Usage: scripts/install-tools.sh [NAME...]   (no names: install all)
# A tool that is already installed at the pinned version is skipped.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="$PWD/bin"
mkdir -p "$BIN/.stamps"
want=("$@")
while IFS='=' read -r name spec; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  if ((${#want[@]})) && [[ ! " ${want[*]} " == *" $name "* ]]; then continue; fi
  stamp="$BIN/.stamps/$name"
  if [[ -f "$stamp" && "$(cat "$stamp")" == "$spec" ]]; then continue; fi
  echo "installing $name ($spec)"
  CGO_ENABLED=0 GOBIN="$BIN" go install "$spec"
  echo "$spec" >"$stamp"
done <tools/versions.env
