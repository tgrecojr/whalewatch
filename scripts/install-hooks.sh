#!/usr/bin/env bash
# Install the project pre-commit hook into .git/hooks without changing Git settings.
set -euo pipefail
cd "$(dirname "$0")/.."

target="$(git rev-parse --git-dir)/hooks/pre-commit"
if [ -e "$target" ] && ! cmp -s scripts/pre-commit "$target"; then
  echo "A different hook already exists at $target; leaving it in place." >&2
  exit 1
fi
mkdir -p "$(dirname "$target")"
cp scripts/pre-commit "$target"
chmod +x "$target"
echo "Installed $target"

if hooks_path="$(git config --get core.hooksPath)"; then
  echo "core.hooksPath is $hooks_path: that hook must call .git/hooks/pre-commit for these checks to run."
fi
