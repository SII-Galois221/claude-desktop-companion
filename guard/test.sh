#!/bin/bash
# Optional first argument: path to a trusted 1.7.x share edition app.
set -euo pipefail
cd "$(dirname "$0")"
PYTHON="${PYTHON:-python3}"
"$PYTHON" -c 'import sys; assert sys.version_info >= (3,11) and __debug__'
PYTHONPATH="$PWD/backend" "$PYTHON" -B -m unittest discover -s tests -p 'test_*.py'
version="$(plutil -extract CFBundleShortVersionString raw Info.plist)"
zipfile="Claude-Guard-$version-macOS.zip"
(cd dist && shasum -a 256 -c "$zipfile.sha256")
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ditto -x -k "dist/$zipfile" "$tmp"
app="$tmp/Claude Guard $version/Claude 家宽保护.app"
codesign --verify --deep --strict "$app"
lipo "$app/Contents/MacOS/ClaudeResidentialGuard" -verify_arch arm64 x86_64
"$app/Contents/MacOS/ClaudeResidentialGuard" --self-test
"$PYTHON" -B tests/history_smoke.py "$app/Contents/Resources"
"$PYTHON" -B tests/upgrade.py "$app" "$@"
