#!/bin/bash
# Build the 1.7-compatible standalone macOS share edition.
set -euo pipefail
cd "$(dirname "$0")"
here="$(pwd -P)"
mkdir -p build dist
stage="$(mktemp -d "$here/build/stage.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/Claude 家宽保护.app"
res="$app/Contents/Resources"
bin="$app/Contents/MacOS/ClaudeResidentialGuard"
mkdir -p "$(dirname "$bin")" "$res" build/cache
export CLANG_MODULE_CACHE_PATH="$here/build/cache"
export SWIFT_MODULECACHE_PATH="$CLANG_MODULE_CACHE_PATH"
for arch in arm64 x86_64; do
    /usr/bin/xcrun swiftc -swift-version 5 -target "$arch-apple-macos13.0" -O -framework AppKit \
        -file-prefix-map "$here"=. Sources/*.swift -o "$stage/$arch"
done
/usr/bin/lipo -create "$stage/arm64" "$stage/x86_64" -output "$bin"
/usr/bin/strip -S "$bin"
cp Info.plist "$app/Contents/"
for mod in config_fingerprint controller daemon enrollment flows history_service history_sync_engine pinned_routes relay_failover uplink watchdog_core; do
    cp "backend/$mod.py" "$res/"
done
cp ../LICENSE README.md "$res/"
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/lipo "$bin" -verify_arch arm64 x86_64
"$bin" --self-test
python3 -B package.py "$app"
