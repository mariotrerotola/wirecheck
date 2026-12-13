#!/bin/sh
# Build wirecheck.app from the Swift package.
#   ./build-app.sh                         ad-hoc signature, engine found at run time
#   ENGINE=/path/to/wirecheck ./build-app.sh   bake a default engine path into Info.plist
#   SIGN="Apple Development" ./build-app.sh    sign with a certificate from the keychain
set -eu
cd "$(dirname "$0")"

swift build -c release --product WirecheckApp
BIN="$(swift build -c release --product WirecheckApp --show-bin-path)/WirecheckApp"

APP="build/wirecheck.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp -f "$BIN" "$APP/Contents/MacOS/wirecheck"

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' ../pyproject.toml | head -1)"
ENGINE_KEY=""
if [ -n "${ENGINE:-}" ]; then
  ENGINE_KEY="<key>WirecheckEngine</key><string>${ENGINE}</string>"
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>wirecheck</string>
  <key>CFBundleDisplayName</key><string>wirecheck</string>
  <key>CFBundleIdentifier</key><string>dev.wirecheck.app</string>
  <key>CFBundleExecutable</key><string>wirecheck</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION:-0.0.0}</string>
  <key>CFBundleVersion</key><string>${VERSION:-0.0.0}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
  ${ENGINE_KEY}
</dict>
</plist>
PLIST

codesign --force --options runtime --sign "${SIGN:--}" "$APP"
codesign --verify --strict "$APP"
echo "built $APP (version ${VERSION:-0.0.0}, signed with ${SIGN:-ad-hoc})"
