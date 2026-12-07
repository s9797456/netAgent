#!/bin/bash
set -e
cd "$(dirname "$0")/.."
VERSION=$(node -p "require('./package.json').version")
CSC_IDENTITY_AUTO_DISCOVERY=false npx electron-builder --mac dir
APP=dist/mac-arm64/NetAgent.app
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
rm -rf dist/dmg-stage dist/tmp.dmg
mkdir -p dist/dmg-stage
cp -R "$APP" dist/dmg-stage/
ln -s /Applications dist/dmg-stage/Applications
hdiutil makehybrid -o dist/tmp.dmg dist/dmg-stage -hfs -default-volume-name "NetAgent $VERSION"
hdiutil convert dist/tmp.dmg -format UDZO -o "dist/NetAgent-$VERSION-arm64.dmg"
codesign --force --sign - "dist/NetAgent-$VERSION-arm64.dmg"
rm -rf dist/dmg-stage dist/tmp.dmg
echo "built: dist/NetAgent-$VERSION-arm64.dmg"
