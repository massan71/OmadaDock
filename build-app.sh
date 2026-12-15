#!/bin/zsh
# Builds OmadaDock.app: universal (Apple silicon + Intel), menu bar only (no Dock icon), ad-hoc signed.
#
#   ./build-app.sh            version from VERSION (default 1.0), build number from BUILD (default 1)
#   VERSION=1.1 BUILD=2 ./build-app.sh
set -e
cd "$(dirname "$0")"
VERSION="${VERSION:-1.0}"
BUILD="${BUILD:-1}"

swift build -c release --arch arm64 --arch x86_64
BIN="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/OmadaDock"

APP=OmadaDock.app
rm -rf $APP
mkdir -p $APP/Contents/MacOS
cp "$BIN" $APP/Contents/MacOS/
cat > $APP/Contents/Info.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>OmadaDock</string>
  <key>CFBundleDisplayName</key><string>OmadaDock</string>
  <key>CFBundleIdentifier</key><string>local.omadadock</string>
  <key>CFBundleExecutable</key><string>OmadaDock</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>LSUIElement</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>OmadaDock connects to the Omada controller on your local network.</string>
  <key>NSHumanReadableCopyright</key><string>© 2026 Massimiliano Sangalli. MIT License.</string>
</dict></plist>
PLIST
codesign --force --sign - $APP
echo "Built $(pwd)/$APP ($VERSION, build $BUILD, $(lipo -archs $APP/Contents/MacOS/OmadaDock))"
