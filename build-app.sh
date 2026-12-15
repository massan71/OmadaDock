#!/bin/zsh
# Compila OmadaDock e crea OmadaDock.app (app solo barra dei menu, senza icona nel Dock).
set -e
cd "$(dirname "$0")"
swift build -c release
APP=OmadaDock.app
rm -rf $APP
mkdir -p $APP/Contents/MacOS
cp .build/release/OmadaDock $APP/Contents/MacOS/
cat > $APP/Contents/Info.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>OmadaDock</string>
  <key>CFBundleIdentifier</key><string>local.omadadock</string>
  <key>CFBundleExecutable</key><string>OmadaDock</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>OmadaDock si collega al controller Omada sulla tua rete locale.</string>
</dict></plist>
PLIST
codesign --force --sign - $APP
echo "Creato $(pwd)/$APP"
