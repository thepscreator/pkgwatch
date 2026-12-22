#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
app="target/Pkgwatch Menu.app"
mkdir -p "$app/Contents/MacOS"
cp packaging/macos/Info.plist "$app/Contents/"
swiftc -swift-version 5 -O -target "$(uname -m)-apple-macosx13.0" -module-cache-path "$PWD/target/swift-modules" packaging/macos/NodeUpdate.swift packaging/macos/ScanSchedule.swift packaging/macos/main.swift -o "$app/Contents/MacOS/PkgwatchMenu"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
