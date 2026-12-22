#!/bin/sh
# First install only. Leave existing apps and login items intact.
set -eu
cd "$(dirname "$0")/../.."
app="$HOME/Applications/Pkgwatch Menu.app"
agent="$HOME/Library/LaunchAgents/org.pkgwatch.menu.plist"
test -x "$HOME/Library/Application Support/pkgwatch/bin/pkgw" || { echo "Install the pkgwatch alerts CLI first" >&2; exit 1; }
if [ -e "$app" ] || [ -e "$agent" ]; then
    echo "Existing menu app or login item found" >&2
    exit 1
fi
codesign --verify --strict "target/Pkgwatch Menu.app"
umask 077
mkdir -p "$HOME/Applications" "$HOME/Library/LaunchAgents"
ditto "target/Pkgwatch Menu.app" "$app"
codesign --verify --strict "$app"
plutil -create xml1 "$agent"
plutil -insert Label -string org.pkgwatch.menu "$agent"
plutil -insert ProgramArguments -array "$agent"
plutil -insert ProgramArguments.0 -string "$app/Contents/MacOS/PkgwatchMenu" "$agent"
plutil -insert RunAtLoad -bool YES "$agent"
plutil -insert LimitLoadToSessionType -string Aqua "$agent"
plutil -lint "$agent"
launchctl bootstrap "gui/$(id -u)" "$agent"
