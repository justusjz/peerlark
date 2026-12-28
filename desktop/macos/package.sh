#!/bin/bash
# Build the macOS installer, assets/peerlark-desktop-<version>-macos.pkg: the app
# in /Applications, and peerlark, which the service runs as root, where only root
# can write (unlike /Applications, which the group admin can). Not signed:
# macOS only opens it after its quarantine attribute is removed
# (xattr -d com.apple.quarantine <file>).
#
# Both programs are universal, as package-desktop-macos.sh (in .github/scripts)
# builds them.
#
#   package.sh <version> <peerlark> <peerlark-desktop>
set -euo pipefail
version=$1 peerlark=$(realpath "$2") desktop=$(realpath "$3")
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
app="$work/root/Applications/Peerlark.app/Contents"
installed="/Library/Application Support/Peerlark"
umask 022
mkdir -p "$app/MacOS" "$app/Resources" "$work/root$installed" "$work/scripts" assets
install -m755 "$peerlark" "$work/root$installed/peerlark"
ln -s "$installed/peerlark" "$app/MacOS/peerlark"
install -m755 "$desktop" "$app/MacOS/peerlark-desktop"
cp LICENSE desktop/assets/fonts/LICENSE.txt "$app/Resources/"
# the numbers alone, as Apple wants them
numbers=${version%%-*}
cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>dev.peerlark.Peerlark</string>
  <key>CFBundleName</key><string>Peerlark</string>
  <key>CFBundleDisplayName</key><string>Peerlark</string>
  <key>CFBundleExecutable</key><string>peerlark-desktop</string>
  <key>CFBundleIconFile</key><string>peerlark</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$numbers</string>
  <key>CFBundleVersion</key><string>$numbers</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
# the icon, drawn from the .svg by Quick Look
qlmanage -t -s 1024 -o "$work" desktop/linux/dev.peerlark.Peerlark.svg >/dev/null
mkdir "$work/peerlark.iconset"
for size in 16 32 128 256 512; do
    sips -z $size $size "$work/dev.peerlark.Peerlark.svg.png" \
        --out "$work/peerlark.iconset/icon_${size}x$size.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) "$work/dev.peerlark.Peerlark.svg.png" \
        --out "$work/peerlark.iconset/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Resources/peerlark.icns" "$work/peerlark.iconset"
cat > "$work/scripts/postinstall" <<'SCRIPT'
#!/bin/sh
set -e
"/Library/Application Support/Peerlark/peerlark" service install
# an installation from before the rename
rm -rf /Applications/Weft.app
rm -f "/Library/Application Support/Weft/weft"
rmdir "/Library/Application Support/Weft" 2>/dev/null || true
SCRIPT
chmod 755 "$work/scripts/postinstall"
# always there, not wherever another copy of the app is
pkgbuild --analyze --root "$work/root" "$work/components.plist" >/dev/null
plutil -replace 0.BundleIsRelocatable -bool false "$work/components.plist"
pkgbuild --root "$work/root" --component-plist "$work/components.plist" \
    --scripts "$work/scripts" --identifier dev.peerlark.Peerlark --version "$numbers" \
    --ownership recommended "$work/component.pkg"
# around it, that it's for both: without, Apple silicon asks for Rosetta
cat > "$work/requirements.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>arch</key><array><string>x86_64</string><string>arm64</string></array>
  <key>os</key><array><string>12.0</string></array>
</dict></plist>
PLIST
productbuild --product "$work/requirements.plist" --package "$work/component.pkg" \
    "assets/peerlark-desktop-$version-macos.pkg"
rm -r "$work"
