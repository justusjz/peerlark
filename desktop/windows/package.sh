#!/bin/bash
# Build the Windows installer, assets/peerlark-desktop-<version>-windows-x86_64.msi,
# from peerlark.wxs. On Linux, in a container of Debian's, whose msitools have
# wixl. Not signed: Windows warns before it opens a downloaded one.
#
#   package.sh <version> <peerlark.exe> <peerlark-desktop.exe>
#
# With podman or docker ($CONTAINER to choose).
set -euo pipefail
version=$1 peerlark=$(realpath "$2") desktop=$(realpath "$3")
cd "$(dirname "$0")/../.."
image=docker.io/library/debian@sha256:09afc6087a444deec19abd798c3329eb75ced50e45e37455e4fe638ef4bc84db
container=${CONTAINER:-$(command -v podman || command -v docker)}
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cp "$peerlark" "$work/peerlark.exe"
cp "$desktop" "$work/peerlark-desktop.exe"
cp desktop/windows/peerlark.wxs "$work/"
cp LICENSE "$work/LICENSE.txt"
cp vendor/wintun/LICENSE.txt "$work/LICENSE-wintun.txt"
cp desktop/assets/fonts/LICENSE.txt "$work/LICENSE-fonts.txt"
chmod -R a+rX "$work"
mkdir -p assets
out="assets/peerlark-desktop-$version-windows-x86_64.msi"
# the numbers alone, as Windows Installer wants them
"$container" run --rm -i -v "$work:/in:ro" "$image" bash -s "${version%%-*}" > "$out" <<'SCRIPT'
set -euo pipefail
exec 3>&1 >&2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends wixl msitools icoutils >/dev/null
cp -r /in /work
cd /work
wrestool -x -t14 peerlark-desktop.exe > peerlark.ico
test -s peerlark.ico
# it only warns about what it doesn't understand
wixl -a x64 -D Version="$1" -o out.msi peerlark.wxs 2>&1 | tee log
if [ -s log ]; then exit 1; fi
# what wixl has no words for: what's left of Weft, from before the rename
# (1: when installing; without a name: the directory, if it's empty)
remove() {
    msibuild out.msi -q "INSERT INTO \`RemoveFile\` (\`FileKey\`, \`Component_\`, \`FileName\`, \`DirProperty\`, \`InstallMode\`) VALUES ('$1', 'Service', $2, '$3', 1)"
}
remove WeftExe "'weft.exe'" WEFTDIR
remove WeftDesktopExe "'WEFTDE~1.EXE|weft-desktop.exe'" WEFTDIR
remove WeftShortcut "'Weft.lnk'" ProgramMenuFolder
msibuild out.msi -q "INSERT INTO \`RemoveFile\` (\`FileKey\`, \`Component_\`, \`DirProperty\`, \`InstallMode\`) VALUES ('WeftDir', 'Service', 'WEFTDIR', 1)"
# and when uninstalling (2), the directory install.ps1 made: Windows only
# removes its own
msibuild out.msi -q "INSERT INTO \`RemoveFile\` (\`FileKey\`, \`Component_\`, \`DirProperty\`, \`InstallMode\`) VALUES ('PeerlarkDir', 'Service', 'INSTALLDIR', 2)"
# in this order, each once
order=$(msiinfo export out.msi InstallExecuteSequence | tr -d '\r' | sort -t "$(printf '\t')" -k3n | cut -f1 \
    | grep -xE 'CostFinalize|FindTaskkill|FindApp|QuitApp|CloseApp|InstallValidate|InstallInitialize|RemoveExistingProducts|StopServices|InstallFiles|UndoService|InstallService|FailForTest|InstallFinalize|OpenApp' | xargs)
wanted="CostFinalize FindTaskkill FindApp QuitApp InstallValidate InstallInitialize RemoveExistingProducts CloseApp StopServices InstallFiles UndoService InstallService FailForTest InstallFinalize OpenApp"
if [ "$order" != "$wanted" ]; then
    echo "the actions' order is wrong: $order"
    exit 1
fi
for table in InstallExecuteSequence CustomAction Registry RemoveFile ServiceControl Upgrade; do
    msiinfo export out.msi "$table"
done
cat out.msi >&3
SCRIPT
sha512sum "$out"
