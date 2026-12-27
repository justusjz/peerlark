# Install the desktop app, from the directory with peerlark.exe and
# peerlark-desktop.exe (this script's), for all users: into
# C:\Program Files\Peerlark, with its service. It asks to run as administrator.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall]
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($Uninstall) { $arguments += ' -Uninstall' }
    $process = Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    exit $process.ExitCode
}

$directory = Join-Path $env:ProgramFiles 'Peerlark'
$peerlark = Join-Path $directory 'peerlark.exe'
$desktop = Join-Path $directory 'peerlark-desktop.exe'
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
$shortcut = Join-Path $menu 'Peerlark.lnk'

function Stop-Peerlark($program, $app) {
    # the window and the icon: their files are in use
    Get-Process ([IO.Path]::GetFileNameWithoutExtension($app)) -ErrorAction SilentlyContinue |
        Where-Object Path -eq $app | Stop-Process -Force
    if (Test-Path $program) {
        & $program service uninstall
        if ($LASTEXITCODE -ne 0) { throw 'the service does not stop' }
    }
}

function Remove-Peerlark($directory, $program, $app, $shortcut) {
    foreach ($file in $shortcut, $program, $app) { if (Test-Path $file) { Remove-Item $file } }
    if ((Test-Path $directory) -and -not (Get-ChildItem $directory)) { Remove-Item $directory }
}

# an installation from before the rename: its networks are still used
$old = Join-Path $env:ProgramFiles 'Weft'
$oldProgram = Join-Path $old 'weft.exe'
$oldApp = Join-Path $old 'weft-desktop.exe'
Stop-Peerlark $oldProgram $oldApp
Remove-Peerlark $old $oldProgram $oldApp (Join-Path $menu 'Weft.lnk')

Stop-Peerlark $peerlark $desktop
if ($Uninstall) {
    Remove-Peerlark $directory $peerlark $desktop $shortcut
    # with their keys
    $networks = 'Peerlark', 'weft' | ForEach-Object { Join-Path $env:ProgramData $_ } |
        Where-Object { Test-Path $_ }
    "Peerlark is gone. The networks are still in $($networks -join ' and ')."
    exit 0
}
New-Item -ItemType Directory -Force $directory | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'peerlark.exe'), (Join-Path $PSScriptRoot 'peerlark-desktop.exe') $directory
& $peerlark service install
if ($LASTEXITCODE -ne 0) { throw 'the service does not start' }
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
$link.TargetPath = $desktop
$link.Description = 'Connect this computer to Peerlark networks'
$link.Save()
'Installed: Peerlark is in the Start menu.'
