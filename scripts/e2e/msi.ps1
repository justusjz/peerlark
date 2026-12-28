# The Windows installer, as administrator: installed, upgraded with the app
# running, a failing upgrade undone, uninstalled; and over what install.ps1
# (until 0.3.4) and Weft left. Removes an installed Peerlark, but not its
# networks.
#
#   powershell -ExecutionPolicy Bypass -File msi.ps1 <old.msi> <new.msi>
param([Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$New)
$ErrorActionPreference = 'Stop'
$Old = (Resolve-Path $Old).Path
$New = (Resolve-Path $New).Path
$directory = Join-Path $env:ProgramFiles 'Peerlark'
$weft = Join-Path $env:ProgramFiles 'Weft'
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
$logs = Join-Path $env:TEMP 'peerlark-msi'
New-Item -ItemType Directory -Force $logs | Out-Null

# Notes the console windows that appear: nothing the installer does may open
# one. (Seen on a desktop only, not in session 0.)
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
using System.Text; using System.Threading;
public static class Consoles {
    delegate bool Each(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
    [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window, out int process);
    // by window and process: windows' numbers are used again
    static readonly Dictionary<string, string> seen = new Dictionary<string, string>();
    static void Look() {
        EnumWindows((window, _) => {
            var name = new StringBuilder(100);
            GetClassName(window, name, 100);
            var kind = name.ToString();
            if ((kind != "ConsoleWindowClass" && kind != "CASCADIA_HOSTING_WINDOW_CLASS") || !IsWindowVisible(window)) return true;
            var text = new StringBuilder(300);
            GetWindowText(window, text, 300);
            int process;
            GetWindowThreadProcessId(window, out process);
            var key = window + " " + process;
            lock (seen) if (!seen.ContainsKey(key)) seen[key] = text.ToString();
            return true;
        }, IntPtr.Zero);
    }
    public static void Watch() {
        Look();
        lock (seen) foreach (var key in new List<string>(seen.Keys)) seen[key] = null;
        new Thread(() => { while (true) { Look(); Thread.Sleep(3); } }) { IsBackground = true }.Start();
    }
    public static string[] Opened() {
        lock (seen) {
            var all = new List<string>();
            foreach (var key in new List<string>(seen.Keys))
                if (seen[key] != null) { all.Add("'" + seen[key] + "'"); seen[key] = null; }
            return all.ToArray();
        }
    }
}
'@
[Consoles]::Watch()

# With $ui /qb, as with a double click: a question nobody answers fails.
function Msi($step, $expected, $arguments, $ui = '/qn') {
    $log = Join-Path $logs "$step.log"
    $process = Start-Process msiexec.exe -PassThru -ArgumentList "$arguments $ui /norestart /l*v `"$log`""
    $null = $process.Handle
    if (-not $process.WaitForExit(60000)) {
        $process.Kill()
        throw "${step}: msiexec waits for something, see $log"
    }
    $consoles = [Consoles]::Opened()
    if ($consoles) { throw "${step}: opened $($consoles.Count) console windows: $($consoles -join ', ')" }
    if ($process.ExitCode -notin $expected) {
        Select-String -Path $log -Pattern 'Return value 3' -Context 8, 0 | Select-Object -First 1 | Out-String | Write-Host
        throw "${step}: msiexec exited with $($process.ExitCode), see $log"
    }
}
function Check($what, $condition) {
    if (-not $condition) { throw "not so: $what" }
    "ok: $what"
}
function Products {
    @(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'Peerlark' })
}
function Running { (Get-Service PeerlarkService -ErrorAction SilentlyContinue).Status -eq 'Running' }
# What Windows opens invites with, starts with a session, and names
# notifications after. In 64-bit PowerShell: not redirected.
$entries = [ordered]@{
    'Classes\peerlark\shell\open\command|' = "`"$directory\peerlark-desktop.exe`" `"%1`""
    'Classes\peerlark|URL Protocol' = ''
    'Classes\weft\shell\open\command|' = "`"$directory\peerlark-desktop.exe`" `"%1`""
    'Classes\weft|URL Protocol' = ''
    'Classes\AppUserModelId\dev.peerlark.Peerlark|DisplayName' = 'Peerlark'
    'Microsoft\Windows\CurrentVersion\Run|Peerlark' = "`"$directory\peerlark-desktop.exe`" --tray"
}
function Entry($entry) {
    $key, $name = $entry -split '\|'
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("Software\$key")
    if ($key) { $key.GetValue($name) }
}
function Installed($step) {
    foreach ($entry in $entries.Keys) { Check "${step}: $entry" ((Entry $entry) -ceq $entries[$entry]) }
    Check "${step}: one product" (@(Products).Count -eq 1)
    Check "${step}: the service runs" (Running)
    Check "${step}: from Program Files" ((Get-CimInstance Win32_Service -Filter "Name='PeerlarkService'").PathName -like "*$directory\peerlark.exe*")
    Check "${step}: the app is there" (Test-Path (Join-Path $directory 'peerlark-desktop.exe'))
    Check "${step}: in the Start menu" (Test-Path (Join-Path $menu 'Peerlark.lnk'))
}

foreach ($product in Products) { Msi 'before' 0 "/x $($product.PSChildName)" }

# what install.ps1 and Weft left: other programs, with dates of their own
foreach ($place in @($directory, 'peerlark'), @($weft, 'weft')) {
    New-Item -ItemType Directory -Force $place[0] | Out-Null
    foreach ($name in "$($place[1]).exe", "$($place[1])-desktop.exe") {
        $file = Join-Path $place[0] $name
        Copy-Item "$env:SystemRoot\System32\where.exe" $file
        (Get-Item $file).LastWriteTime = (Get-Date).AddDays(1)
    }
}
Set-Content (Join-Path $menu 'Weft.lnk') ''
# (there already after a run that failed)
if (Get-Service WeftService -ErrorAction SilentlyContinue) { & sc.exe delete WeftService | Out-Null; Start-Sleep 1 }
New-Service WeftService -BinaryPathName "`"$weft\weft.exe`"" | Out-Null

# a file where the networks are (in the directory from before the renaming,
# if that's the one there is: another one would hide it)
$state = 'Peerlark', 'weft' | ForEach-Object { Join-Path $env:ProgramData $_ } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
$state_is_new = -not $state
if ($state_is_new) {
    $state = Join-Path $env:ProgramData 'Peerlark'
    New-Item -ItemType Directory $state | Out-Null
}
$kept = Join-Path $state 'msi-test.txt'
Set-Content $kept 'a network'

Msi 'install' 0 "/i `"$Old`""
Installed 'install'
$old_hash = (Get-FileHash (Join-Path $directory 'peerlark-desktop.exe')).Hash
Check 'install: over the files of install.ps1' ($old_hash -ne (Get-FileHash "$env:SystemRoot\System32\where.exe").Hash)
Check 'install: Weft is gone' (-not (Test-Path $weft) -and -not (Test-Path (Join-Path $menu 'Weft.lnk')))
Check 'install: its service, too' (-not (Get-Service WeftService -ErrorAction SilentlyContinue))
$old_version = @(Products)[0].DisplayVersion

# the new version fails at its end (peerlark.wxs has an action for it)
$app = Start-Process (Join-Path $directory 'peerlark-desktop.exe') '--demo --tray' -PassThru
Start-Sleep 2
Check 'the app runs' (-not $app.HasExited)
Msi 'failing' 1603 "/i `"$New`" PEERLARKTESTFAIL=1"
Installed 'failing'
Check 'failing: the old version stays' (@(Products)[0].DisplayVersion -eq $old_version)

# with its window, which needs no graphics driver, but a desktop: services
# and SSH have none (session 0)
$app = Start-Process (Join-Path $directory 'peerlark-desktop.exe') '--demo' -PassThru
Start-Sleep 5
if ((Get-Process -Id $PID).SessionId -ne 0) {
    Check 'the window stays open' (-not $app.HasExited)
} else {
    'skipped: the window, without a desktop'
}
Msi 'upgrade' 0 "/i `"$New`"" '/qb'
Installed 'upgrade'
Check 'upgrade: the new version' (@(Products)[0].DisplayVersion -ne $old_version)
Check 'upgrade: the app was closed' ($app.HasExited)

Msi 'downgrade' 1603 "/i `"$Old`""
Installed 'downgrade'

# with its icon and its window
$tray = Start-Process (Join-Path $directory 'peerlark-desktop.exe') '--demo --tray' -PassThru
$app = Start-Process (Join-Path $directory 'peerlark-desktop.exe') '--demo' -PassThru
Start-Sleep 5
Msi 'uninstall' 0 "/x `"$New`"" '/qb'
Check 'uninstall: no product' (@(Products).Count -eq 0)
Check 'uninstall: no service' (-not (Get-Service PeerlarkService -ErrorAction SilentlyContinue))
Check 'uninstall: no files' (-not (Test-Path $directory))
Check 'uninstall: not in the Start menu' (-not (Test-Path (Join-Path $menu 'Peerlark.lnk')))
foreach ($entry in $entries.Keys) { Check "uninstall: no $entry" ($null -eq (Entry $entry)) }
Check 'uninstall: the app was closed' ($app.HasExited -and $tray.HasExited)
Check 'uninstall: the networks stay' ((Test-Path $kept) -and (Get-Content $kept) -eq 'a network')
Remove-Item $kept
if ($state_is_new -and -not (Get-ChildItem -Force $state)) { Remove-Item $state }
'all fine'
