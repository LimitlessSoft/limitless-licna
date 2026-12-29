# Checks a built Licna.exe on Windows, away from the build folder:
# it needs no extra Visual C++ files, draws a page, opens its window, and
# replaces an old PKCS#11 module with the one inside it.
#
# Usage: scripts/check-windows.ps1 <Licna.exe> <card_bridge_pkcs11.dll>

param([Parameter(Mandatory)] [string] $Exe, [Parameter(Mandatory)] [string] $Module)
$ErrorActionPreference = 'Stop'

$folder = Join-Path ([IO.Path]::GetTempPath()) "licna-check-$PID"
New-Item -ItemType Directory $folder | Out-Null
$alone = Join-Path $folder 'Licna.exe'
Copy-Item $Exe $alone

if ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($alone)) -match '(?i)(vcruntime|msvcp)\d+\.dll') {
    throw "The program needs $($Matches[0]), which not every computer has"
}

$picture = Join-Path $folder 'page.png'
$drawing = Start-Process $alone -ArgumentList '--screenshot', $picture -PassThru
if (-not $drawing.WaitForExit(60000)) { $drawing.Kill(); throw 'Drawing a page took too long' }
if (-not (Test-Path $picture)) { throw 'No page was drawn' }

# Settings of its own, with an old module in them.
$env:CARD_BRIDGE_HOME = Join-Path $folder 'home'
New-Item -ItemType Directory $env:CARD_BRIDGE_HOME | Out-Null
$installed = Join-Path $env:CARD_BRIDGE_HOME 'card_bridge_pkcs11.dll'
Set-Content $installed 'old'
$program = Start-Process $alone -PassThru
try {
    $until = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Milliseconds 500
        $program.Refresh()
        if ($program.HasExited) { throw "The program closed by itself, with code $($program.ExitCode)" }
        $open = $program.MainWindowHandle -ne 0
        $replaced = (Get-FileHash $installed).Hash -eq (Get-FileHash $Module).Hash
    } until (($open -and $replaced) -or (Get-Date) -gt $until)
    if (-not $open) { throw 'The window did not open' }
    if (-not $replaced) { throw 'The old module was not replaced' }
} finally {
    if (-not $program.HasExited) { $program.Kill(); $program.WaitForExit() }
}
Remove-Item -Recurse $folder
Write-Output 'Licna.exe runs alone.'
