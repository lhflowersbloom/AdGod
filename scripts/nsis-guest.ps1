$ErrorActionPreference = 'Stop'
$guest = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
if ($guest.VirtualMachineName -ne 'AdGod-Win11') { throw 'Wrong guest VM' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Use a non-elevated shell' }
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AdGod'
$dir = Join-Path $env:LOCALAPPDATA 'AdGod'
$exe = Join-Path $dir 'adgod.exe'
$uninstaller = Join-Path $dir 'uninstall.exe'
if ((Test-Path $key) -or (Test-Path $dir) -or (Get-Process adgod -ErrorAction SilentlyContinue)) { throw 'Existing installation or files detected' }
function Run-Package($file) {
    $proc = Start-Process -FilePath $file -ArgumentList '/S' -PassThru
    if (!$proc.WaitForExit(180000)) { throw 'Installer timeout' }
    if ($proc.ExitCode -ne 0) { throw "Installer failed: $($proc.ExitCode)" }
}
foreach ($version in '1.2.1','1.2.2') {
    $hash = if ($version -eq '1.2.1') { '06a8be52c1e16f89cba283503da4f123260d47268ac92082fb8b8aac62a85fc8' } else { '4c5ee78b9042892353696f490e96ae976e6748e26cf58fa683a3c34c3d385789' }
    $file = Join-Path $PSScriptRoot "$version.exe"
    if ((Get-FileHash $file).Hash -ne $hash) { throw 'Hash mismatch' }
    Run-Package $file
    if ((Get-ItemProperty $key).DisplayVersion -ne $version) { throw 'Wrong registration' }
    if (!(Test-Path $exe) -or !(Test-Path $uninstaller)) { throw 'Missing binary' }
    Write-Host "PASS current-user install $version" -ForegroundColor Green
}
Run-Package $uninstaller
$end = [datetime]::UtcNow.AddSeconds(60)
while ((Test-Path $key) -or (Test-Path $exe) -or (Test-Path $uninstaller)) {
    if ([datetime]::UtcNow -ge $end) { throw 'Uninstall left binaries or registration' }
    Start-Sleep -Milliseconds 250
}
Write-Host 'PASS uninstall and HKCU cleanup' -ForegroundColor Green
if (Test-Path $dir) { Get-ChildItem $dir -Force | Select-Object Name }
