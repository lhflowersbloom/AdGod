$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine') { throw 'Guest only' }
if (!(Test-Path 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters')) { throw 'Hyper-V guest required' }
if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineName -ne 'AdGod-Win11') { throw 'Wrong VM' }
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
if ((Get-ItemProperty $key | Where-Object DisplayName -eq 'AdGod') -or (Get-Process adgod -ErrorAction SilentlyContinue)) { throw 'AdGod present; stopping' }
$dir = (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('AdGodLab-' + [guid]::NewGuid()))).FullName
Write-Host "Logs: $dir"
foreach ($step in 'install','upgrade','uninstall') {
    $old = $step -eq 'install'
    $version = if ($old) { '1.2.1' } else { '1.2.2' }
    $hash = if ($old) { '92035daf061f442834b85f2e0e62663f07cf10540e21acf000ae2ede9e0e2d10' } else { '85a869098594c1054193ab9351c83524b1a1b8e35186eb50b3beba55dc7edef2' }
    $file = Join-Path $PSScriptRoot "$version.msi"
    if ((Get-FileHash $file).Hash -ne $hash) { throw 'Hash mismatch' }
    $action = if ($step -eq 'uninstall') { '/x' } else { '/i' }
    $log = Join-Path $dir "$step.log"
    $p = Start-Process msiexec.exe -ArgumentList "$action `"$file`" /qn /norestart /L*v `"$log`"" -PassThru
    if (!$p.WaitForExit(300000)) { throw 'Timeout' }
    if ($p.ExitCode -ne 0) { throw "MSI $step failed: $($p.ExitCode)" }
    $apps = @(Get-ItemProperty $key | Where-Object DisplayName -eq 'AdGod')
    if ($step -eq 'uninstall') {
        if ($apps.Count) { throw 'Registration remains' }
    } elseif ($apps.Count -ne 1 -or $apps[0].DisplayVersion -ne $version) { throw 'Wrong installed version' }
    Write-Host "PASS $step $version" -ForegroundColor Green
}
