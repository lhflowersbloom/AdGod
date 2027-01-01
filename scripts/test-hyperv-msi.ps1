param(
    [string]$VMName = 'AdGod-Win11',
    [switch]$Run
)
$ErrorActionPreference = 'Stop'
$root = Join-Path (Split-Path $PSScriptRoot) 'src-tauri/target/release/bundle/msi'
$packages = @(
    @{ Version='1.2.1'; Hash='92035daf061f442834b85f2e0e62663f07cf10540e21acf000ae2ede9e0e2d10' }
    @{ Version='1.2.2'; Hash='85a869098594c1054193ab9351c83524b1a1b8e35186eb50b3beba55dc7edef2' }
)
foreach ($pkg in $packages) {
    $pkg.Path = Join-Path $root "AdGod_$($pkg.Version)_x64_en-US.msi"
    if ((Get-FileHash -LiteralPath $pkg.Path).Hash -ne $pkg.Hash) { throw "Unexpected package: $($pkg.Path)" }
}
$vm = Get-VM -Name $VMName
if (@($vm).Count -ne 1 -or $vm.Name -ne $VMName -or $vm.State -ne 'Saved' -or $vm.CheckpointType -ne 'Standard') {
    throw 'Expected one saved test VM with standard checkpoints enabled.'
}
Write-Host "Verified packages and saved VM: $VMName"
if (!$Run) { return }
if ((Read-Host "Install 1.2.1, upgrade to 1.2.2 and uninstall in guest only. A checkpoint will be kept. Type $VMName to confirm") -cne $VMName) { return }
$credential = Get-Credential -Message "Guest administrator for $VMName (PowerShell Direct)"
if (!$credential) { return }
$name = 'AdGod-before-msi-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
Checkpoint-VM -VM $vm -SnapshotName $name
Write-Host "Created checkpoint: $name"
$session = $null
$started = $false
try {
    Start-VM -VM $vm
    $started = $true
    $session = New-PSSession -VMName $VMName -Credential $credential
    $guestDir = Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        if (Get-ItemProperty $key | Where-Object DisplayName -eq 'AdGod') { throw 'AdGod already installed; use a clean test VM.' }
        if (Get-Process adgod -ErrorAction SilentlyContinue) { throw 'AdGod already running.' }
        (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('AdGod-msi-' + [guid]::NewGuid()))).FullName
    }
    foreach ($pkg in $packages) {
        Copy-Item -ToSession $session -LiteralPath $pkg.Path -Destination $guestDir
    }
    Invoke-Command -Session $session -ArgumentList $guestDir,$packages[0].Hash,$packages[1].Hash -ScriptBlock {
        param($folder, $oldHash, $newHash)
        $ErrorActionPreference = 'Stop'
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        foreach ($step in 'install','upgrade','uninstall') {
            $version = if ($step -eq 'install') { '1.2.1' } else { '1.2.2' }
            $expected = if ($step -eq 'install') { $oldHash } else { $newHash }
            $file = Join-Path $folder "AdGod_${version}_x64_en-US.msi"
            if ((Get-FileHash -LiteralPath $file).Hash -ne $expected) { throw 'Guest package hash mismatch' }
            $action = if ($step -eq 'uninstall') { '/x' } else { '/i' }
            $log = Join-Path $folder "$step.log"
            $p = Start-Process msiexec.exe -ArgumentList "$action `"$file`" /qn /norestart /L*v `"$log`"" -PassThru
            if (!$p.WaitForExit(300000)) { throw "MSI timeout: $log" }
            if ($p.ExitCode -ne 0) { throw "MSI exit $($p.ExitCode): $log" }
            $apps = @(Get-ItemProperty $key | Where-Object DisplayName -eq 'AdGod')
            if ($step -eq 'uninstall') {
                if ($apps.Count) { throw 'Uninstall entry remains' }
            } elseif ($apps.Count -ne 1 -or $apps[0].DisplayVersion -ne $version) {
                throw "Unexpected installed version after $step"
            }
            Write-Output "PASS $step $version ($log)"
        }
    }
} finally {
    if ($session) { Remove-PSSession $session -ErrorAction Continue }
    if ($started -and (Get-VM -Name $VMName).State -eq 'Running') { Save-VM -Name $VMName }
    Write-Host "Checkpoint retained: $name. Guest changes are not automatically reverted."
}
