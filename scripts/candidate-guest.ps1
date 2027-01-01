param([ValidateSet('exe','msi','firefox','cleanup')][string]$Mode='exe')
$ErrorActionPreference='Stop'
if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineName -ne 'AdGod-Win11') { throw 'Wrong VM' }
$dir=Join-Path $env:LOCALAPPDATA 'AdGod'
$data=Join-Path $env:APPDATA 'AdGod\AdGod\data'
$key='Software\Microsoft\Windows\CurrentVersion\Uninstall'
$work=Join-Path $env:TEMP 'AdGod-123-lab'
function Installed($hive) {
    @(Get-ItemProperty "${hive}:\$key\*" | Where-Object DisplayName -eq 'AdGod') | ForEach-Object DisplayVersion
}
function Check($path,$hash) {
    if ((Get-FileHash $path).Hash -ne $hash) { throw "Hash mismatch: $path" }
}
function Execute($path,$arguments) {
    $p=Start-Process $path -ArgumentList $arguments -PassThru
    if (!$p.WaitForExit(180000) -or $p.ExitCode -ne 0) { throw "Installer failed $path $($p.ExitCode)" }
}
if ((Get-Process adgod -ErrorAction SilentlyContinue) -or (Test-Path "$data\proxy_backup.json") -or (Test-Path "$data\dns_backup.json")) { throw 'Existing process or network backup' }
if ($Mode -eq 'msi') {
    if ((Installed HKCU) -or (Installed HKLM)) { throw 'Expected clean guest' }
    Check "$PSScriptRoot\old.msi" '85a869098594c1054193ab9351c83524b1a1b8e35186eb50b3beba55dc7edef2'
    Check "$PSScriptRoot\new.msi" 'e3a182188fd91f00edb01de5cd0d805b0ed98897a0cbd5f05671ead7b9cede7b'
    foreach($step in 'old','new','remove') {
        $file=if($step -eq 'old'){'old.msi'}else{'new.msi'}
        $op=if($step -eq 'remove'){'/x'}else{'/i'}
        Execute msiexec.exe "$op `"$PSScriptRoot\$file`" /qn /norestart /L*v `"$env:TEMP\AdGod-123-$step.log`""
        $expected=if($step -eq 'old'){'1.2.2'}elseif($step -eq 'new'){'1.2.3'}else{''}
        if (((Installed HKLM) -join ',') -ne $expected) { throw "MSI registration mismatch: $step" }
        Write-Host "PASS MSI $step $expected"
    }
    return
}
if ($Mode -eq 'cleanup') {
    if ((Installed HKCU) -ne '1.2.3') { throw 'Unexpected version' }
    Execute "$dir\uninstall.exe" '/S'
    Start-Sleep -Seconds 5
    if ((Installed HKCU) -or (Test-Path "$dir\adgod.exe")) { throw 'NSIS uninstall failed' }
    Write-Host 'PASS EXE uninstall'
    return
}
if ($Mode -eq 'exe') {
    if (!(Installed HKCU) -and !(Installed HKLM)) {
        Check "$PSScriptRoot\old.exe" '4c5ee78b9042892353696f490e96ae976e6748e26cf58fa683a3c34c3d385789'
        Execute "$PSScriptRoot\old.exe" '/S'
    }
    if ((Installed HKCU) -ne '1.2.2') { throw 'Expected 1.2.2' }
    Check "$PSScriptRoot\new.exe" 'c2645d19f81070a45f1c42d6d1ba6a24d9fc598c898c8c40b823f313e0a25dce'
    if (!(Test-Path "$data\settings.json")) {
        New-Item -ItemType Directory $data -Force | Out-Null
        Set-Content "$data\settings.json" '{"protectionEnabled":false}' -Encoding ASCII
    }
    $before=(Get-FileHash "$data\settings.json").Hash
    Execute "$PSScriptRoot\new.exe" '/S'
    if ((Installed HKCU) -ne '1.2.3') { throw 'Wrong EXE version' }
    Check "$data\settings.json" $before
    Write-Host 'PASS EXE upgrade 1.2.2 to 1.2.3; settings unchanged'
}
$cfg=Get-Content "$data\settings.json" -Encoding utf8 -Raw | ConvertFrom-Json
$cfg.protectionEnabled=$true
$cfg.adBlocker.userRules=@($cfg.adBlocker.userRules | Where-Object id -ne 'rc123-sync') + @(@{id='rc123-sync';rule='www.bilibili.com###rc123-sync-check';enabled=$true;comment='Lab'})
$cfg.network.manageSystemProxy=$false
$cfg.general.autoUpdateFiltersHours=0
[IO.File]::WriteAllText("$data\settings.json", ($cfg|ConvertTo-Json -Depth 50))
$env:FIREFOX_BIN="$work\core\firefox.exe"
if (!(Test-Path $env:FIREFOX_BIN)) { Expand-Archive "$PSScriptRoot\fx.zip" $work }
$env:ADGOD_XPI=(Get-ChildItem $dir -Recurse -Filter adgod-firefox.xpi | Select-Object -First 1).FullName
Check $env:ADGOD_XPI 'dd1ad8a730dda84a54330ca2006f9921eaf692570a6311ba90fd38d84059c6f7'
$app=Start-Process "$dir\adgod.exe" -PassThru
try {
    Start-Sleep -Seconds 8
    $app.Refresh()
    if ($app.HasExited -or !$app.MainWindowHandle) { throw 'Window did not open' }
    Write-Host 'PASS candidate startup and bundled XPI hash'
    & "$PSScriptRoot\node.exe" "$PSScriptRoot\fx.mjs" --desktop
    if ($LASTEXITCODE) { throw 'Firefox test failed' }
    Write-Host 'PASS Firefox desktop sync'
} finally {
    if (!$app.HasExited) { $app.Kill(); $app.WaitForExit() }
}
