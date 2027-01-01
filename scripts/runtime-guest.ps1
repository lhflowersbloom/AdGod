param([switch]$Dns, [switch]$Installed)
$ErrorActionPreference='Stop'
if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineName -ne 'AdGod-Win11') { throw 'Wrong VM' }
if (Get-Process adgod -ErrorAction SilentlyContinue) { throw 'Already running' }
$data = Join-Path $env:APPDATA 'AdGod\AdGod\data'
$exe = Join-Path $env:LOCALAPPDATA 'AdGod\adgod.exe'
$proxy = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
function Read-Proxy {
    $v=Get-ItemProperty $proxy
    "$( [int]$v.ProxyEnable )|$($v.ProxyServer)|$($v.ProxyOverride)"
}
function Read-Dns {
    foreach ($a in Get-NetAdapter | Where-Object Status -eq Up | Sort-Object ifIndex) {
        foreach ($family in 'IPv4','IPv6') {
            $s=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily $family
            "$($a.InterfaceGuid):${family}:$($s.ServerAddresses -join ',')"
        }
    }
}
$baseline=Read-Proxy
$dnsBefore=@(Read-Dns)
if (!$dnsBefore.Count -or (Test-Path "$data\proxy_backup.json") -or (Test-Path "$data\dns_backup.json")) { throw 'Unsafe starting state' }
if (!$Dns -and !$Installed) {
    if ((Test-Path $exe) -or (Test-Path "$data\settings.json")) { throw 'Existing installation or settings' }
    $setup=Join-Path $PSScriptRoot 'setup.exe'
    if ((Get-FileHash $setup).Hash -ne '4c5ee78b9042892353696f490e96ae976e6748e26cf58fa683a3c34c3d385789') { throw 'Hash mismatch' }
    $installer=Start-Process $setup -ArgumentList /S -PassThru
    if (!$installer.WaitForExit(120000) -or $installer.ExitCode) { throw 'Install failed' }
    New-Item -ItemType Directory -Path $data -Force | Out-Null
    Set-Content "$data\settings.json" '{"protectionEnabled":true,"network":{"manageSystemProxy":true,"httpsFiltering":false}}' -Encoding ASCII
} elseif ($Installed) {
    $path=Join-Path $data 'settings.json'
    $cfg=Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $cfg.protectionEnabled=$true
    $cfg.network.httpsFiltering=$false
    $cfg.general.autoUpdateFiltersHours=0
    [IO.File]::WriteAllText($path, ($cfg | ConvertTo-Json -Depth 50))
}
$app=Start-Process $exe -PassThru
try {
    $until=[datetime]::UtcNow.AddSeconds(45)
    while ((Read-Proxy) -notlike '1|127.0.0.1:18080|*' -or !(Test-Path "$data\proxy_backup.json")) {
        if ($app.HasExited -or [datetime]::UtcNow -gt $until) { throw 'Proxy not active' }
        Start-Sleep -Milliseconds 300
    }
    Write-Host 'PASS proxy takeover'
    if ($Dns) {
        Write-Host 'Waiting for manual DNS activation in AdGod'
        $until=[datetime]::UtcNow.AddMinutes(8)
        while (!(Test-Path "$data\dns_backup.json") -or !((Read-Dns) -match ':IPv4:127\.0\.0\.1$')) {
            if ($app.HasExited -or [datetime]::UtcNow -gt $until) { throw 'DNS not active' }
            Start-Sleep -Seconds 2
        }
        Start-Sleep -Seconds 5
        Write-Host 'Active DNS:' (Read-Dns)
    } else {
        $code = curl.exe --max-time 15 -sS -o NUL -w '%{http_code}' -x http://127.0.0.1:18080 https://www.baidu.com/
        Write-Host "HTTPS via proxy: $code"
    }
} finally {
    if (!$app.HasExited) { $app.Kill(); $app.WaitForExit() }
    $until=[datetime]::UtcNow.AddSeconds(60)
    while (Get-Process adgod -ErrorAction SilentlyContinue) {
        if ([datetime]::UtcNow -gt $until) { throw 'Guard still running' }
        Start-Sleep -Milliseconds 400
    }
    if ((Read-Proxy) -ne $baseline -or (Test-Path "$data\proxy_backup.json")) { throw 'Proxy restoration mismatch' }
    if ((Compare-Object $dnsBefore @(Read-Dns)) -or (Test-Path "$data\dns_backup.json")) { throw 'DNS restoration mismatch' }
    Write-Host 'PASS proxy and DNS baseline restored, backups cleared, guard exited' -ForegroundColor Green
}
