$ErrorActionPreference = 'Stop'

# Guard 1: Must run inside the dedicated Hyper-V test guest
$vmName = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction Stop).VirtualMachineName
if ($vmName -ne 'AdGod-Win11') {
    throw "Refusing to run outside AdGod-Win11 (detected: $vmName)"
}

# Guard 2: Must run elevated
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw 'Please run this script in an elevated (Administrator) PowerShell window.'
}

$exe = Join-Path $PSScriptRoot 'wfp_vm_test.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    throw "Missing test binary: $exe"
}

$work = Join-Path $env:TEMP ('AdGodWfpTest-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work -Force | Out-Null
Write-Host "Work directory: $work"

function Send-UdpProbe {
    param([string]$HostIp, [int]$Port)
    $client = New-Object System.Net.Sockets.UdpClient
    try {
        $client.Connect($HostIp, $Port)
        $payload = [byte[]]@(0x01, 0x02, 0x03, 0x04)
        $null = $client.Send($payload, $payload.Length)
    } catch {
        # Ignore synchronous socket errors; real drop evidence is verified via WFP netevents.
    } finally {
        $client.Dispose()
    }
}

# 1. Smoke test (sync -> verify active -> stop -> verify inactive)
Write-Host '[1/5] Running --smoke...'
$smokeOut = & $exe --smoke 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Smoke test failed (exit $LASTEXITCODE): $smokeOut"
}
Write-Host "  $smokeOut"

# 2. Launch --hold and wait for READY
Write-Host '[2/5] Starting --hold process...'
$holdLog = Join-Path $work 'hold.log'
$holdErr = Join-Path $work 'hold.err'
$proc = Start-Process -FilePath $exe -ArgumentList '--hold' -PassThru -NoNewWindow -RedirectStandardOutput $holdLog -RedirectStandardError $holdErr
try {
    $deadline = [datetime]::UtcNow.AddSeconds(15)
    while ($true) {
        if ($proc.HasExited) {
            $errText = if (Test-Path $holdErr) { Get-Content $holdErr -Raw } else { '' }
            throw "wfp_vm_test --hold exited early ($($proc.ExitCode)): $errText"
        }
        if ((Test-Path $holdLog) -and ((Get-Content $holdLog -Raw) -match 'READY rules=(\d+)')) {
            Write-Host "  READY rules=$($Matches[1]) (PID $($proc.Id))"
            break
        }
        if ([datetime]::UtcNow -gt $deadline) {
            throw 'Timed out waiting for READY from wfp_vm_test --hold'
        }
        Start-Sleep -Milliseconds 200
    }

    # 3. Inspect live kernel WFP filters via netsh
    Write-Host '[3/5] Inspecting active kernel WFP filters...'
    $activeXml = Join-Path $work 'active.xml'
    $null = & netsh wfp show filters file="$activeXml" 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $activeXml)) {
        throw "netsh wfp show filters failed (exit $LASTEXITCODE)"
    }
    [xml]$doc = Get-Content -LiteralPath $activeXml -Raw -Encoding UTF8
    $adgodFilters = @($doc.wfpdiag.filters.item | Where-Object { $_.displayData.name -like 'AdGod*' })
    foreach ($expected in @('AdGod Block QUIC V4', 'AdGod Block QUIC V6', 'AdGod Permit Loopback V4', 'AdGod Permit Self V4')) {
        if (-not ($adgodFilters | Where-Object { $_.displayData.name -eq $expected })) {
            throw "Expected WFP filter missing from active.xml: $expected"
        }
        Write-Host "  OK filter present: $expected"
    }
    $quicV4 = $adgodFilters | Where-Object { $_.displayData.name -eq 'AdGod Block QUIC V4' } | Select-Object -First 1
    $quicFilterId = [string]$quicV4.filterId
    if (-not $quicFilterId) {
        throw 'Could not extract filterId for AdGod Block QUIC V4'
    }
    Write-Host "  AdGod Block QUIC V4 filterId=$quicFilterId"

    # 4. Real UDP 443 drop verification via WFP netevents
    Write-Host '[4/5] Testing real UDP 443 drops via netsh wfp show netevents...'
    Send-UdpProbe -HostIp '1.1.1.1' -Port 443
    Send-UdpProbe -HostIp '127.0.0.1' -Port 443
    Start-Sleep -Milliseconds 500
    $evXml = Join-Path $work 'netevents.xml'
    $null = & netsh wfp show netevents file="$evXml" 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $evXml)) {
        throw "netsh wfp show netevents failed (exit $LASTEXITCODE)"
    }
    [xml]$evDoc = Get-Content -LiteralPath $evXml -Raw -Encoding UTF8
    $drops = @($evDoc.netEvents.item | Where-Object {
        $_.type -match 'CLASSIFY_DROP' -and
        $_.classifyDrop.filterId -eq $quicFilterId
    })
    $extDrops = @($drops | Where-Object { $_.header.remoteAddrV4 -eq '1.1.1.1' -and $_.header.remotePort -eq '443' })
    $loDrops = @($drops | Where-Object { $_.header.remoteAddrV4 -eq '127.0.0.1' })
    Write-Host "  CLASSIFY_DROP hits for filterId=$quicFilterId: total=$($drops.Count), 1.1.1.1:443=$($extDrops.Count), 127.0.0.1=$($loDrops.Count)"
    if ($extDrops.Count -lt 1) {
        throw "Expected at least 1 kernel CLASSIFY_DROP for 1.1.1.1:443 with filterId=$quicFilterId"
    }
    if ($loDrops.Count -ne 0) {
        throw "Unexpected kernel CLASSIFY_DROP for loopback 127.0.0.1 ($($loDrops.Count))"
    }
} finally {
    # 5. Force-kill and verify dynamic session auto-cleanup
    Write-Host '[5/5] Force-killing --hold and verifying auto-cleanup...'
    if ($proc -and -not $proc.HasExited) {
        $proc.Kill()
        $proc.WaitForExit()
    }
}

Start-Sleep -Seconds 1
$afterXml = Join-Path $work 'after-kill.xml'
$null = & netsh wfp show filters file="$afterXml" 2>&1
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $afterXml)) {
    throw "netsh wfp show filters (after-kill) failed (exit $LASTEXITCODE)"
}
$afterText = Get-Content -LiteralPath $afterXml -Raw -Encoding UTF8
foreach ($stale in @('AdGod Block QUIC', 'AdGod Network Guard', 'AdGod Permit Self')) {
    $hits = ([regex]::Matches($afterText, [regex]::Escape($stale))).Count
    if ($hits -ne 0) {
        throw "Stale WFP entry found after force-kill: $stale ($hits matches)"
    }
    Write-Host "  OK 0 leftover entries for: $stale"
}

Write-Host ''
Write-Host "ALL PASS (logs: $work)" -ForegroundColor Green
