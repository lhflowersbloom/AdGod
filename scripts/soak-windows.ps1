param(
    [ValidateRange(1,480)][int]$Minutes = 10,
    [switch]$Release,
    [ValidateSet('http','mixed')][string]$Scenario = 'http',
    [ValidateRange(1,5760)][int]$Rounds,
    [ValidateRange(1,600)][int]$SampleTimeoutSeconds = 90
)
$ErrorActionPreference = 'Stop'

function Get-CommandFirstLine {
    param([string]$File, [string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $File @Arguments 2>$null
        if ($LASTEXITCODE -eq 0 -and $output) {
            return (($output | Select-Object -First 1).ToString().Trim())
        }
    } catch {
    } finally {
        $ErrorActionPreference = $prev
    }
    return $null
}

function Get-GitDirty {
    param([string]$RepoRoot)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $status = & git -C $RepoRoot status --porcelain 2>$null
        if ($LASTEXITCODE -eq 0) {
            return [bool]($status | Where-Object { $_ })
        }
    } catch {
    } finally {
        $ErrorActionPreference = $prev
    }
    return $null
}

function Get-ManifestVersion {
    param([string]$Path)
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    $inPackage = $false
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') {
            $inPackage = ($Matches[1].Trim() -eq 'package')
            continue
        }
        if ($inPackage -and $line -match '^\s*version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    return $null
}

function Get-PropValue {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Test-NonNegativeNumber {
    param($Value)
    if ($null -eq $Value) { return $false }
    if (!($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal])) {
        return $false
    }
    $num = [double]$Value
    return (![double]::IsNaN($num) -and ![double]::IsInfinity($num) -and $num -ge 0)
}

$root = Split-Path $PSScriptRoot
$manifest = Join-Path $root 'src-tauri/Cargo.toml'
$build = @('test','--manifest-path',$manifest,'--lib','--offline','--locked','--no-run','--message-format=json')
if ($Release) { $build += '--release' }
$exe = cargo @build | ForEach-Object {
    $item = ConvertFrom-Json $_
    if ($item.reason -eq 'compiler-message') { Write-Host $item.message.rendered }
    if ($item.target.name -eq 'adgod_lib' -and $item.executable) { $item.executable }
}
if ($LASTEXITCODE -ne 0 -or !$exe) { throw 'Test build failed' }
# Cargo emits UTF-8 JSON, but some Windows shells decode the parent path using the ANSI code page.
if (!(Test-Path -LiteralPath $exe) -and $exe -match '[\\/]target[\\/](.+)$') {
    $exe = Join-Path $root ('src-tauri/target/' + $Matches[1])
}
$exe = (Resolve-Path -LiteralPath $exe).ProviderPath
$appVersion = Get-ManifestVersion -Path $manifest
$gitCommit = Get-CommandFirstLine -File 'git' -Arguments @('-C', $root, 'rev-parse', '--short', 'HEAD')
$gitDirty = Get-GitDirty -RepoRoot $root
$cargoVersion = Get-CommandFirstLine -File 'cargo' -Arguments @('--version')
$rustcVersion = Get-CommandFirstLine -File 'rustc' -Arguments @('--version')

$out = Join-Path $root ('src-tauri/target/soak-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
New-Item -ItemType Directory -Path $out | Out-Null
$csv = Join-Path $out 'samples.csv'
$metaPath = Join-Path $out 'meta.json'
$csvParams = @{
    Path     = $csv
    Append   = $true
    Encoding = 'UTF8'
}
if ($PSVersionTable.PSVersion.Major -lt 6) {
    $csvParams['NoTypeInformation'] = $true
}

$scenarioKey = $Scenario.ToLowerInvariant()
$roundsOverride = $PSBoundParameters.ContainsKey('Rounds')
$totalRounds = if ($roundsOverride) { $Rounds } else { 12 * $Minutes }
$requestsPerRound = if ($scenarioKey -eq 'mixed') { 523 } else { 512 }
$logsPerRound = if ($scenarioKey -eq 'mixed') { 538 } else { 512 }
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $exe
$start.WorkingDirectory = Split-Path $manifest
$start.Arguments = '--ignored --exact proxy::mitm::tests::perf_proxy_loopback --nocapture --test-threads=1'
$start.UseShellExecute = $false
$start.RedirectStandardError = $true
$start.EnvironmentVariables['ADGOD_SOAK_ROUNDS'] = "$totalRounds"
$start.EnvironmentVariables['ADGOD_SOAK_SCENARIO'] = $scenarioKey

$startedAt = [DateTimeOffset]::UtcNow
$clock = [Diagnostics.Stopwatch]::StartNew()
$proc = $null
$n = 0
$exitCode = $null
$runStatus = 'failed'
$runError = $null
try {
    $proc = [Diagnostics.Process]::Start($start)
    $deadline = $clock.ElapsedMilliseconds + 1000 * $SampleTimeoutSeconds
    while ($true) {
        $remaining = $deadline - $clock.ElapsedMilliseconds
        $read = $proc.StandardError.ReadLineAsync()
        if ($remaining -le 0 -or !$read.Wait([int]$remaining)) {
            throw "No sample or EOF within $SampleTimeoutSeconds seconds after round $n"
        }
        $line = $read.Result
        if ($null -eq $line) { break }
        if (!$line.StartsWith('sample ')) { Write-Host $line; continue }
        $s = ConvertFrom-Json $line.Substring(7)
        $n++
        $p50Us = Get-PropValue $s 'p50_us'
        $p95Us = Get-PropValue $s 'p95_us'
        $p99Us = Get-PropValue $s 'p99_us'
        $sseFirstUs = Get-PropValue $s 'sse_first_us'
        $sseTotalUs = Get-PropValue $s 'sse_total_us'
        $socks5Us = Get-PropValue $s 'socks5_us'
        $mitmUs = Get-PropValue $s 'mitm_us'
        $dnsUs = Get-PropValue $s 'dns_us'
        $dnsCacheHits = Get-PropValue $s 'dns_cache_hits'
        $dnsCacheMisses = Get-PropValue $s 'dns_cache_misses'
        $sampleScenario = Get-PropValue $s 'scenario'
        if ($null -eq $sampleScenario -or "$sampleScenario".ToLowerInvariant() -ne $scenarioKey) {
            throw "Sample scenario mismatch: expected $scenarioKey, got $sampleScenario"
        }
        if ($s.round -ne $n -or $s.requests -ne ($requestsPerRound * $n) -or $s.logs -ne ($logsPerRound * $n)) {
            throw 'Sample mismatch'
        }
        if (!(Test-NonNegativeNumber $p50Us) -or !(Test-NonNegativeNumber $p95Us) -or !(Test-NonNegativeNumber $p99Us) -or [double]$p95Us -lt [double]$p50Us -or [double]$p99Us -lt [double]$p95Us) {
            throw 'Sample latency mismatch'
        }
        if ($scenarioKey -eq 'mixed') {
            if (!(Test-NonNegativeNumber $sseFirstUs) -or !(Test-NonNegativeNumber $sseTotalUs) -or !(Test-NonNegativeNumber $socks5Us) -or !(Test-NonNegativeNumber $mitmUs) -or !(Test-NonNegativeNumber $dnsUs) -or [double]$sseTotalUs -lt [double]$sseFirstUs) {
                throw 'Mixed sample metric mismatch'
            }
        } elseif ($null -ne $sseFirstUs -or $null -ne $sseTotalUs -or $null -ne $socks5Us -or $null -ne $mitmUs -or $null -ne $dnsUs) {
            throw 'Unexpected mixed sample metrics'
        }
        $logBus = Get-PropValue $s 'log_bus'
        $statsDb = Get-PropValue $s 'stats_db'
        $proc.Refresh()
        $row = [ordered]@{
            seconds                 = [math]::Round($clock.Elapsed.TotalSeconds, 3)
            round                   = $n
            requests                = $s.requests
            logs                    = $s.logs
            burstRps                = $s.burst_rps
            p50us                   = $p50Us
            p95us                   = $p95Us
            p99us                   = $p99Us
        }
        if ($scenarioKey -eq 'mixed') {
            $row['sseFirstUs'] = $sseFirstUs
            $row['sseTotalUs'] = $sseTotalUs
            $row['socks5Us'] = $socks5Us
            $row['mitmUs'] = $mitmUs
            $row['dnsUs'] = $dnsUs
            $row['dnsCacheHits'] = $dnsCacheHits
            $row['dnsCacheMisses'] = $dnsCacheMisses
        }
        $row['workingSet'] = $proc.WorkingSet64
        $row['privateBytes'] = $proc.PrivateMemorySize64
        $row['handles'] = $proc.HandleCount
        $row['threads'] = $proc.Threads.Count
        $row['cpuMs'] = $proc.TotalProcessorTime.TotalMilliseconds
        $row['dbBytes'] = $s.db
        $row['walBytes'] = $s.wal
        $row['shmBytes'] = Get-PropValue $s 'shm'
        $row['logBusPendingLen'] = Get-PropValue $logBus 'pendingLen'
        $row['logBusPendingHighWater'] = Get-PropValue $logBus 'pendingHighWater'
        $row['logBusDroppedPending'] = Get-PropValue $logBus 'droppedPending'
        $row['logBusEvictedHistory'] = Get-PropValue $logBus 'evictedHistory'
        $row['statsDbPendingLen'] = Get-PropValue $statsDb 'pendingLen'
        $row['statsDbPendingHighWater'] = Get-PropValue $statsDb 'pendingHighWater'
        $row['statsDbDroppedPending'] = Get-PropValue $statsDb 'droppedPending'
        $row['statsDbDroppedRequeue'] = Get-PropValue $statsDb 'droppedRequeue'
        $row['statsDbFlushCommits'] = Get-PropValue $statsDb 'flushCommits'
        $row['statsDbFlushFailures'] = Get-PropValue $statsDb 'flushFailures'
        [pscustomobject]$row | Export-Csv @csvParams
        $deadline = $clock.ElapsedMilliseconds + 1000 * $SampleTimeoutSeconds
    }
    if (!$proc.WaitForExit(15000)) { throw 'Test process did not exit after EOF' }
    $exitCode = $proc.ExitCode
    if ($exitCode -ne 0 -or $n -ne $totalRounds) { throw "Incomplete run: $n/$totalRounds" }
    $runStatus = 'passed'
} catch {
    $runError = $_.Exception.Message
    throw
} finally {
    $clock.Stop()
    if ($null -ne $proc) {
        if (!$proc.HasExited) { $proc.Kill(); [void]$proc.WaitForExit(5000) }
        if ($null -eq $exitCode -and $proc.HasExited) { $exitCode = $proc.ExitCode }
        $proc.Dispose()
    }
    $finishedAt = [DateTimeOffset]::UtcNow
    $meta = [ordered]@{
        schemaVersion = 1
        scenario      = $scenarioKey
        version = [ordered]@{
            app               = $appVersion
            gitCommit         = $gitCommit
            gitDirty          = $gitDirty
            powershell        = $PSVersionTable.PSVersion.ToString()
            powershellEdition = $PSVersionTable.PSEdition
            os                = [Environment]::OSVersion.VersionString
            cargo             = $cargoVersion
            rustc             = $rustcVersion
        }
        build = [ordered]@{
            profile       = if ($Release) { 'release' } else { 'debug' }
            release       = [bool]$Release
            manifest      = $manifest
            cargoArgs     = $build
            executable    = $exe
            testArguments = $start.Arguments
        }
        rounds = [ordered]@{
            minutes   = if ($roundsOverride) { $null } else { $Minutes }
            expected  = $totalRounds
            sampleTimeoutSeconds = $SampleTimeoutSeconds
            completed = $n
        }
        result = [ordered]@{
            status          = $runStatus
            exitCode        = $exitCode
            error           = $runError
            startedAt       = $startedAt.ToString('o')
            finishedAt      = $finishedAt.ToString('o')
            durationSeconds = [math]::Round($clock.Elapsed.TotalSeconds, 3)
            csvPath         = $csv
            metaPath        = $metaPath
        }
    }
    $metaJson = $meta | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($metaPath, $metaJson, [Text.UTF8Encoding]::new($false))
}
Write-Output $csv
$samples = @(Import-Csv $csv)
$summaryIndexes = @(@(0, [math]::Min(24,$totalRounds-1), ($totalRounds-1)) | Select-Object -Unique)
$samples | Select-Object -Index $summaryIndexes | Format-List
$measureProps = [Collections.Generic.List[string]]::new()
foreach ($p in @('workingSet','privateBytes','handles','threads','walBytes','p95us','p99us')) {
    $measureProps.Add($p)
}
if ($samples.Count -gt 0) {
    foreach ($p in @('sseFirstUs','sseTotalUs','socks5Us','mitmUs','dnsUs','shmBytes','logBusPendingHighWater','logBusDroppedPending','logBusEvictedHistory','statsDbPendingHighWater','statsDbDroppedPending','statsDbDroppedRequeue','statsDbFlushCommits','statsDbFlushFailures')) {
        if ('' -ne "$(Get-PropValue $samples[0] $p)") { $measureProps.Add($p) }
    }
}
$samples | Measure-Object -Property $measureProps.ToArray() -Minimum -Maximum | Format-Table Property,Minimum,Maximum
