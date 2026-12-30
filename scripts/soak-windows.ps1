param([ValidateRange(1,30)][int]$Minutes = 10, [switch]$Release)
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

$rounds = 12 * $Minutes
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $exe
$start.WorkingDirectory = Split-Path $manifest
$start.Arguments = '--ignored --exact proxy::mitm::tests::perf_proxy_loopback --nocapture --test-threads=1'
$start.UseShellExecute = $false
$start.RedirectStandardError = $true
$start.EnvironmentVariables['ADGOD_SOAK_ROUNDS'] = "$rounds"

$startedAt = [DateTimeOffset]::UtcNow
$clock = [Diagnostics.Stopwatch]::StartNew()
$proc = $null
$n = 0
$exitCode = $null
$runStatus = 'failed'
$runError = $null
try {
    $proc = [Diagnostics.Process]::Start($start)
    while ($null -ne ($line = $proc.StandardError.ReadLine())) {
        if (!$line.StartsWith('sample ')) { Write-Host $line; continue }
        $s = ConvertFrom-Json $line.Substring(7)
        $n++
        if ($s.round -ne $n -or $s.requests -ne 512*$n -or $s.logs -ne $s.requests) { throw 'Sample mismatch' }
        $logBus = Get-PropValue $s 'log_bus'
        $statsDb = Get-PropValue $s 'stats_db'
        $proc.Refresh()
        [pscustomobject]@{
            seconds                 = [math]::Round($clock.Elapsed.TotalSeconds, 3)
            round                   = $n
            requests                = $s.requests
            logs                    = $s.logs
            burstRps                = $s.burst_rps
            p50us                   = $s.p50_us
            p99us                   = $s.p99_us
            workingSet              = $proc.WorkingSet64
            privateBytes            = $proc.PrivateMemorySize64
            handles                 = $proc.HandleCount
            threads                 = $proc.Threads.Count
            cpuMs                   = $proc.TotalProcessorTime.TotalMilliseconds
            dbBytes                 = $s.db
            walBytes                = $s.wal
            shmBytes                = Get-PropValue $s 'shm'
            logBusPendingLen        = Get-PropValue $logBus 'pendingLen'
            logBusPendingHighWater  = Get-PropValue $logBus 'pendingHighWater'
            logBusDroppedPending    = Get-PropValue $logBus 'droppedPending'
            logBusEvictedHistory    = Get-PropValue $logBus 'evictedHistory'
            statsDbPendingLen       = Get-PropValue $statsDb 'pendingLen'
            statsDbPendingHighWater = Get-PropValue $statsDb 'pendingHighWater'
            statsDbDroppedPending   = Get-PropValue $statsDb 'droppedPending'
            statsDbDroppedRequeue   = Get-PropValue $statsDb 'droppedRequeue'
            statsDbFlushCommits     = Get-PropValue $statsDb 'flushCommits'
            statsDbFlushFailures    = Get-PropValue $statsDb 'flushFailures'
        } | Export-Csv @csvParams
    }
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    if ($exitCode -ne 0 -or $n -ne $rounds) { throw "Incomplete run: $n/$rounds" }
    $runStatus = 'passed'
} catch {
    $runError = $_.Exception.Message
    throw
} finally {
    $clock.Stop()
    if ($null -ne $proc) {
        if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        if ($null -eq $exitCode -and $proc.HasExited) { $exitCode = $proc.ExitCode }
        $proc.Dispose()
    }
    $finishedAt = [DateTimeOffset]::UtcNow
    $meta = [ordered]@{
        schemaVersion = 1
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
            minutes   = $Minutes
            expected  = $rounds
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
$samples | Select-Object -Index @(0, [math]::Min(24,$rounds-1), ($rounds-1)) | Format-List
$measureProps = [Collections.Generic.List[string]]::new()
foreach ($p in @('workingSet','privateBytes','handles','threads','walBytes','p99us')) {
    $measureProps.Add($p)
}
if ($samples.Count -gt 0) {
    foreach ($p in @('shmBytes','logBusPendingHighWater','logBusDroppedPending','logBusEvictedHistory','statsDbPendingHighWater','statsDbDroppedPending','statsDbDroppedRequeue','statsDbFlushCommits','statsDbFlushFailures')) {
        if ('' -ne "$($samples[0].$p)") { $measureProps.Add($p) }
    }
}
$samples | Measure-Object -Property $measureProps.ToArray() -Minimum -Maximum | Format-Table Property,Minimum,Maximum
