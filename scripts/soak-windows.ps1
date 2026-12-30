param([ValidateRange(1,30)][int]$Minutes = 10, [switch]$Release)
$ErrorActionPreference = 'Stop'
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
$out = Join-Path $root ('src-tauri/target/soak-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
New-Item -ItemType Directory -Path $out | Out-Null
$csv = Join-Path $out 'samples.csv'
$rounds = 12 * $Minutes
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $exe
$start.WorkingDirectory = Split-Path $manifest
$start.Arguments = '--ignored --exact proxy::mitm::tests::perf_proxy_loopback --nocapture --test-threads=1'
$start.UseShellExecute = $false
$start.RedirectStandardError = $true
$start.EnvironmentVariables['ADGOD_SOAK_ROUNDS'] = "$rounds"
$clock = [Diagnostics.Stopwatch]::StartNew()
$proc = [Diagnostics.Process]::Start($start)
try {
    $n = 0
    while ($null -ne ($line = $proc.StandardError.ReadLine())) {
        if (!$line.StartsWith('sample ')) { Write-Host $line; continue }
        $s = ConvertFrom-Json $line.Substring(7)
        $n++
        if ($s.round -ne $n -or $s.requests -ne 512*$n -or $s.logs -ne $s.requests) { throw 'Sample mismatch' }
        $proc.Refresh()
        [pscustomobject]@{
            seconds = [math]::Round($clock.Elapsed.TotalSeconds, 3)
            round = $n
            requests = $s.requests
            logs = $s.logs
            burstRps = $s.burst_rps
            p50us = $s.p50_us
            p99us = $s.p99_us
            workingSet = $proc.WorkingSet64
            privateBytes = $proc.PrivateMemorySize64
            handles = $proc.HandleCount
            threads = $proc.Threads.Count
            cpuMs = $proc.TotalProcessorTime.TotalMilliseconds
            dbBytes = $s.db
            walBytes = $s.wal
        } | Export-Csv -Path $csv -Append -NoTypeInformation -Encoding UTF8
    }
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0 -or $n -ne $rounds) { throw "Incomplete run: $n/$rounds" }
} finally {
    if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
    $proc.Dispose()
}
Write-Output $csv
$samples = Import-Csv $csv
$samples | Select-Object -Index @(0, [math]::Min(24,$rounds-1), ($rounds-1)) | Format-List
$samples | Measure-Object -Property workingSet,privateBytes,handles,threads,walBytes,p99us -Minimum -Maximum | Format-Table Property,Minimum,Maximum
