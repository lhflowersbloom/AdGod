$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw (Join-Path $PSScriptRoot '../src/system/dns_config.ps1')
$netsh = '"$env:SystemRoot\System32\netsh.exe"'
if (!$source.Contains($netsh)) { throw 'Missing netsh mock target' }
$scriptUnderTest = [scriptblock]::Create($source.Replace($netsh, 'Mock-Netsh'))
$env:ADGOD_DNS_BACKUP = [IO.Path]::GetTempFileName()
$adapterGuids = @{}
$state = @{}
$failKey = $null
function Get-NetAdapter {
    # ConvertFrom-Json yields Int64 on PowerShell 7; mock keys are Int32.
    param([int]$InterfaceIndex)
    if ($adapterGuids.ContainsKey($InterfaceIndex)) {
        [pscustomobject]@{InterfaceGuid=$adapterGuids[$InterfaceIndex]}
    }
}
function Get-DnsClientServerAddress {
    param($InterfaceIndex,$AddressFamily)
    $key = "$InterfaceIndex/$AddressFamily"
    [pscustomobject]@{ Key=$key; ServerAddresses=$state[$key] }
}
function Set-DnsClientServerAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$InputObject,[string[]]$ServerAddresses,[switch]$ResetServerAddresses)
    if ($InputObject.Key -eq $failKey) { throw 'simulated failure' }
    if ($ResetServerAddresses) { throw 'Unsafe reset affects both address families' }
    $state[$InputObject.Key] = $ServerAddresses
}
function Mock-Netsh {
    if (($args -join ' ') -notmatch '^interface (IPv4|IPv6) set dnsservers name=(\d+) source=dhcp$') { throw 'Unexpected netsh command' }
    $key = "$($Matches[2])/$($Matches[1])"
    if ($key -eq $failKey) { throw 'simulated failure' }
    $state[$key] = 'auto'
    $global:LASTEXITCODE = 0
}
function Clear-DnsClientCache {}
function Write-Backup {
    param($Records)
    $Records | ConvertTo-Json | Set-Content -LiteralPath $env:ADGOD_DNS_BACKUP
}
function Assert-DnsState {
    param([string]$Key,[string]$Expected,[string]$Context)
    $actual = $state[$Key] -join ','
    if ($actual -ne $Expected) { throw "$Context : expected $Key='$Expected', got '$actual'" }
}
function Assert-ScriptThrows {
    param([string]$Mode,[string]$Pattern,[string]$Context)
    $env:ADGOD_DNS_MODE = $Mode
    $threw = $false
    try {
        & $scriptUnderTest
    } catch {
        $threw = $true
        if ("$_" -notmatch $Pattern) { throw "$Context : expected error matching '$Pattern', got '$_'" }
    }
    if (-not $threw) { throw "$Context : expected error matching '$Pattern', but succeeded" }
}
try {
    # 1. Dual-stack apply, restore-time external change, partial restore failure and retry
    $failKey = $null
    $adapterGuids = @{ 1 = 'id-1'; 2 = 'id-2' }
    $state = @{'1/IPv4'='192.0.2.1'; '1/IPv6'='2001:db8::1'; '2/IPv4'='192.0.2.2'; '2/IPv6'='2001:db8::2'}
    $records = foreach ($i in 1,2) {
        @{InterfaceIndex=$i; InterfaceGuid="id-$i"; Dhcp=($i -eq 1); Dhcp6=$false;
          ServerAddresses=@($state["$i/IPv4"]); ServerAddresses6=@($state["$i/IPv6"])}
    }
    Write-Backup $records
    $env:ADGOD_DNS_MODE = 'apply'
    & $scriptUnderTest
    foreach ($i in 1,2) {
        Assert-DnsState "$i/IPv4" '127.0.0.1' 'dual-stack apply'
        Assert-DnsState "$i/IPv6" '::1' 'dual-stack apply'
    }
    $state['2/IPv6'] = 'fd00::99'
    $failKey = '1/IPv6'
    Assert-ScriptThrows 'restore' 'simulated failure' 'partial restore failure'
    Assert-DnsState '1/IPv4' 'auto' 'partial restore'
    Assert-DnsState '2/IPv4' '192.0.2.2' 'partial restore'
    Assert-DnsState '2/IPv6' 'fd00::99' 'external change during restore'
    $failKey = $null
    $env:ADGOD_DNS_MODE = 'restore'
    & $scriptUnderTest
    Assert-DnsState '1/IPv6' '2001:db8::1' 'restore retry'

    # 2. Adapter GUID changed on apply and restore
    $failKey = $null
    $adapterGuids = @{ 1 = 'id-1-changed'; 2 = 'id-2' }
    $state = @{'1/IPv4'='192.0.2.1'; '1/IPv6'='2001:db8::1'; '2/IPv4'='192.0.2.2'; '2/IPv6'='2001:db8::2'}
    Write-Backup $records
    Assert-ScriptThrows 'apply' 'Adapter identity changed' 'guid changed on apply'
    Assert-DnsState '1/IPv4' '192.0.2.1' 'guid changed on apply'
    Assert-DnsState '1/IPv6' '2001:db8::1' 'guid changed on apply'
    Assert-DnsState '2/IPv4' '192.0.2.2' 'guid changed on apply'
    Assert-DnsState '2/IPv6' '2001:db8::2' 'guid changed on apply'

    $state = @{'1/IPv4'='127.0.0.1'; '1/IPv6'='::1'; '2/IPv4'='127.0.0.1'; '2/IPv6'='::1'}
    Assert-ScriptThrows 'restore' 'Adapter identity changed' 'guid changed on restore'
    Assert-DnsState '1/IPv4' '127.0.0.1' 'guid changed on restore leaves mismatched adapter untouched'
    Assert-DnsState '1/IPv6' '::1' 'guid changed on restore leaves mismatched adapter untouched'
    Assert-DnsState '2/IPv4' '192.0.2.2' 'guid changed on restore still restores matching adapter'
    Assert-DnsState '2/IPv6' '2001:db8::2' 'guid changed on restore still restores matching adapter'

    # 3. External DNS modification after backup (before apply) and safe rollback
    $adapterGuids = @{ 1 = 'id-1' }
    $singleRecord = @{
        InterfaceIndex = 1; InterfaceGuid = 'id-1'; Dhcp = $false; Dhcp6 = $false;
        ServerAddresses = @('192.0.2.1'); ServerAddresses6 = @('2001:db8::1')
    }
    Write-Backup $singleRecord
    $state = @{'1/IPv4'='8.8.8.8'; '1/IPv6'='2001:db8::1'}
    Assert-ScriptThrows 'apply' 'DNS changed since backup' 'external IPv4 change after backup'
    Assert-DnsState '1/IPv4' '8.8.8.8' 'external IPv4 change after backup'
    Assert-DnsState '1/IPv6' '2001:db8::1' 'external IPv4 change after backup'

    $state = @{'1/IPv4'='192.0.2.1'; '1/IPv6'='2606:4700:4700::1111'}
    Assert-ScriptThrows 'apply' 'DNS changed since backup' 'external IPv6 change after backup'
    Assert-DnsState '1/IPv4' '127.0.0.1' 'apply reached IPv4 before IPv6 mismatch'
    Assert-DnsState '1/IPv6' '2606:4700:4700::1111' 'external IPv6 change not overwritten'
    $env:ADGOD_DNS_MODE = 'restore'
    & $scriptUnderTest
    Assert-DnsState '1/IPv4' '192.0.2.1' 'rollback restores applied IPv4'
    Assert-DnsState '1/IPv6' '2606:4700:4700::1111' 'rollback preserves externally changed IPv6'

    # 4. Legacy IPv4-only backup (no Dhcp6 / ServerAddresses6 / InterfaceGuid)
    $adapterGuids = @{}
    Write-Backup @{ InterfaceIndex = 8; Dhcp = $true; ServerAddresses = @() }
    $state = @{'8/IPv4'='127.0.0.1'; '8/IPv6'='::1'}
    $env:ADGOD_DNS_MODE = 'restore'
    & $scriptUnderTest
    Assert-DnsState '8/IPv4' 'auto' 'legacy DHCP IPv4 restore'
    Assert-DnsState '8/IPv6' '::1' 'legacy DHCP IPv4 restore skips IPv6'

    Write-Backup @{ InterfaceIndex = 9; Dhcp = $false; ServerAddresses = @('192.0.2.9') }
    $state = @{'9/IPv4'='192.0.2.9'; '9/IPv6'='2001:db8::9'}
    $env:ADGOD_DNS_MODE = 'apply'
    & $scriptUnderTest
    Assert-DnsState '9/IPv4' '127.0.0.1' 'legacy static IPv4 apply'
    Assert-DnsState '9/IPv6' '2001:db8::9' 'legacy static IPv4 apply skips IPv6'
    $env:ADGOD_DNS_MODE = 'restore'
    & $scriptUnderTest
    Assert-DnsState '9/IPv4' '192.0.2.9' 'legacy static IPv4 restore'
    Assert-DnsState '9/IPv6' '2001:db8::9' 'legacy static IPv4 restore skips IPv6'

    'DNS mock: dual-stack apply/restore, GUID change, post-backup external change, and legacy IPv4 backup passed'
} finally {
    Remove-Item -LiteralPath $env:ADGOD_DNS_BACKUP -ErrorAction SilentlyContinue
    Remove-Item Env:ADGOD_DNS_BACKUP,Env:ADGOD_DNS_MODE -ErrorAction SilentlyContinue
}
