$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw (Join-Path $PSScriptRoot '../src/system/dns_config.ps1')
$scriptUnderTest = [scriptblock]::Create($source)
$env:ADGOD_DNS_BACKUP = [IO.Path]::GetTempFileName()
function Get-NetAdapter { param($InterfaceIndex) [pscustomobject]@{InterfaceGuid="id-$InterfaceIndex"} }
function Get-DnsClientServerAddress {
    param($InterfaceIndex,$AddressFamily)
    $key = "$InterfaceIndex/$AddressFamily"
    [pscustomobject]@{ Key=$key; ServerAddresses=$state[$key] }
}
function Set-DnsClientServerAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$InputObject,[string[]]$ServerAddresses,[switch]$ResetServerAddresses)
    if ($InputObject.Key -eq $failKey) { throw 'simulated failure' }
    $state[$InputObject.Key] = if ($ResetServerAddresses) { 'auto' } else { $ServerAddresses }
}
function Clear-DnsClientCache {}
try {
    $state = @{'1/IPv4'='192.0.2.1'; '1/IPv6'='2001:db8::1'; '2/IPv4'='192.0.2.2'; '2/IPv6'='2001:db8::2'}
    $records = foreach ($i in 1,2) {
        @{InterfaceIndex=$i; InterfaceGuid="id-$i"; Dhcp=($i -eq 1); Dhcp6=$false;
          ServerAddresses=@($state["$i/IPv4"]); ServerAddresses6=@($state["$i/IPv6"])}
    }
    $records | ConvertTo-Json | Set-Content -LiteralPath $env:ADGOD_DNS_BACKUP
    $env:ADGOD_DNS_MODE = 'apply'
    & $scriptUnderTest
    foreach ($i in 1,2) {
        if ($state["$i/IPv4"] -ne '127.0.0.1' -or $state["$i/IPv6"] -ne '::1') { throw 'apply failed' }
    }
    $state['2/IPv6'] = 'fd00::99'
    $env:ADGOD_DNS_MODE = 'restore'
    $failKey = '1/IPv6'
    try { & $scriptUnderTest; throw 'missing error' } catch { if ($_ -notmatch 'simulated failure') { throw } }
    if ($state['1/IPv4'] -ne 'auto' -or $state['2/IPv4'] -ne '192.0.2.2' -or $state['2/IPv6'] -ne 'fd00::99') { throw 'partial restore failed' }
    $failKey = $null
    & $scriptUnderTest
    if ($state['1/IPv6'] -ne '2001:db8::1') { throw 'retry failed' }
    'DNS mock: dual-stack apply, partial restore, external changes and retry passed'
} finally {
    Remove-Item -LiteralPath $env:ADGOD_DNS_BACKUP
}
