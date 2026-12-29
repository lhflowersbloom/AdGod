$ErrorActionPreference = 'Stop'
if ($env:ADGOD_DNS_MODE -notin 'apply','restore') { throw 'Invalid DNS operation' }
$apply = $env:ADGOD_DNS_MODE -eq 'apply'
# An apply process may outlive the desktop. Hold a separate lock until all
# cmdlets have finished, so crash recovery cannot race its remaining writes.
$operationLock = $null
try {
if ($env:ADGOD_DNS_SERIALIZE -eq '1') {
    $operationLock = [IO.File]::Open("$env:ADGOD_DNS_BACKUP.lock", 'OpenOrCreate', 'ReadWrite', 'None')
}
$saved = Get-Content -Raw -LiteralPath $env:ADGOD_DNS_BACKUP | ConvertFrom-Json
if (!$saved) { throw 'Empty DNS backup' }
if ($env:ADGOD_DNS_OWNER) {
    foreach ($record in $saved) {
        if ($record.Owner -ne $env:ADGOD_DNS_OWNER) { throw 'DNS backup owner changed' }
    }
}
$errorsFound = @()
foreach ($a in $saved) {
    foreach ($family in 'IPv4','IPv6') {
        $v6 = $family -eq 'IPv6'
        if ($v6 -and $null -eq $a.Dhcp6) { continue }
        try {
            if ($a.InterfaceGuid) {
                $adapter = @(Get-NetAdapter -InterfaceIndex $a.InterfaceIndex)
                if ($adapter.Count -ne 1 -or $adapter[0].InterfaceGuid -ne $a.InterfaceGuid) { throw 'Adapter identity changed' }
            }
            $dns = Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily $family
            if (@($dns).Count -ne 1 -or !$dns) { throw 'Missing or ambiguous DNS configuration' }
            $local = if ($v6) { '::1' } else { '127.0.0.1' }
            $dhcp = if ($v6) { $a.Dhcp6 } else { $a.Dhcp }
            $original = if ($v6) { $a.ServerAddresses6 } else { $a.ServerAddresses }
            if ($apply) {
                if (($dns.ServerAddresses -join ',') -ne ($original -join ',')) { throw 'DNS changed since backup' }
                Set-DnsClientServerAddress -InputObject $dns -ServerAddresses @($local)
            } elseif (($dns.ServerAddresses -join ',') -eq $local) {
                if ($dhcp) {
                    # ResetServerAddresses resets BOTH families even with a
                    # family-specific InputObject on Windows 11.
                    $index = [uint32]$a.InterfaceIndex
                    $null = & "$env:SystemRoot\System32\netsh.exe" interface $family set dnsservers "name=$index" source=dhcp
                    if ($LASTEXITCODE -ne 0) { throw "Failed to restore $family automatic DNS ($LASTEXITCODE)" }
                } elseif ($original) {
                    Set-DnsClientServerAddress -InputObject $dns -ServerAddresses @($original)
                } else { throw 'Missing original DNS settings' }
            }
        } catch {
            if ($apply) { throw }
            $errorsFound += "Interface $($a.InterfaceIndex) $family : $_"
        }
    }
}
Clear-DnsClientCache
if ($errorsFound.Count) { throw ($errorsFound -join '; ') }
} finally {
    if ($operationLock) { $operationLock.Dispose() }
}
