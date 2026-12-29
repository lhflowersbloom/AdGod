$ErrorActionPreference = 'Stop'
if ($env:ADGOD_DNS_MODE -notin 'apply','restore') { throw 'Invalid DNS operation' }
$apply = $env:ADGOD_DNS_MODE -eq 'apply'
$saved = Get-Content -Raw -LiteralPath $env:ADGOD_DNS_BACKUP | ConvertFrom-Json
if (!$saved) { throw 'Empty DNS backup' }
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
                    Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses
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
