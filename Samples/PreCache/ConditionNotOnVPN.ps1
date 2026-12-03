<#
.SYNOPSIS
Returns true when no active VPN is detected.

.DESCRIPTION
Returns one Boolean for a DeployR PowerShell condition: true allows the step
when no VPN is detected; false skips it when a VPN is detected.

Checks connected Windows VPN profiles for the current identity and all users,
then checks visible and hidden network adapters against common VPN names.
A matching adapter must be Up and have a preferred or deprecated IP address
that is not loopback, unspecified, or link-local.

Requires full Windows with the VpnClient, NetAdapter, and NetTCPIP modules.
Query errors are terminating so DeployR skips the step rather than assuming
the device is off VPN. Does not change network settings.

.EXAMPLE
Paste this script into a DeployR step or group's PowerShell condition.

.NOTES
Add custom adapter names or descriptions to CustomVpnAdapterPatterns below.
Patterns use case-insensitive PowerShell wildcards.

Adapter detection is a heuristic, not a tunnel handshake or routing test.
Some clients leave adapters Up with IP addresses when disconnected, causing
the condition to return false. Unknown or adapterless VPNs can be missed.
Under SYSTEM, current-user VPN profiles belong to SYSTEM, not the signed-in
user; machine-wide adapter checks supplement that limited profile visibility.
Test connected and disconnected states with your VPN clients before rollout.

Author: Copilot
Created: 2026-12-03
Change History:
    2026-12-03: Initial VPN condition with configurable adapter patterns.
#>

# Add names or description patterns not covered by the built-in list.
$CustomVpnAdapterPatterns = @(
    # '*Contoso Tunnel*'
)

$VpnAdapterPatterns = @(
    '*VPN*'
    '*Virtual Private Network*'
    '*AnyConnect*'
    '*Cisco Secure Client*'
    '*Cisco Secure Access*'
    '*GlobalProtect*'
    '*Global Protect*'
    '*PANGP*'
    '*FortiClient*'
    '*Fortinet*'
    '*FortiSSL*'
    '*WireGuard*'
    '*Wintun*'
    '*TAP-Windows*'
    '*OpenVPN*'
    '*SonicWall*'
    '*NetExtender*'
    '*Juniper Network Connect*'
    '*Juniper Networks Virtual Adapter*'
    '*Pulse Secure*'
    '*Ivanti*'
    '*Citrix Secure Access*'
    '*Citrix Virtual Adapter*'
    '*Check Point*'
    '*CheckPoint*'
    '*Zscaler*'
    '*Netskope*'
    '*Tailscale*'
    '*ZeroTier*'
    '*NordLynx*'
    '*Proton*'
    '*Mullvad*'
    '*Surfshark*'
    '*SoftEther*'
    '*Tinc*'
    '*Hamachi*'
    '*Cloudflare WARP*'
    '*WAN Miniport (IKEv2)*'
    '*WAN Miniport (SSTP)*'
    '*WAN Miniport (L2TP)*'
    '*WAN Miniport (PPTP)*'
) + $CustomVpnAdapterPatterns

$connections = @(Get-VpnConnection -ErrorAction Stop) +
    @(Get-VpnConnection -AllUserConnection -ErrorAction Stop)
$connectedVpn = @($connections | Where-Object { $_.ConnectionStatus -eq 'Connected' })
if ($connectedVpn.Count -gt 0) {
    Write-Host "Connected Windows VPN detected: $($connectedVpn.Name -join ', '). Condition: False"
    return $false
}

# Include hidden adapters so VPNs belonging to other users can be detected.
$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
    Where-Object { $_.Status -eq 'Up' })
$addresses = @(Get-NetIPAddress -ErrorAction Stop |
    Where-Object {
        $_.AddressState -in @('Preferred', 'Deprecated') -and
        $_.IPAddress -notmatch '^(169\.254\.|127\.|0\.|fe[89ab][0-9a-f]:|::1$|::$)'
    })

foreach ($adapter in $adapters) {
    if ($adapter.ifIndex -notin $addresses.InterfaceIndex) {
        continue
    }

    foreach ($pattern in $VpnAdapterPatterns) {
        if ($adapter.Name -like $pattern -or $adapter.InterfaceDescription -like $pattern) {
            Write-Host "Active VPN adapter detected: '$($adapter.Name)' ($($adapter.InterfaceDescription)); matched '$pattern'. Condition: False"
            return $false
        }
    }
}

Write-Host 'No active VPN detected. Condition: True'
return $true