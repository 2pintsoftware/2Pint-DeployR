<#
.SYNOPSIS
    Configures the BranchCache cache on the local machine for pre-caching scenarios.

.DESCRIPTION
    Gathers current BranchCache cache statistics (location, current size, max size, percent used, etc.),
    reports them, then applies the following settings:

    - Client Mode: DistributedCache (enables peer-to-peer content sharing)
    - Cache Size: Tiered using the BranchCache volume size and reclaimable space
    - Max Cache Age: 365 days (1 year)
    - RepubQuorumr tSize: 100 (registry key that controls how many responses are needed
      before content is marked "not peerable"; default is 10, which can cause issues
      in environments with many devices - see 2Pint Software article:
      https://2pintsoftware.com/news/details/optimizing-branchcache-with-repubquorumsize-an-undocumented-yet-crucial-tweak)
    - StifleR Client BCCacheSize: Uses the same byte target if the SettingsOptions
      key exists. Larger existing BranchCache or StifleR limits are preserved.

.EXAMPLE
    .\Configure-PreCacheMachine.ps1
    Configures the local BranchCache cache using the thresholds below.

.NOTES
    If StifleR is installed, no settings are changed unless BOTH the volume
    is at least 500 GiB and reclaimable space is at least 250 GiB. Installation
    is detected by the StifleRClient service registry key or SettingsOptions key.
    These thresholds use the configurable large-tier minimums below.

    Reclaimable space = volume free space + current BranchCache size on disk.
    Evaluate tiers in order, using binary GB units (GiB):
    1. Volume >= 500 GiB AND reclaimable space >= 250 GiB: 40% of the volume.
    2. Otherwise, reclaimable space >= 100 GiB: greater of 50 GiB or 10% of volume.
    3. Otherwise: 10% of the volume.
    The final target is the greatest of the tier target and both existing limits.
    This script never shrinks the cache and does not reserve free disk space.
    A nearly full drive may not have enough room for the cache to reach its limit.

    Requires elevation (Run as Administrator).
    Requires the BranchCache feature to be enabled. (Run after the Enable BranchCache Step)
    Restarts the BranchCache service (PeerDistSvc) after applying RepubQuorumSize.
    StifleR BCCacheSize, when present, must contain a non-negative byte count.

    Author: Not recorded (original); Copilot (tiered sizing adaptation)
    Created: Not recorded (original)
    Change History:
        2026-12-03: Add tiered cache sizing and preserve larger existing limits.
        2026-12-03: Skip all changes on StifleR devices below the large-tier minimums.
#>

#Requires -RunAsAdministrator

# --- Cache Sizing Settings (PowerShell GB units are GiB) ---
$LargeVolumeMinimum = 500GB
$LargeReclaimableMinimum = 250GB
$LargeCachePercent = 40
$MediumReclaimableMinimum = 100GB
$MediumCacheBytes = 50GB
$MinimumCachePercent = 10

# --- Gather Current BranchCache Cache Info ---

$BCStatus = Get-BCStatus -ErrorAction Stop
$BCDataCache = Get-BCDataCache -ErrorAction Stop
$CurrentClientMode = $BCStatus.ClientConfiguration.CurrentClientMode

# Get the cache file location
$CacheLocation = $BCDataCache.CacheFileDirectoryPath
if ([string]::IsNullOrWhiteSpace($CacheLocation)) {
    throw 'Unable to determine the BranchCache data cache location.'
}

# Get the volume where the cache resides
$Volume = Get-Volume -FilePath $CacheLocation -ErrorAction Stop
if ($null -eq $Volume -or $null -eq $Volume.Size -or $Volume.Size -le 0 -or
    $null -eq $Volume.SizeRemaining -or $Volume.SizeRemaining -gt $Volume.Size) {
    throw 'Unable to determine valid BranchCache volume capacity and free space.'
}
$CacheDriveLetter = $Volume.Path

# Current cache stats
$CurrentSizeBytes = $BCDataCache.CurrentActiveCacheSize
$CurrentSizeOnDisk = $BCDataCache.CurrentSizeOnDiskAsNumberOfBytes
$MaxSizePercent = $BCDataCache.MaxCacheSizeAsPercentageOfDiskVolume
$MaxSizeBytes = $BCDataCache.MaxCacheSizeAsNumberOfBytes
if ($null -eq $CurrentSizeOnDisk -or $null -eq $MaxSizeBytes) {
    throw 'Unable to determine the BranchCache on-disk size and current cache limit.'
}

if ($CurrentSizeBytes -gt 0 -and $MaxSizeBytes -gt 0) {
    $PercentUsed = [math]::Round(($CurrentSizeBytes / $MaxSizeBytes) * 100, 2)
} else {
    $PercentUsed = 0
}

# Format sizes for display
function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1TB) { return "{0:N2} TB" -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return "{0:N2} GB" -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return "{0:N2} MB" -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return "{0:N2} KB" -f ($Bytes / 1KB) }
    return "$Bytes Bytes"
}

$VolumeSize = $Volume.Size
$VolumeFreeSpace = $Volume.SizeRemaining
$ReclaimableSpace = $VolumeFreeSpace + $CurrentSizeOnDisk

# Read both limits before making changes so StifleR cannot later shrink the cache.
$StifleRSettingsRegPath = 'HKLM:\SOFTWARE\2Pint Software\StifleR\Client\SettingsOptions'
$StifleRBCCacheValueName = 'BCCacheSize'
$StifleRSettingsExist = Test-Path -Path $StifleRSettingsRegPath -ErrorAction Stop
$StifleRInstalled = (Test-Path -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\StifleRClient' -ErrorAction Stop) -or $StifleRSettingsExist
if ($StifleRInstalled -and
    ($VolumeSize -lt $LargeVolumeMinimum -or $ReclaimableSpace -lt $LargeReclaimableMinimum)) {
    Write-Output "StifleR detected; leaving all settings unchanged."
    Write-Output "Volume size: $(Format-Size $VolumeSize); required: $(Format-Size $LargeVolumeMinimum)."
    Write-Output "Reclaimable space: $(Format-Size $ReclaimableSpace); required: $(Format-Size $LargeReclaimableMinimum)."
    return
}

$CurrentBCCacheValue = $null
$CurrentStifleRCacheBytes = 0L
if ($StifleRSettingsExist) {
    $StifleRRegValues = Get-Item -Path $StifleRSettingsRegPath -ErrorAction Stop
    $CurrentBCCacheValue = $StifleRRegValues.GetValue($StifleRBCCacheValueName, $null)
    if ($null -ne $CurrentBCCacheValue -and
        (-not [long]::TryParse([string]$CurrentBCCacheValue, [ref]$CurrentStifleRCacheBytes) -or
            $CurrentStifleRCacheBytes -lt 0)) {
        throw 'StifleR BCCacheSize must contain a non-negative byte count; no settings were changed.'
    }
}

$MinimumCacheBytes = [int64][math]::Ceiling($VolumeSize * ($MinimumCachePercent / 100))
if ($VolumeSize -ge $LargeVolumeMinimum -and $ReclaimableSpace -ge $LargeReclaimableMinimum) {
    $Tier = 'Large'
    $TierCacheBytes = [int64][math]::Max($MinimumCacheBytes, [math]::Ceiling($VolumeSize * ($LargeCachePercent / 100)))
} elseif ($ReclaimableSpace -ge $MediumReclaimableMinimum) {
    $Tier = 'Medium'
    $TierCacheBytes = [int64][math]::Max($MediumCacheBytes, $MinimumCacheBytes)
} else {
    $Tier = 'Minimum'
    $TierCacheBytes = $MinimumCacheBytes
}
$TargetBCCacheBytes = [int64][math]::Max($TierCacheBytes, [math]::Max($MaxSizeBytes, $CurrentStifleRCacheBytes))

# RepubQuorumSize - controls how many responses before content is marked "not peerable" (default: 10)
$RepubQuorumRegPath = 'HKLM:\Software\Policies\Microsoft\PeerDist\DiscoveryManager'
$RepubQuorumValue = (Get-ItemProperty -Path $RepubQuorumRegPath -Name 'RepubQuorumSize' -ErrorAction SilentlyContinue).RepubQuorumSize
if ($null -eq $RepubQuorumValue) {
    $RepubQuorumDisplay = '10 (Default - not set)'
} else {
    $RepubQuorumDisplay = "$RepubQuorumValue"
}

# --- Report Current Stats ---

Write-Output "============================================"
Write-Output "  BranchCache Cache - Current Configuration"
Write-Output "============================================"
Write-Output "Client Mode          : $CurrentClientMode"
Write-Output "Cache Location       : $CacheLocation"
Write-Output "Cache Drive          : $CacheDriveLetter"
Write-Output "Volume Total Size    : $(Format-Size $VolumeSize)"
Write-Output "Volume Free Space    : $(Format-Size $VolumeFreeSpace)"
Write-Output "Reclaimable Space    : $(Format-Size $ReclaimableSpace)"
Write-Output "Cache Sizing Tier    : $Tier"
Write-Output "Tier Cache Target    : $(Format-Size $TierCacheBytes)"
Write-Output "Final Cache Target   : $(Format-Size $TargetBCCacheBytes) (larger existing limits preserved)"
Write-Output "Current Cache Size   : $(Format-Size $CurrentSizeBytes)"
Write-Output "Size on Disk         : $(Format-Size $CurrentSizeOnDisk)"
Write-Output "Max Cache Size (%)   : $MaxSizePercent%"
Write-Output "Max Cache Size       : $(Format-Size $MaxSizeBytes)"
Write-Output "Cache Used           : $PercentUsed%"
Write-Output "RepubQuorumSize      : $RepubQuorumDisplay"
Write-Output "============================================"

# --- Ensure DistributedCache Mode ---

if ($CurrentClientMode -ne 'DistributedCache') {
    Write-Output ""
    Write-Output "Client mode is '$CurrentClientMode' - setting to DistributedCache..."
    Enable-BCDistributed -Force
    $BCStatus = Get-BCStatus
    Write-Output "Client mode is now: $($BCStatus.ClientConfiguration.CurrentClientMode)"
} else {
    Write-Output ""
    Write-Output "Client mode is already DistributedCache - no change needed."
}

# --- Configure New Settings ---

$NewMaxAgeDays = 365  # 1 year

Write-Output ""
Write-Output "Applying new BranchCache cache settings..."
Write-Output "  New Max Cache Size : $(Format-Size $TargetBCCacheBytes)"
Write-Output "  New Max Cache Age  : $NewMaxAgeDays days"

if ($TargetBCCacheBytes -gt $MaxSizeBytes) {
    Set-BCCache -Cache $BCDataCache -SizeBytes $TargetBCCacheBytes -Force -ErrorAction Stop
} else {
    Write-Output "  Existing BranchCache limit meets or exceeds the tier target; not resizing."
}

# Set max age to 1 year
Set-BCDataCacheEntryMaxAge -TimeDays $NewMaxAgeDays -Force

# Set RepubQuorumSize to 100 (increases responses needed before content marked "not peerable")
$NewRepubQuorumSize = 100
if (-not (Test-Path -Path $RepubQuorumRegPath)) {
    New-Item -Path $RepubQuorumRegPath -Force | Out-Null
}
Set-ItemProperty -Path $RepubQuorumRegPath -Name 'RepubQuorumSize' -Value $NewRepubQuorumSize -Type DWord -Force
Write-Output "  RepubQuorumSize set to $NewRepubQuorumSize - restarting BranchCache service..."
Restart-Service -Name PeerDistSvc -Force

# Configure StifleR Client BCCacheSize only if SettingsOptions key already exists
Write-Output ""
Write-Output "Evaluating StifleR Client BCCacheSize setting..."
if ($StifleRSettingsExist) {
    Write-Output "  Target BCCacheSize (bytes): $TargetBCCacheBytes"

    if ($null -eq $CurrentBCCacheValue) {
        New-ItemProperty -Path $StifleRSettingsRegPath -Name $StifleRBCCacheValueName -Value "$TargetBCCacheBytes" -PropertyType String -Force -ErrorAction Stop | Out-Null
        Write-Output "  BCCacheSize did not exist. Created with value: $TargetBCCacheBytes"
    }
    elseif ($TargetBCCacheBytes -gt $CurrentStifleRCacheBytes) {
        Set-ItemProperty -Path $StifleRSettingsRegPath -Name $StifleRBCCacheValueName -Value "$TargetBCCacheBytes" -Force -ErrorAction Stop
        Write-Output "  BCCacheSize updated from '$CurrentBCCacheValue' to '$TargetBCCacheBytes'"
    } else {
        Write-Output "  Existing StifleR BCCacheSize meets or exceeds the tier target; not changing it."
    }
}
else {
    Write-Output "  StifleR SettingsOptions key not found. Skipping BCCacheSize update (key will not be created)."
}

# --- Verify New Settings ---

$BCDataCacheNew = Get-BCDataCache

$NewAppliedPercent = $BCDataCacheNew.MaxCacheSizeAsPercentageOfDiskVolume
$NewMaxSizeBytes = $BCDataCacheNew.MaxCacheSizeAsNumberOfBytes
$NewCurrentSizeBytes = $BCDataCacheNew.CurrentActiveCacheSize
$NewSizeOnDisk = $BCDataCacheNew.CurrentSizeOnDiskAsNumberOfBytes

Write-Output ""
$BCStatusNew = Get-BCStatus
$NewClientMode = $BCStatusNew.ClientConfiguration.CurrentClientMode

Write-Output "============================================"
Write-Output "  BranchCache Cache - Updated Configuration"
Write-Output "============================================"
Write-Output "Client Mode          : $NewClientMode"
Write-Output "Current Cache Size   : $(Format-Size $NewCurrentSizeBytes)"
Write-Output "Size on Disk         : $(Format-Size $NewSizeOnDisk)"
Write-Output "Max Cache Size (%)   : $NewAppliedPercent%"
Write-Output "Max Cache Size       : $(Format-Size $NewMaxSizeBytes)"
$NewRepubQuorumValue = (Get-ItemProperty -Path $RepubQuorumRegPath -Name 'RepubQuorumSize' -ErrorAction SilentlyContinue).RepubQuorumSize
Write-Output "RepubQuorumSize      : $NewRepubQuorumValue"
Write-Output "============================================"
Write-Output "BranchCache cache configuration complete."
