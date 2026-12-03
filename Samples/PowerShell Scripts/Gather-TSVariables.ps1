# Copied on 2026-12-03 from:
# C:\Program Files\2Pint Software\DeployR\Client\content\11111111-0000-0000-0000-000000000001\1\WindowsGather.ps1
# This is a point-in-time copy. The version shipped with DeployR may be newer
# if you are viewing this after the copy date.
# Modified on 2026-12-03 to run outside a task sequence, without DeployR:
# - Replaced tsenv: and tsenvlist: writes with an in-memory hashtable.
# - Kept network lists as arrays and Hyper-V KVP names as literal hashtable keys.
# - Added a final report of successfully gathered values.
# - Removed DeployR drive checks, provider reads/writes, and optional TS mode.


###########################################################################################
# WindowsGather
#
# Based on the PSDGather module LocalOnly logic, see https://github.com/FriendsOfMDT/PSD/blob/master/Scripts/PSDGather.psm1.
# The original was adapted for DeployR; this copy is now standalone.
#
# Each gather section logs a warning on failure and lets the remaining sections run.
# "Stop" turns non-terminating errors (e.g. a missing WMI class) into exceptions
# those sections can catch.

<#
.SYNOPSIS
    Gathers and displays Windows hardware and operating system variables.
.DESCRIPTION
    Runs outside a task sequence, keeping gathered values in memory and printing
    them at the end. DeployR is not required and no task-sequence variables are
    read or changed. Requires Windows and its CIM/registry interfaces.
.EXAMPLE
    .\Gather-TSVariables.ps1
.NOTES
    Author: Original DeployR/PSDGather attribution and source are retained above.
    Created: Original creation date unknown; copied on 2026-12-03.
    Change History:
    2026-12-03 - Replaced DeployR variable access with an in-memory hashtable;
                 added a final report and removed task-sequence-only code.
#>
$ErrorActionPreference = "Stop"
$script:gatheredVariables = @{}

# Don't let a stuck WMI provider hang the gather indefinitely
$PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec'] = 60

# Run one gather section, logging any failure instead of ending the script.  The section
# runs in this function's scope: a value needed later must be set with $script:
function Invoke-GatherSection {
	param(
		[string] $Name,
		[scriptblock] $Section
	)
	try {
		. $Section
	}
	catch {
		Write-Warning "Gather: unable to gather $($Name): $($_.Exception.Message)"
	}
}

$script:gatheredVariables['IsServerCoreOS'] = ("False")
$script:gatheredVariables['IsServerOS'] = ("False")

# Look up OS details
$sku = $null
Invoke-GatherSection "OS details" {
	Get-CimInstance -ClassName Win32_OperatingSystem -Property Version, BuildNumber, OperatingSystemSKU | ForEach-Object { $script:gatheredVariables['OSCurrentVersion'] = ($_.Version); $script:gatheredVariables['OSCurrentBuild'] = ($_.BuildNumber); $script:sku = $_.OperatingSystemSKU }
	if (Test-Path HKLM:System\CurrentControlSet\Control\MiniNT) {
		$script:gatheredVariables['OSVersion'] = ("WinPE")
	}
	else {
		$script:gatheredVariables['OSVersion'] = ("Other")
		if (!(Test-Path -Path "$env:WINDIR\Explorer.exe")) {
			$script:gatheredVariables['IsServerCoreOS'] = ("True")
		}
		if (Test-Path -Path HKLM:\System\CurrentControlSet\Control\ProductOptions) {
			$productType = (Get-ItemProperty -Path HKLM:\System\CurrentControlSet\Control\ProductOptions).ProductType
			if ($productType -eq "ServerNT" -or $productType -eq "LanmanNT") {
				$script:gatheredVariables['IsServerOS'] = ("True")
			}
		}
	}
}

# Look up network details
Invoke-GatherSection "network details" {
	$ipList = @()
	$macList = @()
	$gwList = @()
	Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled = 1" | ForEach-Object {
		$_.IPAddress | ForEach-Object { $ipList += $_ }
		$_.MacAddress | ForEach-Object { $macList += $_ }
		if ($_.DefaultIPGateway) {
			$_.DefaultIPGateway | ForEach-Object { $gwList += $_ }
		}
	}
	$script:gatheredVariables['IPAddress'] = ($ipList)
	$script:gatheredVariables['MacAddress'] = ($macList)
	$script:gatheredVariables['DefaultGateway'] = ($gwList)
}

# Look up asset information

# SMBIOS chassis types (Win32_SystemEnclosure.ChassisTypes) for each chassis category
$chassisCategories = @{
	3 = "Desktop"; 4 = "Desktop"; 5 = "Desktop"; 6 = "Desktop"; 7 = "Desktop"; 15 = "Desktop"; 16 = "Desktop"; 24 = "Desktop"
	8 = "Laptop"; 9 = "Laptop"; 10 = "Laptop"; 11 = "Laptop"; 14 = "Laptop"; 18 = "Laptop"
	13 = "Tablet"; 30 = "Tablet"; 31 = "Tablet"; 32 = "Tablet"
	17 = "Server"; 23 = "Server"; 28 = "Server"; 29 = "Server"
	34 = "Small Form Factor"; 35 = "Small Form Factor"; 36 = "Small Form Factor"
}

# Enclosures of these types are a docking station (12) or a peripheral chassis (21)
# attached to the device, not the device itself, so like MDT's ZTIGather, they are
# ignored for both the chassis category and the asset tag
$dockChassisTypes = @(12, 21)

# Each variable is written once, after the lookup, so the defaults below are what is
# reported when the chassis type is unknown or the lookup fails
$assetTag = $null
$chassis = $null
Invoke-GatherSection "chassis details" {
	Get-CimInstance -ClassName Win32_SystemEnclosure | ForEach-Object {
		# Some firmware reports no chassis types at all
		$chassisType = @($_.ChassisTypes)[0]
		if ($null -ne $chassisType -and [int] $chassisType -in $dockChassisTypes) {
			return
		}
		$script:assetTag = "$($_.SMBIOSAssetTag)".Trim()
		if ($null -ne $chassisType -and $chassisCategories.ContainsKey([int] $chassisType)) {
			$script:chassis = $chassisCategories[[int] $chassisType]
		}
	}
}
if ($null -ne $assetTag) {
	$script:gatheredVariables['AssetTag'] = ($assetTag)
}
if ($chassis) {
	$script:gatheredVariables['Chassis'] = ($chassis)
}
$script:gatheredVariables['IsDesktop'] = $(if ($chassis -eq "Desktop") { "True" } else { "False" })
$script:gatheredVariables['IsLaptop'] = $(if ($chassis -eq "Laptop") { "True" } else { "False" })
$script:gatheredVariables['IsServer'] = $(if ($chassis -eq "Server") { "True" } else { "False" })
$script:gatheredVariables['IsSFF'] = $(if ($chassis -eq "Small Form Factor") { "True" } else { "False" })
$script:gatheredVariables['IsTablet'] = $(if ($chassis -eq "Tablet") { "True" } else { "False" })

Invoke-GatherSection "BIOS details" {
	Get-CimInstance -ClassName Win32_BIOS | ForEach-Object {
		$script:gatheredVariables['SerialNumber'] = ("$($_.SerialNumber)".Trim())
	}
}

if ($env:PROCESSOR_ARCHITEW6432) {
	if ($env:PROCESSOR_ARCHITEW6432 -eq "AMD64") {
		$script:gatheredVariables['Architecture'] = ("x64")
	}
	else {
		$script:gatheredVariables['Architecture'] = ($env:PROCESSOR_ARCHITEW6432.ToUpper())
	}
}
else {
	if ($env:PROCESSOR_ARCHITECTURE -eq "AMD64") {
		$script:gatheredVariables['Architecture'] = ("x64")
	}
	else {
		$script:gatheredVariables['Architecture'] = ("$env:PROCESSOR_ARCHITECTURE".ToUpper())
	}
}

Invoke-GatherSection "processor details" {
	Get-CimInstance -ClassName Win32_Processor -Property MaxClockSpeed,SecondLevelAddressTranslationExtensions | ForEach-Object {
		$script:gatheredVariables['ProcessorSpeed'] = ($_.MaxClockSpeed)
		$script:gatheredVariables['SupportsSLAT'] = ($_.SecondLevelAddressTranslationExtensions)
	}
}

# TODO: Capable architecture

# Keep the values used to build aliases locally, avoiding repeated WMI queries.
$make = ""
$model = ""
$csModel = ""
$product = ""
$baseBoardSku = ""
$cspVersion = ""
$systemSku = ""
$systemVersion = ""
$baseBoardProduct = ""

Invoke-GatherSection "computer system details" {
	Get-CimInstance -ClassName Win32_ComputerSystem | ForEach-Object {
		$script:make = "$($_.Manufacturer)".Trim()
		$script:csModel = "$($_.Model)".Trim()
		$script:model = $script:csModel
		$script:gatheredVariables['Memory'] = ([int] ($_.TotalPhysicalMemory / 1024 / 1024))
	}
}

Invoke-GatherSection "base board details" {
	Get-CimInstance -ClassName Win32_BaseBoard | ForEach-Object {
		$script:product = "$($_.Product)".Trim()
		$script:baseBoardSku = "$($_.SKU)".Trim()
		if ($script:make -eq "") {
			$script:make = "$($_.Manufacturer)".Trim()
		}
		if ($script:model -eq "") {
			$script:model = $script:product
		}
	}
	$script:gatheredVariables['Product'] = ($script:product)
}

# Written after the base board section, which fills in a missing make or model
$script:gatheredVariables['Manufacturer'] = ($make)
$script:gatheredVariables['Make'] = ($make)
$script:gatheredVariables['Model'] = ($model)

Invoke-GatherSection "computer system product details" {
	Get-CimInstance -ClassName Win32_ComputerSystemProduct | ForEach-Object {
		$script:gatheredVariables['UUID'] = ("$($_.UUID)".Trim())
		$script:cspVersion = "$($_.Version)".Trim()
		$script:gatheredVariables['CSPVersion'] = ($script:cspVersion)
	}
}

Invoke-GatherSection "system information" {
	Get-CimInstance -ClassName MS_SystemInformation -NameSpace root\WMI -Property BaseBoardProduct, SystemSku, SystemVersion | ForEach-Object {
		$script:baseBoardProduct = "$($_.BaseBoardProduct)".Trim()
		$script:systemSku = "$($_.SystemSku)".Trim()
		$script:systemVersion = "$($_.SystemVersion)".Trim()
		$script:gatheredVariables['BaseBoardProduct'] = ($script:baseBoardProduct)
		$script:gatheredVariables['SystemSku'] = ($script:systemSku)
	}
}

# UEFI: Get-SecureBootUEFI fails on BIOS systems, but also when the SecureBoot module is
# missing (WinPE without the cmdlets) or access is denied, so when it fails, check the
# firmware type that Windows (firmware_type) or Windows PE (PEFirmwareType) reports
$isUEFI = $false
try {
	Get-SecureBootUEFI -Name SetupMode | Out-Null
	$isUEFI = $true
}
catch {
	if ($env:firmware_type) {
		$isUEFI = $env:firmware_type -eq "UEFI"
	}
	else {
		try {
			$isUEFI = (Get-ItemProperty -Path HKLM:\System\CurrentControlSet\Control -Name PEFirmwareType).PEFirmwareType -eq 2
		}
		catch {
			$isUEFI = $false
		}
	}
}
if ($isUEFI) {
	$script:gatheredVariables['IsUEFI'] = ("True")
	$script:gatheredVariables['SetupMode'] = ("UEFI")
}
else {
	$script:gatheredVariables['IsUEFI'] = ("False")
	$script:gatheredVariables['SetupMode'] = ("BIOS")
}

# TEST: Battery
$script:gatheredVariables['IsOnBattery'] = ($false)
Invoke-GatherSection "battery details" {
	$bFoundAC = $false
	$bFoundBattery = $false
	foreach ($Battery in (Get-CimInstance -ClassName Win32_Battery)) {
		$bFoundBattery = $true
		if ($Battery.BatteryStatus -eq "2") {
			$bFoundAC = $true
		}
	}
	If ($bFoundBattery -and !$bFoundAC) {
		$script:gatheredVariables['IsOnBattery'] = ($true)
	} else {
		$script:gatheredVariables['IsOnBattery'] = ($false)
	}
}

#https://docs.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getproductinfo
switch ($sku)
{
	0       {$script:gatheredVariables['OSSku'] = ("Undefined");break}
	1       {$script:gatheredVariables['OSSku'] = ("Ultimate Edition");break}
	2       {$script:gatheredVariables['OSSku'] = ("Home Basic Edition");break}
	3       {$script:gatheredVariables['OSSku'] = ("Home Basic Premium Edition");break}
	4       {$script:gatheredVariables['OSSku'] = ("Enterprise Edition");break}
	5       {$script:gatheredVariables['OSSku'] = ("Home Basic N Edition");break}
	6       {$script:gatheredVariables['OSSku'] = ("Business Edition");break}
	7       {$script:gatheredVariables['OSSku'] = ("Standard Server Edition");break}
	8       {$script:gatheredVariables['OSSku'] = ("Datacenter Server Edition");break}
	9       {$script:gatheredVariables['OSSku'] = ("Small Business Server Edition");break}
	10      {$script:gatheredVariables['OSSku'] = ("Enterprise Server Edition");break}
	11      {$script:gatheredVariables['OSSku'] = ("Web Server");break}
	12      {$script:gatheredVariables['OSSku'] = ("Datacenter Server Core Edition");break}
	13      {$script:gatheredVariables['OSSku'] = ("Standard Server Core Edition");break}
	14      {$script:gatheredVariables['OSSku'] = ("Enterprise Server Core Edition");break}
	15      {$script:gatheredVariables['OSSku'] = ("Storage Server Standard");break}
	16      {$script:gatheredVariables['OSSku'] = ("Storage Server Workgroup");break}
	17      {$script:gatheredVariables['OSSku'] = ("Storage Server Enterprise");break}
	18      {$script:gatheredVariables['OSSku'] = ("Windows Essential Server Solutions");break}
	19      {$script:gatheredVariables['OSSku'] = ("Small Business Server Premium");break}
	20      {$script:gatheredVariables['OSSku'] = ("Storage Express Server Edition");break}
	21      {$script:gatheredVariables['OSSku'] = ("Server Foundation");break}
	22      {$script:gatheredVariables['OSSku'] = ("Storage Workgroup Server Edition");break}
	23      {$script:gatheredVariables['OSSku'] = ("Windows Essential Server Solutions");break}
	24      {$script:gatheredVariables['OSSku'] = ("Server For Small Business Edition");break}
	25      {$script:gatheredVariables['OSSku'] = ("Small Business Server Premium Edition");break}
	30      {$script:gatheredVariables['OSSku'] = ("Pro Edition");break}
	40      {$script:gatheredVariables['OSSku'] = ("Server Hyper Core V");break}
	48		{$script:gatheredVariables['OSSku'] = ("Enterprise Edition");break}
	50      {$script:gatheredVariables['OSSku'] = ("Datacenter Server Edition");break}
	54      {$script:gatheredVariables['OSSku'] = ("Enterpise N Edition");break}
	62      {$script:gatheredVariables['OSSku'] = ("Home N Edition");break}
	65      {$script:gatheredVariables['OSSku'] = ("Home Edition");break}
	68      {$script:gatheredVariables['OSSku'] = ("Mobile Edition");break}
	79		{$script:gatheredVariables['OSSku'] = ("Education Edition");break}
	81		{$script:gatheredVariables['OSSku'] = ("Enterprise 2015 LTSB");break}
	82		{$script:gatheredVariables['OSSku'] = ("Enterprise 2015 N LTSB");break}
	85		{$script:gatheredVariables['OSSku'] = ("Mobile Enterprise");break}
	default {$script:gatheredVariables['OSSku'] = ("Not Supported");break}
}

# TODO: GetCurrentOSInfo

# TODO: BitLocker

# Generate ModelAlias, MakeAlias and SystemAlias, from the values gathered above

# For a manufacturer with no specific logic below (or a value that logic leaves blank),
# use the gathered values, so that the aliases are still meaningful.  "NA" is only used
# when nothing was gathered at all.
$defaultSystem = $systemSku
if ([string]::IsNullOrWhiteSpace($defaultSystem)) { $defaultSystem = $product }
if ([string]::IsNullOrWhiteSpace($defaultSystem)) { $defaultSystem = $model }

$makeAlias = ""
$modelAlias = ""
$systemAlias = ""
$isVM = "False"
try {
	# Each branch ends with break: a switch runs every clause that matches, not just the first
	Switch -Wildcard ($make) {
		"*Microsoft*" {
			$makeAlias = "Microsoft"
			$modelAlias = $csModel
			$systemAlias = $systemSku
			# Logic for Hyper-V Testing
			If ($modelAlias -eq "Virtual Machine") {
				$systemAlias = $systemVersion
				if ([string]::IsNullOrEmpty($systemAlias))
				{
					$systemAlias = $modelAlias
				}
				$isVM = "True"
			}
			break
		}
		"*HP*" {
			$makeAlias = "HP"
			$modelAlias = $csModel
			$systemAlias = $baseBoardProduct
			break
		}
		"*VMWare*" {
			$makeAlias = "VMWare"
			# $modelAlias = $csModel # Default, sets alias to same as model
			# $modelAlias = $csModel.replace(",","_") # Remove the "," and replace with "_"
			$modelAlias = $csModel.replace(" ","_").replace(",","_") # Remove the "," and replace with "_", Remove the " " and replace with "_"

			# DeployR: The MS_SystemInformation value is 0000000000000001, which isn't useful.  Just hard-code the value.
			#$systemAlias = $systemSku
			$systemAlias = "VMWare"
			$isVM = "True"
			break
		}
		"*QEMU*" {
			$makeAlias = "QEMU"
			$modelAlias = $csModel
			$systemAlias = "QEMU"
			$isVM = "True"
			break
		}
		"*Innotek*" {
			$makeAlias = "Innotek"
			$modelAlias = $csModel
			$systemAlias = $systemSku
			$isVM = "True"
			break
		}
		"*Hewlett-Packard*" {
			$makeAlias = "HP"
			$modelAlias = $csModel
			$systemAlias = $baseBoardProduct
			break
		}
		"*Dell*" {
			$makeAlias = "Dell"
			$modelAlias = $csModel
			$systemAlias = $systemSku
			break
		}
		"*Lenovo*" {
			$makeAlias = "Lenovo"
			$modelAlias = $cspVersion
			$systemAlias = $csModel.Substring(0, [Math]::Min(4, $csModel.Length))
			break
		}
		"*Intel(R) Client Systems*" {
			$makeAlias = "Intel(R) Client Systems"
			$modelAlias = $cspVersion
			$systemAlias = $csModel
			$iIndex = $systemAlias.IndexOf("i")
			if ($iIndex -gt 0) {
				$systemAlias = $systemAlias.SubString(0, $iIndex).Trim()
			}
			break
		}
		"*Panasonic*" {
			$makeAlias = "Panasonic"
			$modelAlias = $csModel
			$systemAlias = $baseBoardProduct
			break
		}
		"*Viglen*" {
			$makeAlias = "Viglen"
			$modelAlias = $csModel
			$systemAlias = $baseBoardSku
			break
		}
		"*AZW*" {
			$makeAlias = "AZW"
			$modelAlias = $csModel
			$systemAlias = $baseBoardProduct
			break
		}
		"*Fujitsu*" {
			$makeAlias = "Fujitsu"
			$modelAlias = $csModel
			$systemAlias = $baseBoardSku
			break
		}
		"*Acer*" {
			$makeAlias = "Acer"
			$modelAlias = $csModel
			$systemAlias = $modelAlias
			break
		}
		"*NewLine*" {
			$makeAlias = "NewLine"
			$modelAlias = $csModel
			$systemAlias = $systemSku.Substring(0, [Math]::Min(7, $systemSku.Length))
			break
		}
		# Closing for switch block
	}
}
catch {
	Write-Warning "Gather: unable to generate the make, model and system aliases, using the gathered values: $($_.Exception.Message)"
}
if ([string]::IsNullOrWhiteSpace($makeAlias)) { $makeAlias = $make }
if ([string]::IsNullOrWhiteSpace($modelAlias)) { $modelAlias = $model }
if ([string]::IsNullOrWhiteSpace($systemAlias)) { $systemAlias = $defaultSystem }
$script:gatheredVariables['MakeAlias'] = $(if ([string]::IsNullOrWhiteSpace($makeAlias)) { "NA" } else { $makeAlias })
$script:gatheredVariables['ModelAlias'] = $(if ([string]::IsNullOrWhiteSpace($modelAlias)) { "NA" } else { $modelAlias })
$script:gatheredVariables['SystemAlias'] = $(if ([string]::IsNullOrWhiteSpace($systemAlias)) { "NA" } else { $systemAlias })
$script:gatheredVariables['IsVM'] = ($isVM)

# Get Hyper-V KVP values if available.  The value names are read from the registry key
# itself (not Get-ItemProperty, which adds PS* properties of its own). Hashtable keys
# preserve literal External names, including characters such as [ or ].
function Copy-KvpValues {
	param(
		[string] $KeyPath,
		[string[]] $Names
	)
	if (Test-Path -LiteralPath $KeyPath) {
		$key = Get-Item -LiteralPath $KeyPath
		foreach ($name in $key.GetValueNames()) {
			if ([string]::IsNullOrEmpty($name)) { continue }
			if ($Names -and $name -notin $Names) { continue }
			try {
				$script:gatheredVariables[$name] = $key.GetValue($name)
			}
			catch {
				Write-Warning "Gather: unable to set the Hyper-V KVP value $($name): $($_.Exception.Message)"
			}
		}
	}
}
Invoke-GatherSection "Hyper-V guest KVP values" {
	Copy-KvpValues -KeyPath "HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters" -Names @('PhysicalHostName', 'VirtualMachineId', 'VirtualMachineName')
}
Invoke-GatherSection "Hyper-V external KVP values" {
	Copy-KvpValues -KeyPath "HKLM:\SOFTWARE\Microsoft\Virtual Machine\External"
}
#===============================================================================================
# CUSTOM SECTION, NOT PRESENT IN THE ORIGINAL SCRIPT

#region Modified - Log gathered variables (2026-12-03)
Write-Host '=== Modified: Gathered variables ==='
foreach ($name in ($script:gatheredVariables.Keys | Sort-Object)) {
    $value = $script:gatheredVariables[$name]
    Write-Host ("{0} = {1}" -f $name, (@($value) -join ', '))
}
#endregion
