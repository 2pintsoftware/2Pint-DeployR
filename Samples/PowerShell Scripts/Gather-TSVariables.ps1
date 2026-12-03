# Copied on 2026-12-03 from:
# C:\Program Files\2Pint Software\DeployR\Client\content\11111111-0000-0000-0000-000000000001\1\WindowsGather.ps1
# This is a point-in-time copy. The version shipped with DeployR may be newer
# if you are viewing this after the copy date.
# Modified on 2026-12-03 to log gathered task sequence variables at the end.
#
# WindowsGather
#
# Based on the PSDGather module LocalOnly logic, see https://github.com/FriendsOfMDT/PSD/blob/master/Scripts/PSDGather.psm1.
# Due to differences in how DeployR handles things, this was converted to a standalone script.
#
# A failure here stops the client shell before the task sequence starts, so each section
# is run through Invoke-GatherSection: an error is logged as a warning and the remaining
# sections still run.  "Stop" turns non-terminating errors (e.g. a missing WMI class)
# into exceptions those sections can catch.

$ErrorActionPreference = "Stop"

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

$tsenv:IsServerCoreOS = "False"
$tsenv:IsServerOS = "False"

# Look up OS details
$sku = $null
Invoke-GatherSection "OS details" {
	Get-CimInstance -ClassName Win32_OperatingSystem -Property Version, BuildNumber, OperatingSystemSKU | ForEach-Object { $tsenv:OSCurrentVersion = $_.Version; $tsenv:OSCurrentBuild = $_.BuildNumber; $script:sku = $_.OperatingSystemSKU }
	if (Test-Path HKLM:System\CurrentControlSet\Control\MiniNT) {
		$tsenv:OSVersion = "WinPE"
	}
	else {
		$tsenv:OSVersion = "Other"
		if (!(Test-Path -Path "$env:WINDIR\Explorer.exe")) {
			$tsenv:IsServerCoreOS = "True"
		}
		if (Test-Path -Path HKLM:\System\CurrentControlSet\Control\ProductOptions) {
			$productType = (Get-ItemProperty -Path HKLM:\System\CurrentControlSet\Control\ProductOptions).ProductType
			if ($productType -eq "ServerNT" -or $productType -eq "LanmanNT") {
				$tsenv:IsServerOS = "True"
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
	$tsenvlist:IPAddress = $ipList
	$tsenvlist:MacAddress = $macList
	$tsenvlist:DefaultGateway = $gwList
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
	$tsenv:AssetTag = $assetTag
}
if ($chassis) {
	$tsenv:Chassis = $chassis
}
$tsenv:IsDesktop = if ($chassis -eq "Desktop") { "True" } else { "False" }
$tsenv:IsLaptop = if ($chassis -eq "Laptop") { "True" } else { "False" }
$tsenv:IsServer = if ($chassis -eq "Server") { "True" } else { "False" }
$tsenv:IsSFF = if ($chassis -eq "Small Form Factor") { "True" } else { "False" }
$tsenv:IsTablet = if ($chassis -eq "Tablet") { "True" } else { "False" }

Invoke-GatherSection "BIOS details" {
	Get-CimInstance -ClassName Win32_BIOS | ForEach-Object {
		$tsenv:SerialNumber = "$($_.SerialNumber)".Trim()
	}
}

if ($env:PROCESSOR_ARCHITEW6432) {
	if ($env:PROCESSOR_ARCHITEW6432 -eq "AMD64") {
		$tsenv:Architecture = "x64"
	}
	else {
		$tsenv:Architecture = $env:PROCESSOR_ARCHITEW6432.ToUpper()
	}
}
else {
	if ($env:PROCESSOR_ARCHITECTURE -eq "AMD64") {
		$tsenv:Architecture = "x64"
	}
	else {
		$tsenv:Architecture = "$env:PROCESSOR_ARCHITECTURE".ToUpper()
	}
}

Invoke-GatherSection "processor details" {
	Get-CimInstance -ClassName Win32_Processor -Property MaxClockSpeed,SecondLevelAddressTranslationExtensions | ForEach-Object {
		$tsenv:ProcessorSpeed = $_.MaxClockSpeed
		$tsenv:SupportsSLAT = $_.SecondLevelAddressTranslationExtensions
	}
}

# TODO: Capable architecture

# The values below are also kept in script variables: the make, model and system aliases
# are built from them, and each $tsenv: read is a request to the client engine (and
# querying WMI again costs more)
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
		$tsenv:Memory = [int] ($_.TotalPhysicalMemory / 1024 / 1024)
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
	$tsenv:Product = $script:product
}

# Written after the base board section, which fills in a missing make or model
$tsenv:Manufacturer = $make
$tsenv:Make = $make
$tsenv:Model = $model

Invoke-GatherSection "computer system product details" {
	Get-CimInstance -ClassName Win32_ComputerSystemProduct | ForEach-Object {
		$tsenv:UUID = "$($_.UUID)".Trim()
		$script:cspVersion = "$($_.Version)".Trim()
		$tsenv:CSPVersion = $script:cspVersion
	}
}

Invoke-GatherSection "system information" {
	Get-CimInstance -ClassName MS_SystemInformation -NameSpace root\WMI -Property BaseBoardProduct, SystemSku, SystemVersion | ForEach-Object {
		$script:baseBoardProduct = "$($_.BaseBoardProduct)".Trim()
		$script:systemSku = "$($_.SystemSku)".Trim()
		$script:systemVersion = "$($_.SystemVersion)".Trim()
		$tsenv:BaseBoardProduct = $script:baseBoardProduct
		$tsenv:SystemSku = $script:systemSku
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
	$tsenv:IsUEFI = "True"
	$tsenv:SetupMode = "UEFI"
}
else {
	$tsenv:IsUEFI = "False"
	$tsenv:SetupMode = "BIOS"
}

# TEST: Battery
$tsenv:IsOnBattery = $false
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
		$tsenv:IsOnBattery = $true
	} else {
		$tsenv:IsOnBattery = $false
	}
}

#https://docs.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getproductinfo
switch ($sku)
{
	0       {$tsenv:OSSku ="Undefined";break}
	1       {$tsenv:OSSku ="Ultimate Edition";break}
	2       {$tsenv:OSSku ="Home Basic Edition";break}
	3       {$tsenv:OSSku ="Home Basic Premium Edition";break}
	4       {$tsenv:OSSku ="Enterprise Edition";break}
	5       {$tsenv:OSSku ="Home Basic N Edition";break}
	6       {$tsenv:OSSku ="Business Edition";break}
	7       {$tsenv:OSSku ="Standard Server Edition";break}
	8       {$tsenv:OSSku ="Datacenter Server Edition";break}
	9       {$tsenv:OSSku ="Small Business Server Edition";break}
	10      {$tsenv:OSSku ="Enterprise Server Edition";break}
	11      {$tsenv:OSSku ="Web Server";break}
	12      {$tsenv:OSSku ="Datacenter Server Core Edition";break}
	13      {$tsenv:OSSku ="Standard Server Core Edition";break}
	14      {$tsenv:OSSku ="Enterprise Server Core Edition";break}
	15      {$tsenv:OSSku ="Storage Server Standard";break}
	16      {$tsenv:OSSku ="Storage Server Workgroup";break}
	17      {$tsenv:OSSku ="Storage Server Enterprise";break}
	18      {$tsenv:OSSku ="Windows Essential Server Solutions";break}
	19      {$tsenv:OSSku ="Small Business Server Premium";break}
	20      {$tsenv:OSSku ="Storage Express Server Edition";break}
	21      {$tsenv:OSSku ="Server Foundation";break}
	22      {$tsenv:OSSku ="Storage Workgroup Server Edition";break}
	23      {$tsenv:OSSku ="Windows Essential Server Solutions";break}
	24      {$tsenv:OSSku ="Server For Small Business Edition";break}
	25      {$tsenv:OSSku ="Small Business Server Premium Edition";break}
	30      {$tsenv:OSSku ="Pro Edition";break}
	40      {$tsenv:OSSku ="Server Hyper Core V";break}
	48		{$tsenv:OSSku ="Enterprise Edition";break}
	50      {$tsenv:OSSku ="Datacenter Server Edition";break}
	54      {$tsenv:OSSku ="Enterpise N Edition";break}
	62      {$tsenv:OSSku ="Home N Edition";break}
	65      {$tsenv:OSSku ="Home Edition";break}
	68      {$tsenv:OSSku ="Mobile Edition";break}
	79		{$tsenv:OSSku ="Education Edition";break}
	81		{$tsenv:OSSku ="Enterprise 2015 LTSB";break}
	82		{$tsenv:OSSku ="Enterprise 2015 N LTSB";break}
	85		{$tsenv:OSSku ="Mobile Enterprise";break}
	default {$tsenv:OSSku ="Not Supported";break}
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
$tsenv:MakeAlias = if ([string]::IsNullOrWhiteSpace($makeAlias)) { "NA" } else { $makeAlias }
$tsenv:ModelAlias = if ([string]::IsNullOrWhiteSpace($modelAlias)) { "NA" } else { $modelAlias }
$tsenv:SystemAlias = if ([string]::IsNullOrWhiteSpace($systemAlias)) { "NA" } else { $systemAlias }
$tsenv:IsVM = $isVM

# Get Hyper-V KVP values if available.  The value names are read from the registry key
# itself (not Get-ItemProperty, which adds PS* properties of its own) and written with
# -LiteralPath, since the host chooses the External names and they may contain wildcard
# characters such as [ or ].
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
				Set-Item -LiteralPath "tsenv:$name" -Value $key.GetValue($name)
				$script:copiedKvpVariablePaths.Add("tsenv:$name")
			}
			catch {
				Write-Warning "Gather: unable to set the Hyper-V KVP value $($name): $($_.Exception.Message)"
			}
		}
	}
}
$script:copiedKvpVariablePaths = [System.Collections.Generic.List[string]]::new()
Invoke-GatherSection "Hyper-V guest KVP values" {
	Copy-KvpValues -KeyPath "HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters" -Names @('PhysicalHostName', 'VirtualMachineId', 'VirtualMachineName')
}
Invoke-GatherSection "Hyper-V external KVP values" {
	Copy-KvpValues -KeyPath "HKLM:\SOFTWARE\Microsoft\Virtual Machine\External"
}
#===============================================================================================
# CUSTOM SECTION, NOT PRESENT IN THE ORIGINAL SCRIPT

#region Modified - Log gathered task sequence variables (2026-12-03)
# Only report this gather's variables, not unrelated task sequence secrets.
$gatheredVariablePaths = @(
    'tsenv:Architecture'
    'tsenv:AssetTag'
    'tsenv:BaseBoardProduct'
    'tsenv:Chassis'
    'tsenv:CSPVersion'
    'tsenvlist:DefaultGateway'
    'tsenvlist:IPAddress'
    'tsenv:IsDesktop'
    'tsenv:IsLaptop'
    'tsenv:IsOnBattery'
    'tsenv:IsServer'
    'tsenv:IsServerCoreOS'
    'tsenv:IsServerOS'
    'tsenv:IsSFF'
    'tsenv:IsTablet'
    'tsenv:IsUEFI'
    'tsenv:IsVM'
    'tsenvlist:MacAddress'
    'tsenv:Make'
    'tsenv:MakeAlias'
    'tsenv:Manufacturer'
    'tsenv:Memory'
    'tsenv:Model'
    'tsenv:ModelAlias'
    'tsenv:OSCurrentBuild'
    'tsenv:OSCurrentVersion'
    'tsenv:OSSku'
    'tsenv:OSVersion'
    'tsenv:ProcessorSpeed'
    'tsenv:Product'
    'tsenv:SerialNumber'
    'tsenv:SetupMode'
    'tsenv:SupportsSLAT'
    'tsenv:SystemAlias'
    'tsenv:SystemSku'
    'tsenv:UUID'
) + $script:copiedKvpVariablePaths

Write-Host '=== Modified: Gathered task sequence variables ==='
foreach ($variablePath in ($gatheredVariablePaths | Sort-Object -Unique)) {
    Invoke-GatherSection "logging $variablePath" {
        $variable = Get-Item -LiteralPath $variablePath -ErrorAction Stop
        Write-Host ("{0} = {1}" -f $variable.Name, (@($variable.Value) -join ', '))
    }
}
#endregion
