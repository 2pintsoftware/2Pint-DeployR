<#
.SYNOPSIS
    Downloads and imports the sample DeployR pre-cache task sequence.

.DESCRIPTION
    Downloads PreCacheTSImportFile.json from the 2Pint-DeployR repository,
    imports DeployR.Utility, connects to DeployR, and imports the task sequence.
    Requires internet access, the DeployR client module, and permission to create
    task sequences on the target server. Uses the locally configured server
    unless DeployRUrl is supplied.

    Uses the local DeployR ClientPasscode when available; otherwise uses the
    module's normal authentication flow. The downloaded file is retained locally.
    Does not run the task sequence or overwrite an existing task sequence.

.PARAMETER DownloadFolder
    Local folder for the downloaded JSON file. Defaults to the user's temp folder.
    Creates the folder if needed and replaces any existing file with the same name.

.PARAMETER DeployRUrl
    Optional DeployR server URL. When omitted, uses the module's configured host.

.EXAMPLE
    .\ImportPreCacheTS.ps1
    Downloads the JSON to the temp folder and imports it into the configured server.

.EXAMPLE
    .\ImportPreCacheTS.ps1 -DownloadFolder 'C:\Temp\DeployR' -DeployRUrl 'https://deployr.contoso.com:7281'
    Retains the JSON in C:\Temp\DeployR and imports it into the specified server.

.NOTES
    Author: Copilot
    Created: 2026-12-09
    Change History:
        2026-12-09: Download, connect, and import the sample pre-cache task sequence.
#>

[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$DownloadFolder = [System.IO.Path]::GetTempPath(),

    [ValidatePattern('^https?://\S+$')]
    [string]$DeployRUrl
)

$ErrorActionPreference = 'Stop'

# Retain a local copy for inspection or a later manual import.
$SourceUrl = 'https://raw.githubusercontent.com/2pintsoftware/2Pint-DeployR/refs/heads/main/Samples/PreCache/PreCacheTSImportFile.json'
New-Item -Path $DownloadFolder -ItemType Directory -Force | Out-Null
$SourceFile = Join-Path -Path $DownloadFolder -ChildPath 'PreCacheTSImportFile.json'
Write-Host "Downloading task sequence to '$SourceFile'..."
Invoke-WebRequest -Uri $SourceUrl -OutFile $SourceFile -UseBasicParsing -ErrorAction Stop
Get-Content -LiteralPath $SourceFile -Raw | ConvertFrom-Json -ErrorAction Stop | Out-Null

# Support the standard client installation as well as modules on PSModulePath.
$ModulePath = 'C:\Program Files\2Pint Software\DeployR\Client\PSModules\DeployR.Utility'
if (Test-Path -LiteralPath $ModulePath) {
    Import-Module $ModulePath -ErrorAction Stop
}
else {
    Import-Module DeployR.Utility -ErrorAction Stop
}

# Follow the server samples' authentication flow without embedding a passcode.
$ConnectParameters = @{ ErrorAction = 'Stop' }
if ($DeployRUrl) {
    $ConnectParameters.Url = $DeployRUrl
}
$SettingsPath = 'HKLM:\SOFTWARE\2Pint Software\DeployR\GeneralSettings'
if (Test-Path -LiteralPath $SettingsPath) {
    $Settings = Get-Item -LiteralPath $SettingsPath
    $ClientPasscode = $Settings.GetValue('ClientPasscode')
    if ($ClientPasscode) {
        $ConnectParameters.Passcode = $ClientPasscode
    }
}
Connect-DeployR @ConnectParameters

# Do not use -Force: an existing task sequence must not be overwritten.
Import-DeployRTaskSequence -SourceFile $SourceFile -ErrorAction Stop