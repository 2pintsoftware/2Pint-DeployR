<# This Script will automatically be called during the WinPE post-authentication phase

More more details how this all works:
https://documentation.2pintsoftware.com/deployr/getting-started/generate-windows-pe-boot-images/preinit-postinit-postauth-ps1



Some samples of scripts for preinit and postinit are in this WinPE folder, this script demonstrates how to load and use the Test-DeployRConnection script.
To use this script, uncomment the line below to load the Test-DeployRConnection script.
#>

#These Scripts are available on GitHub at:
# https://github.com/2PintSoftware/DeployR/tree/main/WinPE

# Load the Create-ExtraVariables script if it exists
if (Test-path "$PSScriptRoot\Create-ExtraVariables.ps1") {
    write-host "Loading Create-ExtraVariables.ps1"
    . "$PSScriptRoot\Create-ExtraVariables.ps1"
}

# Load the Build-ComputerName script if it exists
if (Test-path "$PSScriptRoot\Build-ComputerName.ps1") {
    write-host "Loading Build-ComputerName.ps1"
    . "$PSScriptRoot\Build-ComputerName.ps1"
}

# Load the Alert-ClientServerVersionMismatch script if it exists
if (Test-path "$PSScriptRoot\Alert-ClientServerVersionMismatch.ps1") {
    write-host "Loading Alert-ClientServerVersionMismatch.ps1"
    . "$PSScriptRoot\Alert-ClientServerVersionMismatch.ps1"
}