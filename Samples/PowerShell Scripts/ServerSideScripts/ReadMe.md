# DeployR Server-Side Scripts

This folder contains example PowerShell scripts intended to run on the DeployR server during a task sequence.

## Placement and execution

Copy the script you want to use to the **Scripts directory configured for your DeployR server**. The server-side script step runs the script from that location; leaving it only in this GitHub sample folder or on the deploying client does not make it available to DeployR. The configured path can vary by installation.

In the task sequence, add a **Run server-side PowerShell script** step and select the script by its file name. Set any task sequence variables or parameters the script expects before this step. Server-side scripts execute on the DeployR server, so ensure that server has the required connectivity, modules, and permissions.

For step configuration details, see [Run server-side script | DeployR | Product Documentation](https://documentation.2pintsoftware.com/deployr/reference/step-definitions/run-server-side-script).

## Troubleshooting ambiguous parameters

If the DeployR log reports an error like:

```text
LOGGER: Program: Server-side script Change-ADComputerObjectOwner.ps1: Parameter cannot be processed because the parameter name 'OU' is ambiguous. Possible matches include: -OutVariable -OutBuffer.
```

PowerShell did not find an `OU` parameter in the script and interpreted `-OU` as an ambiguous abbreviation of built-in parameters. Check that the script declares every parameter passed to it in a `param` block near the beginning of the file. For example:

```powershell
param(
    [string]$OU
)
```

Use the full parameter name when invoking the script, and confirm the deployed copy in the server's configured Scripts directory includes the parameter declaration. Updating only the sample copy will not change the version already deployed on the server.