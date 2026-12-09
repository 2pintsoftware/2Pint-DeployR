# Dynamic content pre-cache task sequence

## TL;DR

This task sequence is designed for broad pre-caching across your environment: deploy it to all devices and let its conditions determine which devices run the cache steps. The group skips virtual machines and devices on VPN, and the extra-content step also checks cache-volume capacity.

Use [ImportPreCacheTS.ps1](./ImportPreCacheTS.ps1) to download the task sequence JSON,
load the DeployR module, connect to your server, and import it into your environment:

```powershell
.\ImportPreCacheTS.ps1
```

See [Download and import with PowerShell](#download-and-import-with-powershell)
for prerequisites and an example targeting a specific server.

Alternatively, if you have already loaded `DeployR.Utility` and connected to your
server, download [`PreCacheTSImportFile.json`](./PreCacheTSImportFile.json) and import it directly:

```powershell
Import-DeployRTaskSequence -SourceFile .\PreCacheTSImportFile.json
```

See the [DeployR task sequence import documentation](https://documentation.2pintsoftware.com/deployr/automation-and-powershell/scripting-for-deployr-server).

### Download and import with PowerShell

Run [ImportPreCacheTS.ps1](./ImportPreCacheTS.ps1) from a machine with internet access,
the DeployR client module installed, and permission to create task sequences:

1. Download [ImportPreCacheTS.ps1](./ImportPreCacheTS.ps1) to the machine where you
   manage DeployR. Open PowerShell in the folder containing the saved script.
2. Run the script to download the latest JSON from GitHub, load `DeployR.Utility`,
   connect to the configured DeployR server, and import the task sequence:

   ```powershell
   .\ImportPreCacheTS.ps1
   ```

   To specify a server and download location:

   ```powershell
   .\ImportPreCacheTS.ps1 -DownloadFolder 'C:\Temp\DeployR' -DeployRUrl 'https://deployr.contoso.com:7281'
   ```

3. Confirm **Cache Content Dynamicly** appears in the DeployR task sequence list.

The script uses the locally configured `ClientPasscode` when available; otherwise,
it uses the module's normal authentication flow. The downloaded
`PreCacheTSImportFile.json` remains in the user's temp folder (or `DownloadFolder`);
an existing local copy is replaced. Importing does not run the task sequence.

If module loading fails, install the DeployR client or make `DeployR.Utility`
available on `PSModulePath`. For connection or permission errors, check the target
server and authentication configuration. An existing task sequence with the same
ID causes the import to fail rather than overwrite it.

Use an existing Windows device to pre-cache DeployR content for itself and other devices on the network. This example detects VPN connectivity, then runs the pre-cache steps in a group for LAN, non-VM devices. It configures BranchCache capacity, downloads driver packs matching the device, caches core content, and caches extra content only when the cache volume meets the capacity condition.

![Pre-cache task sequence with an IsOnVPN detection step and a grouped LAN, non-VM cache workflow](./Media/pre-cache-task-sequence-layout.png)

The configuration, driver-pack, VPN-detection, and condition scripts are in this folder as reference, but are already embedded in the task sequence if you import it.  These scripts aren't entended to work outside the task sequence environment.

## Prerequisites

- DeployR Enterprise for BranchCache peer-to-peer content distribution.
- Run the task sequence in full Windows, not Windows PE, with administrative/SYSTEM permissions. To start it from an existing Windows installation, see [Starting a task sequence in an existing OS](https://documentation.2pintsoftware.com/deployr/deployment-methods/starting-a-task-sequence-in-an-existing-os) or [Running a task sequence from Intune](https://documentation.2pintsoftware.com/deployr/deployment-methods/running-a-task-sequence-from-intune).
- BranchCache and Storage PowerShell cmdlets must be available. If BranchCache is off, the task sequence enables and configures it automatically before caching.
- Make the required content available in DeployR. Tag core content items `PreCacheCore` and additional content items `PreCacheExtra`.
- Configure task sequence `Peering` to allow caching, such as `true`, not `false` or `NoCache`.


## Task sequence layout

Create the VPN-detection step first, followed by a group containing the pre-cache steps:

| Order | Step or group | Definition | Script or selection |
| --- | --- | --- | --- |
| 1 | Create IsOnVPN var | Run PowerShell script | [CreateTSVarIsOnVPN.ps1](./CreateTSVarIsOnVPN.ps1) |
| 2 | PreCache on LAN and NOT VM | Group | Add conditions so the group runs only on LAN and non-VM devices; see [VPN and non-VM group conditions](#vpn-and-non-vm-group-conditions) |
| 2.1 | Enable BranchCache | Enable BranchCache | Built-in step |
| 2.2 | Tweak BC for Cache Host | Run PowerShell script | [Configure-PreCacheMachine.ps1](./Configure-PreCacheMachine.ps1) |
| 2.3 | Pre-Cache Model Specific Driver Pack | Run PowerShell script | [PreCacheDriverPack.ps1](./PreCacheDriverPack.ps1) |
| 2.4 | Cache CoreApps | Cache content | Tag: `PreCacheCore` |
| 2.5 | Cache Extra Content | Cache content | Tag: `PreCacheExtra`; condition: [ConditionFreeSpace.ps1](./ConditionFreeSpace.ps1) |

### 2.1 Enable BranchCache

Add the built-in **Enable BranchCache** step first in the group. Later steps depend on BranchCache being enabled.

![Enable BranchCache step selected in the pre-cache group](./Media/enable-branchcache.png)

### 2.2 Configure the cache host

Add a **Run PowerShell script** step named **Tweak BC for Cache Host**. Paste the contents of [Configure-PreCacheMachine.ps1](./Configure-PreCacheMachine.ps1) into the **Script** editor, as shown below. The inline example leaves **Script name**, **Parameters**, and **Content ID** unset.

![Tweak BC for Cache Host step with the configuration script pasted into the inline PowerShell editor](./Media/configure-cache-host.png)

The script queries the volume containing the primary BranchCache data cache, not necessarily the Windows volume. Capacity calculations use:

```text
Reclaimable space = actual volume free space + current BranchCache size on disk
```

Sizes use binary units: PowerShell `1GB` equals one GiB.

#### StifleR protection

If the `StifleRClient` service registry key or the StifleR `SettingsOptions` key exists, the script makes **no changes** unless both conditions are met:

- Cache volume size is at least **500 GiB**.
- Reclaimable space is at least **250 GiB**.

Below either threshold, it logs the measured values and returns before changing cache size, client mode, cache age, registry settings, or restarting the service. This skips only the configuration script; it does **not** prevent subsequent download steps from running.

#### Cache-size tiers

When configuration is allowed, evaluate these rules from top to bottom:

| Tier | Requirements | Cache-size target |
| --- | --- | --- |
| Large | Volume >= 500 GiB **and** reclaimable space >= 250 GiB | 40% of the cache volume |
| Medium | Otherwise, reclaimable space >= 100 GiB | Greater of 50 GiB or 10% of the cache volume |
| Minimum | Otherwise | 10% of the cache volume |

The medium and minimum tiers apply to devices without detected StifleR; StifleR devices below the large-tier thresholds exit before sizing.

The final target is the greatest of the tier target, the existing BranchCache limit, and the existing StifleR byte limit. **Existing larger limits are never reduced.** If the StifleR `SettingsOptions` key exists, its `BCCacheSize` is brought up to the same target when necessary; the script does not create that key.

Other settings applied when configuration is allowed:

- Distributed Cache client mode.
- Maximum cache-entry age of 365 days.
- `RepubQuorumSize` of 100, followed by a restart of `PeerDistSvc`.

Adjust the sizing variables near the top of [Configure-PreCacheMachine.ps1](./Configure-PreCacheMachine.ps1) to change the thresholds and targets.

> **Space limitation:** The script does not reserve free space or cap the cache target to currently available space. The 10% floor, 40% target, or a retained larger limit can exceed what a nearly full volume can accommodate. Reclaimable space is a sizing calculation, not an instruction to clear the cache.

### 2.3 Pre-cache this device's driver packs

Add a **Run PowerShell script** step named **Pre-Cache Model Specific Driver Pack**. Paste [PreCacheDriverPack.ps1](./PreCacheDriverPack.ps1) into the inline **Script** editor.

![Model-specific driver-pack pre-cache step using the inline PreCacheDriverPack script](./Media/pre-cache-driver-pack.png)

The script:

1. Checks the task sequence context, full Windows environment, peering setting, and BranchCache status.
2. Finds matching packs using the device's `MAKE`, `MODEL`, `MAKEALIAS`, `MODELALIAS`, and `SYSTEMALIAS` variables, including a system-alias tag match.
3. Prefers active packs normally, or in-development packs when `DevelopmentMode` is `true`, falling back to the other status when no hardware matches are found.
4. Removes duplicate matches and filters them against the target OS tags.
5. Requests each selected pack using `Request-DeployRContent`.

It updates `DriverPackCount` and logs the download paths. No match produces a warning and downloads nothing. The script does **not** copy, inject, or install drivers, although the DeployR downloader may prepare the requested content after downloading.

### 2.4 Cache core content

Add a **Cache content** step named **Cache CoreApps**:

| Option | Value |
| --- | --- |
| Tag to include | `PreCacheCore` |
| Include all active versions | Checked |
| Include all in-development versions | Unchecked |
| Cache boot files | Checked |

![Cache CoreApps configured for the PreCacheCore tag, active versions, and boot files](./Media/cache-core-apps.png)

This step has no capacity condition in this example. Add `PreCacheCore` to the content items you want included; the step's name does not restrict it to applications.

### 2.5 Cache extra content conditionally

Add a **Cache content** step named **Cache Extra Content**:

| Option | Value |
| --- | --- |
| Tag to include | `PreCacheExtra` |
| Include all active versions | Checked |
| Include all in-development versions | Unchecked |
| Cache boot files | Unchecked |

![Cache Extra Content configured for the PreCacheExtra tag and active versions, without boot files](./Media/cache-extra-content.png)

On this step's **Options** tab:

1. Leave the step **Enabled**.
2. Select a **Script** condition.
3. Paste the complete contents of [ConditionFreeSpace.ps1](./ConditionFreeSpace.ps1) into the condition editor.
4. Leave **Continue on error** unchecked, matching the screenshot.

![Cache Extra Content Options tab with the ConditionFreeSpace script as its PowerShell condition](./Media/extra-content-condition.png)

The condition runs the extra-content step only when:

```text
Cache volume size >= 500 GiB
AND
(actual free space + current BranchCache size on disk) >= 250 GiB
```

For example, a 600 GiB volume with 200 GiB free and a 50 GiB cache passes. With 199 GiB free and the same cache, it fails. Exactly 500 GiB total and 250 GiB reclaimable passes.

Change `$minimumVolumeSize` and `$minimumReclaimableSpace` near the top of [ConditionFreeSpace.ps1](./ConditionFreeSpace.ps1) to customize this gate. These values are independent of the configuration script's sizing thresholds. The condition returns one Boolean: `$true` runs this step; `$false` or a condition error skips it. It does not clear or resize the cache and does not check the total size of the selected extra content.

## VPN and non-VM group conditions

Run [CreateTSVarIsOnVPN.ps1](./CreateTSVarIsOnVPN.ps1) as the **Create IsOnVPN var** step before the group. Paste the script into its **Script** editor and run it inside a DeployR task sequence with `DeployR.Utility` available. Do not paste it into a condition's Script editor.

On the **PreCache on LAN and NOT VM** group's **Options > Conditions**:

1. Add a task sequence variable condition query for `IsOnVPN`, operator **equals**, value `False`. This allows the group to run only when off VPN.
2. Add a task sequence variable condition query for `isVM`, operator **equals**, value `false`.
3. Keep the existing space condition on **Cache Extra Content**. Group and step conditions are both evaluated, so the extra-content step still requires sufficient cache-volume capacity.

![Pre-cache group conditions requiring isVM and isOnVPN to equal false](./Media/pre-cache-group-conditions.png)

Add any custom adapter names or description patterns to `$CustomVpnAdapterPatterns` near the top of [CreateTSVarIsOnVPN.ps1](./CreateTSVarIsOnVPN.ps1). Wildcards are supported, for example `'*Contoso Tunnel*'`. Test with your VPN connected and disconnected, including when DeployR runs as SYSTEM. Rerun the detection step before later decisions if connectivity may have changed.

The script sets `IsOnVPN` to `True` when a connected Windows VPN profile or an active matching VPN adapter is detected; otherwise it sets it to `False`. It does not return a Boolean on the success pipeline. It checks common Windows, Cisco, GlobalProtect, Fortinet, WireGuard, OpenVPN, SonicWall, Ivanti/Pulse, Citrix, Check Point, Zscaler, and other adapter names. Adapter checks require an **Up** adapter with a usable IP address, not just an installed VPN client. Full Windows with the VpnClient, NetAdapter, and NetTCPIP modules is required. Query or variable-write errors fail the script; do not enable continue-on-error on the detection step, since a previous variable value could otherwise be used.

This is heuristic detection: an unknown or adapterless VPN can be missed, and a client that leaves its adapter Up with an IP address while disconnected can cause a false VPN detection. Under SYSTEM, per-user VPN profiles have limited visibility; machine-wide adapter checks help but do not guarantee detection of every tunnel.

Run the variable-creation step before the group, not inside it, so the variable exists when the group's condition is evaluated. The group condition gates all pre-cache steps, while the space condition continues to gate only **Cache Extra Content**.

## Expected results and troubleshooting

- **Configuration:** Logs show the selected sizing tier, measured capacity, and final target, or a StifleR no-change message. Configuration changes persist after the task sequence.
- **Driver packs:** Logs show hardware matches, tag-filter results, and each requested download. If no packs match, check hardware metadata, content availability, status, and target OS tags.
- **Core content:** Active versions tagged `PreCacheCore` and boot files are requested.
- **Extra content:** Active versions tagged `PreCacheExtra` are requested only when the condition passes. If skipped unexpectedly, review the condition's total, free, cache, and reclaimable-space log values.
- **StifleR byte-count error:** An existing `BCCacheSize` must contain a non-negative byte count. Review its configuration before retrying; the script rejects unsupported values before making changes.
- **Caching unavailable:** Check BranchCache configuration and `Peering`. A successful download is not proof of indefinite cache retention; cache limits and eviction still apply.

These scripts use the primary data cache only; hosted cache server extensions are not included in the space calculation. Test on representative devices and verify DeployR download/peering logs and BranchCache statistics before broad deployment.

## References

- [DeployR conditions](https://documentation.2pintsoftware.com/deployr/task-sequences/conditions)
- [Cache content step](https://documentation.2pintsoftware.com/deployr/reference/step-definitions/cache-content)
- [Cache All task sequence template](https://documentation.2pintsoftware.com/deployr/task-sequences/task-sequence-templates/cache-all)
- [Peering and content basics](https://documentation.2pintsoftware.com/deployr/integrations/peering-and-content-basics)
- [DeployR Utility module reference](https://documentation.2pintsoftware.com/deployr/automation-and-powershell/deployr-utility-module-reference)