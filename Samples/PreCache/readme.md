# Dynamic content pre-cache task sequence

Use an existing Windows device to pre-cache DeployR content for itself and other devices on the network. This example configures BranchCache capacity, downloads driver packs matching the device, caches core content, and caches extra content only when the cache volume meets the capacity condition.

The screenshots show the task sequence named **Cache Content Dynamicly**. The configuration, driver-pack, and condition scripts are in this folder.

## Prerequisites

- DeployR Enterprise for BranchCache peer-to-peer content distribution.
- Run the task sequence in full Windows, not Windows PE, with administrative/SYSTEM permissions.
- BranchCache and Storage PowerShell cmdlets must be available. Enable BranchCache before the configuration and download steps.
- Run the driver-pack script inside a DeployR task sequence using PowerShell 7 so it can access `DeployR.Utility`, task sequence variables, and the DeployR downloader.
- Make the required content available in DeployR. Tag core content items `PreCacheCore` and additional content items `PreCacheExtra`.
- Configure task sequence `Peering` to allow caching, such as `true`, not `false` or `NoCache`.
- Set the `OSImage`, `OSImageArchitecture`, `OSImageRelease`, and `OSImageEditionId` variables as appropriate for the **target OS** when using OS-tagged driver packs.

## Task sequence layout

Create these steps in order:

| Order | Step name | Step definition | Script or selection |
| --- | --- | --- | --- |
| 1 | Enable BranchCache | Enable BranchCache | Built-in step |
| 2 | Tweak BC for Cache Host | Run PowerShell script | [Configure-PreCacheMachine.ps1](./Configure-PreCacheMachine.ps1) |
| 3 | Pre-Cache Model Specific Driver Pack | Run PowerShell script | [PreCacheDriverPack.ps1](./PreCacheDriverPack.ps1) |
| 4 | Cache CoreApps | Cache content | Tag: `PreCacheCore` |
| 5 | Cache Extra Content | Cache content | Tag: `PreCacheExtra`; condition: [ConditionFreeSpace.ps1](./ConditionFreeSpace.ps1) |

### 1. Enable BranchCache

Add the built-in **Enable BranchCache** step first. Later steps depend on BranchCache being enabled.

### 2. Configure the cache host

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

### 3. Pre-cache this device's driver packs

Add a **Run PowerShell script** step named **Pre-Cache Model Specific Driver Pack**. Paste [PreCacheDriverPack.ps1](./PreCacheDriverPack.ps1) into the inline **Script** editor.

![Model-specific driver-pack pre-cache step using the inline PreCacheDriverPack script](./Media/pre-cache-driver-pack.png)

The script:

1. Checks the task sequence context, full Windows environment, peering setting, and BranchCache status.
2. Finds matching packs using the device's `MAKE`, `MODEL`, `MAKEALIAS`, `MODELALIAS`, and `SYSTEMALIAS` variables, including a system-alias tag match.
3. Prefers active packs normally, or in-development packs when `DevelopmentMode` is `true`, falling back to the other status when no hardware matches are found.
4. Removes duplicate matches and filters them against the target OS tags.
5. Requests each selected pack using `Request-DeployRContent`.

It updates `DriverPackCount` and logs the download paths. No match produces a warning and downloads nothing. The script does **not** copy, inject, or install drivers, although the DeployR downloader may prepare the requested content after downloading.

### 4. Cache core content

Add a **Cache content** step named **Cache CoreApps**:

| Option | Value |
| --- | --- |
| Tag to include | `PreCacheCore` |
| Include all active versions | Checked |
| Include all in-development versions | Unchecked |
| Cache boot files | Checked |

![Cache CoreApps configured for the PreCacheCore tag, active versions, and boot files](./Media/cache-core-apps.png)

This step has no capacity condition in this example. Add `PreCacheCore` to the content items you want included; the step's name does not restrict it to applications.

### 5. Cache extra content conditionally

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

## Optional: skip downloads while on VPN

Run [CreateTSVarIsOnVPN.ps1](./CreateTSVarIsOnVPN.ps1) as a normal script step to populate the DeployR task sequence variable `IsOnVPN`. Use that variable in a condition query on subsequent steps or groups; do not paste the script into a condition's Script editor.

1. Add a **Run PowerShell script** step before the download group or individual steps and paste the script into its **Script** editor. Run it inside a DeployR task sequence with `DeployR.Utility` available.
2. Add any custom adapter names or description patterns to `$CustomVpnAdapterPatterns` near the top. Wildcards are supported, for example `'*Contoso Tunnel*'`.
3. In the download group or individual step's **Options > Conditions**, add a task sequence variable condition query: variable `IsOnVPN`, operator **equals**, value `False`. This allows downloads only when off VPN. Use `True` instead for steps that should run only on VPN.
4. Test with your VPN connected and disconnected, including when DeployR runs as SYSTEM. Rerun the detection step before later decisions if connectivity may have changed.

The script sets `IsOnVPN` to `True` when a connected Windows VPN profile or an active matching VPN adapter is detected; otherwise it sets it to `False`. It does not return a Boolean on the success pipeline. It checks common Windows, Cisco, GlobalProtect, Fortinet, WireGuard, OpenVPN, SonicWall, Ivanti/Pulse, Citrix, Check Point, Zscaler, and other adapter names. Adapter checks require an **Up** adapter with a usable IP address, not just an installed VPN client. Full Windows with the VpnClient, NetAdapter, and NetTCPIP modules is required. Query or variable-write errors fail the script; do not enable continue-on-error on the detection step, since a previous variable value could otherwise be used.

This is heuristic detection: an unknown or adapterless VPN can be missed, and a client that leaves its adapter Up with an IP address while disconnected can cause a false VPN detection. Under SYSTEM, per-user VPN profiles have limited visibility; machine-wide adapter checks help but do not guarantee detection of every tunnel.

Keep the existing space condition on **Cache Extra Content**. Applying the `IsOnVPN` variable condition query to a parent download group lets both gates apply without replacing the space check. Run the variable-creation step before that group, not inside it, so the variable exists when the group's condition is evaluated. This optional condition is not shown in the screenshots.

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