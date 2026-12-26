# Investigation 02A — High-severity audit policy change on WIN-01

**Analyst decision — Benign true positive.** Wazuh correctly detected a change to Windows auditing. I authorized the change to collect process creation events for a lab exercise. The change increased logging, so I recommended no escalation or rollback.

## What triggered the finding?

On December 25, 2026, I checked the Process Creation audit policy on the Windows 11 endpoint. It showed `No Auditing`. I enabled success auditing and confirmed the new value with `auditpol /get`.

Wazuh flagged the change under its **Audit or logging policy changed** rule. The rule assigned High severity. To determine whether the change reduced visibility, I compared the finding with the Windows Security log.

![Wazuh recorded two findings on WIN-01. The High finding at 21:15 preceded a Medium finding at 21:16.](wazuh-first-findings.png)

| Evidence | Wazuh finding | Windows Security log |
| --- | --- | --- |
| Event ID | `4719` | `4719` |
| Local event time | `event.start` at 21:15:07.003 | `TimeCreated` at 21:15:07 |
| Subject | Local account and logon ID recorded | Same account and logon ID |
| Action | `audit-policy-changed` | Detailed Tracking → Process Creation |
| Result | `event.outcome` was `success` | `Changes` was `Success Added` |

![Wazuh finding for Security event 4719 with the action audit-policy-changed.](policy-event.png)

## Reproduce the evidence check

I used this read-only query in an elevated Windows PowerShell session on the endpoint. Times are local to the Windows host.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4719
    StartTime = [datetime]'2026-12-25 21:14:00'
    EndTime = [datetime]'2026-12-25 21:16:00'
} | Format-List TimeCreated, Message
```

## Why the direction of the change mattered

The Wazuh outcome confirmed that Windows applied a policy change. The Windows **Changes** field supplied the deciding detail. `Success Added` enabled logging of successful process creation. The before-and-after policy checks agreed, and Wazuh later recorded [process creation event 4688](04-script-host-process-detection.md) on the same endpoint.

![Windows Security log showing Success Added for the Process Creation subcategory.](policy-added.png)

Wazuh mapped the rule to **T1685.001 — Disable or Modify Windows Event Log**. I treated the mapping as a reason to investigate the change. The recorded action and the authorized lab activity explained the finding. I would investigate further if auditing had been removed or the account and timing did not match the planned change.

See Microsoft's [event 4719 field reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719) for the possible audit policy changes.
