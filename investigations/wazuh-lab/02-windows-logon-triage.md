# Investigation 01 — Investigating a failed Windows sign-in

**Disposition — Closed as benign.** I mistyped my PIN while signing in to the Windows host. I checked the Security log for a matching failure and looked for signs of repeated attempts. Windows recorded one local interactive failure in the three-minute window.

## Evidence

I reviewed the Windows Security log on the Windows 11 host. The event predates Wazuh agent enrollment. I investigated the local record and reviewed the Wazuh rule separately.

| December 24, 2026, local time | Event ID | Observation |
| --- | --- | --- |
| 21:12:06–21:12:33 | 4624 | Three successful logon records before the failure |
| 21:13:02 | 4625 | One failed interactive logon |
| 21:13:08 | 4624 | Five successful logon records in the same second |

![PowerShell timeline of nine sign-in events, including a single 4625 at 21:13:02.](logon-timeline.png)

The failed event recorded logon type `2` (interactive), source `127.0.0.1` (loopback), and caller `C:\Windows\System32\svchost.exe`. Windows reported status `0xC000006D` (logon failure) and substatus `0xC0000380` (incorrect PIN). The target username was `-`. The subject field identifies the requester and cannot supply the missing target identity.

![Event 4625 shows interactive logon type 2, an unnamed target, status codes and a loopback address.](logon-failure.png)

## Assessment

The PIN-related status, local source and interactive logon type matched what I remembered doing at that time.

The five later records appeared about six seconds after the failure. Windows creates successful logon records for several kinds of sessions, including services. The timestamp and event ID alone cannot identify which session was mine. I would reopen the case if additional evidence showed repeated failures or an unfamiliar source.

## How I reconstructed the timeline

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624, 4625
    StartTime = [datetime]'2026-12-24 21:12:00'
    EndTime = [datetime]'2026-12-24 21:15:00'
} | Sort-Object TimeCreated | Select-Object TimeCreated, Id
```

## Optional follow-up for the successful sessions

Run this under the Windows account being checked. It compares each successful session's target security identifier with the current account and prints only the time, logon type and match result. A match supports correlation by time and account. The failure itself still lacks a target username.

```powershell
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624
    StartTime = [datetime]'2026-12-24 21:13:08'
    EndTime = [datetime]'2026-12-24 21:13:09'
} | ForEach-Object {
    $fields = @{}
    foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) {
        $fields[$item.Name] = $item.InnerText
    }
    [pscustomobject]@{
        Time = $_.TimeCreated
        LogonType = $fields['LogonType']
        CurrentAccount = ($fields['TargetUserSid'] -eq $sid)
    }
}
```

## Detection coverage

I inspected the enabled, low-severity Wazuh rule `Logon failed - {{user.target.name}}` in the `windows-security` integration. It checks for Security event 4625 with action `authentication-failure` and excludes several account values, including `-`. If Wazuh preserved that placeholder as the target name, the exclusion would apply. I did not verify a detector match or a Wazuh finding for this historical event.

## References

- Microsoft documents the logon types and target fields for [successful logons (4624)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) and [failed logons (4625)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625).
- Microsoft's [NTSTATUS reference](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55) defines the status and substatus values.
