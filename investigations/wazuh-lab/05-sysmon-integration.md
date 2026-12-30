# What did Sysmon add to a Windows process investigation?

**Result — Verified in Wazuh Discover.** On December 28, 2026, I traced a PowerShell launch of `whoami.exe /?` from Windows 11 to Wazuh on `WIN-01` (agent `001`). The Sysmon record showed that the command requested help. That detail was missing from the Windows Security records in my lab.

## Compare one launch across two logs

In my [previous investigation](04-script-host-process-detection.md), Security event `4688` showed the parent and child processes but left the command line blank. I enabled the built-in Sysmon feature in Administrator PowerShell, installed its service and confirmed it was running.

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart
sysmon -i
Get-Service Sysmon
```

I ran `whoami.exe /?` once and queried both local logs for that test window. After converting the Security log's hexadecimal process ID to decimal, both records showed PID `24032` for the same executable. Sysmon event `1` also recorded the arguments, file hash and process GUID. The GUID distinguishes process instances if Windows later reuses a PID.

![Local comparison for PID 24032. Security 4688 has an empty command line. Sysmon 1 includes the help argument, hash and GUID.](sysmon-local-comparison.png)

## Trace a gap in collection

I backed up `ossec.conf` and added a subscription to the Sysmon Operational channel. I limited collection to this test because other command lines on my personal PC could contain sensitive data.

1. The agent log reported that it was analyzing the channel. Discover still showed only Security `4688` for the test. Searching for event ID `1` alone also returned unrelated Windows System records.
2. I ran the configured XPath locally with `Get-WinEvent -FilterXPath`. A fresh launch produced Sysmon record `979`. In `wazuh-logcollector.state`, the Security count rose from 274 to 309 while Sysmon stayed at zero.
3. I tested a second XPath using `OriginalFileName` instead of the full `Image` path. Both filters matched the same three local records. I saved the following block, checked the XML, restarted `WazuhSvc` and ran a fresh test.

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
  <query>Event[System/EventID=1 and EventData/Data[@Name='OriginalFileName']='whoami.exe']</query>
</localfile>
```

| Before the change | After the restart and fresh test |
| --- | --- |
| ![The agent counted zero Sysmon events.](sysmon-collector-before.png) | ![The agent counted one Sysmon event and 1,925 bytes.](sysmon-collector-after.png) |

The counters reset on restart. The new test confirmed collection with the revised configuration. The evidence does not establish why the earlier subscription missed events.

## Verify the event in Discover

I searched `wazuh-events-v5*` over the test window using the dataset to distinguish Sysmon from other providers.

```text
wazuh.agent.id: "001" AND event.dataset: "sysmon"
```

The new process started at 23:19:14.934 local time. The indexed document showed event code `1`, parent `powershell.exe`, the `/?` argument, a SHA-256 hash and separate process identifiers for parent and child.

![Discover shows a process start in the Sysmon dataset with event code 1.](sysmon-discover.png)

![The indexed process fields show PowerShell launching whoami.exe with the help argument, the executable hash and parent and child entity IDs.](sysmon-process.png)

**Assessment — Authorized lab activity.** The command line explains the purpose of this execution. The narrow filter verified that the test event reached Discover. Coverage of other processes and detection rule behavior require separate tests.
