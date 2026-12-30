# Did two Wazuh findings represent two executions?

**Assessment — One authorized test, two Medium findings.** On December 30, 2026, I traced a single launch of `whoami.exe /?` on `WIN-01` through Windows Security and Sysmon. The process chain matched my lab script. I would close both findings together as benign true positives.

## Baseline from PowerShell

I ran `whoami.exe /?` in a regular PowerShell window and then in an Administrator window. In Wazuh Discover, I searched `wazuh-events-v5*` for the second launch within the test window.

```text
wazuh.agent.id: "001" AND process.pid: 13164 AND process.name: "whoami.exe"
```

Both sources identified PowerShell as the parent. Security 4688 recorded the start at 00:25:15.266 local time and Sysmon 1 at 00:25:15.270. The four-millisecond difference, matching endpoint, executable, parent and PID linked the two records. Only Sysmon showed the help argument in this configuration.

![Two process creation records for PID 13164 with PowerShell as parent.](correlation-event-sources.png)

![The start times differ by four milliseconds. Sysmon includes the help argument.](correlation-command-line.png)

### Which launch ran elevated?

I matched each `whoami.exe` process to its PowerShell parent and compared the Security 4688 token and mandatory label with the integrity level Sysmon recorded for the child. I used [Microsoft's event 4688 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) to interpret the values in `event.reason`.

| PowerShell window | PowerShell PID | whoami.exe PID | Security token | Mandatory label | Sysmon integrity |
| --- | --- | --- | --- | --- | --- |
| Regular | 5924 | 21572 | Limited (3) | `S-1-16-8192` | Medium |
| Administrator | 14120 | 13164 | Full (2) | `S-1-16-12288` | High |

I searched for the PowerShell processes themselves to check whether one had launched the other.

```text
wazuh.agent.id: "001" AND event.code: "4688" AND process.name: "powershell.exe" AND (process.pid: 5924 OR process.pid: 14120)
```

![Two PowerShell process starts share the same recorded parent, explorer.exe with PID 9312.](correlation-powershell-sessions.png)

Both records listed `explorer.exe` (PID 9312) as the parent. PowerShell PID 5924 started at 00:24:45.213 with a limited token. PID 14120 started at 00:25:11.098 with an elevated token. Each child matched its parent's integrity level. These were two separate sessions. The records do not show the first session gaining privileges or establish how elevation was approved.

## Test the script host rules

I repeated the help command through a temporary JavaScript file using `cscript.exe`. Both rules check for a Windows Script Host parent. The [Security rule](04-script-host-process-detection.md) checks the process name, while the Sysmon rule checks the executable's original filename. The direct PowerShell launch lacked the required parent.

In **Threat Hunting → Findings**, I searched for the script host relationship.

```text
wazuh.agent.id: "001" AND process.name: "whoami.exe" AND process.parent.name: "cscript.exe"
```

![Two Medium findings from Sysmon 1 and Security 4688 identify PID 22180 and parent cscript.exe.](correlation-script-host-findings.png)

## Trace the parent

I looked up `whoami.exe` PID `22180` in Discover. Both sources identified parent PID `16880`. The Sysmon record also showed the temporary lab script in the parent's command line and `/?` in the child's command line. This test ran from a third PowerShell session, separate from the two baseline launches.

![Security links child 22180 to cscript.exe 16880.](correlation-security-parent.png)

![Sysmon independently identifies the same parent PID.](correlation-sysmon-parent.png)

I used the parent PID as the next process ID on the same endpoint in the same time window.

```text
wazuh.agent.id: "001" AND process.pid: 16880 AND process.name: "cscript.exe"
```

![The cscript.exe record shows its parent was PowerShell, PID 17624.](correlation-cscript-parent.png)

```text
powershell.exe (17624)
└── cscript.exe (16880)
    └── whoami.exe /? (22180)
```

The search returned one record for the script host. My [Sysmon collection filter](05-sysmon-integration.md) forwards process starts with the original filename `whoami.exe`. Its event includes parent details even when the agent excludes the parent's own Sysmon start event.

## Which children belonged to the test?

I searched one hour of process creation records on the same endpoint.

```text
wazuh.agent.id: "001" AND process.parent.pid: 22180 AND event.code: "4688"
```

![Three child events with parent PID 22180. Two name git.exe as parent and one names whoami.exe.](correlation-parent-pid-reuse.png)

Two records named `git.exe` as their parent. Only one named `whoami.exe`. To check for [Windows PID reuse](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process), I changed `process.parent.pid` to `process.pid` and left the executable name unrestricted.

```text
wazuh.agent.id: "001" AND process.pid: 22180 AND event.code: "4688"
```

![Three Security process starts on WIN-01 show PID 22180 assigned to svchost.exe, git.exe and whoami.exe.](correlation-pid-starts.png)

I compared the two searches using `event.start`. Three separate processes used PID `22180` in just over 18 minutes.

| Local start time | Process using PID 22180 | Its parent | Children observed in the first search |
| --- | --- | --- | --- |
| 00:15:31.014 | `svchost.exe` | `services.exe` | None observed |
| 00:30:06.885 | `git.exe` | `ChatGPT.exe` | `conhost.exe` (15704) and `git.exe` (26300) |
| 00:33:46.176 | `whoami.exe` | `cscript.exe` | `conhost.exe` (528) |

The Git children started more than three minutes before the test command. I excluded both. The remaining child started at 00:33:46.182, six milliseconds after `whoami.exe`, and named it as the parent. Linking records by PID alone would have attributed two unrelated processes to the test.

**Triage decision.** Both rules detected the intended process relationship. The help argument and known script origin accounted for this activity. In an unexpected case, I would verify the script contents, who initiated it and what else it launched before closing the investigation.
