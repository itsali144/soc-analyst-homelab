# Investigation 02B — Why did a script host launch whoami.exe?

**Disposition — Benign true positive.** Wazuh raised a Medium finding on `WIN-01` during my controlled test. I confirmed that Windows Script Host launched `whoami.exe` and matched the process IDs across Discover and Threat Hunting. The test explained the activity, so I recommended no escalation.

## Detection hypothesis

After [enabling process creation auditing](03-audit-policy-change.md), I reviewed the standard Windows Security rule. It checks for Security event `4688` with `whoami.exe` as the child and either `cscript.exe` or `wscript.exe` as its parent. A direct launch from PowerShell would have a different parent.

I used a temporary local script to invoke `whoami.exe /?` through `cscript.exe`. The help option let me test the process relationship without requesting account details.

## From event to finding

In Wazuh Discover, I searched `wazuh-events-v5*` over the 15-minute window containing the test. This DQL query returned one event.

```text
wazuh.agent.id: "001" AND event.code: "4688" AND process.name: "whoami.exe"
```

I opened the Medium result in **Threat Hunting → Findings** and compared it with the Discover record. Both showed the same parent and child process IDs. All times below are local on December 25, 2026.

| Field | Evidence |
| --- | --- |
| Endpoint | `WIN-01`, agent `001` |
| Windows event | Security `4688` · process started |
| Parent | `C:\Windows\System32\cscript.exe` · PID 5284 |
| Child | `C:\Windows\System32\whoami.exe` · PID 9280 |
| Process start | `event.start` at 21:16:41.330 |
| Finding record | `@timestamp` at 21:16:50.429963584 |
| Rule title | Current user read with whoami by a Windows Script Host (Security) - cscript.exe |
| Rule severity and status | Medium · experimental |
| ATT&CK mapping in Wazuh | Discovery (TA0007) · System Owner/User Discovery (T1033) |

![Wazuh finding with the process start action, Security dataset and event code 4688.](process-event.png)

![Process fields showing cscript.exe launching whoami.exe, both process IDs and blank command-line fields.](process-chain.png)

![Wazuh shows Medium severity and the Discovery mapping T1033.](process-rule.png)

## What the evidence establishes

The parent and child names explain why the rule matched. The `process.command_line` and `process.args` fields were blank. I know the test used `/?` from the script I ran. The event alone cannot establish the arguments or whether anyone collected identity information.

For an unexpected occurrence, I would check the script's origin, the process that launched the script host and any follow-on activity before deciding whether to escalate. I would keep the rule enabled because this controlled test confirmed the behavior it detects.
