# Verifying Windows event collection in Wazuh

**Result.** I generated a test error on Windows 11 Pro and found the same event in Wazuh Discover. The provider, event ID, log channel and time matched the local record.

## Enroll the Windows endpoint

The [Wazuh deployment](../../installation/04-wazuh-deployment.md) ended with zero agents. To keep the lab within the PC's 16 GB of RAM, I used the Windows host as the first endpoint. The Wazuh manager ran on the Ubuntu Server VM.

1. In **Deploy new agent**, I selected Windows, chose the manager's host-only address (`192.168.56.10`) and kept certificate verification enabled.
2. I named the agent `WIN-01`, kept the default group and ran the generated Wazuh 5.0.0 installer command in an elevated PowerShell window.
3. When the output appeared to report an installation error, I checked `$LASTEXITCODE` and `Get-Service WazuhSvc`. The exit code was `0` and the service was installed but stopped.
4. I ran `Start-Service WazuhSvc`, verified the service was running and confirmed the dashboard listed `WIN-01` as active with agent ID `001`.

![Wazuh agent summary showing WIN-01, agent 001, connected from the Windows host-only adapter.](wazuh-agent-connected.png)

## Generate and verify a test event

I chose ID 777 for this lab and used the provider name `SOC-Lab` to distinguish the test from other applications.

```powershell
eventcreate /T ERROR /ID 777 /L APPLICATION /SO SOC-Lab /D "SOC Homelab - Wazuh monitoring test"
```

I checked the Windows Application log locally.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=777} -MaxEvents 1 |
    Format-List TimeCreated, Id, ProviderName, Message
```

Windows returned the expected message from `SOC-Lab` at 20:42:31 local time on December 25, 2026.

## Trace the event in Discover

I selected `wazuh-events-v5*` and a one-hour window covering the test. A free-text search for `"SOC-Lab"` combined with the agent ID returned no matches. I removed the text condition and found 36 events for agent `001`.

One record close to the test time was Security event 4799. Its message described a query for local group membership. I used the field names in that record to search by event ID.

```text
wazuh.agent.id: "001" AND event.code: "777"
```

I then searched independently by log channel.

```text
wazuh.agent.id: "001" AND event.dataset: "application"
```

Both searches returned the same test record. The Application query returned one result in the selected window.

![Wazuh Discover showing event code 777, the Application dataset and the SOC-Lab provider in the original XML.](wazuh-event-777.png)

| Evidence in Discover | Observed value |
| --- | --- |
| Agent ID | `001` |
| Provider in `event.original` | `SOC-Lab` |
| `event.code` | `777` |
| `event.dataset` | `application` |
| `log.level` | `error` |
| `event.start` | 20:42:31.750 local time |
| `@timestamp` | 20:42:36.226 local time |

## Conclusion

The test confirmed that a Windows Application event reached Wazuh and was searchable by structured fields. The two timestamps differ by about 4.48 seconds. I did not measure when the event first became searchable.

**Threat Hunting → Findings** showed zero matches for the last 24 hours with the lab cluster filter applied. This test verified log collection. Testing a detection rule requires a separate exercise.

For future investigations, I would check the provider and channel alongside the event ID. The nearby Security event showed why matching on time alone can lead to the wrong record.
