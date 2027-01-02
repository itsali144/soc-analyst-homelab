# Day 7 — Why did Wazuh show 16 failed Windows logons together?

**Assessment — Likely benign development activity, with moderate confidence.** All 16 Windows Security 4625 records on `WIN-01` matched the same Playwright Chromium path. I traced one failure through Python and PowerShell to my Visual Studio environment while I was working on a browser automation project. I could explain which process requested the logon. Why Windows rejected the request remains open.

## Check the timeline before counting attempts

On January 1, 2027, I searched the previous seven days in Wazuh Discover using `wazuh-events-v5*`.

```text
wazuh.agent.id: "001" AND event.dataset: "security" AND event.code: "4625"
```

The histogram grouped all 16 failures into one bar. I added `event.start`, `process.name`, `process.pid`, `process.executable`, `event.reason` and `user.target.name` to the results. Several rows displayed nearly identical dashboard times on January 1, but their Windows start times were minutes apart on December 31. The observed failures spanned **21:02:22 to 22:48:10** local time. I used `event.start` to reconstruct the sequence. The reason for the timestamp gap is unknown.

![Discover shows 16 results. Three Chromium failures share a dashboard second but have distinct Windows start times and PIDs.](auth-failures.png)

I initially considered a mistyped sign-in. The sampled event had status `0xC000006D` and a target name of `-`. That [failure status](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) alone could not identify a particular account or explain the caller's behavior.

![The selected failure occurred at 22:48:10.492 and includes SubjectLogonId 0x1359f136.](auth-failure-reason.png)

## Test whether the process path was consistent

The caller was `chrome.exe` under `%LOCALAPPDATA%\ms-playwright\chromium-1260\chrome-win64\`, consistent with [Playwright's Windows browser directory](https://playwright.dev/docs/browsers#managing-browser-binaries). I used **Exclude value** on that exact `process.executable` in Discover. The count fell from **16 to 0**. I removed the exclusion before searching for process creation records.

This check covered all 16 paths. It could not establish that every launch came from the same script. To test the project connection, I chose the failure at 22:48:10.492 and looked up its caller.

## Reconstruct one launch

```text
wazuh.agent.id: "001" AND event.dataset: "security" AND event.code: "4688" AND process.pid: 17644 AND process.name: "chrome.exe"
```

I matched the endpoint, executable path, PID and subject logon ID (`0x1359f136`). Chromium started **161 milliseconds** before the failure. I used each [4688 record's creator process](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) as the next lookup, checking the name and path because [Windows can reuse PIDs](06-process-correlation.md).

```text
DevHub.exe (22504)                    Visual Studio
└── powershell.exe (7076)
    └── python.exe (16148)            Project virtual environment
        └── python.exe (22400)        Python interpreter
            └── node.exe (13768)      Playwright driver
                └── chrome.exe (17644)
```

| Local time on December 31 | Observation | Evidence |
| --- | --- | --- |
| 20:57:13.730 | PowerShell started with Visual Studio's DevHub.exe as parent. | [PowerShell parent](auth-powershell.png) |
| 22:48:10.029 | PowerShell launched the project's virtual environment executable. | [Launcher parent](auth-launcher.png) |
| 22:48:10.033 | The launcher started the installed Python interpreter. | [Two Python PIDs](auth-python.png) |
| Between Python and Chromium | Python launched the Node.js driver inside the project's Playwright package. | [Driver parent](auth-driver.png) |
| 22:48:10.331 | The driver started Chromium. | [Chromium parent](auth-chromium.png) |
| 22:48:10.492 | Windows recorded a failed logon by Chromium. | [Failure details](auth-failure-reason.png) |

Two consecutive `python.exe` entries made sense once I compared their paths. The first was under `venv\Scripts` and the second was the installed interpreter. This matches how the [Windows virtual environment launcher](https://github.com/python/cpython/blob/3.15/PC/venvlauncher.c) works.

## Separate check — Did four successful logons mean four sign-ins?

I also reviewed [event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) on January 1. I had unlocked the workstation around 21:50. Four records appeared within 38 milliseconds. I compared each target logon ID with the other record's linked logon ID.

| Local start time | Logon type | Paired session IDs |
| --- | --- | --- |
| 21:50:32.911 | CachedInteractive (11) | `0x18df82ed` ↔ `0x18df829e` |
| 21:50:32.949 | Unlock (7) | `0x18df9aa1` ↔ `0x18df987e` |

![First cached session references the second session and shows ElevatedToken %%1843.](auth-cached-standard.png)
![Second cached session references the first session and shows ElevatedToken %%1842.](auth-cached-elevated.png)

The IDs confirmed two pairs. Each pair had one elevated and one non-elevated session. The shared account, timing and my recollection supported one unlock activity. I kept this separate from the previous evening's failures.

## Triage decision

I would keep the 16 failures together for review and would not escalate them as a confirmed brute-force attack on this evidence. The path check and the single traced launch support the development explanation. The command-line fields were empty, so I could not identify the exact script or prove the reason for the authentication request. I would compare the remaining parent chains, logon types and substatus values before attributing all 16 failures to the project. An unexpected parent, remote source or named target would warrant a closer look.
