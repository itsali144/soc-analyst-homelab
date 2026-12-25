# 04 – Deploying Wazuh on Ubuntu Server

I deployed Wazuh 5.0.0 on a single Ubuntu Server 24.04.5 LTS VM and signed in to the dashboard from my Windows host. The first installation timed out. I compared the Ubuntu and VirtualBox logs, retried after a clean shutdown, and verified the indexer, manager and dashboard in stages.

## Lab design

| Component | Configuration |
| --- | --- |
| Ubuntu VM | 4 vCPUs, 8 GB RAM, 120 GB virtual disk |
| Internet access | VirtualBox NAT for package downloads |
| Administration | SSH and HTTPS over the [host-only network](03-lab-networking.md) |
| Central services | Wazuh manager, indexer and dashboard on the same VM |

I used the [Wazuh installation assistant](https://documentation.wazuh.com/current/quickstart.html) in all-in-one mode. I included the host-only address in the agent listener certificate so the future Windows endpoint can use that address. The assistant verified the package signatures before installation.

## Investigating the timeout

On the first attempt the indexer service started, but the cluster failed to form within the 300-second timeout. The assistant rolled back the installation.

| Evidence | Interpretation |
| --- | --- |
| VirtualBox reported a guest heartbeat gap of about 465 seconds. | The interruption exceeded the installer timeout. |
| Ubuntu reported a CPU stall and a long clock interval around the same time. | The guest also recorded the interruption. |
| The indexer logged a node-closed exception after rollback began. | The exception may reflect the shutdown itself. |
| The kernel warned about possible memory exhaustion. | The reviewed output showed no confirmed out-of-memory kill. |

I shut down the VM, started it again and retried with verbose logging. The timing suggests the interruption contributed to the timeout. I could not establish what caused the interruption or which change made the retry succeed.

## Verification

1. The indexer reported one node and a green cluster. Security initialization completed.
2. The installation log confirmed the manager and dashboard services started.
3. I compared the dashboard certificate’s SHA-256 fingerprint in Chrome with the certificate on the Ubuntu server. The fingerprints matched. Chrome still flagged the locally issued certificate as untrusted.
4. I signed in through the host-only address, `https://192.168.56.10`, and opened Overview.

![Wazuh Overview after login, showing no registered agents and zero findings in the last 24 hours.](../screenshots/wazuh-overview.png)

## What this proves

The dashboard was reachable and accepted my login. At this point, no agents were registered and the dashboard showed zero findings for the previous 24 hours. This establishes a baseline before endpoint enrollment. It does not establish that a Windows endpoint is sending events or that detection rules are working.

## Next validation

Enroll the Windows lab VM, confirm its agent is active and test a file change in a monitored folder. Record the endpoint name, event time, file path and finding in a separate investigation.
