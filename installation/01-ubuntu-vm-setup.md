\# 01 - Ubuntu Server Virtual Machine Setup



\## Objective



Create a dedicated Ubuntu Server virtual machine to

host Wazuh, the central security monitoring platform

for my SOC analyst homelab.



\## Tools Used



\- Oracle VirtualBox

\- Ubuntu Server 24.04.5 LTS

\- Windows host computer



\## Virtual Machine Configuration



| Setting | Value |

|---------|-------|

| VM Name | SOC-Ubuntu-Server |

| Operating System | Ubuntu Server 24.04.5 LTS |

| Architecture | 64-bit |

| RAM | 8 GB |

| Virtual CPUs | 4 |

| Virtual Disk | 120 GB |

| EFI | Disabled |

| Installation | Manual |



\## Configuration Decisions



\- Allocated 8 GB of RAM to support Wazuh services.

\- Assigned 4 virtual CPUs for log processing and analysis.

\- Provisioned 120 GB of storage for system files and logs.

\- Selected Ubuntu LTS for long-term security support.



\## Progress



\- \[x] Download Ubuntu Server ISO

\- \[x] Configure VirtualBox virtual machine

\- \[ ] Install Ubuntu Server

\- \[ ] Configure networking

\- \[ ] Install Wazuh



\## Next Steps



Install Ubuntu Server and prepare the system for

centralized security monitoring.

