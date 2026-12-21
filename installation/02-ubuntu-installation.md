# 02 - Ubuntu Server Installation and Verification

## Objective

Install, update, and verify an Ubuntu Server virtual machine
as the foundation of my SOC analyst homelab.

## Installation Details

| Setting | Configuration |
|---------|---------------|
| Operating System | Ubuntu Server 24.04.5 LTS |
| Hostname | soc-server |
| Hypervisor | Oracle VirtualBox |
| Network | NAT |
| Filesystem | ext4 |
| Remote Administration | OpenSSH |
| CPU | 4 vCPUs |
| RAM | 8 GB |
| Storage | 120 GB |

## System Updates

Updated the package index and installed available updates.

```bash
sudo apt update
sudo apt upgrade -y
sudo reboot
```

## System Health Verification

| Command | Purpose | Result |
|---------|---------|--------|
| hostnamectl | Verify system information | Ubuntu 24.04.5 LTS |
| free -h | Check memory | 7.8 GiB total |
| df -h / | Check disk usage | 7% used |
| systemctl --failed | Identify failed services | 0 failed |
| systemctl status ssh.socket | Verify SSH socket | Active |
| ss -tln | Inspect listening TCP ports | Port 22 listening |

## Troubleshooting

### Installation CPU Soft Lockup

Encountered a CPU soft lockup warning during security
updates. Monitored installation progress and allowed
the installer to complete successfully.

### User Account Recovery

Resolved a login issue using Ubuntu recovery mode.
Verified the local username, restored account access,
and confirmed successful authentication.

### SSH Service Verification

Initially observed that ssh.service was inactive.
Investigated Ubuntu's socket activation mechanism and
verified that ssh.socket was actively listening on
TCP port 22.

![SSH socket listening on TCP port 22 over IPv4 and IPv6](../screenshots/ssh-verification.png)

## Snapshot

Created a VirtualBox snapshot named:

**01 - Ubuntu Server Clean Installation**

This provides a known working restore point before
configuring lab networking and installing Wazuh.

![VirtualBox snapshot of the powered-off Ubuntu server](../screenshots/ubuntu-snapshot.png)

## Skills Developed

- Linux server administration
- Virtualization
- Package management
- User account recovery
- System health monitoring
- SSH and socket activation
- Troubleshooting
- Snapshot management

## Next Steps

- Configure a private lab network.
- Verify communication between host and guest.
- Install and configure Wazuh.
- Deploy a Windows monitoring endpoint.
