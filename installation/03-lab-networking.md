# 03 - Private networking and SSH verification

I connected my Windows host to the Ubuntu server over a VirtualBox host-only network. I kept the original NAT adapter for Ubuntu updates and downloads.

## Network layout

```text
Windows host (192.168.56.1)
    |
    |  Host-only network 192.168.56.0/24
    |  SSH over TCP port 22
    |
Ubuntu VM (soc-server)
    +-- enp0s8   192.168.56.10/24   Static, host-only
    +-- enp0s3   10.0.2.15/24       DHCP, VirtualBox NAT → Internet
```

VirtualBox assigns DHCP addresses from 192.168.56.101 through 192.168.56.254. I chose 192.168.56.10 outside that pool so the server keeps a predictable address. I left the default gateway on the NAT adapter.

## Configure Ubuntu

I enabled Adapter 2 in VirtualBox and attached it to the VirtualBox Host-Only Ethernet Adapter. Ubuntu detected it as `enp0s8`, but it was down and had no IPv4 address. I added a separate Netplan file so the existing DHCP configuration for `enp0s3` stayed intact.

```bash
sudo netplan set --origin-hint=60-homelab "ethernets.enp0s8.addresses=[192.168.56.10/24]"
sudo netplan get
sudo netplan apply
ip -br a
ping -c 4 google.com
```

Both interfaces came up. Ubuntu resolved the hostname and received all four replies.

## Test from Windows PowerShell

```powershell
ping 192.168.56.10
ssh ali@192.168.56.10
```

All four ping requests received replies. That confirmed basic reachability. Logging in over SSH also verified that the server accepted an authenticated connection on TCP port 22.

## Verify the remote session

| Command in the SSH session | Observed result |
| --- | --- |
| `whoami` | `ali` |
| `hostname` | `soc-server` |
| `echo "$SSH_CONNECTION"` | `192.168.56.1 57671 192.168.56.10 22` |

The first address and port identify the Windows client. Its temporary source port, 57671, can change on the next connection. The second pair identifies the Ubuntu server and SSH port. The destination address confirms this session used the host-only adapter.

[Previous step — Ubuntu installation and verification](02-ubuntu-installation.md)
