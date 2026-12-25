# How an SSH session ended in Wireshark

**Finding.** My Windows client opened an SSH connection to Ubuntu and sent a TCP reset about 80 seconds later. In stream 0, I found one packet with the RST flag and none with FIN. The capture identifies which endpoint sent the reset, but its cause remains unknown.

## Lab setup

I captured the SSH session on the Windows host-only interface (Ethernet 2) with the Wireshark capture filter `tcp port 22 and host 192.168.56.10`. The Windows client used temporary TCP port 63523. Ubuntu listened on port 22.

## Packet evidence

| Frame | Direction | Observation |
| --- | --- | --- |
| 1 | Windows to Ubuntu | SYN from 192.168.56.1 to 192.168.56.10 |
| 2 | Ubuntu to Windows | SYN, ACK from port 22 to port 63523 |
| 3 | Windows to Ubuntu | ACK completes the TCP handshake |
| 4 and 6 | Both directions | The client and server identify their SSH software |
| 7–11 | Both directions | SSH key exchange and new key messages |
| 13 | Windows to Ubuntu | Wireshark labels the SSH packet as encrypted |
| 827–829 | Both directions | Encrypted SSH traffic immediately before the reset |
| 830 | Windows to Ubuntu | RST, ACK from port 63523 to port 22 with zero TCP payload bytes |

The first frame was 66 bytes. Its 14-byte Ethernet header, 20-byte IPv4 header and 32-byte TCP header account for the entire captured length. The SYN carried no application data.

## Reading the final packet

![Wireshark frames 801 through 830. The last row shows the Windows client sending RST, ACK to Ubuntu on port 22.](ssh-reset.png)

At 80.055 seconds, Windows sent frame 830 from `192.168.56.1:63523` to `192.168.56.10:22`. The RST flag tells the peer to abort the connection. The ACK flag indicates that the acknowledgment number is valid. It does not identify the reason for the reset.

## Checking the entire TCP stream

I checked whether either endpoint had already sent a FIN before the reset. I applied this Wireshark display filter across the capture.

```text
tcp.stream == 0 && (tcp.flags.fin == 1 || tcp.flags.reset == 1)
```

![Wireshark shows one matching packet, frame 830 with RST and ACK set.](ssh-close-filter.png)

Wireshark displayed **1 of 830 captured packets** and reported zero dropped packets. Frame 830 was the only match. I found no evidence of a FIN exchange in this stream.

## Limits of the evidence

A TCP reset alone cannot establish whether the SSH application had already finished normally or whether a security incident occurred. To investigate further, I would compare the packet timestamp with the Windows SSH client output and Ubuntu SSH service logs.

## What I learned

The packet headers identify the endpoints, direction, ports and TCP flags even after SSH starts encrypting its payload. I can use them to describe how the connection opened and ended without claiming to know which commands ran.
