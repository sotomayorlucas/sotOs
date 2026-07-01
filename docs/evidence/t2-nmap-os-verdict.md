# T2 · nmap -O OS verdict over a real tap NIC — sotOs passes as Linux

The remaining frente-1 leg (a holistic active-fingerprint OS verdict, which needs
real `sudo nmap -O` on Fedora — file capabilities do not satisfy nmap's check) was
run by the operator against sotOs booted on the real `tap` NIC (`sotos0`,
10.7.0.50, non-proxied), with the TCP-timestamps fix (`fix(net)` 87156606) in the
build.

## Command + result (operator, 2026-06-30)

```
$ sudo nmap -O -Pn 10.7.0.50
Nmap scan report for 10.7.0.50
Host is up (0.014s latency).
Not shown: 997 closed tcp ports (reset)
PORT    STATE SERVICE
22/tcp  open  ssh
80/tcp  open  http
443/tcp open  https
MAC Address: 52:54:00:12:34:56 (QEMU virtual NIC)
Aggressive OS guesses: Linux 5.3 - 5.4 (96%), Linux 3.2 - 4.9 (95%),
  Linux 2.6.32 - 3.10 (95%), Linux 3.2 (93%), Linux 3.1 (92%),
  Symantec Web Gateway 5.2.0.361 (Linux 2.6) (92%), Linux 2.6.32 - 3.5 (91%),
  AXIS 210A or 211 Network Camera (Linux 2.6.17) (91%), Linux 2.6.32 (91%),
  Linux 4.15 - 5.6 (91%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop
Nmap done: 1 IP address (1 host up) scanned in 7.83 seconds
```

## Reading

- **Host is up** — the honeypot stayed alive throughout the active scan: the
  idle-poweroff-while-scanned fix (`fix(net)` 863c1f4f) holds under nmap's probe
  storm (ARP/ICMP/SYN bump the inbound-activity watermark).
- **Every OS guess is Linux** (top: **Linux 5.3–5.4 at 96%**). nmap's TCP/IP stack
  fingerprint classifies sotOs's hand-rolled stack as **Linux** — the deception
  goal. The closed-ports `reset` behaviour, the open 22/80/443, the SYN-ACK option
  set (mss/sackOK/TS/nop/ws · the timestamps fix) and the TTL/window all read Linux.
- **No exact kernel match / version spread (2.6–5.6)** — nmap cannot pin the exact
  kernel (real Alpine is 6.6; the DB tops out lower) and notes *test conditions
  non-ideal* (a single run, a virtual NIC). This is normal even for real hosts and
  does NOT weaken the family verdict; passing as *Linux* is the bar, and it is met.
- **MAC = QEMU virtual NIC** is a virtualization tell inherent to any guest in QEMU
  (a real Linux VM shows the same); it is not an OS-stack tell.

## Disposition

Frente 1 (same-path TCP/IP fingerprint) is closed end-to-end: bare-SYN byte-matches
Alpine, the rich-SYN timestamp tell is fixed (RFC 7323), and the holistic
`nmap -O` verdict over a real tap is **Linux (96%)**. See
[t2-tcp-fp-concordance.md](t2-tcp-fp-concordance.md).
