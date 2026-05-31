# sotOs-honey-service

sottrace-v1 (T10) raw-syscall honey-service fixture: a benign listen/accept/recv
sotbox that an inbound connection talks to.

Calls `socket(AF_INET)` / `bind(:80)` (no-op stub) / `listen` / prints
`[honey-svc] listening :80`, then `accept()` (PARKS via the T7 accept park/wake
until an inbound connection completes, woken by the T3 NBRecv liveness poll),
`recv()`s the request printing `[honey-svc] rx <n>`, sends a small canned honey
banner once, then `close()` + `[honey-svc] conn done`. No DNS/TLS, libc-free.
Spawned Tier-0e + trusted + PLEDGE_ALL via the `honey-service` shell command.

Drive a real inbound connection with `just run-honeypot` (adds QEMU hostfwd
`tcp::18080-:80`) then `nc 127.0.0.1 18080`.

Rebuild with:

```sh
make -f Makefile.fixture
```
