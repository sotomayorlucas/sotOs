# Handoff a Fedora/KVM — fidelidad de sotShell + #6 (demo SSH attacker)

Runbook para retomar en la Fedora con `/dev/kvm` (boots ~30-60s vs ~12 min en
TCG/WSL).  Todo el código es portable: KVM se auto-detecta en `justfile`/gates.

## Estado del árbol (sin commitear — commitea Lucas, autoría Lucas, sin coautor)

Cambios de esta sesión (Windows/WSL/TCG), todos verificados en boot:

- **sotShell raíz `/` + ejecución real** (Increment 1+2):
  `src/sotshell/main.c` (cwd `g_cwd`, `resolve_op_path`, `cd`/`pwd`/`dir`,
  `cmd_exec_real`), `src/orch/main.c` (router `oproot_*` que fusiona la vista),
  `src/lucas/backends_{sysroot,static}.c` (helpers `*_list_dir`/`*_read_*`),
  `include/orch/proto.h` (`ORCH_SOTFS_LS_MAX_ENTRIES` 8→16).
- **#5 cerrar fingerprints**: `src/lucas/backends_proc.c` (sirve
  `/proc/{version,cpuinfo,meminfo,uptime,loadavg,mounts}` al guest · buf 1024→4096),
  `src/lucas/backends_static.c` (os-release/alpine-release → 3.20.10 · `/sys/kernel/*` ·
  grupo `lucas` gid 1000), `src/lucas/handlers_proc.c` (uname → Alpine 6.6.30-0-lts /
  `alpine-host`).  Identidad coherente: `uname` = `/proc/version` = `/proc/sys/kernel/osrelease`.

Artefactos versionables: **`tools/fidelity/fidelity-diff.sh`** (el harness diferencial).
Scaffolding local en `build/` (gitignored, NO transfiere): `opshell-smoke.sh`,
`opshell-diag.sh`, `fp-*.sh`, `fp-battery.txt` — copialos a mano si los querés allá.

## 1 · Traer el código a Fedora

```sh
# opción A · rama (Lucas pushea su rama; sin coautor)
git checkout -b feat/opshell-fidelity   # o la rama de trabajo
git add -A && git commit -m "sotShell raíz / + ejecución real + fidelidad /proc coherente (Alpine 3.20/6.6.30)"
git push  # luego en Fedora: git fetch && git checkout feat/opshell-fidelity
# opción B · rsync del working tree (incluye build/ scripts) si no querés commitear aún
```

## 2 · Bootstrap + build en Fedora

```sh
just bootstrap          # primera vez · clona el stack seL4 + deps (dnf: ver bootstrap.sh)
just configure          # idempotente · con /dev/kvm NO hace falta PCID-off
just build              # ~minutos
```

## 3 · Verificar lo de esta sesión (rápido en KVM)

```sh
# fidelidad diferencial (referencia real alpine:3.20 vía podman NATIVO en Fedora)
podman --version || sudo dnf install -y podman
bash tools/fidelity/fidelity-diff.sh all
#   → esperar: 0 can't-open · os-release/alpine-release MATCH (3.20.10) ·
#     uname==/proc/version==/proc/sys/kernel/osrelease (6.6.30-0-lts) · meminfo ~44 campos

# operador a mano: just run-interactive → en la consola (F12 = operador):
#   pwd ; ls / ; cd /usr ; ls ; cat /etc/passwd ; uname -a ; id ; cat /proc/cpuinfo
```

## 4 · #6 — Demo SSH attacker real (el showpiece)

Base ya existe: gates `ssh-auth`, `ssh-kex`, `ssh-shell`, `ssh-shell-fidelity`,
`ssh-busybox`.  `just run-interactive` ya publica `hostfwd tcp::18022-:22`.

Flujo del demo (sobre la fidelidad nueva):

```sh
just run-interactive &                 # KVM · ventana GTK + inbound TCP
ssh lucas@localhost -p 18022           # el atacante "entra" al honeypot
# dentro: recon REAL y creíble (todo coherente Alpine 3.20 / 6.6.30):
uname -a ; cat /etc/os-release ; cat /proc/cpuinfo ; free ; df -h ; id ; ps ; ss -tln
# persistencia (auditada · NUNCA dispara): crontab, ~/.ssh/authorized_keys, systemd unit
# contención: intento de escape → CapFault de seL4 (TCB verificada)
```

Trabajo de #6 a confirmar/endurecer en KVM:
1. **TCP inbound real** llega a un `sshd` que escucha (verificar el camino entrante).
2. Sesión interactiva estable (los gates ssh-shell ya lo prueban headless).
3. **Operador mirando**: `watch` (DECEPTION MONITOR) en una consola mientras el
   atacante teclea en la otra — captura canary reads / writes contenidas / recon.
4. Empaquetar un `just demo-ssh` (o gate) reproducible para la charla.

## Decisiones registradas

- **Cover story = Alpine 3.20** (musl/busybox) — coherente y defendible.  **glibc
  NO hace falta** para #6/BHEU; es un arco futuro (hospedar binarios glibc /
  presentarse como Ubuntu/RHEL · ld-linux + TLS + IFUNC + NSS, multi-semana).
- **#5 deferidos deliberados (no son tells):** SMP 1-core (VM coherente), persona
  `uid=1000(lucas)` ("logueado como usuario"; root disponible si se prefiere el
  escenario "atacante con root"), token `uname -o` `GNU/Linux` (config de build del
  busybox estático → recompilar busybox-static con `CONFIG_UNAME_OSNAME="Linux"`).
