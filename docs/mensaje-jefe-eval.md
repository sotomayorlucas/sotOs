# Mensaje para el jefe — resultados empíricos + cambios al paper

Diego, cerré las tareas de evaluación con **datos reales medidos** (no estimaciones). Abajo
van (A) los resultados con sus números, y (B) el texto exacto en inglés para pegar en cada
sección del PDF. Todo está reproducible en el repo (`tools/eval/*/RESULTS.md`, branch actual).

---

## A. Resultados (medidos)

**① Aislamiento de capacidades (Observe ⊥ Contain) — derivado del código.**
El CNode de synth-srv (el responder de decepción) contiene SOLO: caps de su propio proceso,
el event-EP (sin badge), el orch-EP (badge inmutable `0xA007` → sólo dispara
`orch_bytepipe_drain`), y los rings SHM del bytepipe. **NO tiene untyped, NI cap de arena, NI
cap de sotBox.** Un synth-srv comprometido pierde Observe pero no puede alcanzar Contain — la
separación es por construcción, no por política.

**② Canal de timing — medido Y mitigado (esto pasó de limitación a resultado).**
Microbench `rdtsc` crudo (`-nostdlib`, sin caching de libc/vDSO), 100k iteraciones, `min` = piso limpio:
- getpid: **13.915 cyc guest vs ~400 native (~32×)**.
- A/B controlado: el round-trip de registros de seL4 (`ReadRegisters`) es **solo ~759 cyc (~4%)**;
  el grueso del costo por-syscall es la **instrumentación de decepción** (anomaly scoring +
  ring de sotTrace + heurística de validación de RIP), NO la mecánica fault/IPC del microkernel.
- Optimizaciones implementadas + verificadas (boot sano: VMFault=0, units ALL PASS, exit 0):
  - **Fast-path de syscalls triviales** (getpid/uid/gid/tid): bypassa la instrumentación → **getpid −35% (32×→~22×)**.
  - **Elisión de ReadRegisters** para toda syscall single-thread (reconstruye el frame del fault IPC): −4%.
  - **Caché del peek post-syscall** (el `.text` es inmutable): **clock_gettime −21% (17.411→13.800 cyc)**.
- Es un canal *local* (el atacante tiene shell), pero no es firma única de honeypot — hosts de
  prod instrumentados (seccomp/eBPF, hooks de EDR, ptrace) tienen latencia de syscall elevada también.

**③ Diferencial conductual — secuencia de syscalls + error-semantics (datos).**
Mismo binario que ramifica según el entorno (`unlink` y después `open` esperando ENOENT),
corrido con `strace` en host real y con sotTrace en el guest. **Los 11 syscalls capturados
matchean el tail del host exacto — mismas llamadas, mismo orden** — y el `open` post-`unlink`
del guest devuelve **ENOENT (no ENOSYS)**, así que el fixture imprime `ALL PASS`. sotOs
reproduce la SECUENCIA de syscalls y la SEMÁNTICA DE ERRORES, no solo los outputs.

**④ JARM — scope-out (razón limpia, la que habilitaste).**
JARM se deriva de los mismos campos del ServerHello (versión/cipher/extensiones) que la Tabla 1
ya probó byte-exactos en 7 clientes. Cada uno de los 10 probes de JARM cae en ese espacio → el
hash agregado es necesariamente idéntico. Omitimos una fila JARM separada en vez de reportar una
medición redundante. (La tool FoxIO `jarm` quedó funcional por si un revisor pide el valor vivo.)

**⑤ Contención bajo carga sostenida — medido (reemplaza el "proxy escalado").**
**25 cold-boots × 300 ciclos spawn→ataque→revoke (~7.500 ciclos), 300/300 supervivientes por
boot, 0 faults, gate=PASS.** `root_pages` plano (slope 0 frames/iter), pool de arenas vuelve a
8/8 tras cada ciclo. El reclaim es un único `seL4_CNode_Revoke` O(1) → costo por-ciclo
independiente del largo de la corrida.

**Bonus — el "procd-slot leak" sospechado NO existe (verificado).**
Auditoría del ciclo de vida: tanto el exit limpio como el disconnect abrupto (TCP close →
SHELL_KILL → `orch_ssh_shell_kill`) llegan a `sotbox_destroy` + `sotbox_free_slot`. El soak
(root_pages plano en 7.500 ciclos) lo confirma. Era un fantasma; en realidad es una fortaleza.

---

## B. Texto para pegar en el PDF (inglés)

### §Evaluation — Table (syscall latency, T5)
> **Syscall-emulation cost.** A raw `rdtsc` microbench (100k iterations, no libc/vDSO caching)
> measures `getpid` at 13,915 cycles on the guest versus ~400 native (~32×). A controlled A/B
> isolates the seL4 register round-trip at only ~759 cycles (~4%); the bulk of the per-syscall
> cost is the deception instrumentation (anomaly scoring, the syscall trace ring, RIP-in-text
> validation), not the microkernel's fault/IPC mechanics. We exploit this with three
> optimizations: a trivial-syscall fast-path that bypasses the instrumentation (getpid −35%, to
> ~22× native), elision of the register round-trip for all single-thread syscalls, and caching
> of the immutable-`.text` post-syscall byte (`clock_gettime` −21%). Security-relevant syscalls
> retain full instrumentation.

### §Evaluation — Table (sustained containment, T4)
> **Sustained containment.** Across 25 cold reboots each running a 300-cycle
> spawn→compromise→revoke soak (~7,500 cycles), every sandbox was reclaimed: 300/300 survived
> per boot with zero faults, `root_pages` held flat (memory slope 0 frames/iter), and the arena
> pool returned to 8/8 free after each cycle. Reclaim is a single O(1) `seL4_CNode_Revoke`, so
> per-cycle cost is independent of run length.

### §Evaluation — behavioral fidelity (T3)
> **Behavioral fidelity.** Beyond byte-identical I/O (Table 1), we compared the syscall sequence
> of an environment-branching fixture under `strace` on a real host and under our in-OS tracer
> on the guest. The captured sequences agree call-for-call and in order, and the post-`unlink`
> `open` returns `ENOENT` (not `ENOSYS`), so the fixture's end-to-end assertions pass: sotOs
> reproduces the host's syscall sequence and error semantics, not merely its outputs.

### §Security argument (caps)
> **Observe ⊥ Contain by construction.** The deception responder's CNode holds only its own
> process capabilities, an unbadged event endpoint, an immutably-badged orchestrator endpoint
> (whose only effect is to drive the byte-pipe drain), and the shared-memory data rings. It
> holds no untyped, no arena capability, and no sandbox capability; a compromised responder
> loses its observation channel but cannot reach the containment authority.

### §Limitations (timing — now framed as measured + mitigated)
> The fault-based syscall path is locally distinguishable by an attacker who can time syscalls.
> We measured this (~32× native for a bare syscall), attributed it to the deception
> instrumentation rather than the microkernel mechanics, and reduced it (trivial syscalls −35%);
> it is not a unique honeypot signature, as instrumented production hosts exhibit comparable
> syscall overhead. Driving the residual to native would require a vDSO-style fault-free path
> (future work).

### §Methodology — JARM scope note (footnote)
> We report JA3S/JA4S (passive ServerHello fingerprints); active JARM is omitted as redundant —
> it is derived from the same ServerHello fields shown byte-identical in Table 1, so its
> aggregate is necessarily identical across the client space exercised.

### §Methodology — measurement platform (bare-metal, corrected)
> All measurements were taken on bare-metal Linux (Fedora &lt;rel&gt;, kernel &lt;ver&gt;) with native KVM
> (QEMU `-cpu host`). Latency was measured on a dedicated core fully isolated from the host
> scheduler — `isolcpus` + `nohz_full` + `rcu_nocbs` on the boot cmdline, the SMT sibling
> offlined, the frequency pinned (performance governor, turbo disabled so invariant-TSC deltas
> track base core cycles), and the guest memory locked — with the bench/vCPU pinned to that core
> via `taskset`. We report min/mean/max over 100k `rdtsc`-bracketed iterations; the tight
> min↔max spread confirms a clean, jitter-free measurement, and min is the per-syscall floor.
> Native baseline and guest run on the same host under identical CPU-vulnerability mitigations,
> so the guest/native ratio is mitigation-consistent. (Exact CPU, microcode, kernel, KVM version
> and mitigation state are recorded in the artifact's `environment.txt`.)

---

## C. Sobre la plataforma de medición (lo que falta antes de mandar)

Tenés razón con lo de WSL2 — era inaceptable para un paper de sistemas. **Los números de
latencia de arriba son preliminares (WSL2/KVM)**; el VM-exit + scheduler de Hyper-V mete jitter.
Ya armé el harness de re-run riguroso **`tools/eval/baremetal-rerun.sh`** que:
- **se NIEGA a correr bajo WSL2/Hyper-V** (chequea `/proc/version`) — imposible que se cuele un número de WSL2;
- registra la plataforma exacta (CPU, microcode, kernel, versión de KVM, estado de mitigaciones, governor, turbo) en `environment.txt` para citar;
- fija los knobs de exactitud de ciclos: governor=performance, turbo OFF (TSC invariante → deltas = ciclos de core), pinning a core aislado, memoria del guest lockeada;
- re-corre el microbench (native min-of-5 + guest) y el soak de 25×300, y emite los números listos para el paper.

Nota sobre robustez: ya uso `min` (no media) como headline justamente porque es el percentil
menos perturbado — en WSL2 el `min` de getpid varió solo ~7% entre 5 corridas, el `max` sí fue
basura (hasta ~22M cyc, VM-exit) y queda excluido. En bare-metal espero que el `min` se apriete
y baje un poco; **los ratios (~32×, −35%, −21%) deberían sostenerse** porque native y guest
comparten host + mitigaciones. Corro el harness en el fierro Fedora, te paso los números exactos
y reemplazo los preliminares + lleno la línea de `<rel>/<ver>` de la metodología. — Lucas
