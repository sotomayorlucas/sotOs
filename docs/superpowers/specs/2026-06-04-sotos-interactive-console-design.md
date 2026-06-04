# sotOs interactivo — Consola local (virtio-gpu + virtio-input) · M1 design

**Date:** 2026-06-04
**Status:** DESIGN — approved section-by-section; pending written-spec review.
**Operator directive (memory `project_doom_posix.md`):** "que sotOs no sea solo
headless" — una ventana QEMU real mostrando el host en vivo + teclado real. Pivot
desde Chocolate Doom (PARKED en round 9, ver `2026-06-04-doom-phase2-status.md`).

## Objetivo (scope de M1)

Una **consola local interactiva completa** para sotOs, mostrada en una ventana QEMU
real, con **stack virtio moderno** ("es un OS moderno"):

1. **Display-out** en vivo vía **virtio-gpu** (ventana QEMU).
2. **Consola de texto** on-screen (font bitmap 8×16) que espeja el stream de serial
   (boot log + salida de la shell busybox).
3. **Plano framebuffer**: cualquier sotbox que escriba `/dev/fb0` (Doom hoy) se ve
   en vivo en la misma superficie.
4. **Teclado real** vía **virtio-input**: se teclea la shell on-screen y se juega
   Doom de verdad (des-scriptado).

**Decisión de enfoque:** stack virtio moderno (virtio-gpu/virtio-input), NO el stack
legacy PC (ramfb + i8042 polled). Más código (un transporte virtio moderno nuevo)
pero el modelo de dispositivo limpio y moderno. Reusa la infra virtio existente
(PCI config read, patrón de vring, mapeo MMIO del TPM).

**Fuera de scope (follow-ups):** ratón/`virtio-tablet`, IRQ (M1 usa polling),
multiplexado de ventanas, redraw de consola al volver el foco desde Doom, GPU accel.

## No-regresión (invariante duro)

El modo headless de hoy (todos los gates, el honeypot, CI) **NO cambia**. Toda la
ruta interactiva está **gated por presencia del device**: `gpu_init()` devuelve -1 si
no se descubre virtio-gpu → se salta consola/scanout/Doom-plane/teclado y el boot es
idéntico al actual (serial + dump PPM). Solo `just run-interactive` (con
`-device virtio-gpu-pci -device virtio-keyboard-pci -display gtk`) activa el modo.

## Lo que ya existe y se reusa

- `sotos_pci_config_read32(bus,dev,func,off)` — config PCI (0xcf8/0xcfc),
  `src/sotfs/storage_virtio_blk.c:77`.
- Patrón de vring (avail/used/desc) + notify — `src/sotfs/storage_virtio_net.c`
  (incl. el helper de frames contiguos para el vring).
- Mapeo MMIO de device frame — `src/orch/tpm.c:477` (`vka_alloc_frame_at(paddr)` +
  `sel4utils_map_page`); requiere device-untyped delegado.
- Cap IOPort de rango completo (0x0000-0xFFFF) ya delegado a orch
  (`src/root/main.c:627`).
- Abstracción `st->console_src` (`LUCAS_CONSOLE_SRC_SSH_RING`) +
  `lucas_console_src_getbyte()` (`src/lucas/handlers_fs.c:508`) + readiness en
  `src/lucas/iomux.c:99` — para rutear el teclado al stdin de la shell.
- `serial_putc()` (`src/lucas/handlers_fs.c:72` → `seL4_DebugPutChar`) — punto único
  de salida para tapear la consola.
- `lucas_fb_present()` (`src/lucas/handlers_fb.c`) — el present de `/dev/fb0` (Doom);
  hoy hashea + dump PPM por serial.
- Infra bytepipe (SHELL_IN/OUT rings) — para los rings de teclado.

**Realidad importante:** blk/net usan virtio **legacy** (device 0x1000/0x1001, I/O
port BAR0). virtio-gpu (0x1050) y virtio-input (0x1052) son **modern-only**
(post virtio-1.0, sin interfaz legacy I/O) → hace falta un transporte moderno nuevo
(virtio_pci_cap chain + BARs MMIO + virtqueues modernas + VIRTIO_F_VERSION_1).

---

## Componente 1 — Transporte virtio-PCI moderno (`src/sotfs/virtio_pci_modern.c`)

La base reutilizable por gpu e input.

### 1.1 Descubrimiento + capabilities
- Walk de bus 0 (como blk/net) → vendor `0x1AF4`, device-id moderno = `0x1040+tipo`
  (gpu=`0x1050` tipo 16; input=`0x1052` tipo 18). El walk devuelve una **lista**
  (puede haber varios virtio-input).
- Parsear la lista de PCI capabilities (config `0x34` → puntero; cap_id `0x09`
  vendor-specific = `virtio_pci_cap`). Cada cap da `cfg_type` (1 COMMON, 2 NOTIFY,
  3 ISR, 4 DEVICE), `bar`, `offset`, `length`; NOTIFY añade `notify_off_multiplier`.

### 1.2 Mapeo de BARs (MMIO)
- Leer BARs (config `0x10..0x24`), resolver 64-bit (dos dwords) + máscara de flags →
  paddr base de cada BAR usado.
- Mapear cada región de BAR en el vspace de orch (patrón TPM, `vka_alloc_frame_at` +
  `sel4utils_map_page`, **no-cacheable**). Derivar `common_cfg/notify/isr/device` =
  `bar_vaddr + cap.offset`.
- **Cambio en root**: delegar los device-untypeds que cubren estos BARs. Hoy solo se
  delega el del TPM (filtro TPM-only en `src/root/main.c:569-576`). Cambiar a: delegar
  TODOS los device-untypeds (hasta `ORCH_MAX_DELEGATED_UNTYPEDS`). Sin esto,
  `vka_alloc_frame_at(bar_paddr)` falla → degrade a headless.

### 1.3 Negociación + virtqueues (split moderno)
- Reset (`device_status=0`) → `ACKNOWLEDGE|DRIVER` → leer `device_feature` (words 0/1)
  → escribir `driver_feature` incluyendo `VIRTIO_F_VERSION_1` (word1 bit0) →
  `FEATURES_OK` → releer status para confirmar que sigue set.
- Por queue: `queue_select` → leer `queue_size` → alocar RAM **físicamente contigua**
  (desc 16·qsz, avail 6+2·qsz, used 6+8·qsz; helper de frames contiguos de net) →
  `GetAddress` → escribir `queue_desc/queue_driver/queue_device` (paddrs) →
  `queue_enable=1`. Guardar notify-addr = `notify_bar_vaddr + cap.offset +
  queue_notify_off·multiplier`.
- `device_status |= DRIVER_OK`.

### 1.4 Helpers submit/poll (polling, sin IRQ)
- `virtio_submit(vq, bufs[], n)`: rellena descriptores (cadena IN/OUT), empuja a
  avail, `avail.idx++`, notify.
- `virtio_poll_used(vq, timeout_iters)`: espera `used.idx` (polling), devuelve
  buffers completados.

### 1.5 Interfaz
```c
int  virtio_modern_probe(uint16_t device_id, int nth, virtio_dev_t *out);
int  virtio_modern_setup_queue(virtio_dev_t*, int qidx, virtq_t *out);
int  virtio_submit(virtq_t*, struct vio_buf *bufs, int n);
int  virtio_poll_used(virtq_t*, uint32_t timeout_iters);
```

### 1.6 Allocator de RAM contigua
Pequeño allocator que retipa N frames 4K **consecutivos** de un untyped (offsets
consecutivos en un untyped = contiguos físicamente), los mapea en orch, devuelve base
vaddr + base paddr. Generaliza lo que ya hace el vring de net. Lo usan vrings +
framebuffer-backing + buffers de input.

### 1.7 Spike de validación (en PR1)
Un round-trip `GET_DISPLAY_INFO` de virtio-gpu por la controlq prueba TODO el
transporte de una (probe→BAR map→features→queue→submit→poll) antes de escribir el
resto del driver gpu.

---

## Componente 2 — virtio-gpu + framebuffer compartido (`src/orch/virtio_gpu.c`)

### 2.1 El framebuffer compartido (superficie única)
- RAM guest **contigua** (allocator de C1), tamaño = el de `GET_DISPLAY_INFO`
  (default QEMU ~1024×768; fallback 1280×720). Mapeada writable+cacheable; orch conoce
  su **paddr** (para attach-backing).
- **Formato `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM`** (bytes B,G,R,X) = exacto al frame de
  Doom (`handlers_fb.c`: `[B,G,R,A]`) → **cero conversión**. Consola (C3) y Doom (C4)
  comparten esta única superficie.

### 2.2 Setup (una vez, init interactivo)
- controlq = queue 0 (cursorq ignorada en M1).
- `GET_DISPLAY_INFO` → tamaño scanout 0.
- `RESOURCE_CREATE_2D` (id=1, BGRX, W×H).
- `RESOURCE_ATTACH_BACKING` (id=1, mem_entry{addr=paddr_fb, length=W·H·4}).
- `SET_SCANOUT` (scanout 0, resource 1, rect 0,0,W,H).

### 2.3 Present (`gpu_flush(x,y,w,h)`)
- `TRANSFER_TO_HOST_2D` (rect, offset, resource 1) → backing→host.
- `RESOURCE_FLUSH` (rect, resource 1) → la ventana se actualiza.
- Cada comando = desc OUT (comando) + IN (`virtio_gpu_ctrl_hdr`, espera
  `RESP_OK_NODATA`) por la controlq. ~35fps de Doom = 2 round-trips/frame polled
  (trivial). La consola hace flush solo del rect sucio en `\n`/scroll.

### 2.4 Interfaz + gating
```c
int      gpu_init(void);                          /* probe+setup; -1 → headless */
uint8_t *gpu_fb(int *w, int *h, int *stride);     /* la superficie de dibujo */
void     gpu_flush(int x, int y, int w, int h);   /* transfer+flush */
```
`gpu_init()==-1` (device ausente) → toda la ruta interactiva se salta (headless intacto).

**PR1 entrega:** transporte + `gpu_init` + un patrón de prueba (fill/barras) en
`gpu_fb` + `gpu_flush` → **se ve en la ventana QEMU**. Display-out probado.

---

## Componente 3 — Consola de texto (`src/orch/console_fb.c`)

### 3.1 Font + estado
- Font **8×16** embebida (VGA IBM 8×16, dominio público; 256 glifos × 16 bytes).
- `cols=W/8`, `rows=H/16`; cursor `(cx,cy)`; color fg actual (default gris/negro).

### 3.2 `console_putc(c)`
- Control: `\n`→`cx=0,cy++`; `\r`→`cx=0`; `\b`→`cx--`; `\t`→align 8; imprimible→glifo
  en `(cx·8,cy·16)` sobre `gpu_fb()` (layout B,G,R,X), `cx++`; wrap a `cols`.
- Scroll: `cy>=rows` → `memmove` del FB una fila de texto arriba + limpiar última fila
  → `cy=rows-1`.
- **CSI mínimo**: parser `ESC [ … <final>` para `SGR` (16-color → BGRX), `ED 2J`
  (clear), mover cursor — para que el prompt de busybox no salga con basura de escapes.

### 3.3 El tap
- En `serial_putc` (`handlers_fs.c:72`), tras `seL4_DebugPutChar(c)`, llamar
  `console_putc(c)` si la consola interactiva está activa. Punto único → espeja TODO
  (boot log + shell).
- **Flush batched**: `gpu_flush` del rect afectado en `\n`/scroll (no por carácter).

### 3.4 Coexistencia con Doom (límite M1)
Una sola superficie, "quien escribe último gana": Doom sobrescribe el FB entero;
la consola conserva estado pero queda tapada; al salir Doom el siguiente `console_putc`
dibuja encima hasta que el scroll limpia. Redraw completo al volver el foco = follow-up.

---

## Componente 4 — Plano `/dev/fb0` (Doom) en `lucas_fb_present`

- Además del hash + dump PPM (que se mantiene **gated** para los gates headless), en
  modo interactivo: blit del frame de Doom al `gpu_fb()` (mismo formato BGRX, centrado
  si la resolución difiere) + `gpu_flush`.
- Cuando Doom corre, su present "posee" la superficie (ver C3.4).

---

## Componente 5 — virtio-input + routing del teclado (`src/orch/virtio_input.c`)

### 5.1 Device + eventq
- `-device virtio-keyboard-pci` → device-id `0x1052`. Queues: **eventq (0)** +
  statusq (1, ignorada). El driver rellena la eventq con N buffers de
  `sizeof(struct virtio_input_event)=8` (`{__le16 type; __le16 code; __le32 value;}`).
  Sin IRQ → **polling del used ring** en el idle/fault pump (donde ya se bombean los
  bytepipes): drenar eventos, traducir, rutear, re-rellenar buffers.
- Eventos: `EV_KEY(1)` + keycode Linux + `value` 1/0/2 (press/release/autorepeat);
  `EV_SYN(0)` separa frames. Trackear Shift (KEY_LEFTSHIFT/RIGHTSHIFT).

### 5.2 Sinks + foco
- `g_console_focus ∈ {SHELL, DOOM}` (global orch). SHELL por defecto; spawnear Doom →
  DOOM; salir Doom → SHELL.
- **Foco SHELL** → keycode→ASCII (tabla + Shift) → ring nuevo `BYTEPIPE_KBD_IN`
  (espeja SHELL_IN). La shell lo consume vía `LUCAS_CONSOLE_SRC_KEYBOARD` (nuevo enum)
  en los 2 puntos existentes: `lucas_console_src_getbyte` (`handlers_fs.c:508`) +
  `iomux_fd_ready` (`iomux.c:99`).
- **Foco DOOM** → keycode→tecla-Doom (flechas, Ctrl=fire, Space=use, Enter, Esc,
  Alt=strafe…) press/release → ring `KBD_DOOM` mapeado en la caja Doom (mecanismo
  bytepipe de SHELL_IN). El shim `DG_GetKey` lee de `KBD_DOOM` en vez de `g_keyseq`
  (vacío → 0/sin tecla); `g_keyseq` queda como fallback `#ifdef` para gates scripted.

### 5.3 Lo que toca
- Nuevo enum `LUCAS_CONSOLE_SRC_KEYBOARD` + 2 branches (getbyte + iomux readiness).
- `console_src` de la honey-shell local → KEYBOARD en modo interactivo.
- `DG_GetKey` en `doomgeneric_sotos*.c` lee de `KBD_DOOM`.
- Mapear `BYTEPIPE_KBD_IN` (shell) y `KBD_DOOM` (Doom) con la infra bytepipe.

### 5.4 Límites M1
Solo teclado (ratón/tablet = follow-up); sin autorepeat propio (usa `value=2`); foco
binario shell/Doom.

---

## Wiring de boot/run

- **`just run-interactive`** (nuevo target): `-display gtk` (o `sdl`) +
  `-device virtio-gpu-pci -device virtio-keyboard-pci`, **SIN `pkill`** (no matar el
  QEMU del operador). Mantiene `-display none` como default en todos los demás targets.
- **root**: delegar todos los device-untypeds (no solo TPM) para los BARs virtio.
- **orch init interactivo**: tras bootstrap, `gpu_init()`; si ok → `console_fb` ON +
  tap de `serial_putc` + `virtio_input` init + foco SHELL. Si -1 → headless intacto.

## Orden de construcción (PRs apilados → super-PR + tag)

- **PR1** — transporte virtio moderno (C1) + virtio-gpu (C2) + `just run-interactive`
  + delegación de device-untypeds en root → **patrón de prueba visible en ventana**.
- **PR2** — consola de texto (C3) + tap en `serial_putc` → **boot log + shell on-screen**.
- **PR3** — plano `/dev/fb0` (C4) → **Doom en vivo en la ventana**.
- **PR4** — virtio-input (C5) + routing → **teclado teclea la shell y juega Doom**.
- super-PR squash a main + tag de versión.

## Riesgos / a spikear

1. **Transporte moderno** (cap-chain parse + programación de queues + BAR MMIO) — el
   corazón; spike con `GET_DISPLAY_INFO` (PR1) antes de seguir.
2. **Delegación de device-untypeds** para los BARs (cambio en root); confirmar que los
   BARs virtio caen en device-untypeds del bootinfo.
3. **RAM contigua** para vrings + framebuffer-backing (retype de frames consecutivos).
4. **Boots flaky bajo carga** (visto en el arco Chocolate) — preferir gates de
   sustancia + eyeball del serial/ventana sobre exit-code.

## Criterios de éxito (M1)
- `just run-interactive` abre una ventana QEMU que muestra el **boot log en vivo**
  como texto, luego el **prompt de la shell busybox**, y **Doom en vivo** cuando se
  lanza; el **teclado real** teclea la shell y juega Doom.
- Todos los gates headless actuales siguen verdes (no-regresión).
