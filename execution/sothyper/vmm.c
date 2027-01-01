/* SPDX-License-Identifier: MIT
 * sotHyper · VMM de espacio de usuario para nanoVMs (Nivel 3), sobre libvmm.
 *
 * En sotOs, sotHyper era un módulo VMX/SVM dentro de sotKernel (ring 0) más un
 * VMM con modelo de dispositivos de PC. Nada de eso se trajo. Acá sotHyper es
 * un PD común de Microkit: seL4, sin modificar y en modo hipervisor, le da un
 * vCPU y una tabla de etapa 2; cada acceso del invitado a algo que no tiene
 * mapeado es una falta que Microkit entrega en fault(), y libvmm la emula.
 *
 * Este PD es un SLOT detrás de Mercury (el slot 1), con el mismo contrato que
 * LucAs:
 *   mercury_gate -> cápsulas MCP1 por sot/stream.h   (split_tcp.c)
 *   sotsh_orch   -> sot/ctl.h: status, start, stop    (acá)
 *   sotsh_orch   <- consola del invitado por un anillo (guest_console.c)
 *   compositor   <- ventanas de un cliente Wayland del invitado, por sot/wl.h
 *                   (wl_tunnel.c aloja wayland_bridge; guest_wl.c es el dispositivo)
 * Lo que el invitado tiene: RAM, GIC virtual, temporizador, una consola
 * virtio, una segunda consola virtio que es el túnel Wayland, y una NIC virtio
 * cuyo otro extremo es la pila TCP local de este PD (guest_link.c). No tiene
 * UART ni ningún dispositivo físico, y no ve el framebuffer ni la región de
 * píxeles del slot: sus ventanas salen por el túnel, validadas acá y otra vez
 * en el compositor.
 *
 * Los anillos y el canal hacia el compositor existen solo en el escritorio; en
 * el perfil sin pantalla el túnel le contesta al invitado que no hay a quién
 * conectarse.
 *
 * Este archivo es el ciclo de vida del invitado, el plano de control y los
 * puntos de entrada de Microkit. Todo trabajo pendiente se atiende en
 * service(), al final de cada entrada.
 *
 * LÍMITES, a la vista (los mismos están en README.md):
 *  - No hay reloj en el slot (como en LucAs). lwIP lee el contador del CPU
 *    para saber qué hora es, pero nadie despierta a este PD: sus
 *    temporizadores (retransmisión, vencimiento de un connect) avanzan cuando
 *    el PD corre, es decir, en cada salida del invitado y en cada aviso de
 *    Mercury o del operador. Con un invitado colgado, una conexión a medio
 *    abrir se libera recién cuando el gate la cierra.
 *  - El reinicio (`start`) no borra el estado del GIC virtual de libvmm ni
 *    apaga el temporizador virtual: el kernel invitado los reprograma al
 *    arrancar, como en un reinicio en caliente (guest_vtimer.c evita que eso
 *    cuelgue al VMM). La RAM sí se pone en cero y las imágenes se vuelven a
 *    copiar. Reiniciar con conexiones entrando mientras el invitado arranca
 *    no es confiable (README.md); `status` muestra el estado de la NIC y las
 *    interrupciones cargadas para poder verlo.
 *  - Un vCPU. Sin introspección todavía: fault() cuenta las salidas por tipo y
 *    nada más.
 *
 * TODO(clementina): introspección en fault() (accesos a MMIO, estructuras del
 * kernel invitado), expuesta por el canal de control.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include "lwip/timeouts.h"
#include "layout.h"
#include "vm_layout.h"
#include "guest_console.h"
#include "guest_link.h"
#include "guest_vtimer.h"
#include "guest_wl.h"
#include "split_tcp.h"
#include "wl_tunnel.h"

#define CH_GATE 1
#define CH_ORCH 2
/* Hacia el compositor, uno por cliente Wayland del invitado. Solo en el escritorio: cada uno se usa
 * si su región de anillos está mapeada. */
static const microkit_channel CH_COMPOSITOR[VM_WL_CLIENTS] = { 3, 5, 6 };

#define SLOT_LABEL "slot1"

/* Las imágenes van embebidas en este PD (libvmm tools/package_guest_images.S). */
extern char _guest_kernel_image[], _guest_kernel_image_end[];
extern char _guest_initrd_image[], _guest_initrd_image_end[];
extern char _guest_dtb_image[], _guest_dtb_image_end[];

/* setvar_vaddr en el SDF. Los dos últimos quedan en 0 en un sistema sin compositor. */
uintptr_t guest_ram_vaddr, gate_vaddr, ctl_vaddr, console_vaddr, wl_ctrl_vaddr, wl_shm_vaddr;
uintptr_t wl2_ctrl_vaddr, wl2_shm_vaddr, wl3_ctrl_vaddr, wl3_shm_vaddr;
/* Las páginas de Z Server de cada cliente (sot/zsurface.h). En la de respuesta z-core dice qué
 * cuadro mostró; el puente no la usa, y queda mapeada en solo lectura. */
uintptr_t z_surf_vaddr, z_done_vaddr, z2_surf_vaddr, z2_done_vaddr, z3_surf_vaddr, z3_done_vaddr;

/* ------------------------------------------------------------------ */
/* Estado del slot                                                     */
/* ------------------------------------------------------------------ */

typedef enum {
    SLOT_STOPPED = SOT_SLOT_STOPPED,
    SLOT_RUNNING = SOT_SLOT_RUNNING,
    SLOT_EXITED = SOT_SLOT_EXITED,       /* no se usa: una nanoVM no "termina" */
    SLOT_FAULTED = SOT_SLOT_FAULTED,
} slot_state_t;

/* Salidas del invitado atendidas, por tipo de falta de seL4. */
typedef struct fault_counts {
    uint64_t mmio;          /* VMFault: acceso a memoria no mapeada (dispositivos emulados, GIC) */
    uint64_t vcpu;          /* VCPUFault: WFI, registros de sistema, SMC/HVC (PSCI) */
    uint64_t vgic;          /* VGICMaintenance: el invitado terminó de atender una interrupción */
    uint64_t vppi;          /* VPPIEvent: su temporizador virtual */
    uint64_t other;         /* UnknownSyscall, UserException */
    uint64_t unhandled;     /* libvmm no pudo emular: el invitado queda detenido */
} fault_counts_t;

static slot_state_t state = SLOT_STOPPED;
static fault_counts_t faults;
static uint64_t boots;
static sot_duplex_t ctl;
static bool orch_dirty;
static uint64_t counter_hz;

/* Túnel Wayland: el estado del puente y los espejos de los pools del cliente
 * del invitado. Memoria privada de este PD. */
typedef struct wl_client {
    guest_wl_t device;
    wlt_t tunnel;
    uint8_t mirrors[WLT_ARENA_BYTES];
} wl_client_t;
static wl_client_t wl_clients[VM_WL_CLIENTS];

/* ------------------------------------------------------------------ */
/* Hora para lwIP                                                      */
/* ------------------------------------------------------------------ */

/* Milisegundos desde el arranque, del contador físico del CPU (seL4 lo deja
 * leer desde EL0 en esta plataforma). Es solo una lectura: no hay interrupción
 * de reloj en este PD. */
uint32_t sys_now(void)
{
    uint64_t ticks;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(ticks));
    return (uint32_t)(ticks / (counter_hz / 1000u));
}

static void clock_init(void)
{
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(counter_hz));
    if (counter_hz < 1000u) {
        counter_hz = 1000u;         /* nunca dividir por cero si el firmware no fijó la frecuencia */
    }
}

/* ------------------------------------------------------------------ */
/* Ciclo de vida del invitado                                          */
/* ------------------------------------------------------------------ */

/* Copia kernel, DTB e initrd a la RAM del invitado y arranca el vCPU. */
static bool guest_boot(void)
{
    size_t kernel_size = (size_t)(_guest_kernel_image_end - _guest_kernel_image);
    size_t initrd_size = (size_t)(_guest_initrd_image_end - _guest_initrd_image);
    size_t dtb_size = (size_t)(_guest_dtb_image_end - _guest_dtb_image);
    uintptr_t kernel_pc = linux_setup_images(VM_RAM_START, (uintptr_t)_guest_kernel_image, kernel_size,
                                             (uintptr_t)_guest_dtb_image, VM_DTB_ADDR, dtb_size,
                                             (uintptr_t)_guest_initrd_image, VM_INITRD_ADDR, initrd_size);
    if (!kernel_pc) {
        LOG_VMM_ERR("sotHyper: las imagenes del invitado no son validas\n");
        return false;
    }
    if (!guest_start(kernel_pc, VM_DTB_ADDR, VM_INITRD_ADDR)) return false;
    state = SLOT_RUNNING;
    boots++;
    return true;
}

/* Detiene el vCPU y deja todo lo que hablaba con el invitado en estado
 * inicial: conexiones locales cortadas (el gate se entera), NIC y consola
 * reseteadas. */
static void guest_halt(void)
{
    if (state == SLOT_RUNNING || state == SLOT_FAULTED) {
        guest_stop();
    }
    split_tcp_abort_all();
    guest_link_reset();
    guest_console_reset();
    for (unsigned i = 0; i < VM_WL_CLIENTS; i++) {
        wlt_reset(&wl_clients[i].tunnel);       /* el compositor cierra las ventanas de ese cliente */
        guest_wl_reset(&wl_clients[i].device);
    }
    state = SLOT_STOPPED;
}

/* Reinicio limpio: RAM en cero, registros del vCPU en cero, imágenes de nuevo. */
static bool guest_restart_clean(void)
{
    guest_halt();
    memset((void *)guest_ram_vaddr, 0, VM_RAM_SIZE);
    vcpu_reset(GUEST_BOOT_VCPU_ID);
    return guest_boot();
}

/* ------------------------------------------------------------------ */
/* Plano de control (sotsh_orch)                                       */
/* ------------------------------------------------------------------ */

static sot_ctl_resp_t resp;

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = *s++;
    }
}

static void say_u(uint64_t v)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = digits[--n];
    }
}

static void say_field(const char *label, uint64_t v)
{
    say(label);
    say_u(v);
}

static void say_tunnel(void)
{
    const guest_link_stats_t *link = guest_link_stats();
    say_field("\ntunel: tramas al invitado ", link->frames_to_guest);
    say_field(" | del invitado ", link->frames_from_guest);
    say_field(" | descartadas ", guest_link_dropped_total());
    say_field(" (mac ", link->dropped[TUNNEL_DROP_MAC]);
    say_field(", ethertype ", link->dropped[TUNNEL_DROP_ETHERTYPE]);
    say_field(", arp ", link->dropped[TUNNEL_DROP_ARP]);
    say_field(", ip ", link->dropped[TUNNEL_DROP_IP]);
    say_field(", proto ", link->dropped[TUNNEL_DROP_PROTO]);
    say_field(", puerto ", link->dropped[TUNNEL_DROP_PORT]);
    say_field(", largo ", link->dropped[TUNNEL_DROP_SHORT]);
    say(")");
    say_field("\ntunel: sin memoria ", link->dropped_no_memory);
    say_field(" | sin buffer hacia el invitado ", link->dropped_to_guest);
    /* Diagnóstico: la NIC virtio tal como la dejó el invitado y las interrupciones que el
     * VMM le tiene cargadas y todavía no terminó de atender. Sirve para ver por qué un
     * invitado que arrancó no recibe tramas (README.md, "reinicio con conexiones entrando"). */
    guest_link_state_t nic = guest_link_state();
    guest_irq_diag_t loaded = guest_irq_diag(GUEST_BOOT_VCPU_ID);
    say_field("\nnic virtio: estado ", nic.device_status);
    say_field(" | isr ", nic.interrupt_status);
    say_field(" | cola rx lista ", nic.rx_ready);
    say_field(" tx ", nic.tx_ready);
    say_field(" | interrupciones cargadas ", loaded.count);
    for (unsigned i = 0; i < loaded.count; i++) {
        say_field(i ? "," : " (", (uint64_t)loaded.irq[i]);
    }
    say(loaded.count ? ")" : "");
}

/* El primer cliente, entero; los demás, en un renglón: `status` tiene un tope. */
static void say_wayland(void)
{
    const wlt_stats_t *tunnel = &wl_clients[0].tunnel.stats;
    const guest_wl_stats_t *device = &wl_clients[0].device.stats;
    for (unsigned i = 0; i < VM_WL_CLIENTS; i++) {
        const wlt_t *t = &wl_clients[i].tunnel;
        say("\nwayland");
        if (i) {
            say_field(" ", i + 1);
        }
        say(": ");
        say(wlt_state_name(t));
        say_field(" | conexiones ", t->stats.connects);
        say_field(" | commits ", t->bridge.commits);
        say_field(" | pixeles copiados KiB ", t->bridge.pixels_copied / 1024);
        if (i && t->stats.last_error) {
            say(" | ");
            say(t->stats.last_error);
        }
    }
    say_field("\ntunel wayland: tramas del invitado ", tunnel->frames_in);
    say_field(" | al invitado ", tunnel->frames_out);
    say_field(" | bytes del invitado ", device->bytes_from_guest);
    say_field(" | al invitado ", device->bytes_to_guest);
    say_field(" | de pool ", tunnel->pool_bytes);
    say_field("\ntunel wayland: invalidas ", tunnel->bad_frames);
    say_field(" | cortes ", tunnel->hangups);
    say_field(" | desbordes ", tunnel->overflows);
    say_field(" | descartados ", tunnel->dropped_bytes);
    if (tunnel->last_error) {
        say(" | ultimo motivo: ");
        say(tunnel->last_error);
    }
}

static void say_status(void)
{
    static const char *names[] = { "detenido", "corriendo", "termino", "FALTA" };
    const split_tcp_stats_t *bridge = split_tcp_stats();
    const guest_console_stats_t *console = guest_console_stats();
    say(SLOT_LABEL " [sotHyper] ");
    say(names[state]);
    say_field(" | arranques ", boots);
    say_field("\nfaltas atendidas: mmio ", faults.mmio);
    say_field(" | vcpu ", faults.vcpu);
    say_field(" | vgic ", faults.vgic);
    say_field(" | vppi ", faults.vppi);
    say_field(" (estacionadas ", guest_vtimer_parked_total());
    say(")");
    say_field(" | otras ", faults.other);
    say_field(" | no manejadas ", faults.unhandled);
    say_field("\ncapsulas verificadas ", bridge->capsules_ok);
    say_field(" | rechazadas ", bridge->capsules_bad);
    if (bridge->capsules_bad) {
        say_field(" (ultimo motivo ", (uint64_t)bridge->last_capsule_error);
        say(")");
    }
    say_field(" | sin conexion ", bridge->capsules_orphan);
    say_field("\ntcp local: abiertas ", bridge->tcp_opened);
    say_field(" | establecidas ", bridge->tcp_established);
    say_field(" | activas ", split_tcp_active());
    say_field(" | fallidas ", bridge->tcp_failed);
    say_field(" | sin invitado ", bridge->refused_not_running);
    say_field(" | desbordadas ", bridge->overflowed);
    say_field("\nbytes: al invitado ", bridge->bytes_to_guest);
    say_field(" | del invitado ", bridge->bytes_from_guest);

    say_tunnel();
    say_field("\nconsola: del invitado ", console->bytes_out);
    say_field(" (descartados ", console->bytes_out_dropped);
    say_field(") | al invitado ", console->bytes_in);
    say_field(" (descartados ", console->bytes_in_dropped);
    say(")");
    say_wayland();
}

/* Avisa a quien controla el slot que el invitado dejó de correr por su cuenta. */
static void control_announce(void)
{
    resp.op = SOT_CTL_EVENT;
    resp.seq = 0;
    resp.status = (uint16_t)state;
    resp.len = 0;
    say("el invitado falto: una salida que el VMM no supo emular");
    sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
    orch_dirty = true;
}

static void control_start(void)
{
    if (guest_restart_clean()) {
        say(SLOT_LABEL " iniciado");
    } else {
        resp.status = SOT_CTL_EINVAL;
        say("el invitado no se pudo iniciar");
    }
}

static void control_receive(void)
{
    sot_ctl_req_t q;
    int n;
    while ((n = sot_ring_get_rec(&ctl.rx, &q, sizeof q)) != 0) {
        if (n != (int)sizeof q) continue;
        resp.op = q.op;
        resp.seq = q.seq;
        resp.status = SOT_CTL_OK;
        resp.len = 0;
        switch (q.op) {
        case SOT_CTL_PING:
            say("sothyper_vmm_0 vivo");
            break;
        case SOT_CTL_STATUS:
            say_status();
            break;
        case SOT_CTL_SLOT_STOP:
            guest_halt();
            say(SLOT_LABEL " detenido");
            break;
        case SOT_CTL_SLOT_START:
            control_start();
            break;
        default:
            resp.status = SOT_CTL_ENOSYS;
            say("operacion no soportada por el slot");
        }
        sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
        orch_dirty = true;
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

/* Túnel Wayland: retira TODO lo que el invitado escribió (nunca se lo deja
 * esperando lugar), lo pasa por wl_tunnel y le deja lo que haya para él. */
#define WL_ROUNDS 4

static void wl_service_one(wl_client_t *w, microkit_channel compositor)
{
    for (int round = 0; round < WL_ROUNDS; round++) {
        uint8_t chunk[512];
        uint32_t n;
        uint32_t pending = 0;
        bool moved = false;
        while ((n = guest_wl_read(&w->device, chunk, sizeof chunk)) > 0) {
            wlt_from_guest(&w->tunnel, chunk, n);
            moved = true;
        }
        wlt_pump(&w->tunnel);
        const uint8_t *out = wlt_out_peek(&w->tunnel, &pending);
        uint32_t sent = pending ? guest_wl_write(&w->device, out, pending) : 0;
        wlt_out_consume(&w->tunnel, sent);
        if (!moved && sent == 0) break;
        guest_wl_kick(&w->device);                /* puede traer más del invitado: otra vuelta */
    }
    if (wlt_take_notify(&w->tunnel)) {
        microkit_notify(compositor);
    }
}

static void wl_service(void)
{
    for (unsigned i = 0; i < VM_WL_CLIENTS; i++) {
        wl_service_one(&wl_clients[i], CH_COMPOSITOR[i]);
    }
}

/* Registra los túneles, cada uno con lo que el SDF le haya dado hacia el compositor. */
static bool wl_init(void)
{
    const uintptr_t ctrl[VM_WL_CLIENTS] = { wl_ctrl_vaddr, wl2_ctrl_vaddr, wl3_ctrl_vaddr };
    const uintptr_t shm[VM_WL_CLIENTS] = { wl_shm_vaddr, wl2_shm_vaddr, wl3_shm_vaddr };
    const uintptr_t surf[VM_WL_CLIENTS] = { z_surf_vaddr, z2_surf_vaddr, z3_surf_vaddr };
    bool ok = true;
    for (unsigned i = 0; i < VM_WL_CLIENTS; i++) {
        wl_client_t *w = &wl_clients[i];
        wlt_init(&w->tunnel, (void *)ctrl[i], L_WL_RING, (uint8_t *)shm[i], L_WL_SHM_SIZE, w->mirrors, sizeof w->mirrors);
        wlt_attach_z(&w->tunnel, (void *)surf[i]);
        ok = guest_wl_init(&w->device, i, CH_ORCH) && ok;
    }
    return ok;
}

/* Trabajo pendiente, al final de cada entrada: lo que el invitado transmitió,
 * los temporizadores de lwIP, lo que quedó para el invitado, su consola, sus
 * ventanas, y una notificación por destino. */
static void service(void)
{
    guest_link_poll();
    sys_check_timeouts();
    guest_link_flush();
    if (guest_console_pump_out()) {
        orch_dirty = true;
    }
    wl_service();
    if (split_tcp_take_gate_dirty()) {
        microkit_notify(CH_GATE);
    }
    if (orch_dirty) {
        orch_dirty = false;
        microkit_notify(CH_ORCH);
    }
}

void init(void)
{
    arch_guest_init_t guest = {
        .pci_init.mmio_aperature_size = 0,      /* sin bus PCI virtual */
        .num_vcpus = 1,
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { { .gpa_start = VM_RAM_START, .size = VM_RAM_SIZE,
                                 .vmm_vaddr = (void *)guest_ram_vaddr } },
    };
    clock_init();
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    split_tcp_init((void *)gate_vaddr);
    if (!guest_init(guest)) {
        LOG_VMM_ERR("sotHyper: no se pudo inicializar el invitado\n");
        return;
    }
    /* libvmm señala un canal cada vez que el invitado transmite por una consola.
     * Para las dos se usa el de sotsh, que existe en todos los perfiles. */
    if (!guest_console_init((void *)console_vaddr, CH_ORCH) || !wl_init() || !guest_link_init()) {
        LOG_VMM_ERR("sotHyper: no se pudieron registrar los dispositivos virtio\n");
        return;
    }
    LOG_VMM("sotHyper: arrancando la nanoVM\n");
    if (!guest_boot()) {
        LOG_VMM_ERR("sotHyper: el invitado no arranco\n");
    }
    service();
}

void notified(microkit_channel ch)
{
    if (ch == CH_GATE) {
        split_tcp_from_gate(state == SLOT_RUNNING);
    } else if (ch == CH_ORCH) {
        control_receive();
        guest_console_pump_in();
    }
    /* CH_COMPOSITOR no necesita nada propio: service() mueve el túnel. */
    service();
}

static void fault_count(seL4_Word label)
{
    switch (label) {
    case seL4_Fault_VMFault:
        faults.mmio++;
        break;
    case seL4_Fault_VCPUFault:
        faults.vcpu++;
        break;
    case seL4_Fault_VGICMaintenance:
        faults.vgic++;
        break;
    case seL4_Fault_VPPIEvent:
        faults.vppi++;
        break;
    default:
        faults.other++;
    }
}

/* Emula una salida. Casi todo lo hace libvmm; lo único propio es no dejar
 * que un disparo del temporizador que el invitado todavía no puede recibir se
 * convierta en un ciclo (guest_vtimer.h). */
static bool emulate(microkit_child vcpu, microkit_msginfo msginfo)
{
    seL4_Word label = microkit_msginfo_get_label(msginfo);
    if (label == seL4_Fault_VPPIEvent && guest_vtimer_park(vcpu, microkit_mr_get(seL4_VPPIEvent_IRQ))) return true;
    if (!fault_handle(vcpu, msginfo)) return false;
    if (label == seL4_Fault_VMFault) {
        guest_vtimer_unpark(vcpu);          /* pudo haber sido la escritura que habilita la interrupción */
    }
    return true;
}

/* Toda salida del invitado llega acá. Es el punto donde se cuelga la
 * introspección: antes de emular se puede mirar qué intentó hacer. */
seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    bool handled = emulate(child, msginfo);
    if (handled) {
        fault_count(microkit_msginfo_get_label(msginfo));
        *reply_msginfo = microkit_msginfo_new(0, 0);
    } else {
        /* Sin respuesta, el vCPU queda bloqueado en la falta hasta un `start`. */
        faults.unhandled++;
        state = SLOT_FAULTED;
        control_announce();
    }
    service();
    return handled ? seL4_True : seL4_False;
}
