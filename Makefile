# sotOs 1.0 "Clementina" · build de la imagen Microkit y de las pruebas de host.
#
#   make            imagen build/loader.img
#   make run        QEMU con gráficos (ventana)
#   make test       pruebas de host + smoke en QEMU
#
# No se usa `sdfgen`: el SDF está escrito a mano y tools/mkcfg genera los blobs
# de configuración de sDDF. Las fuentes de sDDF se compilan desde third_party
# sin modificar.

TP        := $(CURDIR)/third_party/_cache
SDK       ?= $(TP)/microkit-sdk-2.3.0
SDDF      := $(TP)/sddf
LIBVMM    := $(TP)/libvmm
GCCBIN    := $(TP)/arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-elf/bin
export RUSTUP_HOME := $(TP)/rustup
export CARGO_HOME  := $(TP)/cargo
RUSTC     := $(TP)/cargo/bin/rustc

BOARD     := qemu_virt_aarch64
CONFIG    ?= debug
BOARD_DIR := $(SDK)/board/$(BOARD)/$(CONFIG)
B         := build
O         := $(B)/obj

CC      := $(GCCBIN)/aarch64-none-elf-gcc
LD      := $(GCCBIN)/aarch64-none-elf-ld
AR      := $(GCCBIN)/aarch64-none-elf-ar
OBJCOPY := $(GCCBIN)/aarch64-none-elf-objcopy
HOSTCC  ?= cc
# make V=1 muestra los comandos completos
Q := $(if $(V),,@)

INC := -I$(BOARD_DIR)/include -I$(SDDF)/include -I$(SDDF)/include/microkit \
       -I$(SDDF)/include/sddf/util/custom_libc \
       -Icore/ipc_contracts/include -Isystem/include -Iuserland/libsotui -Icore/orch -I$(B)/gen
CFLAGS := -mcpu=cortex-a53 -mstrict-align -ffreestanding -fno-stack-protector -g -O2 \
          -Wall -Wextra -Wno-unused-parameter -MD $(INC)
# Las fuentes de terceros se compilan con sus propias advertencias, no las nuestras.
TPCFLAGS := -mcpu=cortex-a53 -mstrict-align -ffreestanding -fno-stack-protector -g -O2 -Wall \
            -Wno-unused-function -MD $(INC)
LDFLAGS := -L$(BOARD_DIR)/lib
LIBS    := --start-group -lmicrokit -Tmicrokit.ld $(B)/libsddf_util_debug.a --end-group

IMAGES := virtio_input_drv.elf virtio_gpu_drv.elf compositor.elf sotos_term.elf sotsh_orch.elf \
          timer_driver.elf virtio_net_drv.elf net_virt_rx.elf net_virt_tx.elf net_copy.elf net_stack.elf mercury_gate.elf \
          lucas_slot.elf lucas_gfx_slot.elf sotbox_stub.elf mercury_shadow.elf twin_slot.elf sot_launcher.elf mercury_ui.elf
ELFS   := $(addprefix $(B)/,$(IMAGES))

all: $(B)/loader.img

$(SDK)/bin/microkit:
	third_party/fetch.sh

# ---- libsddf_util (printf de depuración + libc mínima de sDDF) ----
UTIL_C   := cache printf assert bitarray fsmalloc putchar_debug custom_libc/libc
UTIL_ARCH_S := memcmp memcpy memset strcmp strcpy strlen strncmp
UTIL_OBJ := $(patsubst %,$(O)/sddf_util/%.o,$(UTIL_C)) \
            $(patsubst %,$(O)/sddf_util/arch/%.o,$(UTIL_ARCH_S) memmove)
$(O)/sddf_util/%.o: $(SDDF)/util/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -c -o $@ $<
$(O)/sddf_util/arch/%.o: $(SDDF)/util/custom_libc/aarch64/%.S
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -c -o $@ $<
$(O)/sddf_util/arch/%.o: $(SDDF)/util/custom_libc/aarch64/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -c -o $@ $<
$(B)/libsddf_util_debug.a: $(UTIL_OBJ)
	@rm -f $@
	$(Q)$(AR) crs $@ $^

# ---- objetos de terceros reutilizados ----
$(O)/virtio_mmio.o: $(SDDF)/virtio/transport/mmio.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -c -o $@ $<
# El driver virtio-gpu de sDDF (0.7.0 y main al 2026-12-09) incluye
# <sddf/virtio/virtio.h>, que upstream borró en ff465ea2 ("virtio: make transport
# layer agnostic") sin portar el driver. No se parchea third_party: se recupera
# esa cabecera del historial del propio repo pinneado, en build/compat/, y solo
# este objeto la ve. Ver OPEN_PROBLEMS P-07 (portar el driver al transporte nuevo).
SDDF_VIRTIO_H_REV := ff465ea242cfc00137c82e5a81223d2d36538c91^
$(B)/compat/sddf/virtio/virtio.h:
	@mkdir -p $(dir $@)
	$(Q)git -C $(SDDF) show '$(SDDF_VIRTIO_H_REV):include/sddf/virtio/virtio.h' > $@
	$(Q)echo '#include <sddf/virtio/queue.h>' > $(dir $@)virtio_queue.h
$(O)/sddf_gpu_virtio.o: $(SDDF)/drivers/gpu/virtio/gpu.c userland/compositor/gpu_config.h $(B)/compat/sddf/virtio/virtio.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -I$(B)/compat -Iuserland/compositor -I$(SDDF)/drivers/gpu/virtio -c -o $@ $<

# ---- regla genérica para fuentes propias ----
$(O)/%.o: %.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -c -o $@ $<

# ---- blobs de configuración de sDDF ----
$(B)/mkcfg: tools/mkcfg/mkcfg.c tools/mkcfg/mkcfg_net.inc system/include/layout.h
	@mkdir -p $(B)/cfg
	$(Q)$(HOSTCC) -O1 -Wall -Itools/mkcfg -I$(SDDF)/include -Isystem/include -o $@ $<
$(B)/cfg/.stamp: $(B)/mkcfg
	$(B)/mkcfg $(B)/cfg && touch $@

# ---- PDs ----
$(B)/virtio_input_drv.elf: $(O)/drivers/virtio_input/virtio_input.o $(O)/virtio_mmio.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(Q)$(OBJCOPY) --update-section .device_resources=$(B)/cfg/virtio_input_drv.device_resources $@

$(B)/virtio_gpu_drv.elf: $(O)/sddf_gpu_virtio.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

COMP_OBJ := $(patsubst %,$(O)/userland/compositor/%.o,main gpu_backend scene decor wl_server)
$(B)/compositor.elf: $(COMP_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

UI_OBJ := $(O)/userland/libsotui/wlc.o $(O)/userland/libsotui/vt.o

# ---- red: componentes de sDDF sin modificar + blobs de mkcfg ----
CFG = $(Q)$(OBJCOPY) --update-section .$(2)=$(B)/cfg/$(1).$(2) $@
$(O)/sddf/%.o: $(SDDF)/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -I$(SDDF)/drivers/network/virtio/common -c -o $@ $<
$(B)/timer_driver.elf: $(O)/sddf/drivers/timer/arm/timer.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,timer_driver,device_resources)
$(B)/virtio_net_drv.elf: $(O)/sddf/drivers/network/virtio/common/ethernet.o $(O)/virtio_mmio.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,virtio_net_drv,device_resources)
	$(call CFG,virtio_net_drv,net_driver_config)
$(B)/net_virt_rx.elf: $(O)/sddf/network/components/virt_rx.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,net_virt_rx,net_virt_rx_config)
$(B)/net_virt_tx.elf: $(O)/sddf/network/components/virt_tx.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,net_virt_tx,net_virt_tx_config)
$(B)/net_copy.elf: $(O)/sddf/network/components/copy.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,net_copy,net_copy_config)

# lwIP (vendorizado por sDDF) + lib_sddf_lwip, solo para net_stack.
LWIPDIR := $(SDDF)/network/ipstacks/lwip/src
include $(LWIPDIR)/Filelists.mk
LWIP_SRC := $(patsubst $(LWIPDIR)/%,%,$(COREFILES) $(CORE4FILES)) netif/ethernet.c api/err.c
LWIP_INC := -Idrivers/net_stack/include -I$(LWIPDIR)/include
LWIP_OBJ := $(patsubst %.c,$(O)/lwip/%.o,$(LWIP_SRC)) $(O)/lwip/lib_sddf_lwip.o
$(O)/lwip/%.o: $(LWIPDIR)/%.c drivers/net_stack/include/lwipopts.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) $(LWIP_INC) -c -o $@ $<
$(O)/lwip/lib_sddf_lwip.o: $(SDDF)/network/lib_sddf_lwip/lib_sddf_lwip.c drivers/net_stack/include/lwipopts.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) $(LWIP_INC) -c -o $@ $<
$(O)/drivers/net_stack/net_stack.o: CFLAGS += $(LWIP_INC) -Wno-sign-compare
$(B)/net_stack.elf: $(O)/drivers/net_stack/net_stack.o $(LWIP_OBJ) $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,net_stack,net_client_config)
	$(call CFG,net_stack,timer_client_config)
	$(call CFG,net_stack,lib_sddf_lwip_config)

# ---- Mercury ----
# comic-rs (heredado de MercuriOS) se compila para el host y genera los reconocedores C.
$(B)/comic-rs: $(wildcard mercury/langsec/comic-rs/src/*)
	@mkdir -p $(B)
	$(Q)$(RUSTC) -O --edition 2021 -D warnings mercury/langsec/comic-rs/src/main.rs -o $@
CONTRACTS := modbus_tcp_request modbus_tcp_response mcp1_envelope
CONTRACT_H := $(patsubst %,$(B)/gen/%.h,$(CONTRACTS))
$(B)/gen/%.h: mercury/langsec/grammars/%.comic $(B)/comic-rs
	@mkdir -p $(dir $@)
	$(Q)$(B)/comic-rs emit-c $< > $@
$(B)/gen/%.cvm1: mercury/langsec/grammars/%.comic $(B)/comic-rs
	@mkdir -p $(dir $@)
	$(Q)$(B)/comic-rs emit-cvm1 $< > $@
# Cápsulas: quien solo las abre no enlaza el código que firma ni ve una semilla.
CAPS_OPEN_OBJ := $(patsubst %,$(O)/mercury/capsules/%.o,sha256 ed25519 node_id capsule_open)
CAPS_SEAL_OBJ := $(CAPS_OPEN_OBJ) $(O)/mercury/capsules/capsule_seal.o
# Claves por enlace (tools/mkkeys.c): de keys/<enlace>.seed si existe; si no, efímeras públicas.
LINKS    := gate_slot0 shadow_twin0
KEYS_DIR ?= keys
KEY_H    := $(B)/gen/keys/.stamp
$(B)/mkkeys: tools/mkkeys.c mercury/capsules/ed25519.c mercury/capsules/ed25519.h
	@mkdir -p $(B)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Imercury/capsules -o $@ tools/mkkeys.c mercury/capsules/ed25519.c
$(KEY_H): $(B)/mkkeys $(wildcard $(KEYS_DIR)/*.seed)
	@mkdir -p $(B)/gen/keys
	$(Q)$(B)/mkkeys $(B)/gen/keys $(KEYS_DIR) $(LINKS)
	@touch $@
$(CAPS_SEAL_OBJ) $(O)/mercury/gate/gate.o: $(CONTRACT_H) $(KEY_H)
$(O)/mercury/%.o: CFLAGS += -Imercury/capsules -I$(B)/gen/keys
$(B)/mercury_gate.elf: $(O)/mercury/gate/gate.o $(CAPS_SEAL_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# ---- Shadow Twin: oráculo (comic-vm en Rust) + gemelo (otro slot LucAs) ----
$(B)/libmc_cvm.a: mercury/shadow_twin/cvm_ffi.rs $(wildcard mercury/langsec/cvm/*.rs)
	$(Q)COMIC_VM=$(CURDIR)/mercury/langsec/cvm/mod.rs $(RUSTC) --edition 2021 --target aarch64-unknown-none \
	    --crate-type staticlib -C opt-level=2 -C panic=abort -D warnings $< -o $@
$(O)/mercury/shadow_twin/contract_image.o: mercury/shadow_twin/contract_image.S $(B)/gen/modbus_tcp_request.cvm1
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DCVM1_PATH='"$(B)/gen/modbus_tcp_request.cvm1"' -c -o $@ $<
$(O)/mercury/shadow_twin/shadow.o: $(CONTRACT_H) $(KEY_H)
$(B)/mercury_shadow.elf: $(O)/mercury/shadow_twin/shadow.o $(O)/mercury/shadow_twin/contract_image.o $(CAPS_SEAL_OBJ) \
                         $(B)/libmc_cvm.a $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) --gc-sections $(filter %.o,$^) $(B)/libmc_cvm.a $(LIBS) -o $@

# ---- slot lucAs: programa Linux invitado + servidor de ABI ----
# El invitado es un ejecutable Linux aarch64 estático: libmodbus sin modificar + una
# libc mínima sobre syscalls de Linux. Antes de compilar se compara cada archivo de
# libmodbus con la lista de hashes heredada de MercuriOS.
GUEST   := execution/lucas/guest
MODBUS  := $(TP)/libmodbus-3.1.10
GCFLAGS := -mcpu=cortex-a53 -ffreestanding -fno-builtin -fno-pic -fno-stack-protector -O2 -nostdinc \
           -isystem $(shell $(CC) -print-file-name=include) -idirafter $(GUEST)/compat -I$(GUEST)/include -I$(MODBUS)/src
GUEST_OBJ := $(patsubst %,$(B)/guest/%.o,modbus modbus-tcp modbus-data linux_libc modbus_server crt0)
$(B)/guest/.libmodbus-ok: $(GUEST)/libmodbus-3.1.10.sha256
	@mkdir -p $(B)/guest
	$(Q)cd $(MODBUS) && sha256sum --quiet -c $(CURDIR)/$<
	$(Q)touch $@
$(B)/guest/%.o: $(MODBUS)/src/%.c $(B)/guest/.libmodbus-ok
	$(Q)$(CC) $(GCFLAGS) -w -c -o $@ $<
$(B)/guest/%.o: $(GUEST)/%.c $(B)/guest/.libmodbus-ok
	$(Q)$(CC) $(GCFLAGS) -Wall -Wextra -I$(GUEST) -c -o $@ $<
$(B)/guest/crt0.o: $(GUEST)/crt0.S
	@mkdir -p $(B)/guest
	$(Q)$(CC) $(GCFLAGS) -c -o $@ $<
$(B)/guest/modbus_server.elf: $(GUEST_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(GUEST_OBJ) -o $@
# Segundo invitado: un cliente Wayland de socket, con la misma libc mínima. Usa las
# primitivas de dibujo de libsotui, que son cabeceras puras.
WLDEMO_OBJ := $(patsubst %,$(B)/guest/%.o,wl_demo linux_libc crt0)
$(B)/guest/wl_demo.o: GCFLAGS += -Iuserland/libsotui
$(B)/guest/wl_demo.elf: $(WLDEMO_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(WLDEMO_OBJ) -o $@

$(O)/execution/lucas/guest_image.o: execution/lucas/guest_image.S $(B)/guest/modbus_server.elf
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(B)/guest/modbus_server.elf"' -c -o $@ $<
# wayland_bridge: el traductor que LucAs aloja para los clientes Wayland de un invitado.
BRIDGE_OBJ := $(O)/userland/wayland_bridge/bridge.o
$(BRIDGE_OBJ): $(B)/gen/wb_keymap.h
LUCAS_CFLAGS := -Imercury/capsules -I$(B)/gen/keys -Iuserland/wayland_bridge
$(O)/execution/lucas/%.o: CFLAGS += $(LUCAS_CFLAGS)
$(O)/execution/lucas/lucas.o: $(CONTRACT_H) $(KEY_H)
# Lo que comparten las tres variantes del servidor de ABI. El módulo gráfico (socket
# Wayland, memfd, mmap y el puente) NO está acá: solo lo enlaza el slot gráfico.
LUCAS_COMMON := $(O)/execution/lucas/guest_loader.o $(O)/execution/lucas/capsule_intake.o $(CAPS_OPEN_OBJ) $(UI_OBJ)
LUCAS_GFX := $(O)/execution/lucas/lucas_gfx.o $(O)/execution/lucas/guest_shm.o $(BRIDGE_OBJ)
$(B)/lucas_slot.elf: $(O)/execution/lucas/lucas.o $(O)/execution/lucas/guest_image.o $(LUCAS_COMMON) \
                     $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El gemelo es el mismo servidor de ABI con otra identidad de cápsulas y menos memoria.
$(O)/execution/lucas/lucas_twin.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) -DSLOT_NODE_NAME='"sotos/twin/0"' \
	    -DSLOT_PEER_NAME='"sotos/pd/mercury_shadow"' -DSLOT_GUEST_SIZE=L_TWIN_GUEST_SIZE \
	    -DSLOT_LINK_PK_HEADER='"shadow_twin0_pk.h"' -c -o $@ $<
$(B)/twin_slot.elf: $(O)/execution/lucas/lucas_twin.o $(O)/execution/lucas/guest_image.o $(LUCAS_COMMON) \
                    $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El slot 1 es el mismo servidor en modo gráfico: su ventana es del cliente Wayland del
# invitado (wl_demo), que llega al compositor por wayland_bridge. No tiene red: no recibe
# cápsulas, así que la identidad y la clave son las del slot 0 y no se usan.
$(O)/execution/lucas/guest_image_wl.o: execution/lucas/guest_image.S $(B)/guest/wl_demo.elf
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(B)/guest/wl_demo.elf"' -c -o $@ $<
$(O)/execution/lucas/lucas_slot1.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) -DSLOT_NODE_NAME='"sotos/slot/1"' \
	    -DSLOT_PEER_NAME='"sotos/pd/mercury_gate"' -DSLOT_GUEST_SIZE=L_SLOT1_GUEST_SIZE \
	    -DSLOT_LABEL='"slot1"' -DSLOT_GUEST_NAME='"wl_demo"' -DSLOT_WINDOW_BRIDGE=1 -c -o $@ $<
# ANDAMIO TEMPORAL (docs/ROADMAP.md, principio 1). El slot gráfico sobre LucAs existe
# solo para ejercitar wayland_bridge de punta a punta mientras el puente no corra
# sobre sotHyper. No se le agregan más llamadas al sistema: lo que pida un cliente
# más grande (GTK, SDL) se resuelve en la nanoVM. Cuando el puente esté en sotHyper,
# esta regla, lucas_gfx.c, guest_shm.[ch] y lucas_slot_1 en el SDF se eliminan.
$(B)/lucas_gfx_slot.elf: $(O)/execution/lucas/lucas_slot1.o $(O)/execution/lucas/guest_image_wl.o $(LUCAS_GFX) \
                         $(LUCAS_COMMON) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/sotbox_stub.elf: $(O)/execution/lucas/stub.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(B)/sotos_term.elf: $(O)/userland/sotos-term/main.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(B)/sot_launcher.elf: $(O)/userland/sot-launcher/main.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/mercury_ui.elf: $(O)/userland/mercury-ui/main.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# El manifiesto que usa sotsh sale del mismo SDF que reparte las capacidades.
$(B)/gen/sdf_manifest.h: system/clementina.system tools/gen_manifest.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/gen_manifest.py $< $@ sotsh_orch
SOTSH_OBJ := $(O)/userland/sotsh/main.o $(O)/userland/sotsh/history.o $(O)/core/orch/orch.o
$(SOTSH_OBJ): $(B)/gen/sdf_manifest.h
$(B)/sotsh_orch.elf: $(SOTSH_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(B)/loader.img: $(ELFS) system/clementina.system
	$(SDK)/bin/microkit system/clementina.system --search-path $(B) --board $(BOARD) --config $(CONFIG) \
	    -o $@ -r $(B)/report.txt

# ---- sotHyper (perfil aparte: make nanovm, system/clementina_nanovm.system) ----
# Un slot nanoVM detrás de Mercury. Reusa del escritorio los ELF de red, el reloj y
# los blobs de mkcfg tal cual; compila aparte el VMM, la terminal serie y las dos
# variantes por perfil (gate con el enlace gate_vmm0, sotsh con su manifiesto).
LIBVMM_SRC := src/arch/aarch64/fault.c src/arch/aarch64/linux.c src/arch/aarch64/cpuif.c src/arch/aarch64/psci.c \
              src/arch/aarch64/smc.c src/arch/aarch64/tcb.c src/arch/aarch64/vcpu.c src/arch/aarch64/virq.c \
              src/arch/aarch64/guest.c src/arch/aarch64/vgic/vgic.c src/arch/aarch64/vgic/vgic_v2.c \
              src/virtio/mmio.c src/virtio/console.c src/virtio/block.c src/virtio/net.c src/virtio/virtio.c \
              src/virtio/pci.c src/util/util.c src/pci.c src/guest_ram.c
LIBVMM_OBJ := $(patsubst %.c,$(O)/libvmm/%.o,$(LIBVMM_SRC))
VMM_DEFS   := -I$(LIBVMM)/include -DBOARD_qemu_virt_aarch64 -DARM_GIC_V2
VMM_CFLAGS := $(TPCFLAGS) $(VMM_DEFS)
$(O)/libvmm/%.o: $(LIBVMM)/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(VMM_CFLAGS) -c -o $@ $<
DTC := $(TP)/dtc/dtc
NANO := $(B)/nanovm

# Invitado: device tree propio, kernel de referencia de libvmm, y su initramfs con
# el servidor Modbus y un gancho de arranque agregados al final (el original no se toca).
$(NANO)/vm.dtb: execution/sothyper/guest/nanovm.dts
	@mkdir -p $(NANO)
	$(Q)$(DTC) -q -I dts -O dtb $< > $@
$(NANO)/rootfs.cpio.gz: $(TP)/rootfs-img.tar.gz.d/rootfs.cpio.gz $(B)/guest/modbus_server.elf \
                        execution/sothyper/guest/S45sotbox tools/mkinitrd_overlay.py
	@mkdir -p $(NANO)
	$(Q)python3 tools/mkinitrd_overlay.py $< $@ usr/bin/modbus_server=$(B)/guest/modbus_server.elf:755 \
	    etc/init.d/S45sotbox=execution/sothyper/guest/S45sotbox:755
$(NANO)/images.o: $(NANO)/vm.dtb $(NANO)/rootfs.cpio.gz
	$(Q)$(CC) -c -x assembler-with-cpp \
	    -DGUEST_KERNEL_IMAGE_PATH='"$(TP)/linux-img.tar.gz.d/Image"' \
	    -DGUEST_INITRD_IMAGE_PATH='"$(NANO)/rootfs.cpio.gz"' \
	    -DGUEST_DTB_IMAGE_PATH='"$(NANO)/vm.dtb"' $(LIBVMM)/tools/package_guest_images.S -o $@

# lwIP para el extremo del VMM en el túnel: solo ARP, IPv4 y TCP (execution/sothyper/include/lwipopts.h).
VMM_LWIP_SRC := core/init.c core/def.c core/inet_chksum.c core/ip.c core/mem.c core/memp.c core/netif.c core/pbuf.c \
                core/tcp.c core/tcp_in.c core/tcp_out.c core/timeouts.c core/ipv4/etharp.c core/ipv4/ip4.c \
                core/ipv4/ip4_addr.c netif/ethernet.c
VMM_LWIP_INC := -Iexecution/sothyper/include -I$(LWIPDIR)/include
VMM_LWIP_OBJ := $(patsubst %.c,$(O)/vmm_lwip/%.o,$(VMM_LWIP_SRC))
$(O)/vmm_lwip/%.o: $(LWIPDIR)/%.c execution/sothyper/include/lwipopts.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) $(VMM_LWIP_INC) -c -o $@ $<

# Clave del enlace gate -> vmm0 (tools/mkkeys.c, igual que las de LINKS): la semilla
# la incluye solo el gate de este perfil; el VMM, solo la pública.
NANO_KEY := $(B)/gen/keys/.stamp-gate_vmm0
$(NANO_KEY): $(B)/mkkeys $(wildcard $(KEYS_DIR)/gate_vmm0.seed)
	@mkdir -p $(B)/gen/keys
	$(Q)$(B)/mkkeys $(B)/gen/keys $(KEYS_DIR) gate_vmm0
	@touch $@

# El VMM: fuentes propias con las advertencias propias (las cabeceras de libvmm traen
# funciones static sin usar), más libvmm, lwIP y la apertura de cápsulas.
VMM_SRC := vmm split_tcp guest_link guest_console guest_vtimer tunnel_filter
VMM_OBJ := $(patsubst %,$(O)/execution/sothyper/%.o,$(VMM_SRC))
$(O)/execution/sothyper/%.o: execution/sothyper/%.c $(CONTRACT_H) $(NANO_KEY)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -Wno-unused-function -Wno-sign-compare -Wno-missing-field-initializers $(VMM_DEFS) $(VMM_LWIP_INC) -Imercury/capsules -I$(B)/gen/keys -c -o $@ $<
$(NANO)/sothyper_vmm.elf: $(VMM_OBJ) $(NANO)/images.o $(LIBVMM_OBJ) $(VMM_LWIP_OBJ) $(CAPS_OPEN_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# mercury_gate para este perfil: mismo gate.c, sella para el enlace gate -> vmm0.
$(NANO)/obj/gate.o: mercury/gate/gate.c $(CONTRACT_H) $(NANO_KEY)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -Imercury/capsules -I$(B)/gen/keys -DGATE_LINK_SK_HEADER='"gate_vmm0_sk.h"' \
	    -DGATE_SLOT_NODE_NAME='"sotos/slot/vmm0"' -DGATE_WITHOUT_OBSERVERS -c -o $@ $<
$(NANO)/mercury_gate_nanovm.elf: $(NANO)/obj/gate.o $(CAPS_SEAL_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# sotsh_orch para este perfil: mismas fuentes, manifiesto generado de su propio SDF.
NANO_SDF := system/clementina_nanovm.system
$(NANO)/gen/sdf_manifest.h: $(NANO_SDF) tools/gen_manifest.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/gen_manifest.py $< $@ sotsh_orch
NANO_SOTSH_OBJ := $(NANO)/obj/sotsh_main.o $(NANO)/obj/sotsh_history.o $(NANO)/obj/orch.o
$(NANO)/obj/sotsh_main.o: userland/sotsh/main.c
$(NANO)/obj/sotsh_history.o: userland/sotsh/history.c
$(NANO)/obj/orch.o: core/orch/orch.c
$(NANO_SOTSH_OBJ): $(NANO)/gen/sdf_manifest.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) -I$(NANO)/gen $(CFLAGS) -c -o $@ $(filter %.c,$^)
$(NANO)/sotsh_orch_nanovm.elf: $(NANO_SOTSH_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(NANO)/serial_term.elf: $(O)/drivers/serial_term/serial_term.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

NANO_ELFS := $(NANO)/sothyper_vmm.elf $(NANO)/mercury_gate_nanovm.elf $(NANO)/sotsh_orch_nanovm.elf $(NANO)/serial_term.elf \
             $(addprefix $(B)/,timer_driver.elf virtio_net_drv.elf net_virt_rx.elf net_virt_tx.elf net_copy.elf net_stack.elf)
$(NANO)/loader.img: $(NANO_ELFS) $(NANO_SDF)
	$(SDK)/bin/microkit $(NANO_SDF) --search-path $(NANO) $(B) --board $(BOARD) --config $(CONFIG) \
	    -o $@ -r $(NANO)/report.txt
$(B)/host/tunnel_filter_test: tests/host/tunnel_filter_test.c execution/sothyper/tunnel_filter.c execution/sothyper/tunnel_filter.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -Wall -Wextra -Iexecution/sothyper -o $@ $(filter %.c,$^)
nanovm: $(NANO)/loader.img $(B)/host/tunnel_filter_test
# El serie es la consola del operador (sotsh). El cliente Modbus entra por 127.0.0.1:15020.
run-nanovm: $(NANO)/loader.img
	$(QEMU) -machine virt,virtualization=on -cpu cortex-a53 -m size=2G -nographic -serial mon:stdio \
	    -global virtio-mmio.force-legacy=false \
	    -device loader,file=$<,addr=0x70000000,cpu-num=0 \
	    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:15020-:502 \
	    -device virtio-net-device,netdev=n0,bus=virtio-mmio-bus.8

QEMU := qemu-system-aarch64
QEMU_BASE := -machine virt,virtualization=on -cpu cortex-a53 -m size=2G \
    -global virtio-mmio.force-legacy=false \
    -device loader,file=$(B)/loader.img,addr=0x70000000,cpu-num=0 \
    -device virtio-gpu-device,bus=virtio-mmio-bus.31,edid=off,blob=off,max_outputs=1,indirect_desc=off,event_idx=off \
    -device virtio-keyboard-device,bus=virtio-mmio-bus.0 \
    -device virtio-tablet-device,bus=virtio-mmio-bus.1 \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:15020-:502 \
    -device virtio-net-device,netdev=n0,bus=virtio-mmio-bus.8

run: $(B)/loader.img
	$(QEMU) $(QEMU_BASE) -serial mon:stdio

# ---- pruebas ----
CAPS_SRC := $(patsubst %,mercury/capsules/%.c,sha256 ed25519 node_id capsule_open capsule_seal)
$(B)/host/capsule_intake_test: tests/host/capsule_intake_test.c execution/lucas/capsule_intake.c $(CAPS_SRC) $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Imercury/capsules -Iexecution/lucas -I$(B)/gen -o $@ $(filter %.c,$^)
$(B)/host/capsule_test: tests/host/capsule_test.c $(CAPS_SRC) $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Imercury/capsules -I$(B)/gen -o $@ $(filter %.c,$^)
$(B)/host/loader_test: tests/host/loader_test.c execution/lucas/guest_loader.c
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -Wall -Wextra -Iexecution/lucas -o $@ $^
$(B)/host/ring_test: tests/host/ring_test.c core/ipc_contracts/include/sot/ring.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -Wall -Wextra -Icore/ipc_contracts/include -o $@ $<
COMP_PURE := $(patsubst %,userland/compositor/%.c,scene decor wl_server)
$(B)/host/compositor_test: tests/host/compositor_test.c $(COMP_PURE) $(wildcard userland/compositor/*.h)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Iuserland/compositor -Iuserland/libsotui \
	    -o $@ tests/host/compositor_test.c $(COMP_PURE)
# El mapa de teclado del puente entra al binario como una cadena generada de su .xkb.
$(B)/gen/wb_keymap.h: userland/wayland_bridge/keymap.xkb tools/txt2c.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/txt2c.py $< $@ wb_keymap_text
$(B)/host/bridge_test: tests/host/bridge_test.c userland/wayland_bridge/bridge.c userland/compositor/wl_server.c \
                       userland/wayland_bridge/bridge.h userland/compositor/wl_server.h $(B)/gen/wb_keymap.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Iuserland/compositor -Iuserland/wayland_bridge \
	    -I$(B)/gen -o $@ $(filter %.c,$^)
# wayland_bridge alojado en un proceso del host, para clientes Wayland reales.
$(B)/host/bridge_host: tests/host/bridge_host.c userland/wayland_bridge/bridge.c userland/compositor/wl_server.c \
                       userland/wayland_bridge/bridge.h userland/compositor/wl_server.h $(B)/gen/wb_keymap.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Iuserland/compositor -Iuserland/wayland_bridge \
	    -I$(B)/gen -o $@ $(filter %.c,$^)
$(B)/host/guest_shm_test: tests/host/guest_shm_test.c execution/lucas/guest_shm.c execution/lucas/guest_loader.c \
                          execution/lucas/guest_shm.h execution/lucas/guest_loader.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Iexecution/lucas -o $@ $(filter %.c,$^)
host-tests: $(B)/host/capsule_test $(B)/host/capsule_intake_test $(B)/host/loader_test $(B)/host/ring_test $(B)/host/compositor_test \
            $(B)/host/bridge_test $(B)/host/bridge_host $(B)/host/guest_shm_test \
            $(B)/guest/modbus_server.elf $(B)/guest/wl_demo.elf
test: all nanovm host-tests
	tests/run_all.sh
test-quick: all host-tests
	tests/run_all.sh --quick

clean:
	rm -rf $(B)

.PHONY: all run clean nanovm run-nanovm test test-quick host-tests
-include $(shell find $(B) -name '*.d' 2>/dev/null)
