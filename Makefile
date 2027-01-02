# sotOs 1.0 "Clementina" · build de la imagen Microkit y de las pruebas de host.
#
#   make            imagen build/loader.img
#   make run        QEMU con gráficos (ventana)
#   make test       pruebas de host + smoke en QEMU
#   make verify     verificación acotada con CBMC y Kani (antes: third_party/fetch_verify.sh)
#
#   make ARCH=riscv64 [run|test]   lo mismo para rv64gc (QEMU `virt` RISC-V), en build/riscv64/
#
# Lo que depende de la arquitectura o de la máquina (compilador, opciones, driver del
# reloj, línea de QEMU, si hay sotHyper) no está acá: viene de
# system/board/<placa>/board.mk, y las fuentes por arquitectura se eligen con -I. Este
# archivo nombra una arquitectura en dos lugares y en ninguno más: la tabla de placas de
# acá abajo, y la sección de sotHyper, que hoy solo existe para una.
#
# No se usa `sdfgen`: el SDF está escrito a mano y tools/mkcfg genera los blobs
# de configuración de sDDF. Las fuentes de sDDF se compilan desde third_party
# sin modificar.

TP        := $(CURDIR)/third_party/_cache
SDK       ?= $(TP)/microkit-sdk-2.3.0
SDDF      := $(TP)/sddf
LIBVMM    := $(TP)/libvmm

# La arquitectura elige la placa; la placa trae todo lo demás. La primera de la tabla es
# la que se construye si no se pide otra.
BOARDS    := aarch64=qemu_virt_aarch64 riscv64=qemu_virt_riscv64
ARCHS     := $(foreach pair,$(BOARDS),$(firstword $(subst =, ,$(pair))))
DEFAULT_ARCH := $(firstword $(ARCHS))
ARCH      ?= $(DEFAULT_ARCH)
BOARD_OF  := $(patsubst $(ARCH)=%,%,$(filter $(ARCH)=%,$(BOARDS)))
ifeq ($(BOARD_OF),)
$(error ARCH=$(ARCH) no tiene placa: las que hay son $(BOARDS))
endif
BOARD_SRC := system/board/$(BOARD_OF)
include $(BOARD_SRC)/board.mk
GCCBIN    := $(TP)/$(TOOLCHAIN)/bin
export RUSTUP_HOME := $(TP)/rustup
export CARGO_HOME  := $(TP)/cargo
RUSTC     := $(TP)/cargo/bin/rustc

CONFIG    ?= debug
BOARD_DIR := $(SDK)/board/$(BOARD)/$(CONFIG)
# La arquitectura por defecto conserva build/ (es donde lo buscan las pruebas y la
# documentación de siempre); cualquier otra va a build/<arquitectura>/, con sus propios
# objetos y pruebas.
B         := $(if $(filter $(DEFAULT_ARCH),$(ARCH)),build,build/$(ARCH))
O         := $(B)/obj

CC      := $(GCCBIN)/$(CROSS)gcc
LD      := $(GCCBIN)/$(CROSS)ld $(ARCH_LDFLAGS)
AR      := $(GCCBIN)/$(CROSS)ar
OBJCOPY := $(GCCBIN)/$(CROSS)objcopy
HOSTCC  ?= cc
# make V=1 muestra los comandos completos
Q := $(if $(V),,@)

INC := -I$(BOARD_DIR)/include -I$(SDDF)/include -I$(SDDF)/include/microkit \
       -I$(SDDF)/include/sddf/util/custom_libc \
       -Icore/ipc_contracts/include -Isystem/include -I$(BOARD_SRC) -Iuserland/libsotui -Icore/orch -I$(B)/gen
CFLAGS := $(ARCH_CFLAGS) -ffreestanding -fno-stack-protector -g -O2 \
          -Wall -Wextra -Wno-unused-parameter -MD $(INC)
# Las fuentes de terceros se compilan con sus propias advertencias, no las nuestras.
TPCFLAGS := $(ARCH_CFLAGS) -ffreestanding -fno-stack-protector -g -O2 -Wall \
            -Wno-unused-function -MD $(INC)
LDFLAGS := -L$(BOARD_DIR)/lib
LIBS    := --start-group -lmicrokit -Tmicrokit.ld $(B)/libsddf_util_debug.a --end-group

IMAGES := virtio_input_drv.elf virtio_gpu_drv.elf z_core.elf z_wm.elf sotos_term.elf sotsh_orch.elf \
          timer_driver.elf virtio_net_drv.elf net_virt_rx.elf net_virt_tx.elf net_copy.elf net_stack.elf mercury_gate.elf \
          lucas_slot.elf lucas_slot2.elf sotbox_stub.elf mercury_shadow.elf twin_slot.elf twin_slot2.elf \
          lucas_slot3.elf twin_slot3.elf lucas_slot5.elf \
          sot_launcher.elf mercury_ui.elf \
          virtio_blk_drv.elf sotfs.elf shadow_tick.elf sot_trace.elf sot_web.elf $(if $(HAS_SOTHYPER),sothyper_vmm.elf) $(if $(HAS_DAVE),dave_slot.elf dave_slot6.elf twin_dave6.elf)
ELFS   := $(addprefix $(B)/,$(IMAGES))

all: $(B)/loader.img

$(SDK)/bin/microkit:
	third_party/fetch.sh

# ---- libsddf_util (printf de depuración + libc mínima de sDDF) ----
UTIL_C   := cache printf assert bitarray fsmalloc putchar_debug custom_libc/libc
UTIL_OBJ := $(patsubst %,$(O)/sddf_util/%.o,$(UTIL_C)) \
            $(patsubst %,$(O)/sddf_util/arch/%.o,$(SDDF_LIBC_ASM) $(SDDF_LIBC_C))
SDDF_LIBC := $(SDDF)/util/custom_libc/$(ARCH)
$(O)/sddf_util/%.o: $(SDDF)/util/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -c -o $@ $<
$(O)/sddf_util/arch/%.o: $(SDDF_LIBC)/%.S
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -I$(SDDF_LIBC) -c -o $@ $<
$(O)/sddf_util/arch/%.o: $(SDDF_LIBC)/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -I$(SDDF_LIBC) -c -o $@ $<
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
$(O)/sddf_gpu_virtio.o: $(SDDF)/drivers/gpu/virtio/gpu.c userland/zserver/gpu_config.h $(B)/compat/sddf/virtio/virtio.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) $(GPU_DRV_CFLAGS) -I$(B)/compat -Iuserland/zserver -I$(SDDF)/drivers/gpu/virtio -c -o $@ $<

# ---- regla genérica para fuentes propias ----
$(O)/%.o: %.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -c -o $@ $<

# ---- blobs de configuración de sDDF ----
$(B)/mkcfg: tools/mkcfg/mkcfg.c tools/mkcfg/mkcfg_net.inc system/include/layout.h $(BOARD_SRC)/board_layout.h
	@mkdir -p $(B)/cfg
	$(Q)$(HOSTCC) -O1 -Wall -Itools/mkcfg -I$(SDDF)/include -Isystem/include -I$(BOARD_SRC) -o $@ $<
$(B)/cfg/.stamp: $(B)/mkcfg
	$(B)/mkcfg $(B)/cfg && touch $@

# ---- PDs ----
$(B)/virtio_input_drv.elf: $(O)/drivers/virtio_input/virtio_input.o $(O)/virtio_mmio.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(Q)$(OBJCOPY) --update-section .device_resources=$(B)/cfg/virtio_input_drv.device_resources $@

# Donde el SDF no puede darle al driver la dirección de sus registros (board.mk explica
# por qué), se enlaza con él la definición de esa variable.
$(B)/virtio_gpu_drv.elf: $(O)/sddf_gpu_virtio.o $(if $(GPU_REGS_FROM_BUILD),$(O)/drivers/virtio_gpu_regs/regs_base.o) \
                         $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# Z Server (v1.1): z-core, el mecanismo, y z-wm, la política. z-wm es hijo de z-core, que lo
# reinicia por su punto de entrada: sale de su ELF, y por eso z-core se compila después.
ZWM_OBJ := $(patsubst %,$(O)/userland/zserver/%.o,wm_main wm scene)
$(B)/z_wm.elf: $(ZWM_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/gen/z_wm_entry.h: $(B)/z_wm.elf
	@mkdir -p $(dir $@)
	$(Q)printf '/* Generado del ELF de z-wm: donde arranca. */\n#define Z_WM_ENTRY %sull\n' \
	    "$$($(GCCBIN)/$(CROSS)readelf -h $< | awk '/Entry point/ { print $$4 }')" > $@
ZCORE_OBJ := $(patsubst %,$(O)/userland/zserver/%.o,core_main gpu_backend scene decor wl_server zsurface zscene zcapture zclip)
$(O)/userland/zserver/core_main.o: $(B)/gen/z_wm_entry.h
$(B)/z_core.elf: $(ZCORE_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

UI_OBJ := $(O)/userland/libsotui/wlc.o $(O)/userland/libsotui/vt.o

# ---- red: componentes de sDDF sin modificar + blobs de mkcfg ----
CFG = $(Q)$(OBJCOPY) --update-section .$(2)=$(B)/cfg/$(1).$(2) $@
$(O)/sddf/%.o: $(SDDF)/%.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(TPCFLAGS) -I$(SDDF)/drivers/network/virtio/common -c -o $@ $<
$(B)/timer_driver.elf: $(O)/sddf/drivers/timer/$(SDDF_TIMER)/timer.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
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

# ---- disco: driver virtio-blk de sDDF sin modificar + sotfs (core/sotfs) ----
$(B)/virtio_blk_drv.elf: $(O)/sddf/drivers/blk/virtio/block.o $(O)/virtio_mmio.o $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,virtio_blk_drv,device_resources)
	$(call CFG,virtio_blk_drv,blk_driver_config)
# sotDB dentro de sotfs: el motor (core/sotdb/src, Rust sin `unsafe`) y su borde con C
# (core/sotdb/ffi) salen en una biblioteca estática, con las mismas opciones con que se prueba
# el motor en el host salvo las aserciones de depuración: los desbordes aritméticos siguen
# siendo pánico, no vuelta al cero. Hay tres variantes: la del sistema, la del sistema con la
# sonda de pánico (para tests/sotdb_faults_qemu.py) y la del host con la sonda (store_test).
SOTDB_SRC     := $(wildcard core/sotdb/src/*.rs)
SOTDB_FFI_SRC := $(wildcard core/sotdb/ffi/*.rs)
SOTDB_RUSTC    = $(RUSTC) --edition 2021 -D warnings -C opt-level=2 -C overflow-checks=on -C panic=abort
# $(1): directorio de salida. $(2): opciones del destino. $(3): opciones propias del borde.
define SOTDB_FFI
$(1)/libsotdb.rlib: $$(SOTDB_SRC)
	@mkdir -p $(1)
	$$(Q)$$(SOTDB_RUSTC) $(2) --crate-type rlib --crate-name sotdb core/sotdb/src/lib.rs -o $$@
$(1)/libsotdb_ffi.a: $$(SOTDB_FFI_SRC) $(1)/libsotdb.rlib
	$$(Q)$$(SOTDB_RUSTC) $(2) $(3) --crate-type staticlib --crate-name sotdb_ffi core/sotdb/ffi/sotdb_ffi.rs \
	    --extern sotdb=$(1)/libsotdb.rlib -o $$@
endef
$(eval $(call SOTDB_FFI,$(B)/sotdb_ffi,--target $(RUST_TARGET),))
$(eval $(call SOTDB_FFI,$(B)/probe/sotdb_ffi,--target $(RUST_TARGET),--cfg sotdb_panic_probe))
$(eval $(call SOTDB_FFI,$(B)/host/sotdb_ffi,,--cfg sotdb_panic_probe))

SOTFS_CFLAGS := -Imercury/capsules -Icore/sotdb/ffi -I$(B)/gen/keys
# Firma los paquetes de evidencia (sot/export.h): enlaza Ed25519 y es el único con la semilla `sotfs`.
SOTFS_OBJ := $(patsubst %,$(O)/core/sotfs/%.o,sotfs_pd sotfs store crc64) $(O)/mercury/capsules/sha256.o \
             $(O)/mercury/capsules/ed25519.o
$(O)/core/sotfs/%.o: CFLAGS += $(SOTFS_CFLAGS)
$(B)/sotfs.elf: $(SOTFS_OBJ) $(B)/sotdb_ffi/libsotdb_ffi.a $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) --gc-sections $(filter %.o,$^) $(B)/sotdb_ffi/libsotdb_ffi.a $(LIBS) -o $@
# sotTrace (v1.3): el PD que junta los registros de eventos en uno solo, numerado y encadenado con SHA-256.
$(O)/core/sottrace/%.o: CFLAGS += -Imercury/capsules
$(B)/sot_trace.elf: $(O)/core/sottrace/trace_pd.o $(O)/core/sottrace/trace.o $(O)/mercury/capsules/sha256.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) --gc-sections $(filter %.o,$^) $(LIBS) -o $@
# sotWeb (v1.5): el panel web del operador. La página (tres archivos) y el mapa de capacidades,
# generado del SDF, van dentro del ELF: no baja nada de ningún lado.
WEB_UI := userland/sotweb/ui/index.html userland/sotweb/ui/app.css userland/sotweb/ui/app.js
$(B)/gen/web_caps.json: $(SDF) tools/gen_webcaps.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/gen_webcaps.py $< $@
$(O)/userland/sotweb/assets.o: userland/sotweb/assets.S $(WEB_UI) $(B)/gen/web_caps.json
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DWEB_INDEX_PATH='"userland/sotweb/ui/index.html"' -DWEB_CSS_PATH='"userland/sotweb/ui/app.css"' \
	    -DWEB_JS_PATH='"userland/sotweb/ui/app.js"' -DWEB_CAPS_PATH='"$(B)/gen/web_caps.json"' -c -o $@ $<
$(O)/userland/sotweb/%.o: CFLAGS += -Imercury/capsules
$(B)/sot_web.elf: $(O)/userland/sotweb/sot_web.o $(O)/userland/sotweb/web_http.o $(O)/userland/sotweb/assets.o \
                  $(O)/mercury/capsules/sha256.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) --gc-sections $(filter %.o,$^) $(LIBS) -o $@
# La imagen de prueba del pánico: el mismo sistema, con un sotfs que al recibir `fs verify`
# provoca un pánico del motor de sotDB. No es la imagen que se usa ni la que se distribuye.
$(O)/core/sotfs/sotfs_pd_probe.o: core/sotfs/sotfs_pd.c
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(SOTFS_CFLAGS) -DSOTFS_PANIC_PROBE -c -o $@ $<
$(B)/probe/sotfs.elf: $(O)/core/sotfs/sotfs_pd_probe.o $(filter-out %/sotfs_pd.o,$(SOTFS_OBJ)) $(B)/probe/sotdb_ffi/libsotdb_ffi.a \
                      $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) --gc-sections $(filter %.o,$^) $(B)/probe/sotdb_ffi/libsotdb_ffi.a $(LIBS) -o $@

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
$(O)/drivers/net_stack/net_stack.o $(O)/drivers/net_stack/web_lane.o: CFLAGS += $(LWIP_INC) -Wno-sign-compare
$(B)/net_stack.elf: $(O)/drivers/net_stack/net_stack.o $(O)/drivers/net_stack/persona.o $(O)/drivers/net_stack/web_lane.o $(LWIP_OBJ) $(B)/libsddf_util_debug.a $(B)/cfg/.stamp
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
	$(call CFG,net_stack,net_client_config)
	$(call CFG,net_stack,timer_client_config)
	$(call CFG,net_stack,lib_sddf_lwip_config)

# ---- Mercury ----
# comic-rs (heredado de MercuriOS) se compila para el host y genera los reconocedores C.
$(B)/comic-rs: $(wildcard mercury/langsec/comic-rs/src/*)
	@mkdir -p $(B)
	$(Q)$(RUSTC) -O --edition 2021 -D warnings mercury/langsec/comic-rs/src/main.rs -o $@
CONTRACTS := modbus_tcp_request modbus_tcp_response mcp1_envelope dnp3_request dnp3_response resp_request resp_reply \
             http_request http_response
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
LINKS    := gate_slot0 gate_slot1 gate_slot2 gate_slot3 gate_slot4 gate_slot5 gate_slot6 shadow_twin0 shadow_twin2 shadow_twin3 shadow_twin6 \
            images sotfs
KEYS_DIR ?= keys
# El nombre del sello lleva la lista de enlaces: agregar uno regenera las cabeceras.
empty :=
space := $(empty) $(empty)
KEY_H    := $(B)/gen/keys/.stamp-$(subst $(space),-,$(LINKS))
$(B)/mkkeys: tools/mkkeys.c mercury/capsules/ed25519.c mercury/capsules/ed25519.h
	@mkdir -p $(B)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Imercury/capsules -o $@ tools/mkkeys.c mercury/capsules/ed25519.c
$(KEY_H): $(B)/mkkeys $(wildcard $(KEYS_DIR)/*.seed)
	@mkdir -p $(B)/gen/keys
	$(Q)$(B)/mkkeys $(B)/gen/keys $(KEYS_DIR) $(LINKS)
	@touch $@
$(CAPS_SEAL_OBJ) $(O)/mercury/gate/gate.o: $(CONTRACT_H) $(KEY_H)
# sotfs firma la evidencia. La regla está acá, y no con las suyas, porque KEY_H recién existe ahora.
$(O)/core/sotfs/sotfs_pd.o $(O)/core/sotfs/sotfs_pd_probe.o: $(KEY_H)
$(O)/mercury/%.o: CFLAGS += -Imercury/capsules -Imercury/dnp3 -Imercury/resp -I$(B)/gen/keys
# DNP3: la etapa de enlace escrita a mano y la tabla de funciones. Las usan el gate y Shadow Twin.
DNP3_OBJ := $(patsubst %,$(O)/mercury/dnp3/%.o,dnp3_link dnp3_app)
# RESP: la etapa de los largos en decimal, también escrita a mano y también de los dos.
RESP_OBJ := $(O)/mercury/resp/resp_wire.o
GATE_OBJ := $(patsubst %,$(O)/mercury/gate/%.o,gate mrepro session proto_modbus proto_dnp3 proto_resp decoy dnp3_decoy resp_decoy decoy_tables) \
            $(DNP3_OBJ) $(RESP_OBJ)
# HTTP/1.1 estricto (v1.3): la etapa de las líneas y las cabeceras, escrita a mano, sus señuelos y su
# descriptor. Los usa la fila del slot 5 en la tabla de gate.c.
HTTP_OBJ := $(O)/mercury/http/http_wire.o
GATE_OBJ += $(patsubst %,$(O)/mercury/gate/%.o,proto_http http_decoy http_decoy_tables) $(HTTP_OBJ)
$(O)/mercury/%.o: CFLAGS += -Imercury/http
$(GATE_OBJ): $(CONTRACT_H) $(KEY_H)
$(B)/mercury_gate.elf: $(GATE_OBJ) $(CAPS_SEAL_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# ---- Shadow Twin: oráculo (comic-vm en Rust) + gemelo (otro slot LucAs) ----
$(B)/libmc_cvm.a: mercury/shadow_twin/cvm_ffi.rs $(wildcard mercury/langsec/cvm/*.rs)
	$(Q)COMIC_VM=$(CURDIR)/mercury/langsec/cvm/mod.rs $(RUSTC) --edition 2021 --target $(RUST_TARGET) \
	    --crate-type staticlib -C opt-level=2 -C panic=abort -D warnings $< -o $@
$(O)/mercury/shadow_twin/contract_image.o: mercury/shadow_twin/contract_image.S $(B)/gen/modbus_tcp_request.cvm1 \
                                          $(B)/gen/dnp3_request.cvm1 $(B)/gen/resp_request.cvm1 $(B)/gen/http_request.cvm1
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DMODBUS_CVM1_PATH='"$(B)/gen/modbus_tcp_request.cvm1"' \
	    -DDNP3_CVM1_PATH='"$(B)/gen/dnp3_request.cvm1"' -DRESP_CVM1_PATH='"$(B)/gen/resp_request.cvm1"' \
	    -DHTTP_CVM1_PATH='"$(B)/gen/http_request.cvm1"' -c -o $@ $<
# Un descriptor de auditoría por protocolo (audit.h); los de DNP3 y RESP usan la misma etapa previa que el gate.
SHADOW_OBJ := $(patsubst %,$(O)/mercury/shadow_twin/%.o,shadow audit_modbus audit_dnp3 audit_resp audit_http contract_image) \
              $(DNP3_OBJ) $(RESP_OBJ) $(HTTP_OBJ)
$(SHADOW_OBJ): $(CONTRACT_H) $(KEY_H)
$(B)/mercury_shadow.elf: $(SHADOW_OBJ) $(CAPS_SEAL_OBJ) \
                         $(B)/libmc_cvm.a $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) --gc-sections $(filter %.o,$^) $(B)/libmc_cvm.a $(LIBS) -o $@
# El tiempo del watchdog del gemelo: un PD cuyo período de planificación es el tick.
$(B)/shadow_tick.elf: $(O)/mercury/shadow_twin/tick.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# ---- slot lucAs: programa Linux invitado + servidor de ABI ----
# El invitado es un ejecutable Linux estático de la arquitectura del build: libmodbus sin
# modificar + una libc mínima sobre syscalls de Linux. Lo que cambia con la arquitectura es
# cómo se hace una llamada y cómo arranca el proceso: $(GUEST)/arch/$(ARCH)/. Antes de compilar
# se compara cada archivo de libmodbus con la lista de hashes heredada de MercuriOS.
GUEST   := execution/lucas/guest
MODBUS  := $(TP)/libmodbus-3.1.10
GUEST_ARCH := $(GUEST)/arch/$(ARCH)
GCFLAGS := $(GUEST_ARCH_CFLAGS) -ffreestanding -fno-builtin -fno-pic -fno-stack-protector -O2 -nostdinc \
           -isystem $(shell $(CC) -print-file-name=include) -idirafter $(GUEST)/compat -I$(GUEST)/include -I$(MODBUS)/src \
           -I$(GUEST_ARCH)
GUEST_OBJ := $(patsubst %,$(B)/guest/%.o,modbus modbus-tcp modbus-data linux_libc modbus_server crt0)
$(B)/guest/.libmodbus-ok: $(GUEST)/libmodbus-3.1.10.sha256
	@mkdir -p $(B)/guest
	$(Q)cd $(MODBUS) && sha256sum --quiet -c $(CURDIR)/$<
	$(Q)touch $@
$(B)/guest/%.o: $(MODBUS)/src/%.c $(B)/guest/.libmodbus-ok
	$(Q)$(CC) $(GCFLAGS) -w -c -o $@ $<
$(B)/guest/%.o: $(GUEST)/%.c $(B)/guest/.libmodbus-ok
	$(Q)$(CC) $(GCFLAGS) -Wall -Wextra -I$(GUEST) -c -o $@ $<
$(B)/guest/crt0.o: $(GUEST_ARCH)/crt0.S
	@mkdir -p $(B)/guest
	$(Q)$(CC) $(GCFLAGS) -c -o $@ $<
$(B)/guest/modbus_server.elf: $(GUEST_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(GUEST_OBJ) -o $@
# Segundo programa Linux: un cliente Wayland de socket, con la misma libc mínima. Usa las
# primitivas de dibujo de libsotui, que son cabeceras puras. Corre dentro de la nanoVM.
WLDEMO_OBJ := $(patsubst %,$(B)/guest/%.o,wl_demo linux_libc crt0)
$(B)/guest/wl_demo.o: GCFLAGS += -Iuserland/libsotui
$(B)/guest/wl_demo.elf: $(WLDEMO_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(WLDEMO_OBJ) -o $@

# Tercer programa Linux: el proxy Wayland que corre dentro del invitado de la nanoVM
# (execution/sothyper/guest/wl_proxy.c), con la misma libc mínima.
WLPROXY_OBJ := $(patsubst %,$(B)/guest/%.o,wl_proxy linux_libc crt0)
$(B)/guest/wl_proxy.o: execution/sothyper/guest/wl_proxy.c execution/sothyper/wl_tunnel_proto.h $(B)/guest/.libmodbus-ok
	$(Q)$(CC) $(GCFLAGS) -Wall -Wextra -I$(GUEST) -Iexecution/sothyper -c -o $@ $<
$(B)/guest/wl_proxy.elf: $(WLPROXY_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(WLPROXY_OBJ) -o $@

# Cuarto programa Linux: la estación remota DNP3 del slot 2. opendnp3 2.0.1 sin modificar (su
# enlace, su transporte y su outstation; la lista está en dnp3/opendnp3_sources.mk) más lo que
# le pide a la plataforma, que es nuestro (dnp3/dnp3_outstation.cpp, dnp3/cxx_support.cpp).
# Es C++ sin excepciones, sin RTTI y sin libstdc++: lo poco de <c...> que opendnp3 incluye lo
# dan las cabeceras de dnp3/cxx/ sobre la misma libc mínima. Antes de compilar se comprueba
# que el árbol de opendnp3 es el commit de pins.lock y no tiene cambios.
OPENDNP3     := $(TP)/opendnp3
OPENDNP3_PIN := $(shell awk '$$1 == "git" && $$2 == "opendnp3" { print $$4 }' third_party/pins.lock)
CXX          := $(GCCBIN)/$(CROSS)g++
include $(GUEST)/dnp3/opendnp3_sources.mk
OPENDNP3_INC := $(OPENDNP3)/cpp/libs/openpal/src $(OPENDNP3)/cpp/libs/opendnp3/src
GCXXFLAGS    := $(GCFLAGS) -std=c++11 -fno-exceptions -fno-rtti -fno-threadsafe-statics -I$(GUEST)/dnp3/cxx
$(B)/guest/.opendnp3-ok: third_party/pins.lock
	@mkdir -p $(B)/guest
	$(Q)[ "$$(git -C $(OPENDNP3) rev-parse HEAD)" = "$(OPENDNP3_PIN)" ] \
	    || { echo "opendnp3 no esta en el commit de pins.lock ($(OPENDNP3_PIN)): correr third_party/fetch.sh" >&2; exit 1; }
	$(Q)[ -z "$$(git -C $(OPENDNP3) status --porcelain --untracked-files=no)" ] \
	    || { echo "opendnp3 tiene cambios locales: third_party no se parchea" >&2; exit 1; }
	$(Q)touch $@
$(B)/guest/opendnp3/%.o: $(OPENDNP3)/cpp/libs/%.cpp $(B)/guest/.opendnp3-ok
	@mkdir -p $(dir $@)
	$(Q)$(CXX) $(GCXXFLAGS) $(addprefix -I,$(OPENDNP3_INC)) -w -c -o $@ $<
$(B)/guest/dnp3/%.o: $(GUEST)/dnp3/%.cpp $(B)/guest/.opendnp3-ok
	@mkdir -p $(dir $@)
	$(Q)$(CXX) $(GCXXFLAGS) $(addprefix -isystem ,$(OPENDNP3_INC)) -Wall -Wextra -c -o $@ $<
DNP3_GUEST_OBJ := $(patsubst %.cpp,$(B)/guest/opendnp3/%.o,$(OPENDNP3_SRC)) \
                  $(patsubst %,$(B)/guest/%.o,dnp3/dnp3_outstation dnp3/cxx_support linux_libc crt0)
$(B)/guest/dnp3_outstation.elf: $(DNP3_GUEST_OBJ) $(GUEST)/link_cxx.ld
	$(Q)$(LD) -static -T $(GUEST)/link_cxx.ld $(DNP3_GUEST_OBJ) -o $@

# Quinto programa Linux: el almacén clave-valor del slot 3. Lee RESP con hiredis 0.14.1 sin
# modificar (read.c y sds.c); el servidor de encima y su memoria son nuestros (resp/). Como con
# opendnp3, antes de compilar se comprueba que el árbol es el commit de pins.lock y no tiene
# cambios. De sds.c se usan cinco funciones: el resto lo descarta el enlazador.
HIREDIS     := $(TP)/hiredis
HIREDIS_PIN := $(shell awk '$$1 == "git" && $$2 == "hiredis" { print $$4 }' third_party/pins.lock)
KV_CFLAGS   := $(GCFLAGS) -ffunction-sections -fdata-sections -I$(GUEST)/resp/include -I$(HIREDIS)
KV_MEMORY   := -Dmalloc=kv_malloc -Dcalloc=kv_calloc -Drealloc=kv_realloc -Dfree=kv_free \
               -include $(GUEST)/resp/include/hiredis_libc.h
$(B)/guest/.hiredis-ok: third_party/pins.lock
	@mkdir -p $(B)/guest
	$(Q)[ "$$(git -C $(HIREDIS) rev-parse HEAD)" = "$(HIREDIS_PIN)" ] \
	    || { echo "hiredis no esta en el commit de pins.lock ($(HIREDIS_PIN)): correr third_party/fetch.sh" >&2; exit 1; }
	$(Q)[ -z "$$(git -C $(HIREDIS) status --porcelain --untracked-files=no)" ] \
	    || { echo "hiredis tiene cambios locales: third_party no se parchea" >&2; exit 1; }
	$(Q)touch $@
$(B)/guest/hiredis/%.o: $(HIREDIS)/%.c $(B)/guest/.hiredis-ok
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(KV_CFLAGS) $(KV_MEMORY) -w -c -o $@ $<
$(B)/guest/resp/%.o: $(GUEST)/resp/%.c $(GUEST)/resp/include/ctype.h $(B)/guest/.hiredis-ok
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(KV_CFLAGS) -Wall -Wextra -c -o $@ $<
KV_OBJ := $(patsubst %,$(B)/guest/%.o,hiredis/read hiredis/sds resp/kv_server resp/hiredis_support linux_libc crt0)
$(B)/guest/kv_server.elf: $(KV_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static --gc-sections -T $(GUEST)/link.ld $(KV_OBJ) -o $@

# Sexto programa Linux (v1.3): un servidor HTTP/1.1 mínimo, nuestro, para el slot que hable HTTP.
# Sin bibliotecas de terceros: la libc mínima y nada más.
$(B)/guest/http/%.o: $(GUEST)/http/%.c $(B)/guest/.libmodbus-ok
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(GCFLAGS) -Wall -Wextra -I$(GUEST) -c -o $@ $<
HTTP_GUEST_OBJ := $(patsubst %,$(B)/guest/%.o,http/http_server linux_libc crt0)
$(B)/guest/http_server.elf: $(HTTP_GUEST_OBJ) $(GUEST)/link.ld
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(HTTP_GUEST_OBJ) -o $@

$(O)/execution/lucas/guest_image.o: execution/lucas/guest_image.S $(B)/guest/modbus_server.elf
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(B)/guest/modbus_server.elf"' -c -o $@ $<
$(O)/execution/lucas/guest_image_dnp3.o: execution/lucas/guest_image.S $(B)/guest/dnp3_outstation.elf
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(B)/guest/dnp3_outstation.elf"' -c -o $@ $<
# wayland_bridge: el traductor entre un cliente Wayland de socket y el compositor. Lo
# aloja el VMM de sotHyper (más abajo); LucAs no lo enlaza.
BRIDGE_OBJ := $(O)/userland/wayland_bridge/bridge.o
$(BRIDGE_OBJ): $(B)/gen/wb_keymap.h
LUCAS_CFLAGS := -Imercury/capsules -I$(B)/gen/keys -Iexecution/lucas/arch/$(ARCH)
$(O)/execution/lucas/%.o: CFLAGS += $(LUCAS_CFLAGS)
$(O)/execution/lucas/lucas.o: $(CONTRACT_H) $(KEY_H)
# Lo que comparten las dos variantes del servidor de ABI (el slot 0 y el gemelo).
LUCAS_COMMON := $(O)/execution/lucas/guest_loader.o $(O)/execution/lucas/capsule_intake.o $(CAPS_OPEN_OBJ) $(UI_OBJ)
$(B)/lucas_slot.elf: $(O)/execution/lucas/lucas.o $(O)/execution/lucas/guest_image.o $(LUCAS_COMMON) \
                     $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El gemelo es el mismo servidor de ABI con otra identidad de cápsulas y menos memoria. Lo que
# tienen en común los gemelos es su par: mercury_shadow.
LUCAS_TWIN := -DSLOT_PEER_NAME='"sotos/pd/mercury_shadow"'
$(O)/execution/lucas/lucas_twin.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) $(LUCAS_TWIN) -DSLOT_NODE_NAME='"sotos/twin/0"' \
	    -DSLOT_GUEST_SIZE=L_TWIN_GUEST_SIZE -DSLOT_LINK_PK_HEADER='"shadow_twin0_pk.h"' -c -o $@ $<
$(B)/twin_slot.elf: $(O)/execution/lucas/lucas_twin.o $(O)/execution/lucas/guest_image.o $(LUCAS_COMMON) \
                    $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El slot 2 y su gemelo: el mismo lucas.c, con el invitado DNP3, el contrato DNP3 en las cápsulas
# y sus propios enlaces. Las opciones de cada variante están juntas acá; lucas.c dice qué es cada una.
LUCAS_DNP3 := -DSLOT_CONTRACT_HEADER='"dnp3_request.h"' -DSLOT_CONTRACT_HASH=DNP3_REQUEST_V2_GRAMMAR_HASH \
              -DSLOT_LABEL='"slot2"' -DSLOT_GUEST_NAME='"dnp3_outstation"'
$(O)/execution/lucas/lucas_slot2.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) $(LUCAS_DNP3) -DSLOT_NODE_NAME='"sotos/slot/2"' \
	    -DSLOT_PEER_NAME='"sotos/pd/mercury_gate"' -DSLOT_GUEST_SIZE=L_GUEST_SIZE \
	    -DSLOT_LINK_PK_HEADER='"gate_slot2_pk.h"' -c -o $@ $<
$(B)/lucas_slot2.elf: $(O)/execution/lucas/lucas_slot2.o $(O)/execution/lucas/guest_image_dnp3.o $(LUCAS_COMMON) \
                      $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(O)/execution/lucas/lucas_twin2.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) $(LUCAS_DNP3) $(LUCAS_TWIN) -DSLOT_NODE_NAME='"sotos/twin/2"' \
	    -DSLOT_GUEST_SIZE=L_TWIN_GUEST_SIZE -DSLOT_LINK_PK_HEADER='"shadow_twin2_pk.h"' -c -o $@ $<
$(B)/twin_slot2.elf: $(O)/execution/lucas/lucas_twin2.o $(O)/execution/lucas/guest_image_dnp3.o $(LUCAS_COMMON) \
                     $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El slot 3 y su gemelo: lo mismo con el almacén clave-valor, el contrato RESP y sin ventana. Su
# programa cabe en poca memoria, así que los dos tienen la misma.
LUCAS_RESP := -DSLOT_CONTRACT_HEADER='"resp_request.h"' -DSLOT_CONTRACT_HASH=RESP_REQUEST_V1_GRAMMAR_HASH \
              -DSLOT_LABEL='"slot3"' -DSLOT_GUEST_NAME='"kv_server"' -DSLOT_GUEST_SIZE=L_SLOT3_GUEST_SIZE
$(O)/execution/lucas/guest_image_resp.o: execution/lucas/guest_image.S $(B)/guest/kv_server.elf
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(B)/guest/kv_server.elf"' -c -o $@ $<
$(O)/execution/lucas/lucas_slot3.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) $(LUCAS_RESP) -DSLOT_NODE_NAME='"sotos/slot/3"' \
	    -DSLOT_PEER_NAME='"sotos/pd/mercury_gate"' -DSLOT_LINK_PK_HEADER='"gate_slot3_pk.h"' \
	    -DSLOT_IMAGE_NUMBER=3 -Icore/image -c -o $@ $<
$(O)/execution/lucas/lucas_twin3.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) $(LUCAS_RESP) $(LUCAS_TWIN) -DSLOT_NODE_NAME='"sotos/twin/3"' \
	    -DSLOT_LINK_PK_HEADER='"shadow_twin3_pk.h"' -c -o $@ $<
$(B)/lucas_slot3.elf $(B)/twin_slot3.elf: $(O)/execution/lucas/guest_image_resp.o $(LUCAS_COMMON) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El slot 3 puede además cargar su programa desde sotDB (sot/image.h): recibe la imagen firmada y
# la verifica. Su gemelo no: corre siempre el del sistema.
IMAGE_OBJ := $(O)/core/image/image_intake.o
$(IMAGE_OBJ): CFLAGS += -Imercury/capsules
$(B)/lucas_slot3.elf: $(O)/execution/lucas/lucas_slot3.o $(IMAGE_OBJ)
$(B)/twin_slot3.elf: $(O)/execution/lucas/lucas_twin3.o
# El slot 5 (v1.3): lo mismo con el servidor HTTP de notas y el contrato HTTP. Sin ventana y sin gemelo.
LUCAS_HTTP := -DSLOT_CONTRACT_HEADER='"http_request.h"' -DSLOT_CONTRACT_HASH=HTTP_REQUEST_V1_GRAMMAR_HASH \
              -DSLOT_LABEL='"slot5"' -DSLOT_GUEST_NAME='"http_server"' -DSLOT_GUEST_SIZE=L_SLOT5_GUEST_SIZE
$(O)/execution/lucas/guest_image_http.o: execution/lucas/guest_image.S $(B)/guest/http_server.elf
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(B)/guest/http_server.elf"' -c -o $@ $<
$(O)/execution/lucas/lucas_slot5.o: execution/lucas/lucas.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) $(LUCAS_CFLAGS) $(LUCAS_HTTP) -DSLOT_NODE_NAME='"sotos/slot/5"' \
	    -DSLOT_PEER_NAME='"sotos/pd/mercury_gate"' -DSLOT_LINK_PK_HEADER='"gate_slot5_pk.h"' -c -o $@ $<
$(B)/lucas_slot5.elf: $(O)/execution/lucas/lucas_slot5.o $(O)/execution/lucas/guest_image_http.o $(LUCAS_COMMON) \
                      $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/sotbox_stub.elf: $(O)/execution/lucas/stub.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# ---- slot dAVE: un programa de Windows + el servidor de su API ----
# El programa es un PE32+ ARM64 de consola que compila el mismo rustc fijado, para el destino
# aarch64-pc-windows-msvc y con el enlazador que trae. No hace falta nada de Microsoft: los
# imports salen de los nombres (raw-dylib). Con /Brepro el archivo no lleva fecha. Existe donde
# la placa lo declara (HAS_DAVE en board.mk).
DAVE_GUEST := $(B)/guest/gauge.exe
$(B)/guest/gauge2.exe: DAVE_CFG := --cfg gauge_v2
$(DAVE_GUEST) $(B)/guest/gauge2.exe: execution/dave/guest/gauge.rs
	@mkdir -p $(dir $@)
	$(Q)$(RUSTC) --edition 2021 -D warnings -A non_snake_case --target aarch64-pc-windows-msvc -C panic=abort -C opt-level=2 \
	    --check-cfg "cfg(gauge_v2)" $(DAVE_CFG) \
	    -C linker=rust-lld -C link-arg=/entry:mainCRTStartup -C link-arg=/subsystem:console -C link-arg=/nodefaultlib \
	    -C link-arg=/debug:none -C link-arg=/Brepro $< -o $@
# El segundo programa de Windows (v1.4): un micro-servicio HTTP, para el slot 6. Mismas opciones.
DAVE_HTTPD := $(B)/guest/httpd.exe
$(DAVE_HTTPD): execution/dave/guest/httpd.rs
	@mkdir -p $(dir $@)
	$(Q)$(RUSTC) --edition 2021 -D warnings -A non_snake_case --target aarch64-pc-windows-msvc -C panic=abort -C opt-level=2 \
	    -C linker=rust-lld -C link-arg=/entry:mainCRTStartup -C link-arg=/subsystem:console -C link-arg=/nodefaultlib \
	    -C link-arg=/debug:none -C link-arg=/Brepro $< -o $@
ifneq ($(HAS_DAVE),)
$(O)/execution/dave/%.o: CFLAGS += -Imercury/capsules -Iexecution/lucas -Icore/image -I$(B)/gen/keys
$(O)/execution/dave/dave.o: $(CONTRACT_H) $(KEY_H)
$(O)/execution/dave/guest_image.o: execution/lucas/guest_image.S $(DAVE_GUEST)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(DAVE_GUEST)"' -c -o $@ $<
$(B)/dave_slot.elf: $(patsubst %,$(O)/execution/dave/%.o,dave pe_image slot_link guest_image) $(O)/execution/lucas/capsule_intake.o \
                    $(IMAGE_OBJ) $(CAPS_OPEN_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
# El slot 6 y su gemelo (v1.4): el mismo dave.c con el servicio HTTP, su contrato, su puerto, sus
# argumentos y su entorno. El gemelo cambia el par y la clave, como los de LucAs.
DAVE_HTTP := -DDAVE_LABEL='"slot6"' -DDAVE_NUMBER=6 -DDAVE_CONTRACT_HEADER='"http_request.h"' \
             -DDAVE_CONTRACT_HASH=HTTP_REQUEST_V1_GRAMMAR_HASH -DDAVE_GUEST_SIZE=L_SLOT6_GUEST_SIZE -DDAVE_PORT=L_SLOT6_PORT \
             -DDAVE_COMMAND_LINE='"httpd.exe --name planta --port 8081"' -DDAVE_ENVIRONMENT='"SOTOS_SLOT=6\0SOTOS_ROL=produccion\0"'
$(O)/execution/dave/dave_slot6.o: execution/dave/dave.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -Imercury/capsules -Iexecution/lucas -Icore/image -I$(B)/gen/keys $(DAVE_HTTP) \
	    -DDAVE_NODE_NAME='"sotos/slot/6"' -DDAVE_LINK_PK_HEADER='"gate_slot6_pk.h"' -c -o $@ $<
$(O)/execution/dave/dave_twin6.o: execution/dave/dave.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -Imercury/capsules -Iexecution/lucas -Icore/image -I$(B)/gen/keys $(DAVE_HTTP) \
	    -DDAVE_NODE_NAME='"sotos/twin/6"' -DDAVE_PEER_NAME='"sotos/pd/mercury_shadow"' -DDAVE_LINK_PK_HEADER='"shadow_twin6_pk.h"' -c -o $@ $<
$(O)/execution/dave/guest_image_httpd.o: execution/lucas/guest_image.S $(DAVE_HTTPD)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -DGUEST_IMAGE_PATH='"$(DAVE_HTTPD)"' -c -o $@ $<
DAVE_HTTP_COMMON := $(patsubst %,$(O)/execution/dave/%.o,pe_image slot_link guest_image_httpd) $(O)/execution/lucas/capsule_intake.o \
                    $(IMAGE_OBJ) $(CAPS_OPEN_OBJ) $(B)/libsddf_util_debug.a
$(B)/dave_slot6.elf: $(O)/execution/dave/dave_slot6.o $(DAVE_HTTP_COMMON)
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/twin_dave6.elf: $(O)/execution/dave/dave_twin6.o $(DAVE_HTTP_COMMON)
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
endif

$(B)/sotos_term.elf: $(O)/userland/sotos-term/main.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(B)/sot_launcher.elf: $(O)/userland/sot-launcher/main.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/mercury_ui.elf: $(O)/userland/mercury-ui/main.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# El manifiesto que usa sotsh sale del mismo SDF que reparte las capacidades.
$(B)/gen/sdf_manifest.h: $(SDF) tools/gen_manifest.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/gen_manifest.py $< $@ sotsh_orch
SOTSH_OBJ := $(O)/userland/sotsh/main.o $(O)/userland/sotsh/history.o $(O)/core/orch/orch.o $(O)/core/orch/image_load.o
$(O)/userland/sotsh/main.o: CFLAGS += -Imercury/capsules
$(SOTSH_OBJ): $(B)/gen/sdf_manifest.h
$(B)/sotsh_orch.elf: $(SOTSH_OBJ) $(O)/mercury/capsules/sha256.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(B)/loader.img: $(ELFS) $(SDF)
	$(SDK)/bin/microkit $(SDF) --search-path $(B) --board $(BOARD) --config $(CONFIG) \
	    -o $@ -r $(B)/report.txt
$(B)/probe/loader.img: $(ELFS) $(B)/probe/sotfs.elf $(SDF)
	$(SDK)/bin/microkit $(SDF) --search-path $(B)/probe $(B) --board $(BOARD) --config $(CONFIG) \
	    -o $@ -r $(B)/probe/report.txt

# La imagen de prueba del slot comprometido: el mismo SDF y los mismos binarios, con un PD hostil
# (tests/hostile/hostile_slot.c) en el lugar de lucas_slot_2. La usa tests/hostile_slot_qemu.py.
$(O)/tests/hostile/%.o: CFLAGS += -Imercury/capsules -Imercury/dnp3
$(B)/hostile/lucas_slot2.elf: $(O)/tests/hostile/hostile_slot.o $(O)/mercury/dnp3/dnp3_link.o $(UI_OBJ) $(B)/libsddf_util_debug.a
	@mkdir -p $(dir $@)
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@
$(B)/hostile/loader.img: $(ELFS) $(B)/hostile/lucas_slot2.elf $(SDF)
	$(SDK)/bin/microkit $(SDF) --search-path $(B)/hostile $(B) --board $(BOARD) --config $(CONFIG) \
	    -o $@ -r $(B)/hostile/report.txt

# ---- sotHyper: el VMM del slot 1 (escritorio) y el perfil sin escritorio (make nanovm) ----
# Un slot nanoVM detrás de Mercury. Reusa del escritorio los ELF de red, el reloj,
# mercury_gate y los blobs de mkcfg tal cual; compila aparte el VMM, la terminal serie
# y sotsh con el manifiesto de este perfil.
#
# Solo existe donde la placa lo declara (HAS_SOTHYPER en board.mk): depende de que libvmm
# y el kernel del SDK soporten invitados en esa arquitectura. Hoy es AArch64 y nada más, y
# por eso esta sección, y solo esta, nombra fuentes de libvmm de una arquitectura. Donde
# no hay sotHyper, `make nanovm` lo dice y el sistema se arma sin el slot 1.
ifneq ($(HAS_SOTHYPER),)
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
                        $(B)/guest/wl_proxy.elf $(B)/guest/wl_demo.elf \
                        execution/sothyper/guest/S45sotbox execution/sothyper/guest/ventana execution/sothyper/guest/havoc.cfg \
                        tools/mkinitrd_overlay.py $(NANO)/apps/.list
	@mkdir -p $(NANO)
	$(Q)python3 tools/mkinitrd_overlay.py $< $@ usr/bin/modbus_server=$(B)/guest/modbus_server.elf:755 \
	    usr/bin/wl_proxy=$(B)/guest/wl_proxy.elf:755 usr/bin/wl_demo=$(B)/guest/wl_demo.elf:755 \
	    etc/init.d/S45sotbox=execution/sothyper/guest/S45sotbox:755 \
	    usr/bin/ventana=execution/sothyper/guest/ventana:755 opt/alpine/etc/havoc.cfg=execution/sothyper/guest/havoc.cfg:644 \
	    $$(cat $(NANO)/apps/.list)
# Los programas de Linux de verdad (paquetes de Alpine fijados en pins.lock), en /opt/alpine del invitado.
APKS := $(wildcard $(TP)/apk-*.apk)
$(NANO)/apps/.list: tools/guest_apps.py $(APKS) third_party/pins.lock
	$(Q)python3 -I tools/guest_apps.py $(NANO)/apps $(APKS)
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

# El VMM: fuentes propias con las advertencias propias (las cabeceras de libvmm traen
# funciones static sin usar), más libvmm, lwIP y la apertura de cápsulas.
VMM_SRC := vmm split_tcp guest_link guest_console guest_vtimer tunnel_filter guest_wl wl_tunnel
VMM_OBJ := $(patsubst %,$(O)/execution/sothyper/%.o,$(VMM_SRC))
$(O)/execution/sothyper/%.o: execution/sothyper/%.c $(CONTRACT_H) $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(CC) $(CFLAGS) -Wno-unused-function -Wno-sign-compare -Wno-missing-field-initializers $(VMM_DEFS) $(VMM_LWIP_INC) -Imercury/capsules -I$(B)/gen/keys -Iuserland/wayland_bridge -c -o $@ $<
# wayland_bridge es el mismo objeto que se prueba en el host: el VMM lo aloja (wl_tunnel.c).
$(B)/sothyper_vmm.elf: $(VMM_OBJ) $(NANO)/images.o $(LIBVMM_OBJ) $(VMM_LWIP_OBJ) $(CAPS_OPEN_OBJ) $(BRIDGE_OBJ) \
                       $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

# sotsh_orch para este perfil: mismas fuentes, manifiesto generado de su propio SDF.
NANO_SDF := system/clementina_nanovm.system
$(NANO)/gen/sdf_manifest.h: $(NANO_SDF) tools/gen_manifest.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/gen_manifest.py $< $@ sotsh_orch
NANO_SOTSH_OBJ := $(NANO)/obj/sotsh_main.o $(NANO)/obj/sotsh_history.o $(NANO)/obj/orch.o $(NANO)/obj/image_load.o
$(NANO)/obj/sotsh_main.o: userland/sotsh/main.c
$(NANO)/obj/sotsh_history.o: userland/sotsh/history.c
$(NANO)/obj/orch.o: core/orch/orch.c
$(NANO)/obj/image_load.o: core/orch/image_load.c
$(NANO_SOTSH_OBJ): $(NANO)/gen/sdf_manifest.h
	@mkdir -p $(dir $@)
	$(Q)$(CC) -I$(NANO)/gen -Imercury/capsules $(CFLAGS) -c -o $@ $(filter %.c,$^)
$(NANO)/sotsh_orch_nanovm.elf: $(NANO_SOTSH_OBJ) $(O)/mercury/capsules/sha256.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

$(NANO)/serial_term.elf: $(O)/drivers/serial_term/serial_term.o $(B)/libsddf_util_debug.a
	$(Q)$(LD) $(LDFLAGS) $(filter %.o,$^) $(LIBS) -o $@

NANO_ELFS := $(NANO)/sotsh_orch_nanovm.elf $(NANO)/serial_term.elf \
             $(addprefix $(B)/,timer_driver.elf virtio_net_drv.elf net_virt_rx.elf net_virt_tx.elf net_copy.elf net_stack.elf \
               mercury_gate.elf sothyper_vmm.elf)
$(NANO)/loader.img: $(NANO_ELFS) $(NANO_SDF)
	$(SDK)/bin/microkit $(NANO_SDF) --search-path $(NANO) $(B) --board $(BOARD) --config $(CONFIG) \
	    -o $@ -r $(NANO)/report.txt
nanovm: $(NANO)/loader.img $(B)/host/tunnel_filter_test
# El serie es la consola del operador (sotsh). El cliente Modbus entra por 127.0.0.1:25020
# (el puerto del slot 1; en este perfil el slot 0 no existe y :502 no tiene a dónde ir).
run-nanovm: $(NANO)/loader.img
	$(QEMU) $(QEMU_MACHINE) $(subst @IMAGE@,$<,$(QEMU_IMAGE)) -nographic -serial mon:stdio \
	    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:15020-:502,hostfwd=tcp:127.0.0.1:25020-:5020 \
	    -device virtio-net-device,netdev=n0,bus=virtio-mmio-bus.$(BUS_NET)
else
nanovm run-nanovm:
	@echo "$(BOARD): no hay sotHyper en esta placa (system/board/$(BOARD)/board.mk); el slot 1 queda ausente"
endif

# El disco de sotFS: una imagen cruda que se crea en blanco la primera vez y después se
# conserva entre corridas de `make run` (ahí está lo persistido). `make clean` la borra.
# Se define antes de QEMU_BASE, que la nombra y se expande en el momento.
SOTFS_IMG ?= $(B)/sotfs.img

# La máquina, cómo se le entrega la imagen y en qué transporte virtio-mmio va cada
# dispositivo salen de board.mk; acá solo está qué dispositivos tiene el sistema.
QEMU_BASE := $(QEMU_MACHINE) $(subst @IMAGE@,$(B)/loader.img,$(QEMU_IMAGE)) \
    -device virtio-gpu-device,bus=virtio-mmio-bus.$(BUS_GPU),edid=off,blob=off,max_outputs=1,indirect_desc=off,event_idx=off \
    -device virtio-keyboard-device,bus=virtio-mmio-bus.$(BUS_KBD) \
    -device virtio-tablet-device,bus=virtio-mmio-bus.$(BUS_TABLET) \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:15020-:502,hostfwd=tcp:127.0.0.1:25020-:5020,hostfwd=tcp:127.0.0.1:35020-:20000,hostfwd=tcp:127.0.0.1:45020-10.0.2.16:6379,hostfwd=tcp:127.0.0.1:55020-10.0.2.17:5030,hostfwd=tcp:127.0.0.1:58080-:8080,hostfwd=tcp:127.0.0.1:58081-:8081,hostfwd=tcp:127.0.0.1:59090-:9090 \
    -device virtio-net-device,netdev=n0,bus=virtio-mmio-bus.$(BUS_NET) \
    -drive file=$(SOTFS_IMG),if=none,format=raw,id=sotfs0 \
    -device virtio-blk-device,drive=sotfs0,bus=virtio-mmio-bus.$(BUS_BLK)

$(SOTFS_IMG):
	@mkdir -p $(dir $@)
	$(Q)truncate -s 16M $@

run: $(B)/loader.img $(SOTFS_IMG)
	$(QEMU) $(QEMU_BASE) -serial mon:stdio

# ---- pruebas ----
# Los sanitizadores de GCC, si este host los tiene (son bibliotecas aparte).
HOST_SAN := $(shell printf 'int main(void){return 0;}' | $(HOSTCC) -fsanitize=address,undefined -x c - -o /dev/null 2>/dev/null \
                    && echo -fsanitize=address,undefined -fno-sanitize-recover=all)
CAPS_SRC := $(patsubst %,mercury/capsules/%.c,sha256 ed25519 node_id capsule_open capsule_seal)
$(B)/host/capsule_intake_test: tests/host/capsule_intake_test.c execution/lucas/capsule_intake.c $(CAPS_SRC) $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Imercury/capsules -Iexecution/lucas -I$(B)/gen -o $@ $(filter %.c,$^)
# El gate real contra un doble mínimo de Microkit: separación entre slots.
$(B)/gen/dnp3_test_frames.h: tests/dnp3_test_frames.py tests/dnp3_frames.py
	@mkdir -p $(dir $@)
	$(Q)python3 tests/dnp3_test_frames.py --c > $@
GATE_SRC := $(patsubst %,mercury/gate/%.c,gate mrepro session proto_modbus proto_dnp3 proto_resp decoy dnp3_decoy resp_decoy decoy_tables \
                                            proto_http http_decoy http_decoy_tables) \
            mercury/dnp3/dnp3_link.c mercury/dnp3/dnp3_app.c mercury/resp/resp_wire.c mercury/http/http_wire.c
$(B)/host/gate_test: tests/host/gate_test.c $(GATE_SRC) $(wildcard mercury/gate/*.h mercury/dnp3/*.h mercury/resp/*.h mercury/http/*.h) \
                     $(CAPS_SRC) $(CONTRACT_H) $(KEY_H) $(B)/gen/dnp3_test_frames.h \
                     $(wildcard tests/host/stubs/*.h tests/host/stubs/sddf/util/*.h core/ipc_contracts/include/sot/*.h) \
                     system/include/layout.h $(BOARD_SRC)/board_layout.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Itests/host/stubs -Icore/ipc_contracts/include -Isystem/include -I$(BOARD_SRC) \
	    -Imercury/capsules -Imercury/gate -Imercury/dnp3 -Imercury/resp -Imercury/http -I$(B)/gen -I$(B)/gen/keys -o $@ $(filter %.c,$^)
# El motor de las máquinas de sesión, con una de juguete.
$(B)/host/session_test: tests/host/session_test.c mercury/gate/session.c mercury/gate/session.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Imercury/gate -o $@ $(filter %.c,$^)
# DNP3: la etapa de enlace escrita a mano y los dos reconocedores generados, contra un
# corpus cuyo veredicto esperado calcula un modelo independiente (tests/dnp3_vectors.py).
$(B)/host/dnp3_vectors.txt: tests/dnp3_vectors.py tests/dnp3_frames.py
	@mkdir -p $(dir $@)
	$(Q)python3 tests/dnp3_vectors.py > $@ 2>/dev/null
$(B)/host/dnp3_link_test: tests/host/dnp3_link_test.c mercury/dnp3/dnp3_link.c mercury/dnp3/dnp3_link.h $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Imercury/dnp3 -I$(B)/gen -o $@ $(filter %.c,$^)
# RESP: lo mismo, con su etapa a mano y sus dos contratos. Con sanitizadores: es un lector de texto.
$(B)/host/resp_vectors.txt: tests/resp_vectors.py tests/resp_frames.py
	@mkdir -p $(dir $@)
	$(Q)python3 tests/resp_vectors.py > $@ 2>/dev/null
$(B)/host/resp_wire_test: tests/host/resp_wire_test.c mercury/resp/resp_wire.c mercury/resp/resp_wire.h $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Imercury/resp -I$(B)/gen -o $@ $(filter %.c,$^)
# HTTP (v1.3): su etapa a mano, sus dos contratos, sus señuelos y su descriptor, contra el corpus de un
# modelo independiente (tests/http_model.py). Las dos variables son para tests/http_mutants.py, que arma la
# prueba con una copia de http_wire.c con un defecto plantado.
HTTP_WIRE_C ?= mercury/http/http_wire.c
HTTP_TEST   ?= $(B)/host/http_wire_test
$(B)/host/http_vectors.txt: tests/http_vectors.py tests/http_model.py
	@mkdir -p $(dir $@)
	$(Q)python3 tests/http_vectors.py > $@ 2>/dev/null
$(HTTP_TEST): tests/host/http_wire_test.c $(HTTP_WIRE_C) mercury/http/http_wire.h mercury/gate/http_decoy.c \
              mercury/gate/http_decoy_tables.c mercury/gate/proto_http.c mercury/gate/session.c \
              $(wildcard mercury/gate/*.h) $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Imercury/http -Imercury/gate -Icore/ipc_contracts/include -I$(B)/gen \
	    -o $@ $(filter %.c,$^)
host-tests: $(B)/host/http_wire_test $(B)/host/http_vectors.txt $(B)/guest/http_server.elf
# sotFS: el mismo WAL del PD contra un archivo, con cortes, bits cambiados y disco lleno.
SOTFS_SRC := core/sotfs/sotfs.c core/sotfs/crc64.c
$(B)/host/sotfs_test: tests/host/sotfs_test.c $(SOTFS_SRC) core/sotfs/sotfs.h core/sotfs/crc64.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/sotfs -o $@ $(filter %.c,$^)
# El almacén de artefactos del PD (store.c) sobre el sotDB de verdad, compilado para el host,
# contra una imagen en memoria que corta la luz en cada operación y cambia bits.
$(B)/host/store_test: tests/host/store_test.c core/sotfs/store.c core/sotfs/store.h core/sotdb/ffi/sotdb.h \
                      mercury/capsules/sha256.c $(B)/host/sotdb_ffi/libsotdb_ffi.a
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/sotfs -Icore/sotdb/ffi -Imercury/capsules -o $@ $(filter %.c,$^) \
	    $(B)/host/sotdb_ffi/libsotdb_ffi.a -lpthread
# Fuzzing acotado de la etapa de enlace de DNP3 (tests/dnp3_fuzz.py): el mismo programa para el host
# y, con la libc mínima de los invitados, como binario de Linux de la arquitectura del build.
$(B)/host/dnp3_fuzz: tests/fuzz/dnp3_fuzz.c mercury/dnp3/dnp3_link.c mercury/dnp3/dnp3_link.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -DFUZZ_ON_HOST -Imercury/dnp3 -o $@ $(filter %.c,$^)
$(B)/guest/dnp3_fuzz.elf: tests/fuzz/dnp3_fuzz.c mercury/dnp3/dnp3_link.c mercury/dnp3/dnp3_link.h $(B)/guest/linux_libc.o $(B)/guest/crt0.o
	@mkdir -p $(B)/guest/fuzz
	$(Q)$(CC) $(GCFLAGS) -Imercury/dnp3 -Wall -c -o $(B)/guest/fuzz/dnp3_fuzz.o tests/fuzz/dnp3_fuzz.c
	$(Q)$(CC) $(GCFLAGS) -Imercury/dnp3 -Wall -c -o $(B)/guest/fuzz/dnp3_link.o mercury/dnp3/dnp3_link.c
	$(Q)$(LD) -static -T $(GUEST)/link.ld $(B)/guest/fuzz/dnp3_fuzz.o $(B)/guest/fuzz/dnp3_link.o $(B)/guest/linux_libc.o $(B)/guest/crt0.o -o $@
# sotWeb (v1.5): lo que sot_web acepta de la red. Las dos variables son para tests/web_mutants.py.
WEB_HTTP_C ?= userland/sotweb/web_http.c
WEB_HTTP_TEST ?= $(B)/host/web_http_test
$(WEB_HTTP_TEST): tests/host/web_http_test.c $(WEB_HTTP_C) userland/sotweb/web_http.h core/ipc_contracts/include/sot/web.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Icore/ipc_contracts/include -Iuserland/sotweb \
	    -o $@ tests/host/web_http_test.c $(WEB_HTTP_C)

# sotTrace (v1.3): juntar, numerar y encadenar. Las dos variables son para tests/trace_mutants.py.
TRACE_C ?= core/sottrace/trace.c
TRACE_TEST ?= $(B)/host/trace_test
$(TRACE_TEST): tests/host/trace_test.c $(TRACE_C) core/sottrace/trace.h core/ipc_contracts/include/sot/trace.h mercury/capsules/sha256.c
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Icore/ipc_contracts/include -Icore/sottrace -Imercury/capsules \
	    -o $@ tests/host/trace_test.c $(TRACE_C) mercury/capsules/sha256.c

# Slots señuelo (v1.2): la huella de red y la demora (net_stack), y la fidelidad de los señuelos (gate).
# Las tres variables son para tests/persona_mutants.py, que la arma con una copia de las fuentes con un
# defecto plantado.
PERSONA_C ?= drivers/net_stack/persona.c
PERSONA_DECOY_C ?= mercury/gate/decoy.c
PERSONA_TEST ?= $(B)/host/persona_test
$(PERSONA_TEST): tests/host/persona_test.c $(PERSONA_C) drivers/net_stack/persona.h $(PERSONA_DECOY_C) \
                 mercury/gate/decoy_tables.c $(wildcard mercury/gate/*.h) system/include/layout.h $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Isystem/include -I$(BOARD_SRC) -Idrivers/net_stack -Imercury/gate -Imercury/dnp3 -Imercury/resp \
	    -I$(B)/gen -o $@ tests/host/persona_test.c $(PERSONA_C) $(PERSONA_DECOY_C) mercury/gate/decoy_tables.c \
	    mercury/gate/dnp3_decoy.c mercury/gate/resp_decoy.c mercury/dnp3/dnp3_link.c mercury/dnp3/dnp3_app.c mercury/resp/resp_wire.c

# Z Server (v1.1): la lógica pura de z-core y de z-wm, juntas por las estructuras que cruzan entre ellos.
# Las cuatro variables son para tests/zwm_mutants.py (v1.4), que arma las dos pruebas con una copia de
# scene.c o de wm.c con un defecto plantado.
SCENE_C ?= userland/zserver/scene.c
WM_C ?= userland/zserver/wm.c
ZSERVER_TEST ?= $(B)/host/zserver_test
COMPOSITOR_TEST ?= $(B)/host/compositor_test
ZSERVER_PURE := $(SCENE_C) $(WM_C) $(patsubst %,userland/zserver/%.c,decor zscene zsurface zclip zcapture)
$(ZSERVER_TEST): tests/host/zserver_test.c $(ZSERVER_PURE) $(wildcard userland/zserver/*.h core/ipc_contracts/include/sot/z*.h)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Icore/ipc_contracts/include -Iuserland/zserver -Iuserland/libsotui \
	    -o $@ tests/host/zserver_test.c $(ZSERVER_PURE)
# Las herramientas del host de v0.9: firmar la imagen de un programa y guardarla en un disco apagado.
$(B)/host/sotimg: tools/sotimg.c mercury/capsules/ed25519.c mercury/capsules/sha256.c core/ipc_contracts/include/sot/image.h $(KEY_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Icore/ipc_contracts/include -Imercury/capsules -I$(B)/gen/keys -o $@ $(filter %.c,$^)
$(B)/host/sotfs_put: tools/sotfs_put.c core/sotfs/store.c $(SOTFS_SRC) core/sotfs/store.h core/sotfs/sotfs.h \
                     mercury/capsules/sha256.c $(B)/host/sotdb_ffi/libsotdb_ffi.a
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Icore/sotfs -Icore/sotdb/ffi -Imercury/capsules -o $@ $(filter %.c,$^) \
	    $(B)/host/sotdb_ffi/libsotdb_ffi.a -lpthread
# El receptor de imágenes del slot, contra imágenes bien y mal firmadas.
$(B)/host/image_test: tests/host/image_test.c core/image/image_intake.c core/image/image_intake.h mercury/capsules/ed25519.c \
                      mercury/capsules/sha256.c core/ipc_contracts/include/sot/image.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Icore/image -Imercury/capsules -o $@ $(filter %.c,$^)
# Dos imágenes para tests/evidence_qemu.py: otra versión del almacén clave-valor, que arranca con
# una clave más, y otra del programa de Windows, cuyos registros empiezan en 2000.
$(B)/guest/resp/kv_server_v2.o: $(GUEST)/resp/kv_server.c $(B)/guest/resp/kv_server.o
	$(Q)$(CC) $(KV_CFLAGS) -Wall -Wextra -DKV_IMAGE_VERSION='"2"' -c -o $@ $<
$(B)/guest/kv_server_v2.elf: $(subst kv_server.o,kv_server_v2.o,$(KV_OBJ)) $(GUEST)/link.ld
	$(Q)$(LD) -static --gc-sections -s -z max-page-size=4096 -T $(GUEST)/link.ld $(filter %.o,$^) -o $@
$(B)/images/kv2.img: $(B)/guest/kv_server_v2.elf $(B)/host/sotimg
	@mkdir -p $(dir $@)
	$(Q)$(B)/host/sotimg 3 2 $< $@
$(B)/images/gauge2.img: $(B)/guest/gauge2.exe $(B)/host/sotimg
	@mkdir -p $(dir $@)
	$(Q)$(B)/host/sotimg 4 2 $< $@
$(B)/host/capsule_test: tests/host/capsule_test.c $(CAPS_SRC) $(CONTRACT_H)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O2 -Wall -Wextra -Imercury/capsules -I$(B)/gen -o $@ $(filter %.c,$^)
$(B)/host/loader_test: tests/host/loader_test.c execution/lucas/guest_loader.c
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -Wall -Wextra -Iexecution/lucas -Iexecution/lucas/arch/$(ARCH) -o $@ $^
# El cargador de PE32+ de dAVE, con el ejecutable de verdad: lógica pura, en cualquier arquitectura.
$(B)/host/pe_test: tests/host/pe_test.c execution/dave/pe_image.c execution/dave/pe_image.h execution/dave/dave_api.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Iexecution/dave -o $@ $(filter %.c,$^)
$(B)/host/ring_test: tests/host/ring_test.c core/ipc_contracts/include/sot/ring.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -Wall -Wextra -Icore/ipc_contracts/include -o $@ $<
COMP_PURE := $(SCENE_C) $(patsubst %,userland/zserver/%.c,decor wl_server)
$(COMPOSITOR_TEST): tests/host/compositor_test.c $(COMP_PURE) $(wildcard userland/zserver/*.h)
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra $(HOST_SAN) -Icore/ipc_contracts/include -Iuserland/zserver -Iuserland/libsotui \
	    -o $@ tests/host/compositor_test.c $(COMP_PURE)
# El mapa de teclado del puente entra al binario como una cadena generada de su .xkb.
$(B)/gen/wb_keymap.h: userland/wayland_bridge/keymap.xkb tools/txt2c.py
	@mkdir -p $(dir $@)
	$(Q)python3 tools/txt2c.py $< $@ wb_keymap_text
$(B)/host/bridge_test: tests/host/bridge_test.c userland/wayland_bridge/bridge.c userland/zserver/wl_server.c \
                       userland/wayland_bridge/bridge.h userland/zserver/wl_server.h $(B)/gen/wb_keymap.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Iuserland/zserver -Iuserland/wayland_bridge \
	    -I$(B)/gen -o $@ $(filter %.c,$^)
# wayland_bridge alojado en un proceso del host, para clientes Wayland reales.
$(B)/host/bridge_host: tests/host/bridge_host.c userland/wayland_bridge/bridge.c userland/zserver/wl_server.c \
                       userland/wayland_bridge/bridge.h userland/zserver/wl_server.h $(B)/gen/wb_keymap.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Iuserland/zserver -Iuserland/wayland_bridge \
	    -I$(B)/gen -o $@ $(filter %.c,$^)
# El extremo del VMM del túnel Wayland (wl_tunnel.c + bridge.c + wl_server.c) en un proceso del host.
TUNNEL_HOST_SRC := execution/sothyper/wl_tunnel.c userland/wayland_bridge/bridge.c userland/zserver/wl_server.c
TUNNEL_HOST_HDR := execution/sothyper/wl_tunnel.h execution/sothyper/wl_tunnel_proto.h userland/wayland_bridge/bridge.h \
                   userland/zserver/wl_server.h $(B)/gen/wb_keymap.h
TUNNEL_HOST_CC   = $(HOSTCC) -O1 -g -Wall -Wextra -Icore/ipc_contracts/include -Iuserland/zserver \
                   -Iuserland/wayland_bridge -Iexecution/sothyper -I$(B)/gen
$(B)/host/tunnel_host: tests/host/tunnel_host.c $(TUNNEL_HOST_SRC) $(TUNNEL_HOST_HDR)
	@mkdir -p $(dir $@)
	$(Q)$(TUNNEL_HOST_CC) -o $@ $(filter %.c,$^)
# El filtro del túnel es lógica pura del VMM: se prueba en el host en cualquier arquitectura.
$(B)/host/tunnel_filter_test: tests/host/tunnel_filter_test.c execution/sothyper/tunnel_filter.c execution/sothyper/tunnel_filter.h
	@mkdir -p $(dir $@)
	$(Q)$(HOSTCC) -O1 -Wall -Wextra -Iexecution/sothyper -o $@ $(filter %.c,$^)
host-tests: $(WEB_HTTP_TEST) $(B)/host/tunnel_filter_test $(B)/host/capsule_test $(B)/host/capsule_intake_test $(B)/host/gate_test $(B)/host/session_test $(B)/host/dnp3_link_test $(B)/host/dnp3_vectors.txt $(B)/host/resp_wire_test $(B)/host/resp_vectors.txt $(B)/host/sotfs_test $(B)/host/store_test $(B)/probe/loader.img $(B)/hostile/loader.img $(B)/host/loader_test $(B)/host/pe_test $(DAVE_GUEST) $(DAVE_HTTPD) $(B)/host/image_test $(B)/host/persona_test $(B)/host/trace_test $(B)/host/zserver_test $(B)/host/dnp3_fuzz $(B)/guest/dnp3_fuzz.elf $(B)/host/sotfs_put $(B)/images/kv2.img $(if $(HAS_DAVE),$(B)/images/gauge2.img) $(B)/host/ring_test $(B)/host/compositor_test \
            $(B)/host/bridge_test $(B)/host/bridge_host $(B)/host/tunnel_host \
            $(B)/guest/modbus_server.elf $(B)/guest/wl_demo.elf $(B)/guest/wl_proxy.elf $(B)/guest/dnp3_outstation.elf $(B)/guest/kv_server.elf
# Las pruebas reciben la arquitectura y el directorio del build por el entorno (tests/board.py).
RUN_TESTS := SOTOS_ARCH=$(ARCH) SOTOS_BUILD=$(B) tests/run_all.sh
test: all nanovm host-tests
	$(RUN_TESTS)
test-quick: all host-tests
	$(RUN_TESTS) --quick

# Verificación acotada (v0.7): CBMC sobre el C de la frontera y Kani sobre el motor de sotDB. No es
# parte de `make test`: pide herramientas que se bajan aparte (third_party/fetch_verify.sh, unos
# 900 MiB). Mira los fuentes, que son los mismos para todas las arquitecturas.
verify: $(CONTRACT_H)
	SOTOS_BUILD=$(B) python3 tests/cbmc/run.py
	$(MAKE) --no-print-directory -C core/sotdb kani
# Defectos plantados: cada uno tiene que ser encontrado por el arnés que le toca.
verify-mutants: $(CONTRACT_H)
	SOTOS_BUILD=$(B) python3 tests/cbmc/run.py --mutants
	$(MAKE) --no-print-directory -C core/sotdb kani-mutants

# Defectos plantados que necesitan armar otra imagen (v1.3): cada uno tiene que hacer fallar a la prueba que
# dice cubrirlo. Una media hora: uno o dos arranques de QEMU por defecto. No es parte de `make test`.
test-mutants: all nanovm host-tests
	SOTOS_ARCH=$(ARCH) SOTOS_BUILD=$(B) python3 tests/persona_mutants.py
	SOTOS_ARCH=$(ARCH) python3 tests/net_stack_mutants.py
	SOTOS_ARCH=$(ARCH) python3 tests/webapp_mutants.py

# Estrés (v1.0): lo mismo que ya está en `make test`, muchas más veces; y desde v1.5, el panel web bajo
# maltrato por la red con un slot de producción mirando el reloj. Unos 12 minutos.
stress: all nanovm host-tests
	SOTOS_ARCH=$(ARCH) SOTOS_BUILD=$(B) python3 tests/dnp3_fuzz.py 1000000 12
	SOTOS_ARCH=$(ARCH) SOTOS_BUILD=$(B) python3 tests/persist_two_boots.py
	SOTOS_ARCH=$(ARCH) SOTOS_BUILD=$(B) python3 tests/stress_restarts_qemu.py 12; rc=$$?; [ $$rc = 0 ] || [ $$rc = 77 ]
	SOTOS_ARCH=$(ARCH) SOTOS_BUILD=$(B) python3 tests/stress_web_qemu.py 3000

clean:
	rm -rf $(B)

# Una receta que falla no deja su salida a medio hacer con fecha nueva.
.DELETE_ON_ERROR:

.PHONY: all run clean nanovm run-nanovm test test-quick host-tests verify verify-mutants stress
# Las dependencias de este build, sin las de los builds de otras arquitecturas que viven adentro.
-include $(shell find $(B) -name '*.d' $(if $(filter build,$(B)),$(foreach a,$(ARCHS),-not -path 'build/$(a)/*')) 2>/dev/null)
