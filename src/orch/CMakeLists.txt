include(${CMAKE_SOURCE_DIR}/tools/cmake-tool/helpers/cpio.cmake)

# Bundle child binaries into orch's own CPIO archive so sotbox_spawn
# can locate them via cpio_get_file at runtime.
# busybox-static.bin: L2 regression demo.
# fork_test.bin: L3a fork+wait4 end-to-end demo.
# L4: sotOs-shell in orch's CPIO.  Orch spawns it via ORCH_OP_SPAWN_NATIVE
# after Linux demos complete.  Orch has its own delegated untypeds so this
# doesn't drain root's VKA budget.
set(ORCH_CHILD_BINS "${LUCAS_BUSYBOX_BIN}" "${LUCAS_FORK_TEST_BIN}"
    "$<TARGET_FILE:sotOs-shell>"
    "$<TARGET_FILE:sotOs-sto>"
    "${LUCAS_UDP_SEND_BIN}")
# L11-β-2 note · ${LUCAS_PYTHON_BIN} (24 MB stripped CPython static) is NOT
# embedded here.  Embedding it balloons sotOs-lucas-orch.elf to 26 MB which
# exceeds the rootserver's effective spawn budget (allocman frames + untyped
# delegation).  Confirmed empirically on 2026-05-23: root fails to spawn
# sentinel + orch with vka_alloc_object_at_maybe_dev error.
# Path forward (δ-2): load python lazily from virtio-blk (sotfs.img) at
# spawn time instead of CPIO embedding.
MakeCPIO(orch_archive.o "${ORCH_CHILD_BINS}"
    DEPENDS "${LUCAS_BUSYBOX_BIN}" "${LUCAS_FORK_TEST_BIN}" sotOs-shell sotOs-sto
            "${LUCAS_UDP_SEND_BIN}")

add_executable(sotOs-lucas-orch main.c bootstrap.c spawn.c spawn_native.c sotbox_table.c fork.c fault_loop.c execve.c pipe.c backends_sotnet.c orch_archive.o
    ${CMAKE_SOURCE_DIR}/src/sotfs/storage_virtio_blk.c
    ${CMAKE_SOURCE_DIR}/src/sotfs/storage_virtio_net.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/dhcp.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/sotnet.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/phantom.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/dns.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp_server.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp_client.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp_data.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp_close.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp_timer.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/tcp_audit.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/ipv6.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/arp.c
    ${CMAKE_SOURCE_DIR}/src/sotnet/route.c)
# virtio-blk Phase 2b · compile the PCI discovery source at -Os alongside
# the other sotfs storage files.  It needs seL4 syscall headers which orch
# already has via target_link_libraries(... sel4 ...).
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotfs/storage_virtio_blk.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet-β-1 · virtio-net PCI discovery at -Os alongside virtio-blk.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotfs/storage_virtio_net.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet-β-3 · minimal ARP/ICMP stack.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/sotnet.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · N1 · DHCP client.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/dhcp.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet-γ Phase 2 · Phantom Internet stub.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/phantom.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet-ε Phase 1 · DNS deception honey domain table.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/dns.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · N2 · TCP-RST visibility responder.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · T1 · TCP server-side 3-way handshake.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp_server.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · T2 · TCP client-side 3-way handshake.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp_client.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · T3 · TCP data path (send + recv + ACK).
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp_data.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · T4 · TCP close path (FIN exchange).
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp_close.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · T5 · TCP retransmission timer (strong tcp_timer_tick override).
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp_timer.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · T8 · TCP_OPEN sentinel audit hook (strong override of tcp_audit_open).
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/tcp_audit.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · N3 · IPv6 + ICMPv6 echo + Neighbor Solicitation.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/ipv6.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet · N5 · ARP cache (LRU 16, 5min TTL).
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/arp.c
    PROPERTIES COMPILE_FLAGS "-Os")
# sotNet N4 · routing table + default gateway.
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/sotnet/route.c
    PROPERTIES COMPILE_FLAGS "-Os")

target_include_directories(sotOs-lucas-orch PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-lucas-orch
    sotos-string
    sotOs-lucas
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4simple-default
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
    cpio)
