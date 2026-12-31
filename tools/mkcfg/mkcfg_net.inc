    /* ------------------------------------------------------------------ red
     * Mapa de colas por PD (índice n => vaddr L_Q(n)); ver system/clementina.system.
     *   virtio_net_drv : 0 rx_free_drv  1 rx_active_drv  2 tx_free_drv  3 tx_active_drv
     *   net_virt_rx    : 0 rx_free_drv  1 rx_active_drv  2 rxc_free     3 rxc_active     D0 rx_dma  D1 refs
     *   net_copy       : 0 rxc_free     1 rxc_active     2 cli_rx_free  3 cli_rx_active  D0 rx_dma(r) D1 cli_rx_data
     *   net_virt_tx    : 0 tx_free_drv  1 tx_active_drv  2 cli_tx_free  3 cli_tx_active  D0 cli_tx_data(r)
     *   net_stack      : 0 cli_rx_free  1 cli_rx_active  2 cli_tx_free  3 cli_tx_active  D0 cli_rx_data D1 cli_tx_data
     */
#define CONN(freeq, activeq, chan) (net_connection_resource_t){ \
        .free_queue = { (void *)L_Q(freeq), L_NETQ_SIZE }, .active_queue = { (void *)L_Q(activeq), L_NETQ_SIZE }, \
        .num_buffers = L_NET_NBUF, .id = (chan) }
    const uint8_t mac[6] = L_NET_MAC;
    {
        device_resources_t d = dev();
        dev_region(&d, L_NETDRV_MMIO_VADDR, 0x200, 0);
        dev_region(&d, L_NETDRV_HWRING_VADDR, L_NETDRV_HWRING_SIZE, L_NETDRV_HWRING_PADDR);
        d.irqs[d.num_irqs++].id = 0;
        dump("virtio_net_drv.device_resources", &d, sizeof d);
        net_driver_config_t c;
        memset(&c, 0, sizeof c);
        memcpy(c.magic, SDDF_NET_MAGIC, SDDF_NET_MAGIC_LEN);
        c.virt_rx = CONN(0, 1, L_NETDRV_CH_VIRT_RX);
        c.virt_tx = CONN(2, 3, L_NETDRV_CH_VIRT_TX);
        dump("virtio_net_drv.net_driver_config", &c, sizeof c);
    }
    {
        static net_virt_rx_config_t c;
        memcpy(c.magic, SDDF_NET_MAGIC, SDDF_NET_MAGIC_LEN);
        c.driver = CONN(0, 1, L_VIRTRX_CH_DRV);
        c.data.region = (region_resource_t){ (void *)L_D(0), L_NET_DATA_SIZE };
        c.data.io_addr = L_NET_RXDMA_PADDR;
        c.buffer_metadata = (region_resource_t){ (void *)L_D(1), 0x1000 };
        c.clients[0].conn = CONN(2, 3, L_VIRTRX_CH_COPY);
        memcpy(c.clients[0].mac_addrs[0].addr, mac, 6);
        c.clients[0].num_macs = 1;
        c.num_clients = 1;
        dump("net_virt_rx.net_virt_rx_config", &c, sizeof c);
    }
    {
        static net_copy_config_t c;
        memcpy(c.magic, SDDF_NET_MAGIC, SDDF_NET_MAGIC_LEN);
        c.rx = CONN(0, 1, L_COPY_CH_VIRT);
        c.rx_data[0] = (region_resource_t){ (void *)L_D(0), L_NET_DATA_SIZE };
        c.client = CONN(2, 3, L_COPY_CH_CLIENT);
        c.client_data = (region_resource_t){ (void *)L_D(1), L_NET_DATA_SIZE };
        dump("net_copy.net_copy_config", &c, sizeof c);
    }
    {
        static net_virt_tx_config_t c;
        memcpy(c.magic, SDDF_NET_MAGIC, SDDF_NET_MAGIC_LEN);
        c.driver = CONN(0, 1, L_VIRTTX_CH_DRV);
        c.clients[0].conn = CONN(2, 3, L_VIRTTX_CH_CLIENT);
        c.clients[0].regions[0].data.region = (region_resource_t){ (void *)L_D(0), L_NET_DATA_SIZE };
        c.clients[0].regions[0].data.io_addr = L_NET_TXDMA_PADDR;
        c.clients[0].regions[0].num_buffers = L_NET_NBUF;
        c.clients[0].num_regions = 1;
        c.num_clients = 1;
        dump("net_virt_tx.net_virt_tx_config", &c, sizeof c);
    }
    {
        net_client_config_t c;
        memset(&c, 0, sizeof c);
        memcpy(c.magic, SDDF_NET_MAGIC, SDDF_NET_MAGIC_LEN);
        c.rx = CONN(0, 1, L_NETSTACK_CH_RX);
        c.rx_data = (region_resource_t){ (void *)L_D(0), L_NET_DATA_SIZE };
        c.tx = CONN(2, 3, L_NETSTACK_CH_TX);
        c.tx_data = (region_resource_t){ (void *)L_D(1), L_NET_DATA_SIZE };
        memcpy(c.mac_addr.addr, mac, 6);
        dump("net_stack.net_client_config", &c, sizeof c);
        timer_client_config_t t;
        memset(&t, 0, sizeof t);
        memcpy(t.magic, SDDF_TIMER_MAGIC, SDDF_TIMER_MAGIC_LEN);
        t.driver_id = L_NETSTACK_CH_TIMER;
        dump("net_stack.timer_client_config", &t, sizeof t);
        /* lib_sddf_lwip_config_t: se replica acá para no arrastrar las cabeceras de lwIP al host. */
        struct { char magic[5]; region_resource_t pbuf_pool; uint64_t num_pbufs; } l;
        memset(&l, 0, sizeof l);
        memcpy(l.magic, "sDDF\x08", 5);
        l.pbuf_pool = (region_resource_t){ (void *)L_NETSTACK_PBUF_VADDR, L_NETSTACK_PBUF_SIZE };
        l.num_pbufs = L_NETSTACK_NPBUF;
        dump("net_stack.lib_sddf_lwip_config", &l, sizeof l);
    }
    {
        /* El reloj tiene registros o no según la placa (board_layout.h): el temporizador
         * genérico de ARM es solo un IRQ; el RTC goldfish de RISC-V, una página y un IRQ. */
        device_resources_t d = dev();
        for (unsigned k = 0; k < L_TIMER_NREGIONS; k++) {
            dev_region(&d, L_TIMER_MMIO_VADDR, L_TIMER_MMIO_SIZE, 0);
        }
        d.irqs[d.num_irqs++].id = 0;
        dump("timer_driver.device_resources", &d, sizeof d);
    }
