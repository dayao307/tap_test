/* SPDX-License-Identifier: BSD-3-Clause */
/* 端口初始化、链路状态、关闭。队列规划见 df_port.h。 */
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_pci.h>

#include "ctrl/df_app.h"
#include "dp/df_port.h"

#define RSS_KEY_MAX   256         /* hash_key_size 是 uint8_t */
#define RSS_KEY_DEF   40          /* 设备不报告 key 长度时用 40 字节（Toeplitz 常见长度） */
#define RSS_HF        (RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_SCTP)
#define LINK_WAIT_MS  3000
#define NPOOLS        ((int)DF_ARRAY_SIZE(((struct df_app *)0)->pool))

#define ICE_DDP_HINT "/lib/firmware/updates/intel/ice/ddp/ice.pkg (or /lib/firmware/intel/ice/ddp/ice.pkg)"

static int is_ice(const struct rte_eth_dev_info *di)
{
    return di->driver_name != NULL && strstr(di->driver_name, "ice") != NULL;
}

/* 按 dev 名找 port id：先按原样（PCI 全名或 vdev 名），再按规范化的 PCI 地址（"3b:00.0" -> "0000:3b:00.0"） */
static int find_port(const char *dev, uint16_t *pid)
{
    struct rte_pci_addr addr;
    char name[RTE_ETH_NAME_MAX_LEN];

    if (rte_eth_dev_get_port_by_name(dev, pid) == 0)
        return 0;
    if (rte_pci_addr_parse(dev, &addr) == 0) {
        rte_pci_device_name(&addr, name, sizeof(name));
        if (rte_eth_dev_get_port_by_name(name, pid) == 0)
            return 0;
    }
    return -1;
}

static void log_available_ports(void)
{
    char list[512], name[RTE_ETH_NAME_MAX_LEN];
    size_t n = 0;
    uint16_t pid;

    list[0] = '\0';
    RTE_ETH_FOREACH_DEV(pid) {
        if (rte_eth_dev_get_name_by_port(pid, name) != 0)
            continue;
        if (n < sizeof(list))
            n += (size_t)snprintf(list + n, sizeof(list) - n, "%s%s", n ? ", " : "", name);
    }
    DF_ERR("available DPDK ports: %s", list[0] ? list : "(none)");
}

/* 帧开销：PMD 给出 max_rx_pktlen - max_mtu（ice 为 26，含两层 VLAN），否则按以太网头 + CRC */
static uint32_t eth_overhead(const struct rte_eth_dev_info *di)
{
    if (di->max_mtu != UINT16_MAX && di->max_rx_pktlen > di->max_mtu &&
        di->max_rx_pktlen - di->max_mtu <= 64)
        return di->max_rx_pktlen - di->max_mtu;
    return RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN;
}

static unsigned lcore_socket(unsigned lcore)
{
    unsigned s = rte_lcore_to_socket_id(lcore);
    return s == (unsigned)SOCKET_ID_ANY ? 0 : s;
}

/* 每个 TX 队列上的 mbuf 是否都来自同一个池（MBUF_FAST_FREE 的前提） */
static int tx_single_pool(const struct df_app *a)
{
    unsigned s0;

    /* direct 模式：worker i 只发送自己 RX 队列（本 socket 池）收到的报文和本 socket 池的副本 */
    if (a->cfg.rx_mode != DF_RX_DISPATCH)
        return 1;
    /* dispatch 模式：worker 收到各分发核池里的报文，所有 lcore 同一个 socket 才安全 */
    s0 = lcore_socket(a->worker_lcore[0]);
    for (unsigned i = 0; i < a->nworkers; i++)
        if (lcore_socket(a->worker_lcore[i]) != s0)
            return 0;
    for (unsigned i = 0; i < a->ndisp; i++)
        if (lcore_socket(a->disp_lcore[i]) != s0)
            return 0;
    return 1;
}

/* E810：DDP 包没加载时 ice 进入 Safe Mode，只有很少的队列且不支持 RSS */
static void ice_check(const struct df_port_cfg *p, const struct rte_eth_dev_info *di)
{
    if (!is_ice(di))
        return;
    if (di->max_rx_queues <= 1 || di->flow_type_rss_offloads == 0)
        DF_ERR("port %s (%s): ice reports %u RX queue(s) and RSS types 0x%" PRIx64
               "; the DDP package is probably not loaded (Safe Mode). Install it as " ICE_DDP_HINT
               " and restart dfwd", p->name, p->dev, di->max_rx_queues, di->flow_type_rss_offloads);
}

static void fc_off(const struct df_port_cfg *p, uint16_t pid)
{
    struct rte_eth_fc_conf fc;
    int rc;

    memset(&fc, 0, sizeof(fc));
    if (rte_eth_dev_flow_ctrl_get(pid, &fc) != 0)
        memset(&fc, 0, sizeof(fc));
    fc.mode = RTE_ETH_FC_NONE;
    rc = rte_eth_dev_flow_ctrl_set(pid, &fc);
    if (rc != 0)
        DF_INFO("port %s: flow control not changed (%s)", p->name, rte_strerror(-rc));
}

/* 配置一个端口：队列、RSS、MTU、offload */
static int port_setup(struct df_app *a, unsigned i, uint16_t *rss_ports, uint16_t *min_reta,
                      struct df_err *e)
{
    struct df_config *c = &a->cfg;
    struct df_port_cfg *p = &c->ports[i];
    const uint16_t pid = p->port_id;
    const int dispatch = c->rx_mode == DF_RX_DISPATCH;
    const unsigned *rx_lcore = dispatch ? a->disp_lcore : a->worker_lcore;
    uint16_t nrx = p->rx ? (uint16_t)(dispatch ? a->ndisp : a->nworkers) : 0;
    uint16_t ntx = (uint16_t)a->nworkers;
    uint16_t nb_rxd = c->rx_desc, nb_txd = c->tx_desc;
    struct rte_eth_dev_info di;
    struct rte_eth_conf conf;
    struct rte_eth_rxconf rxc;
    struct rte_eth_txconf txc;
    uint8_t key[RSS_KEY_MAX];
    uint32_t frame, buf;
    char fw[64] = "n/a";
    int rc, rss = 0, numa_warned = 0;

    rc = rte_eth_dev_info_get(pid, &di);
    if (rc != 0) {
        DF_ERRF(e, "ports[%u] (%s): rte_eth_dev_info_get: %s", i, p->name, rte_strerror(-rc));
        return -1;
    }
    ice_check(p, &di);
    if (rte_eth_dev_fw_version_get(pid, fw, sizeof(fw)) != 0)
        snprintf(fw, sizeof(fw), "n/a");
    if (ntx > di.max_tx_queues) {
        DF_ERRF(e, "ports[%u] (%s): needs %u TX queues (one per worker), device supports %u", i,
                p->name, ntx, di.max_tx_queues);
        return -1;
    }

    memset(&conf, 0, sizeof(conf));
    if (nrx > 1) {
        uint64_t hf = RSS_HF & di.flow_type_rss_offloads;

        if (hf == 0 || di.max_rx_queues < 2) {
            DF_WARN("port %s (%s): device does not support RSS, using 1 RX queue (only %s 0 receives "
                    "from it)%s", p->name, di.driver_name, dispatch ? "dispatcher" : "worker",
                    dispatch ? "" : "; sessions that also cross other input ports may be split "
                                    "across workers");
            nrx = 1;
        } else if (nrx > di.max_rx_queues) {
            DF_ERRF(e, "ports[%u] (%s): needs %u RX queues (one per %s, same on all input ports), "
                    "device supports %u", i, p->name, nrx, dispatch ? "dispatcher" : "worker",
                    di.max_rx_queues);
            return -1;
        } else {
            uint8_t klen = di.hash_key_size ? di.hash_key_size : RSS_KEY_DEF;

            /* 对称 Toeplitz key：0x6d5a 重复，交换源/目的地址和端口后 hash 不变 */
            for (unsigned k = 0; k < sizeof(key); k += 2) {
                key[k] = 0x6d;
                key[k + 1] = 0x5a;
            }
            rss = 1;
            conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
            conf.rx_adv_conf.rss_conf.rss_key = key;
            conf.rx_adv_conf.rss_conf.rss_key_len = klen;
            conf.rx_adv_conf.rss_conf.rss_hf = hf;
        }
    }

    if (p->mtu < di.min_mtu || p->mtu > di.max_mtu) {
        DF_ERRF(e, "ports[%u] (%s): mtu %u is outside the device range %u..%u", i, p->name, p->mtu,
                di.min_mtu, di.max_mtu);
        return -1;
    }
    conf.rxmode.mtu = p->mtu;
    /* 不打开 VLAN strip/filter：VLAN 头要原样保留给解析和输出 */
    frame = p->mtu + eth_overhead(&di);
    buf = (uint32_t)c->mbuf_data_room - RTE_PKTMBUF_HEADROOM;
    if (nrx && frame > buf) {
        if (!(di.rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER)) {
            DF_ERRF(e, "ports[%u] (%s): mtu %u needs %u-byte frames but mbuf buffers hold %u bytes "
                    "and the device cannot scatter; raise mbuf_data_room or lower mtu", i, p->name,
                    p->mtu, frame, buf);
            return -1;
        }
        conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_SCATTER;
        DF_WARN("port %s: mtu %u (%u-byte frames) exceeds the %u-byte mbuf buffer, RX scatter enabled; "
                "workers linearize multi-segment packets and drop those that do not fit one mbuf "
                "(set mbuf_data_room >= %u to keep jumbo frames)", p->name, p->mtu, frame, buf,
                frame + RTE_PKTMBUF_HEADROOM);
    }
    if ((di.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) && tx_single_pool(a))
        conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

    rc = rte_eth_dev_configure(pid, nrx, ntx, &conf);
    if (rc < 0 && rss && di.hash_key_size == 0) {
        /* ethdev 要求 key 长度等于 hash_key_size，设备报 0 时只能用它的默认 key */
        DF_WARN("port %s: device rejects a %u-byte RSS key, using its default key (may not be "
                "symmetric: the two directions of a session can land on different queues)",
                p->name, RSS_KEY_DEF);
        conf.rx_adv_conf.rss_conf.rss_key = NULL;
        conf.rx_adv_conf.rss_conf.rss_key_len = 0;
        rc = rte_eth_dev_configure(pid, nrx, ntx, &conf);
    }
    if (rc < 0) {
        DF_ERRF(e, "ports[%u] (%s): rte_eth_dev_configure(%u rx, %u tx): %s", i, p->name, nrx, ntx,
                rte_strerror(-rc));
        return -1;
    }
    rc = rte_eth_dev_adjust_nb_rx_tx_desc(pid, &nb_rxd, &nb_txd);
    if (rc < 0) {
        DF_ERRF(e, "ports[%u] (%s): rte_eth_dev_adjust_nb_rx_tx_desc: %s", i, p->name,
                rte_strerror(-rc));
        return -1;
    }
    if (nb_rxd != c->rx_desc || nb_txd != c->tx_desc)
        DF_INFO("port %s: descriptors adjusted to rx %u, tx %u", p->name, nb_rxd, nb_txd);

    rxc = di.default_rxconf;
    rxc.offloads = conf.rxmode.offloads;
    for (uint16_t q = 0; q < nrx; q++) {
        unsigned lc = rx_lcore[q], s = lcore_socket(lc);
        struct rte_mempool *mp = (int)s < NPOOLS ? a->pool[s] : NULL;

        if (mp == NULL) {
            DF_ERRF(e, "ports[%u] (%s): no mbuf pool for socket %u (rx queue %u)", i, p->name, s, q);
            return -1;
        }
        if (p->socket >= 0 && (unsigned)p->socket != s && !numa_warned) {
            DF_WARN("port %s is on socket %d but rx queue %u is polled by lcore %u on socket %u "
                    "(cross-NUMA)", p->name, p->socket, q, lc, s);
            numa_warned = 1;
        }
        rc = rte_eth_rx_queue_setup(pid, q, nb_rxd, s, &rxc, mp);
        if (rc < 0) {
            DF_ERRF(e, "ports[%u] (%s): rx queue %u setup: %s", i, p->name, q, rte_strerror(-rc));
            return -1;
        }
    }
    txc = di.default_txconf;
    txc.offloads = conf.txmode.offloads;
    for (uint16_t q = 0; q < ntx; q++) {
        rc = rte_eth_tx_queue_setup(pid, q, nb_txd, lcore_socket(a->worker_lcore[q]), &txc);
        if (rc < 0) {
            DF_ERRF(e, "ports[%u] (%s): tx queue %u setup: %s", i, p->name, q, rte_strerror(-rc));
            return -1;
        }
    }
    fc_off(p, pid);

    if (rss) {
        rss_ports[i] = 1;
        if (di.reta_size && (*min_reta == 0 || di.reta_size < *min_reta))
            *min_reta = di.reta_size;
    }
    DF_INFO("port %u %s: dev %s (%s, fw %s) port_id %u socket %d: %s%s, rx %u queue(s) x %u desc, "
            "tx %u queue(s) x %u desc, mtu %u%s%s, rss %s", i, p->name, p->dev, di.driver_name, fw,
            pid, p->socket, p->rx ? "input" : "", p->rx && p->tx ? "+output" : (p->tx ? "output" : ""),
            nrx, nb_rxd, ntx, nb_txd, p->mtu,
            (conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER) ? ", rx scatter" : "",
            (conf.txmode.offloads & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) ? ", tx fast-free" : "",
            rss ? "symmetric" : "off");
    return 0;
}

/*
 * 所有 RSS 输入口用同一张 RETA：reta[j] = (j % min_reta) % nq。
 * RETA 大小不同（2 的幂）时，hash 低位相同的报文也落到同一个队列下标。
 */
static void reta_setup(const struct df_app *a, const uint16_t *rss_ports, uint16_t min_reta)
{
    for (unsigned i = 0; i < a->cfg.nports; i++) {
        const struct df_port_cfg *p = &a->cfg.ports[i];
        struct rte_eth_rss_reta_entry64 *rc;
        struct rte_eth_dev_info di;
        unsigned ng;
        int r;

        if (!rss_ports[i] || min_reta == 0 || rte_eth_dev_info_get(p->port_id, &di) != 0 ||
            di.reta_size == 0 || di.nb_rx_queues < 2)
            continue;
        ng = (di.reta_size + RTE_ETH_RETA_GROUP_SIZE - 1) / RTE_ETH_RETA_GROUP_SIZE;
        rc = calloc(ng, sizeof(*rc));
        if (rc == NULL)
            continue;
        for (unsigned j = 0; j < di.reta_size; j++) {
            rc[j / RTE_ETH_RETA_GROUP_SIZE].mask |= 1ull << (j % RTE_ETH_RETA_GROUP_SIZE);
            rc[j / RTE_ETH_RETA_GROUP_SIZE].reta[j % RTE_ETH_RETA_GROUP_SIZE] =
                (uint16_t)((j % min_reta) % di.nb_rx_queues);
        }
        r = rte_eth_dev_rss_reta_update(p->port_id, rc, di.reta_size);
        if (r != 0)
            DF_WARN("port %s: RETA update failed (%s), keeping the device default", p->name,
                    rte_strerror(-r));
        free(rc);
    }
}

static int port_start(struct df_app *a, unsigned i, struct df_err *e)
{
    const struct df_port_cfg *p = &a->cfg.ports[i];
    int rc = rte_eth_dev_start(p->port_id);

    if (rc < 0) {
        DF_ERRF(e, "ports[%u] (%s): rte_eth_dev_start: %s", i, p->name, rte_strerror(-rc));
        return -1;
    }
    if (p->rx) {
        /* 分光/镜像口：目的 MAC 不是本机，必须混杂 */
        rc = rte_eth_promiscuous_enable(p->port_id);
        if (rc != 0)
            DF_WARN("port %s: promiscuous mode not enabled (%s)", p->name, rte_strerror(-rc));
        rc = rte_eth_allmulticast_enable(p->port_id);
        if (rc != 0)
            DF_INFO("port %s: all-multicast not enabled (%s)", p->name, rte_strerror(-rc));
    }
    return 0;
}

/* rte_eth_link_to_str 在 23.11 还是实验接口，自己格式化 */
static void log_link(const struct df_port_cfg *p, const struct rte_eth_link *l)
{
    char sp[32];

    if (l->link_status != RTE_ETH_LINK_UP) {
        DF_WARN("port %s: link down", p->name);
        return;
    }
    if (l->link_speed == RTE_ETH_SPEED_NUM_UNKNOWN || l->link_speed == RTE_ETH_SPEED_NUM_NONE)
        snprintf(sp, sizeof(sp), "unknown speed");
    else if (l->link_speed >= 1000)
        snprintf(sp, sizeof(sp), "%u Gbps", l->link_speed / 1000);
    else
        snprintf(sp, sizeof(sp), "%u Mbps", l->link_speed);
    DF_INFO("port %s: link up, %s, %s-duplex", p->name, sp,
            l->link_duplex == RTE_ETH_LINK_FULL_DUPLEX ? "full" : "half");
}

int df_port_init_all(struct df_app *a, struct df_err *e)
{
    struct df_config *c = &a->cfg;
    uint16_t rss_ports[DF_MAX_PORTS] = {0}, min_reta = 0;
    uint64_t deadline;

    for (unsigned i = 0; i < c->nports; i++)
        c->ports[i].port_id = DF_PORT_NONE;
    if (a->nworkers == 0 || (c->rx_mode == DF_RX_DISPATCH && a->ndisp == 0)) {
        DF_ERRF(e, "no worker or dispatcher lcores");
        return -1;
    }
    /* 先全部解析，设备找不到时尽早报错 */
    for (unsigned i = 0; i < c->nports; i++) {
        struct df_port_cfg *p = &c->ports[i];
        uint16_t pid;

        if (find_port(p->dev, &pid) < 0) {
            log_available_ports();
            DF_ERRF(e, "ports[%u] (%s): device '%s' not found (check EAL -a/--vdev, the vfio-pci "
                    "binding, and for E810 the DDP package)", i, p->name, p->dev);
            return -1;
        }
        for (unsigned j = 0; j < i; j++)
            if (c->ports[j].port_id == pid) {
                DF_ERRF(e, "ports[%u] (%s): device '%s' is the same port as ports[%u] (%s)", i,
                        p->name, p->dev, j, c->ports[j].name);
                return -1;
            }
        p->port_id = pid;
        p->socket = rte_eth_dev_socket_id(pid);
    }
    for (unsigned i = 0; i < c->nports; i++)
        if (port_setup(a, i, rss_ports, &min_reta, e) < 0)
            return -1;
    for (unsigned i = 0; i < c->nports; i++)
        if (port_start(a, i, e) < 0)
            return -1;
    reta_setup(a, rss_ports, min_reta);

    a->sh.nports = (uint16_t)c->nports;
    for (unsigned i = 0; i < c->nports; i++) {
        a->sh.port_id[i] = c->ports[i].port_id;
        snprintf(a->sh.port_name[i], sizeof(a->sh.port_name[i]), "%s", c->ports[i].name);
        a->sh.port_up[i] = 0;
    }

    /* 等链路起来（最多 LINK_WAIT_MS），然后打印状态 */
    deadline = rte_get_timer_cycles() + rte_get_timer_hz() * LINK_WAIT_MS / 1000;
    for (;;) {
        unsigned up = 0;

        for (unsigned i = 0; i < c->nports; i++) {
            struct rte_eth_link l;

            memset(&l, 0, sizeof(l));
            if (rte_eth_link_get_nowait(c->ports[i].port_id, &l) == 0 && l.link_status)
                up++;
        }
        if (up == c->nports || rte_get_timer_cycles() >= deadline)
            break;
        rte_delay_us_sleep(100 * 1000);   /* 主线程，睡眠而不是忙等 */
    }
    for (unsigned i = 0; i < c->nports; i++) {
        struct rte_eth_link l;

        memset(&l, 0, sizeof(l));
        rte_eth_link_get_nowait(c->ports[i].port_id, &l);
        log_link(&c->ports[i], &l);
        a->sh.port_up[i] = l.link_status == RTE_ETH_LINK_UP;
    }
    return 0;
}

uint16_t df_port_nb_rxq(const struct df_app *a, unsigned idx)
{
    struct rte_eth_dev_info di;

    if (idx >= a->cfg.nports || !a->cfg.ports[idx].rx || a->cfg.ports[idx].port_id == DF_PORT_NONE ||
        rte_eth_dev_info_get(a->cfg.ports[idx].port_id, &di) != 0)
        return 0;
    return di.nb_rx_queues;
}

void df_port_link_update(struct df_app *a)
{
    for (unsigned i = 0; i < a->sh.nports; i++) {
        struct rte_eth_link l;
        uint8_t up = 0;

        memset(&l, 0, sizeof(l));
        if (rte_eth_link_get_nowait(a->sh.port_id[i], &l) == 0)
            up = l.link_status == RTE_ETH_LINK_UP;
        if (up != __atomic_load_n(&a->sh.port_up[i], __ATOMIC_RELAXED)) {
            log_link(&a->cfg.ports[i], &l);
            __atomic_store_n(&a->sh.port_up[i], up, __ATOMIC_RELEASE);
        }
    }
}

void df_port_log_stats(const struct df_app *a)
{
    for (unsigned i = 0; i < a->cfg.nports; i++) {
        const struct df_port_cfg *p = &a->cfg.ports[i];
        struct rte_eth_stats st;

        if (p->port_id == DF_PORT_NONE || rte_eth_stats_get(p->port_id, &st) != 0)
            continue;
        DF_INFO("port %s: rx %" PRIu64 " pkts %" PRIu64 " bytes, missed %" PRIu64 ", errors %" PRIu64
                ", no-mbuf %" PRIu64 "; tx %" PRIu64 " pkts %" PRIu64 " bytes, errors %" PRIu64,
                p->name, st.ipackets, st.ibytes, st.imissed, st.ierrors, st.rx_nombuf, st.opackets,
                st.obytes, st.oerrors);
    }
}

void df_port_close_all(struct df_app *a)
{
    for (unsigned i = 0; i < a->cfg.nports; i++) {
        struct df_port_cfg *p = &a->cfg.ports[i];
        int rc;

        if (p->port_id == DF_PORT_NONE || !rte_eth_dev_is_valid_port(p->port_id))
            continue;
        rc = rte_eth_dev_stop(p->port_id);
        if (rc != 0)
            DF_WARN("port %s: stop: %s", p->name, rte_strerror(-rc));
        rc = rte_eth_dev_close(p->port_id);
        if (rc != 0)
            DF_WARN("port %s: close: %s", p->name, rte_strerror(-rc));
        p->port_id = DF_PORT_NONE;
    }
    for (unsigned i = 0; i < a->sh.nports; i++)
        a->sh.port_up[i] = 0;
}
