/* SPDX-License-Identifier: BSD-3-Clause */
/* 配置解析单元测试：只用 df_runtime 的配置函数，不初始化 EAL。 */
#include <stdlib.h>
#include <string.h>

#include "common/df_json.h"
#include "ctrl/df_app.h"
#include "rule/df_kw.h"
#include "test_main.h"

int t_fail;
int t_checks;

/* ---------------- 辅助 ---------------- */

/* 测试里的 JSON 用单引号书写，这里换成双引号 */
static char *jq(const char *s)
{
    size_t n = strlen(s);
    char *o = malloc(n + 1);

    for (size_t i = 0; i <= n; i++)
        o[i] = s[i] == '\'' ? '"' : s[i];
    return o;
}

static int parse_q(const char *qjson, struct df_config *c, struct df_err *e)
{
    char *j = jq(qjson);
    int rc;

    memset(e, 0, sizeof(*e));
    rc = df_config_parse(j, strlen(j), c, e);
    free(j);
    return rc;
}

static struct df_config *cfg_new(void)
{
    struct df_config *c = malloc(sizeof(*c));

    df_config_defaults(c);
    return c;
}

#define EXPECT_ERR(json, sub) expect_err(__LINE__, json, sub)
static void expect_err(int line, const char *qjson, const char *sub)
{
    struct df_config *c = cfg_new();
    struct df_err e;
    int rc = parse_q(qjson, c, &e);

    t_checks++;
    if (rc >= 0 || strstr(e.msg, sub) == NULL) {
        t_fail++;
        fprintf(stderr, "  FAIL %s:%d: want error containing \"%s\", got rc=%d \"%s\"\n", __FILE__,
                line, sub, rc, e.msg);
    }
    free(c);
}

#define EXPECT_OK(json, c) expect_ok(__LINE__, json, c)
static int expect_ok(int line, const char *qjson, struct df_config *c)
{
    struct df_err e;
    int rc = parse_q(qjson, c, &e);

    t_checks++;
    if (rc != 0) {
        t_fail++;
        fprintf(stderr, "  FAIL %s:%d: unexpected error \"%s\"\n", __FILE__, line, e.msg);
    }
    return rc;
}

/* 仓库根目录：由本文件路径推出（CMake 传绝对路径），可用 DF_SRC_DIR 覆盖 */
static const char *repo_file(const char *rel, char *buf, size_t n)
{
    const char *env = getenv("DF_SRC_DIR");
    const char *f = __FILE__, *t = strstr(f, "tests/test_config.c");

    if (env != NULL)
        snprintf(buf, n, "%s/%s", env, rel);
    else if (t != NULL)
        snprintf(buf, n, "%.*s%s", (int)(t - f), f, rel);
    else
        snprintf(buf, n, "%s", rel);
    return buf;
}

/* 最小合法配置的各部分 */
#define PORTS "'ports':[{'name':'in0','dev':'net_null0','rx':true},{'name':'out0','dev':'net_null1','tx':true}]"
#define USERS "'users':[{'name':'u0','token':'user0-token'}]"
#define MGMT  "'mgmt':{'listen':''}"
#define BASE  PORTS "," USERS "," MGMT

/* ---------------- 用例 ---------------- */

static void test_defaults(void)
{
    struct df_config *c = cfg_new();

    CHECK_EQ(c->eal_argc, 1);
    CHECK_STR(c->eal_argv[0], "dfwd");
    CHECK_EQ(c->match_inner, 1);
    CHECK_EQ(c->rx_mode, DF_RX_DIRECT);
    CHECK_EQ(c->disp_hash, DF_DH_5TUPLE);
    CHECK_EQ(c->n_vxlan, 1);
    CHECK_EQ(c->vxlan_ports[0], 4789);
    CHECK_EQ(c->lim.exact4, 2000000);
    CHECK_EQ(c->lim.exact6, 1000000);
    CHECK_EQ(c->lim.mask, 100000);
    CHECK_EQ(c->lim.kw, 10000);
    CHECK_EQ(c->lim.host, 100000);
    CHECK_EQ(c->lim.url, 100000);
    CHECK_EQ(c->lim.sni, 100000);
    CHECK_EQ(c->lim.combo, 5000);
    CHECK_EQ(c->tcp_timeout, 300);
    CHECK_EQ(c->tcp_close_timeout, 10);
    CHECK_EQ(c->udp_timeout, 60);
    CHECK_EQ(c->info_max_pkts, 4);
    CHECK_EQ(c->dyn_timeout, 300);
    CHECK(c->sess_oui[0] == 0x02 && c->sess_oui[1] == 0x00 && c->sess_oui[2] == 0x5e);
    CHECK_EQ(c->rx_desc, 4096);
    CHECK_EQ(c->tx_desc, 4096);
    CHECK_EQ(c->burst, 32);
    CHECK_EQ(c->mbufs_per_socket, 524288);
    CHECK_EQ(c->mbuf_data_room, 2176);
    CHECK_EQ(c->ring_size, 4096);
    CHECK_EQ(c->stats_all_hits, 1);
    CHECK_EQ(c->kw_engine, DF_KWE_AUTO);
    CHECK_EQ(c->nf_enabled, 0);
    CHECK_EQ(c->nusers, 0);
    CHECK_EQ(c->nports, 0);
    free(c);
}

static void test_example(void)
{
    struct df_config *c = cfg_new();
    struct df_err e = {{0}};
    char path[512];

    setenv("DFWD_ADMIN_TOKEN", "admin-secret-0123", 1);
    setenv("DFWD_TOKEN_USER0", "user0-secret-0123", 1);
    setenv("DFWD_TOKEN_USER1", "user1-secret-0123", 1);
    setenv("DFWD_TOKEN_USER2", "user2-secret-0123", 1);
    setenv("DFWD_TOKEN_USER3", "user3-secret-0123", 1);
    if (df_config_load(repo_file("conf/dfwd.example.json", path, sizeof(path)), c, &e) != 0) {
        fprintf(stderr, "  %s: %s\n", path, e.msg);
        CHECK(0);
        free(c);
        return;
    }
    CHECK_EQ(c->eal_argc, 15);
    CHECK_STR(c->eal_argv[0], "dfwd");
    CHECK_STR(c->eal_argv[1], "-l");
    CHECK_STR(c->eal_argv[2], "0-17,36-53");
    CHECK_STR(c->eal_argv[5], "--file-prefix");
    CHECK_STR(c->eal_argv[14], "0000:86:00.1");
    CHECK(c->eal_argv[15] == NULL);
    CHECK(c->eal_argv[3] > c->eal_buf && c->eal_argv[3] < c->eal_buf + sizeof(c->eal_buf));
    CHECK_EQ(c->dev_id, 1);
    CHECK_EQ(c->slot_id, 1);
    CHECK_EQ(c->match_inner, 1);
    CHECK_EQ(c->rx_mode, DF_RX_DIRECT);
    CHECK_EQ(c->disp_hash, DF_DH_5TUPLE);
    CHECK_EQ(c->n_vxlan, 1);
    CHECK_EQ(c->vxlan_ports[0], 4789);

    CHECK_EQ(c->nports, 4);
    CHECK_STR(c->ports[0].name, "in0");
    CHECK_STR(c->ports[0].dev, "0000:3b:00.0");
    CHECK(c->ports[0].rx && !c->ports[0].tx);
    CHECK_EQ(c->ports[0].mtu, 9000);
    CHECK_STR(c->ports[1].name, "in1");
    CHECK_STR(c->ports[1].dev, "0000:86:00.0");
    CHECK_STR(c->ports[2].name, "out0");
    CHECK(!c->ports[2].rx && c->ports[2].tx);
    CHECK_STR(c->ports[3].name, "out1");
    CHECK_STR(c->ports[3].dev, "0000:86:00.1");
    CHECK_EQ(c->ngroups, 1);
    CHECK_STR(c->groups[0].name, "lb");
    CHECK_EQ(c->groups[0].n, 2);
    CHECK_STR(c->groups[0].member[0], "out0");
    CHECK_STR(c->groups[0].member[1], "out1");

    CHECK_STR(c->worker_lcores, "2-17,38-53");
    CHECK_STR(c->dispatch_lcores, "");
    CHECK_EQ(c->rx_desc, 4096);
    CHECK_EQ(c->tx_desc, 4096);
    CHECK_EQ(c->burst, 32);
    CHECK_EQ(c->mbufs_per_socket, 524288);
    CHECK_EQ(c->mbuf_data_room, 2176);
    CHECK_EQ(c->ring_size, 4096);

    CHECK_EQ(c->flow_capacity, 12000000);
    CHECK_EQ(c->tcp_timeout, 300);
    CHECK_EQ(c->tcp_close_timeout, 10);
    CHECK_EQ(c->udp_timeout, 60);
    CHECK_EQ(c->flow_evict, 0);
    CHECK_EQ(c->reasm_bufs, 4096);
    CHECK_EQ(c->info_max_pkts, 4);
    CHECK_EQ(c->dyn_timeout, 300);
    CHECK(c->sess_oui[0] == 0x02 && c->sess_oui[1] == 0x00 && c->sess_oui[2] == 0x5e);
    CHECK_EQ(c->stats_all_hits, 1);
    CHECK_EQ(c->kw_engine, DF_KWE_AUTO);
    CHECK_EQ(c->acl_max_size, 0);

    CHECK_EQ(c->lim.exact4, 2000000);
    CHECK_EQ(c->lim.exact6, 1000000);
    CHECK_EQ(c->lim.mask, 100000);
    CHECK_EQ(c->lim.kw, 10000);
    CHECK_EQ(c->lim.host, 100000);
    CHECK_EQ(c->lim.url, 100000);
    CHECK_EQ(c->lim.sni, 100000);
    CHECK_EQ(c->lim.combo, 5000);

    CHECK_EQ(c->nf_enabled, 1);
    CHECK_EQ(c->nf.version, 9);
    CHECK_EQ(c->nf.ncollectors, 1);
    CHECK_STR(c->nf.collectors[0], "192.0.2.10:2055");
    CHECK_EQ(c->nf_active_timeout, 60);
    CHECK_EQ(c->nf.source_id, 1);
    CHECK_EQ(c->nf.tmpl_interval, 60);

    CHECK_STR(c->mgmt_listen, "127.0.0.1:8080");
    CHECK_STR(c->admin_token, "admin-secret-0123");
    CHECK_STR(c->data_dir, "/var/lib/dfwd");
    CHECK_EQ(c->max_body, (size_t)512 << 20);

    CHECK_EQ(c->nusers, 4);
    CHECK_STR(c->users[0].name, "user0");
    CHECK_STR(c->users[0].token, "user0-secret-0123");
    CHECK_STR(c->users[3].name, "user3");
    CHECK_STR(c->users[3].token, "user3-secret-0123");

    /* 缺 token 环境变量：报错并指出字段和变量名 */
    unsetenv("DFWD_TOKEN_USER2");
    memset(&e, 0, sizeof(e));
    CHECK(df_config_load(path, c, &e) < 0);
    CHECK(strstr(e.msg, "users[2].token_env") != NULL);
    CHECK(strstr(e.msg, "DFWD_TOKEN_USER2") != NULL);
    unsetenv("DFWD_ADMIN_TOKEN");
    memset(&e, 0, sizeof(e));
    CHECK(df_config_load(path, c, &e) < 0);
    CHECK(strstr(e.msg, "mgmt.admin_token_env") != NULL);
    free(c);
}

static void test_vdev_conf(void)
{
    struct df_config *c = cfg_new();
    struct df_err e = {{0}};
    char path[512];

    if (df_config_load(repo_file("conf/dfwd.vdev.json", path, sizeof(path)), c, &e) != 0) {
        fprintf(stderr, "  %s: %s\n", path, e.msg);
        CHECK(0);
    } else {
        CHECK(c->nports >= 2);
        CHECK(c->nusers >= 1);
        CHECK(c->eal_argc > 1);
    }
    free(c);
}

static void test_minimal_and_types(void)
{
    struct df_config *c = cfg_new();

    if (EXPECT_OK("{" BASE "}", c) == 0) {
        CHECK_EQ(c->nports, 2);
        CHECK_EQ(c->ports[0].mtu, 1500);
        CHECK(c->ports[0].rx && !c->ports[0].tx);
        CHECK(!c->ports[1].rx && c->ports[1].tx);
        CHECK_EQ(c->nusers, 1);
        CHECK_STR(c->users[0].token, "user0-token");
        CHECK_STR(c->mgmt_listen, "");
        CHECK_EQ(c->tcp_timeout, 300);
        CHECK_EQ(c->eal_argc, 1);
        CHECK(c->eal_argv[1] == NULL);
    }
    if (EXPECT_OK("{" BASE ",'rx_mode':'dispatch','dispatchers':'1','workers':'2-3','dispatch_hash':"
                  "'2tuple','match_layer':'outer','netflow':{'enabled':true,'version':'ipfix',"
                  "'collectors':['10.0.0.1:2055','10.0.0.2:9995']},'flow':{'on_full':'evict',"
                  "'tcp_timeout':4095},'keyword_engine':'builtin','acl_max_size_mb':8,"
                  "'session_dmac_oui':'0A:bC:12','vxlan_ports':[],'eal':['-l','0-3','--no-huge']}",
                  c) == 0) {
        CHECK_EQ(c->rx_mode, DF_RX_DISPATCH);
        CHECK_EQ(c->disp_hash, DF_DH_2TUPLE);
        CHECK_EQ(c->match_inner, 0);
        CHECK_EQ(c->nf_enabled, 1);
        CHECK_EQ(c->nf.version, 10);
        CHECK_EQ(c->nf.ncollectors, 2);
        CHECK_STR(c->nf.collectors[1], "10.0.0.2:9995");
        CHECK_EQ(c->flow_evict, 1);
        CHECK_EQ(c->tcp_timeout, 4095);
        CHECK_EQ(c->kw_engine, DF_KWE_BUILTIN);
        CHECK_EQ(c->acl_max_size, (size_t)8 << 20);
        CHECK(c->sess_oui[0] == 0x0a && c->sess_oui[1] == 0xbc && c->sess_oui[2] == 0x12);
        CHECK_EQ(c->n_vxlan, 0);
        CHECK_EQ(c->eal_argc, 4);
        CHECK_STR(c->eal_argv[3], "--no-huge");
        CHECK(c->eal_argv[4] == NULL);
    }
    /* 管理口：admin_token 直接给出；token_env 从环境变量取 */
    setenv("DF_TEST_TOK", "env-token-123", 1);
    if (EXPECT_OK("{" PORTS ",'users':[{'name':'a','token_env':'DF_TEST_TOK'},{'name':'b.c-1',"
                  "'token':'other-token'}],'mgmt':{'listen':'127.0.0.1:18080','admin_token':"
                  "'admin-token-1','data_dir':'x/y','max_body_mb':1}}", c) == 0) {
        CHECK_STR(c->users[0].token, "env-token-123");
        CHECK_STR(c->users[1].name, "b.c-1");
        CHECK_STR(c->admin_token, "admin-token-1");
        CHECK_STR(c->mgmt_listen, "127.0.0.1:18080");
        CHECK_STR(c->data_dir, "x/y");
        CHECK_EQ(c->max_body, (size_t)1 << 20);
    }
    free(c);
}

static void test_unknown_and_duplicate(void)
{
    EXPECT_ERR("{" BASE ",'wrokers':'1'}", "unknown field 'wrokers'");
    EXPECT_ERR("{" BASE ",'flow':{'tcp_timout':10}}", "unknown field 'flow.tcp_timout'");
    EXPECT_ERR("{'ports':[{'name':'in0','dev':'d0','rx':true,'mut':1500}]," USERS "," MGMT "}",
               "unknown field 'ports[0].mut'");
    EXPECT_ERR("{" BASE ",'limits':{'exact':1}}", "limits.exact");
    EXPECT_ERR("{" BASE ",'netflow':{'enable':true}}", "netflow.enable");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'u0','token':'user0-token','tokn':1}]," MGMT "}",
               "users[0].tokn");
    EXPECT_ERR("{" BASE ",'mgmt':{'listen':''}}", "duplicate field 'mgmt'");
    EXPECT_ERR("{" BASE ",'burst':32,'burst':64}", "duplicate field 'burst'");
    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'g','members':['out0'],'members':['out0']}]}",
               "duplicate field 'port_groups[0].members'");
}

static void test_ports_groups(void)
{
    EXPECT_ERR("{'ports':[]," USERS "," MGMT "}", "ports");
    EXPECT_ERR("{" USERS "," MGMT "}", "ports: required");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d0','rx':true},{'name':'a','dev':'d1','tx':true}],"
               USERS "," MGMT "}", "ports[1].name: duplicate");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d0','rx':true},{'name':'b','dev':'d0','tx':true}],"
               USERS "," MGMT "}", "ports[1].dev");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d0','rx':true},{'name':'b','dev':'d1'}]," USERS "," MGMT "}",
               "ports[1]: at least one of");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d0','tx':true}]," USERS "," MGMT "}", "\"rx\": true");
    EXPECT_ERR("{'ports':[{'dev':'d0','rx':true}]," USERS "," MGMT "}", "ports[0].name: required");
    EXPECT_ERR("{'ports':[{'name':'a','rx':true}]," USERS "," MGMT "}", "ports[0].dev: required");
    EXPECT_ERR("{'ports':[{'name':'a b','dev':'d0','rx':true}]," USERS "," MGMT "}", "ports[0].name");
    EXPECT_ERR("{'ports':[{'name':'12','dev':'d0','rx':true}]," USERS "," MGMT "}", "ports[0].name");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d 0','rx':true}]," USERS "," MGMT "}", "ports[0].dev");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d0','rx':1}]," USERS "," MGMT "}", "ports[0].rx");
    EXPECT_ERR("{'ports':[{'name':'a','dev':'d0','rx':true,'mtu':20}]," USERS "," MGMT "}",
               "ports[0].mtu");
    EXPECT_ERR("{'ports':[{'name':'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','dev':'d0','rx':true}]," USERS ","
               MGMT "}", "ports[0].name");
    EXPECT_ERR("{'ports':[1]," USERS "," MGMT "}", "ports[0]: must be an object");
    {
        /* 17 个端口超过 DF_MAX_PORTS */
        char buf[4096];
        size_t n = (size_t)snprintf(buf, sizeof(buf), "{'ports':[");
        for (int i = 0; i < 17; i++)
            n += (size_t)snprintf(buf + n, sizeof(buf) - n, "%s{'name':'p%d','dev':'d%d','rx':true}",
                                  i ? "," : "", i, i);
        snprintf(buf + n, sizeof(buf) - n, "]," USERS "," MGMT "}");
        EXPECT_ERR(buf, "ports: must have 1..16");
    }

    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'g','members':['out0','nosuch']}]}",
               "port_groups[0].members[1]: no such port 'nosuch'");
    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'g','members':['in0']}]}", "not an output port");
    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'g','members':['out0','out0']}]}",
               "port_groups[0].members[1]: duplicate");
    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'g','members':['out0']},{'name':'g','members':"
               "['out0']}]}", "port_groups[1].name: duplicate");
    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'out0','members':['out0']}]}",
               "port_groups[0].name");
    EXPECT_ERR("{" BASE ",'port_groups':[{'name':'g','members':[]}]}", "port_groups[0].members");
    EXPECT_ERR("{" BASE ",'port_groups':[{'members':['out0']}]}", "port_groups[0].name: required");
}

static void test_ranges_types(void)
{
    EXPECT_ERR("{" BASE ",'flow':{'tcp_timeout':4096}}", "flow.tcp_timeout");
    EXPECT_ERR("{" BASE ",'flow':{'tcp_close_timeout':10000}}", "flow.tcp_close_timeout");
    EXPECT_ERR("{" BASE ",'flow':{'udp_timeout':5000}}", "flow.udp_timeout");
    EXPECT_ERR("{" BASE ",'flow':{'udp_timeout':0}}", "flow.udp_timeout");
    EXPECT_ERR("{" BASE ",'flow':{'on_full':'drop'}}", "flow.on_full");
    EXPECT_ERR("{" BASE ",'flow':{'capacity':-1}}", "flow.capacity");
    EXPECT_ERR("{" BASE ",'flow':5}", "flow: must be an object");
    EXPECT_ERR("{" BASE ",'burst':'32'}", "burst: must be an integer");
    EXPECT_ERR("{" BASE ",'burst':0}", "burst");
    EXPECT_ERR("{" BASE ",'burst':32.5}", "burst");
    EXPECT_ERR("{" BASE ",'rx_desc':1e3}", "rx_desc");
    EXPECT_ERR("{" BASE ",'device_id':300}", "device_id");
    EXPECT_ERR("{" BASE ",'slot_id':-1}", "slot_id");
    EXPECT_ERR("{" BASE ",'ring_size':1000}", "ring_size: must be a power of two");
    EXPECT_ERR("{" BASE ",'mbuf_data_room':100}", "mbuf_data_room");
    EXPECT_ERR("{" BASE ",'mbufs_per_socket':10}", "mbufs_per_socket");
    EXPECT_ERR("{" BASE ",'info_max_pkts':0}", "info_max_pkts");
    EXPECT_ERR("{" BASE ",'dynamic_timeout':70000}", "dynamic_timeout");
    EXPECT_ERR("{" BASE ",'stats_all_hits':'yes'}", "stats_all_hits");
    EXPECT_ERR("{" BASE ",'match_layer':'middle'}", "match_layer: must be one of \"inner\", \"outer\"");
    EXPECT_ERR("{" BASE ",'rx_mode':'poll'}", "rx_mode");
    EXPECT_ERR("{" BASE ",'dispatch_hash':'3tuple'}", "dispatch_hash");
    EXPECT_ERR("{" BASE ",'keyword_engine':'re2'}", "keyword_engine");
    EXPECT_ERR("{" BASE ",'session_dmac_oui':'02:00'}", "session_dmac_oui");
    EXPECT_ERR("{" BASE ",'session_dmac_oui':'02:00:5g'}", "session_dmac_oui");
    EXPECT_ERR("{" BASE ",'session_dmac_oui':'0x:00:5e'}", "session_dmac_oui");
    EXPECT_ERR("{" BASE ",'vxlan_ports':[0]}", "vxlan_ports[0]");
    EXPECT_ERR("{" BASE ",'vxlan_ports':[4789,4789]}", "vxlan_ports[1]: duplicate");
    EXPECT_ERR("{" BASE ",'vxlan_ports':[1,2,3,4,5]}", "vxlan_ports");
    EXPECT_ERR("{" BASE ",'acl_max_size_mb':100000}", "acl_max_size_mb");
    EXPECT_ERR("{" BASE ",'limits':{'exact4':200000000}}", "limits.exact4");
    EXPECT_ERR("{" BASE ",'limits':{'exact4':100000000,'exact6':100000000,'mask':100000000}}",
               "limits: ");
    EXPECT_ERR("{" BASE ",'eal':['-l',3]}", "eal[1]");
    EXPECT_ERR("{" BASE ",'eal':['']}", "eal[0]");
    EXPECT_ERR("{" BASE ",'eal':'-l 0-3'}", "eal: must be an array");
    EXPECT_ERR("{" BASE ",'workers':5}", "workers: must be a string");
    EXPECT_ERR("[1,2]", "config: must be an object");
    EXPECT_ERR("{" BASE ",'burst':}", "invalid JSON at line 1");
    EXPECT_ERR("{\n'ports':[\n{'name':'in0',,}]}", "invalid JSON at line 3");
    EXPECT_ERR("", "invalid JSON");
    if (!df_kw_hs_available())
        EXPECT_ERR("{" BASE ",'keyword_engine':'hyperscan'}", "keyword_engine: hyperscan");
    {
        /* 63 个 EAL 参数放不下（64 槽含 argv[0] 和结尾 NULL） */
        char buf[2048];
        size_t n = (size_t)snprintf(buf, sizeof(buf), "{" BASE ",'eal':[");
        for (int i = 0; i < 63; i++)
            n += (size_t)snprintf(buf + n, sizeof(buf) - n, "%s'-v'", i ? "," : "");
        snprintf(buf + n, sizeof(buf) - n, "]}");
        EXPECT_ERR(buf, "eal: too many arguments");
    }
    {
        /* 参数总长超过 eal_buf */
        char *buf = malloc(8192), *big = malloc(3001);
        memset(big, 'x', 3000);
        big[3000] = '\0';
        snprintf(buf, 8192, "{" BASE ",'eal':['--a=%s','--b=%s']}", big, big);
        EXPECT_ERR(buf, "eal: arguments too long");
        free(big);
        free(buf);
    }
}

static void test_lcore_lists(void)
{
    EXPECT_ERR("{" BASE ",'workers':'2-x'}", "workers: invalid lcore list '2-x'");
    EXPECT_ERR("{" BASE ",'workers':'5-2'}", "workers");
    EXPECT_ERR("{" BASE ",'workers':'1,1'}", "workers");
    EXPECT_ERR("{" BASE ",'workers':'0-300'}", "workers");
    EXPECT_ERR("{" BASE ",'dispatchers':'1,'}", "dispatchers: invalid lcore list");
    EXPECT_ERR("{" BASE ",'rx_mode':'dispatch'}", "dispatchers: at least one lcore");
    EXPECT_ERR("{" BASE ",'rx_mode':'dispatch','workers':'1-4','dispatchers':'4'}",
               "dispatchers: lcore 4 is also listed in workers");
}

static void test_users_tokens(void)
{
    setenv("DF_TEST_TOK", "env-token-123", 1);
    unsetenv("DF_TEST_NO_SUCH_VAR");
    EXPECT_ERR("{" PORTS ",'users':[]," MGMT "}", "users: must be an array of 1..");
    EXPECT_ERR("{" PORTS "," MGMT "}", "users: at least one user");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token':'aaaaaaaa1'},{'name':'b','token':'aaaaaaaa2'},"
               "{'name':'c','token':'aaaaaaaa3'},{'name':'d','token':'aaaaaaaa4'},{'name':'e','token':"
               "'aaaaaaaa5'}]," MGMT "}", "users: must be an array of 1..4");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token':'user0-token'},{'name':'a','token':"
               "'user1-token'}]," MGMT "}", "users[1].name: duplicate user name 'a'");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token':'user0-token'},{'name':'b','token':"
               "'user0-token'}]," MGMT "}", "users[1]: token must differ");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token_env':'DF_TEST_NO_SUCH_VAR'}]," MGMT "}",
               "users[0].token_env: environment variable DF_TEST_NO_SUCH_VAR is not set");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token_env':'BAD-NAME'}]," MGMT "}",
               "users[0].token_env");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token':'user0-token','token_env':'DF_TEST_TOK'}],"
               MGMT "}", "users[0]: 'token' and 'token_env' are mutually exclusive");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a'}]," MGMT "}", "users[0]: 'token' or 'token_env'");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token':'short'}]," MGMT "}", "users[0].token");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'a','token':'has space 123'}]," MGMT "}", "users[0].token");
    EXPECT_ERR("{" PORTS ",'users':[{'name':'0','token':'user0-token'}]," MGMT "}", "users[0].name");
    EXPECT_ERR("{" PORTS ",'users':[{'token':'user0-token'}]," MGMT "}", "users[0].name: required");

    /* 管理口 */
    EXPECT_ERR("{" PORTS "," USERS ",'mgmt':{'listen':'127.0.0.1:8080'}}",
               "mgmt: 'admin_token' or 'admin_token_env' is required");
    EXPECT_ERR("{" PORTS "," USERS "}", "mgmt: 'admin_token' or 'admin_token_env' is required");
    EXPECT_ERR("{" PORTS "," USERS ",'mgmt':{'admin_token_env':'DF_TEST_NO_SUCH_VAR'}}",
               "mgmt.admin_token_env: environment variable DF_TEST_NO_SUCH_VAR is not set");
    EXPECT_ERR("{" PORTS "," USERS ",'mgmt':{'admin_token':'user0-token'}}",
               "users[0]: token must differ from the admin token");
    EXPECT_ERR("{" PORTS "," USERS ",'mgmt':{'listen':'localhost:80','admin_token':'admin-token'}}",
               "mgmt.listen");
    EXPECT_ERR("{" PORTS "," USERS ",'mgmt':{'listen':'127.0.0.1:70000','admin_token':'admin-token'}}",
               "mgmt.listen");
    EXPECT_ERR("{" PORTS "," USERS ",'mgmt':{'listen':'','max_body_mb':0}}", "mgmt.max_body_mb");
}

static void test_netflow(void)
{
    EXPECT_ERR("{" BASE ",'netflow':{'version':7}}", "netflow.version");
    EXPECT_ERR("{" BASE ",'netflow':{'version':'v9'}}", "netflow.version");
    EXPECT_ERR("{" BASE ",'netflow':{'enabled':true}}", "netflow.collectors: at least one");
    EXPECT_ERR("{" BASE ",'netflow':{'collectors':['1.2.3:2055']}}", "netflow.collectors[0]");
    EXPECT_ERR("{" BASE ",'netflow':{'collectors':['1.2.3.4']}}", "netflow.collectors[0]");
    EXPECT_ERR("{" BASE ",'netflow':{'collectors':['1.2.3.4:0']}}", "netflow.collectors[0]");
    EXPECT_ERR("{" BASE ",'netflow':{'collectors':['1.2.3.4:1','1.2.3.4:1']}}",
               "netflow.collectors[1]: duplicate");
    EXPECT_ERR("{" BASE ",'netflow':{'collectors':['1.1.1.1:1','1.1.1.1:2','1.1.1.1:3','1.1.1.1:4',"
               "'1.1.1.1:5']}}", "netflow.collectors");
    EXPECT_ERR("{" BASE ",'netflow':{'template_interval':0}}", "netflow.template_interval");
    EXPECT_ERR("{" BASE ",'netflow':{'active_timeout':0}}", "netflow.active_timeout");
}

/* 失败时不修改调用方的配置 */
static void test_unchanged_on_error(void)
{
    struct df_config *c = cfg_new(), *copy = malloc(sizeof(*c));
    struct df_err e;

    if (EXPECT_OK("{" BASE ",'burst':64,'eal':['-l','0-1']}", c) != 0) {
        free(c);
        free(copy);
        return;
    }
    memcpy(copy, c, sizeof(*c));
    CHECK(parse_q("{" BASE ",'burst':128,'eal':['-l','0-7'],'oops':1}", c, &e) < 0);
    CHECK(memcmp(copy, c, sizeof(*c)) == 0);
    CHECK_EQ(c->burst, 64);
    CHECK_STR(c->eal_argv[2], "0-1");
    free(c);
    free(copy);
}

static void test_parse_lcores(void)
{
    unsigned l[300];

    CHECK_EQ(df_parse_lcores("", l, 8), 0);
    CHECK_EQ(df_parse_lcores("  ", l, 8), 0);
    CHECK_EQ(df_parse_lcores("0", l, 8), 1);
    CHECK_EQ(l[0], 0);
    CHECK_EQ(df_parse_lcores("2-5,8,10-11", l, 16), 7);
    CHECK(l[0] == 2 && l[1] == 3 && l[2] == 4 && l[3] == 5 && l[4] == 8 && l[5] == 10 && l[6] == 11);
    CHECK_EQ(df_parse_lcores(" 1 , 3 - 4 ", l, 8), 3);
    CHECK(l[0] == 1 && l[1] == 3 && l[2] == 4);
    CHECK_EQ(df_parse_lcores("7,3", l, 8), 2);       /* 保持书写顺序 */
    CHECK(l[0] == 7 && l[1] == 3);
    CHECK_EQ(df_parse_lcores("4-4", l, 8), 1);
    {
        char top[32];
        snprintf(top, sizeof(top), "0-%d", RTE_MAX_LCORE - 1);   /* 上限取决于 DPDK 编译选项 */
        CHECK_EQ(df_parse_lcores(top, l, RTE_MAX_LCORE), RTE_MAX_LCORE);
        CHECK_EQ(l[RTE_MAX_LCORE - 1], RTE_MAX_LCORE - 1);
        snprintf(top, sizeof(top), "%d", RTE_MAX_LCORE - 1);
        CHECK_EQ(df_parse_lcores(top, l, 1), 1);
    }

    CHECK_EQ(df_parse_lcores(NULL, l, 8), -1);
    CHECK_EQ(df_parse_lcores("256", l, 8), -1);        /* 超过 RTE_MAX_LCORE */
    CHECK_EQ(df_parse_lcores("99999999999999999999", l, 8), -1);
    CHECK_EQ(df_parse_lcores("5-2", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1,1", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1-3,2", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1,", l, 8), -1);
    CHECK_EQ(df_parse_lcores(",1", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1,,2", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1--3", l, 8), -1);
    CHECK_EQ(df_parse_lcores("-1", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1-", l, 8), -1);
    CHECK_EQ(df_parse_lcores("a", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1 2", l, 8), -1);
    CHECK_EQ(df_parse_lcores("0x3", l, 8), -1);
    CHECK_EQ(df_parse_lcores("1;2", l, 8), -1);
    CHECK_EQ(df_parse_lcores("0-8", l, 8), -1);        /* 超过 max */
    CHECK_EQ(df_parse_lcores("0-7", l, 8), 8);
    CHECK_EQ(df_parse_lcores("3", l, 0), -1);
    CHECK_EQ(df_parse_lcores("", NULL, 0), 0);
}

/* netflow 段解析单独调用（PUT /api/v1/system/netflow 用）：在当前值上合并，没给的字段不变 */
static void test_netflow_section(void)
{
    struct df_config *c = cfg_new();
    struct df_err e;
    struct df_jdoc *d;
    char err[128], *j;

#define NF(q) (j = jq(q), d = df_json_parse(j, strlen(j), err, sizeof(err)), free(j), memset(&e, 0, sizeof(e)), \
               d ? df_config_parse_netflow(df_json_root(d), c, &e) : -9)
    df_config_defaults(c);
    CHECK_EQ(NF("{'collectors':['10.0.0.1:2055'],'enabled':true}"), 0);
    df_json_free(d);
    CHECK(c->nf_enabled == 1 && c->nf.ncollectors == 1 && c->nf.version == 9 && c->nf_active_timeout == 60);
    CHECK_STR(c->nf.collectors[0], "10.0.0.1:2055");
    CHECK_EQ(NF("{'version':'ipfix','active_timeout':5}"), 0);
    df_json_free(d);
    CHECK(c->nf_enabled == 1 && c->nf.version == 10 && c->nf_active_timeout == 5 && c->nf.ncollectors == 1);
    CHECK_EQ(NF("{'collectors':[]}"), -1);                       /* 开着的时候不能没有采集器 */
    df_json_free(d);
    CHECK(strstr(e.msg, "at least one collector") != NULL);
    c->nf.ncollectors = 1;
    CHECK_EQ(NF("{'enabled':false,'collectors':[]}"), 0);
    df_json_free(d);
    CHECK(c->nf_enabled == 0 && c->nf.ncollectors == 0);
    CHECK_EQ(NF("{'source_id':-1}"), -1);
    df_json_free(d);
    CHECK(strstr(e.msg, "netflow.source_id") != NULL);
    CHECK_EQ(NF("{'enabled':1}"), -1);
    df_json_free(d);
    CHECK(strstr(e.msg, "netflow.enabled") != NULL);
    CHECK_EQ(NF("[]"), -1);
    df_json_free(d);
    CHECK_EQ(NF("{'version':5,'version':9}"), -1);
    df_json_free(d);
    CHECK(strstr(e.msg, "duplicate field 'netflow.version'") != NULL);
#undef NF
    free(c);
}

int main(void)
{
    static const struct t_case tc[] = {
        {"defaults", test_defaults},
        {"example_json", test_example},
        {"vdev_json", test_vdev_conf},
        {"minimal_and_types", test_minimal_and_types},
        {"unknown_and_duplicate", test_unknown_and_duplicate},
        {"ports_groups", test_ports_groups},
        {"ranges_types", test_ranges_types},
        {"lcore_lists", test_lcore_lists},
        {"users_tokens", test_users_tokens},
        {"netflow", test_netflow},
        {"unchanged_on_error", test_unchanged_on_error},
        {"parse_lcores", test_parse_lcores},
        {"netflow_section", test_netflow_section},
    };
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
