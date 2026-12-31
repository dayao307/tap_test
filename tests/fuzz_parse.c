/* SPDX-License-Identifier: BSD-3-Clause */
/* libFuzzer 入口：任意输入都不能越界，且解析结果满足基本不变式。 */
#include <stddef.h>
#include <stdint.h>

#include "parse/df_parse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const struct df_parse_cfg cfg = {
        .vxlan_port = {4789, 8472},
        .n_vxlan_port = 2,
    };
    struct df_pkt_meta m;
    uint16_t len = size > UINT16_MAX ? UINT16_MAX : (uint16_t)size;

    df_parse(data, len, &cfg, &m);

    if (m.nhdr > DF_MAX_HDR)
        __builtin_trap();
    if ((uint32_t)m.payload_off + m.payload_len > len)
        __builtin_trap();
    for (unsigned i = 0; i < m.nhdr; i++)
        if ((uint32_t)m.hdr[i].off + m.hdr[i].len > len)
            __builtin_trap();
    return 0;
}
