# tap

基于鲲鹏 920 + DPDK 的高性能分流系统。设计文档（需求规格、实现方案、编码任务规划）在 PR #1 中，合并后位于 `docs/`。

## 当前进度

| 任务 | 内容 | 状态 |
|---|---|---|
| T0.2 | 工程骨架、CMake 构建、CI | 完成 |
| T1.4 | 解析：以太网、VLAN×3、MPLS×4、IPv4/IPv6（含扩展头）、TCP/UDP/SCTP/ICMP/ICMPv6 | 完成 |
| T1.5 | 解析：GRE、IP-in-IP、VXLAN、ESP/AH，嵌套解析，内外层五元组 key | 完成 |
| T1.6 | 解析：边界检查、异常标记、libFuzzer 入口 | 完成（fuzz 在 CI 中运行） |

协议解析库不依赖 DPDK，可以在任意 Linux 上编译和测试。DPDK 收发包部分（T1.2 起）需要在鲲鹏环境上开发。

## 编译与测试

需要 CMake ≥ 3.16 和 gcc 或 clang。

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

在 aarch64 上会自动加 `-march=armv8.2-a+crc`。

### 内存检查与模糊测试（需要 clang）

```sh
CC=clang cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DDF_SANITIZE=ON -DDF_FUZZ=ON
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure
./build-asan/fuzz_parse -max_total_time=600 -max_len=2048
```

## 目录

```
src/common/   公共类型（五元组 key）
src/parse/    协议解析器
tests/        单元测试、报文构造器、fuzz 入口
docs/         设计文档
```

## 解析器接口

```c
#include "parse/df_parse.h"

struct df_parse_cfg cfg = { .vxlan_port = {4789}, .n_vxlan_port = 1 };
struct df_pkt_meta m;

if (df_parse(pkt, len, &cfg, &m) != DF_ANOM_NONE)
    /* m.anomaly 给出异常原因，已解析的部分仍然有效 */;

/* m.key_outer：第一个 L3 及紧随它的 L4；m.key_inner：最后一个 L3 及紧随它的 L4 */
/* m.hdr[0..nhdr)：逐层头部的类型、偏移、长度，供隧道剥离和关键字偏移基准使用 */
```

约定：

- 端口为主机字节序，IP 地址按网络字节序原样拷贝。
- ICMP/ICMPv6 的 type、code 分别放在 sport、dport。
- IP 非首片没有端口（为 0），由流模块按首片补全。
- AH 之后的上层协议作为五元组协议号。
- `payload_len` 按 IP 长度字段计算，不含以太网填充。
