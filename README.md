# tap：高性能分流系统

基于 DPDK 的分流（TAP/镜像流量汇聚分发）系统，C 语言实现。目标平台：x86 服务器 + Intel E810 网卡（第一阶段），鲲鹏 920 + ARM（第二阶段）。整机目标 200Gbps、平均包长约 800 字节（约 30.5 Mpps）。

## 功能

| 类别 | 内容 |
|---|---|
| 协议识别 | 以太网、VLAN（每段 3 层）、MPLS（4 层，含伪线）、IPv4/IPv6（含扩展头、分片）、GRE、IP-in-IP、VXLAN、IPsec ESP/AH、TCP/UDP/SCTP/ICMP |
| 规则 | 精确五元组（IPv4/IPv6）、带掩码五元组与报文特征（MAC、以太类型、VLAN、载荷长度、TCP 标志）、关键字（逐字节掩码，固定/窗口/全包浮动偏移）、HOST/URL/SNI、多类型组合规则（与、或、非） |
| 匹配控制 | 全局内层/外层匹配、全局优先级（在线调整）、多用户（最多 4 个，规则独立，报文按用户分别复制输出） |
| 动态规则 | 关键字命中后绑定会话，全流双向输出，自动老化 |
| 输出处理 | 截断、只输出头部、采样（按包/按流）、隧道剥离（VLAN/MPLS/GRE/VXLAN/IP-in-IP）、TCP 零载荷过滤、标注（设备号/槽位号/接口号/规则号）、同会话同目的 MAC、自定义封装模板、端口组负载均衡、流前 N 包 |
| 流管理 | 每核流表（整机千万级）、TCP 状态与老化、NetFlow v5/v9/IPFIX 导出、TLS ClientHello 跨包重组 |
| 管理面 | REST/JSON 接口、按用户鉴权、批量事务导入、暂存/提交/回滚、命中统计、持久化日志与快照、`dfctl` 命令行 |

数据面是 RTC（run-to-completion）模型：每个 worker 核在本核内完成收包、解析、匹配、流管理、输出。隧道或 MPLS 流量多、网卡 RSS 无法按内层头分流时，可选 `dispatch` 模式：分发核解析并按内层五元组对称 hash，经 ring 交给 worker。

## 文档

| 文档 | 内容 |
|---|---|
| `docs/01-需求规格说明.md`、`02-实现方案设计.md`、`03-编码任务规划.md` | 需求、方案、任务规划（PR #1） |
| [docs/04-部署与配置.md](docs/04-部署与配置.md) | 硬件/BIOS/内核、E810 与 DDP、DPDK/Hyperscan 安装、配置文件逐字段说明、REST 接口与规则 JSON 参考、故障排查 |
| [docs/05-性能测试与调优.md](docs/05-性能测试与调优.md) | 测试拓扑与方法、调优清单、软件基线数据 |

## 编译

依赖：CMake ≥ 3.16、gcc 或 clang、DPDK 23.11（pkg-config `libdpdk`）、可选 Hyperscan（x86，`libhyperscan-dev`）/ Vectorscan（ARM）。没有 Hyperscan 时关键字匹配使用内置引擎。

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release   # -DDF_MARCH=icelake-server 等指定目标 CPU
cmake --build build
ctest --test-dir build --output-on-failure
```

DPDK 不在系统路径时设置 `PKG_CONFIG_PATH=<dpdk>/lib/pkgconfig`。CMake 选项：`DF_SANITIZE`（ASan/UBSan）、`DF_FUZZ`（libFuzzer 目标，需要 clang）、`DF_NATIVE`、`DF_MARCH`。

## 运行

```sh
./build/dfwd -c conf/dfwd.example.json --check      # 只校验配置
./build/dfwd -c conf/dfwd.example.json              # 运行
DFCTL_TOKEN=... ./build/dfctl status
DFCTL_TOKEN=... ./build/dfctl add user0 rules.json --commit
```

本机没有网卡时可以用虚拟设备冒烟：`conf/dfwd.vdev.json`（net_null，无大页）。

## 目录

```
src/common/   JSON、日志、工具函数
src/parse/    协议解析器
src/proto/    HTTP Host/URL、TLS SNI 提取
src/rule/     规则引擎：精确五元组、ACL、关键字（Hyperscan/内置）、HOST/URL/SNI、组合规则
src/flow/     流表与时间轮老化
src/dp/       worker 流水线、输出处理、端口初始化、lcore 循环
src/ctrl/     规则库（暂存/提交/RCU 发布）、规则 JSON、HTTP 服务端、REST 接口、持久化日志、配置
src/export/   NetFlow v5/v9/IPFIX
src/main.c    dfwd 主程序
tools/        dfctl（命令行）、dfbench（压测）
tests/        单元测试、端到端流水线测试、fuzz 入口、pcap 端到端脚本
conf/         配置示例
```

## 测试

| 测试 | 内容 |
|---|---|
| `test_parse` | 协议解析，全前缀截断，20 万次随机变异 |
| `test_core` | JSON、HTTP/TLS 提取、关键字引擎（内置与 Hyperscan 差分）、HOST/URL/SNI、组合规则、掩码匹配 |
| `test_dp` | 精确五元组表、ACL 与线性扫描差分（3000 条随机规则 × 4000 个报文） |
| `test_pipe` | 端到端流水线：规则 JSON → 规则库 → worker → 输出报文逐字段检查 |
| `test_api`、`test_http` | REST 接口全部端点、鉴权、批量事务、持久化回放、HTTP 解析与真实套接字往返 |
| `test_config`、`test_nf` | 配置校验、NetFlow 编码与导出 |
| `tests/e2e/` | CI 里用 pcap 虚拟网卡跑 dfwd 的端到端测试 |

CI（GitHub Actions）：x86/ARM × gcc/clang 构建与测试、ASan/UBSan、fuzz、pcap 端到端、Hyperscan 与内置引擎满配压测。
