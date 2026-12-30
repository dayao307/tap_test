#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# 端到端测试：dfwd + DPDK pcap 虚拟网卡 + REST 下发规则 + 输出 pcap 逐包比对。
#
# 流程：
#   1. gen_pcap.py 生成 in.pcap / empty.pcap / expected.json；dfwd --check 校验配置。
#   2. 第一次启动 dfwd（输入口读 empty.pcap，不收任何报文）：用 REST 下发两个用户的规则并 commit，
#      检查鉴权（无 token 401、跨用户 403），POST /api/v1/snapshot 后用 SIGTERM 正常停止。
#      规则保存在 data_dir 的日志里。
#   3. 第二次启动 dfwd（输入口读 in.pcap，--duration 到期自动退出）：dfwd 先回放日志加载规则，
#      再启动 worker 收包，所以 pcap 一开始就被读完也不会漏匹配。运行期间检查规则已恢复、
#      动态规则可查询，并保存状态、计数、命中统计。
#   4. check_pcap.py 比对 out1.pcap / out2.pcap 与 expected.json，并核对几条规则的命中计数。
#
# 用法：tests/e2e/run_e2e.sh [选项]
#   -b, --build DIR     构建目录（默认 <仓库>/build），dfwd 取 DIR/dfwd
#   -d, --dfwd PATH     dfwd 可执行文件（优先于 --build）
#   -c, --config FILE   dfwd 配置（默认 tests/e2e/dfwd.e2e.json；其中的相对路径相对工作目录）
#   -w, --work DIR      工作目录（默认 <构建目录>/e2e）；会被清空，只接受空目录或本脚本建的目录
#   -t, --duration N    第二次运行的 --duration 秒数（默认 12）
#       --selftest      只自检 gen_pcap.py 与 check_pcap.py（不需要 dfwd）
#   -h, --help
# 环境变量 DFWD、E2E_WORK、E2E_DURATION 与对应选项等价。
# 退出码：0 通过；1 失败；2 用法或环境错误；77 跳过（找不到 dfwd）。
set -euo pipefail

E2E_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$E2E_DIR/../.." && pwd)
BUILD=$REPO/build
DFWD=${DFWD:-}
WORK=${E2E_WORK:-}
DURATION=${E2E_DURATION:-12}
SELFTEST=0
CFG=$E2E_DIR/dfwd.e2e.json
MARKER=.dfwd-e2e-workdir
DFWD_PID=

usage() { sed -n '/^# 用法/,/^# 退出码/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case $1 in
        -b|--build) BUILD=${2:?}; shift 2 ;;
        -d|--dfwd) DFWD=${2:?}; shift 2 ;;
        -c|--config) CFG=$(cd "$(dirname "${2:?}")" && pwd)/$(basename "$2"); shift 2 ;;
        -w|--work) WORK=${2:?}; shift 2 ;;
        -t|--duration) DURATION=${2:?}; shift 2 ;;
        --selftest) SELFTEST=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "run_e2e.sh: 未知参数 $1" >&2; usage >&2; exit 2 ;;
    esac
done
[[ $DURATION =~ ^[0-9]+$ && $DURATION -ge 5 ]] || { echo "run_e2e.sh: --duration 至少 5 秒" >&2; exit 2; }
DFWD=${DFWD:-$BUILD/dfwd}
[[ $DFWD == /* ]] || DFWD=$PWD/$DFWD          # 后面会 cd 到工作目录再启动
if [[ -z $WORK ]]; then
    if [[ $SELFTEST -eq 1 ]]; then WORK=$BUILD/e2e-selftest; else WORK=$BUILD/e2e; fi
fi

log() { printf '[e2e] %s\n' "$*"; }

show_log() {
    local f
    for f in "$WORK"/dfwd-run*.log; do
        [[ -f $f ]] || continue
        echo "----- $(basename "$f")（最后 60 行）-----"
        tail -n 60 "$f"
    done
}

fail() {
    printf '[e2e] 失败：%s\n' "$*" >&2
    show_log >&2
    exit 1
}

cleanup() {
    if [[ -n $DFWD_PID ]] && kill -0 "$DFWD_PID" 2>/dev/null; then
        kill -TERM "$DFWD_PID" 2>/dev/null || true
        sleep 2
        kill -KILL "$DFWD_PID" 2>/dev/null || true
    fi
    # 带 token 的请求头文件不留在工作目录里（工作目录会作为 CI artifact 上传）
    if [[ -n $WORK && -f $WORK/$MARKER ]]; then
        rm -f "$WORK"/.hdr-admin "$WORK"/.hdr-user0
    fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null 2>&1 || { echo "run_e2e.sh: 需要 $1" >&2; exit 2; }; }

# 清空工作目录：只删本脚本创建过的目录，避免误删
prepare_work() {
    if [[ -e $WORK && ! -d $WORK ]]; then
        echo "run_e2e.sh: $WORK 不是目录" >&2; exit 2
    fi
    if [[ -d $WORK && ! -f $WORK/$MARKER && -n $(ls -A "$WORK") ]]; then
        echo "run_e2e.sh: $WORK 非空且不是 e2e 工作目录，拒绝清空" >&2; exit 2
    fi
    rm -rf "$WORK"
    mkdir -p "$WORK"
    WORK=$(cd "$WORK" && pwd)
    touch "$WORK/$MARKER"
}

py_get() {   # py_get FILE 表达式（以 d 为根对象），打印结果
    python3 - "$1" "$2" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(eval(sys.argv[2], {"__builtins__": {"len": len, "str": str}}, {"d": d}))
EOF
}

# ---------------------------------------------------------------- 自检

selftest() {
    local rc
    log "自检：理想输出必须通过"
    python3 "$E2E_DIR/gen_pcap.py" --out-dir "$WORK/ok" --ideal-outputs ok
    python3 "$E2E_DIR/check_pcap.py" --dir "$WORK/ok" --rule-stats "$WORK/ok" > "$WORK/ok/check.txt" \
        || { cat "$WORK/ok/check.txt"; fail "理想输出没有通过检查"; }
    tail -n 1 "$WORK/ok/check.txt"

    log "自检：故意出错的输出必须失败（缺包、多包、改字节、计数不符）"
    python3 "$E2E_DIR/gen_pcap.py" --out-dir "$WORK/bad" --ideal-outputs corrupt
    rc=0
    python3 "$E2E_DIR/check_pcap.py" --dir "$WORK/bad" --rule-stats "$WORK/bad" > "$WORK/bad/check.txt" || rc=$?
    [[ $rc -eq 1 ]] || { cat "$WORK/bad/check.txt"; fail "错误输出应返回 1，实际 $rc"; }
    for k in 缺失 多余 内容不符 命中计数; do
        grep -q "$k" "$WORK/bad/check.txt" || { cat "$WORK/bad/check.txt"; fail "检查结果里没有报告“$k”"; }
    done
    tail -n 1 "$WORK/bad/check.txt"

    log "自检：模糊测试种子"
    python3 "$E2E_DIR/gen_pcap.py" --seed-dir "$WORK/seeds"
    for d in fuzz_parse fuzz_proto fuzz_json fuzz_http; do
        [[ -n $(ls -A "$WORK/seeds/$d") ]] || fail "种子目录 $d 为空"
    done
    log "自检通过"
}

# ---------------------------------------------------------------- dfwd 进程与 REST

start_dfwd() {   # start_dfwd 配置 日志 秒数
    ( cd "$WORK" && exec "$DFWD" -c "$1" --duration "$3" ) >"$2" 2>&1 &
    DFWD_PID=$!
    log "dfwd 已启动（pid $DFWD_PID，配置 $(basename "$1")，--duration $3）"
}

wait_ready() {
    local i code rc
    for ((i = 0; i < 120; i++)); do
        if ! kill -0 "$DFWD_PID" 2>/dev/null; then
            rc=0
            wait "$DFWD_PID" || rc=$?
            DFWD_PID=
            fail "dfwd 在管理口就绪前退出（退出码 $rc）"
        fi
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 -H @"$HDR_ADMIN" "$BASE/api/v1/status" || true)
        if [[ $code == 200 ]]; then
            log "管理口 $BASE 已就绪"
            return 0
        fi
        sleep 0.5
    done
    fail "管理口 60 秒内没有就绪"
}

# 等 dfwd 退出，最多 $1 秒；打印并返回退出码（超时返回 124）
wait_exit() {
    local i rc=0
    for ((i = 0; i < $1 * 10; i++)); do
        kill -0 "$DFWD_PID" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$DFWD_PID" 2>/dev/null; then
        return 124
    fi
    wait "$DFWD_PID" || rc=$?
    DFWD_PID=
    return "$rc"
}

# api_raw 方法 路径 [请求体文件] [token 头文件|none]；响应体写到 $RESP，状态码写到 HTTP_CODE
api_raw() {
    local method=$1 path=$2 body=${3:-} hdr=${4:-$HDR_ADMIN}
    local args=(-s -S --max-time 60 -o "$RESP" -w '%{http_code}' -X "$method" -H 'Expect:')
    [[ $hdr != none ]] && args+=(-H @"$hdr")
    [[ -n $body ]] && args+=(-H 'Content-Type: application/json' --data-binary @"$body")
    : > "$RESP"
    HTTP_CODE=$(curl "${args[@]}" "$BASE$path" 2>>"$WORK/curl.log") || HTTP_CODE=000
}

api() {   # 同 api_raw，要求 2xx
    api_raw "$@"
    if [[ $HTTP_CODE != 2?? ]]; then
        fail "$1 $2 返回 $HTTP_CODE：$(head -c 400 "$RESP")"
    fi
}

expect_code() {   # expect_code 期望码 说明 方法 路径 [体] [token]
    local want=$1 what=$2
    shift 2
    api_raw "$@"
    [[ $HTTP_CODE == "$want" ]] || fail "$what：期望 HTTP $want，实际 $HTTP_CODE（$(head -c 200 "$RESP")）"
    log "$what：HTTP $HTTP_CODE"
}

rule_ids() { py_get "$1" '" ".join(str(r["id"]) for r in d["rules"])'; }

check_rules_live() {   # check_rules_live 用户 规则文件
    local u=$1 f=$2 id ids st n want
    want=$(py_get "$f" 'len(d["rules"])') || fail "读不了 $f"
    ids=$(rule_ids "$f") || fail "读不了 $f 里的规则号"
    api GET "/api/v1/users/$u"
    n=$(py_get "$RESP" 'd["rules"]["total"]') || fail "GET /api/v1/users/$u 的响应格式不对：$(head -c 200 "$RESP")"
    [[ $n == "$want" ]] || fail "$u 的规则总数为 $n，期望 $want"
    for id in $ids; do
        api_raw GET "/api/v1/users/$u/rules/$id"
        [[ $HTTP_CODE == 200 ]] || fail "$u 规则 $id 查询返回 $HTTP_CODE（$(head -c 200 "$RESP")）"
        st=$(py_get "$RESP" 'd["state"]') || fail "规则 $id 的响应格式不对：$(head -c 200 "$RESP")"
        [[ $st == live ]] || fail "$u 规则 $id 状态为 $st，期望 live"
    done
    log "$u：$n 条规则均为 live"
}

provision() {
    local u f
    for u in user0 user1; do
        f=$E2E_DIR/rules_$u.json
        api POST "/api/v1/users/$u/rules" "$f"
        log "$u 下发规则：$(head -c 200 "$RESP")"
        api POST "/api/v1/users/$u/commit"
        log "$u 提交：$(head -c 200 "$RESP")"
        check_rules_live "$u" "$f"
    done
    expect_code 401 "不带 token 访问 /status" GET /api/v1/status "" none
    expect_code 403 "user0 的 token 访问 user1" GET /api/v1/users/user1 "" "$HDR_USER0"
    expect_code 200 "user0 的 token 访问 user0" GET /api/v1/users/user0 "" "$HDR_USER0"
    api POST /api/v1/snapshot
    log "快照：$(head -c 200 "$RESP")"
    log "data_dir 内容：$(cd "$WORK/data" && ls -l | tail -n +2 | awk '{print $NF" "$5"B"}' | tr '\n' ' ')"
}

collect() {   # 保存运行状态，失败不影响结果（核对在 check_pcap.py 里做）
    local u ids
    api_raw GET /api/v1/status && cp "$RESP" "$WORK/status.json"
    api_raw GET /api/v1/workers && cp "$RESP" "$WORK/workers.json"
    for u in user0 user1; do
        ids=$(rule_ids "$E2E_DIR/rules_$u.json") || fail "读不了 rules_$u.json"
        ids=${ids// /,}
        api_raw GET "/api/v1/users/$u/stats?ids=$ids" && cp "$RESP" "$WORK/stats-$u.json"
        api_raw GET "/api/v1/users/$u/dynamic" && cp "$RESP" "$WORK/dynamic-$u.json"
    done
}

run_e2e() {
    local rc n
    need curl
    if [[ ! -x $DFWD ]]; then
        log "SKIPPED：找不到 dfwd（$DFWD），跳过端到端测试"
        exit 77
    fi
    LISTEN=$(py_get "$CFG" 'd["mgmt"]["listen"]') || fail "读不了 $CFG 里的 mgmt.listen"
    BASE=http://$LISTEN
    RESP=$WORK/last-response.json
    if curl -s -o /dev/null --max-time 2 "$BASE/"; then
        fail "$LISTEN 已有程序在监听，先停掉它"
    fi

    # 随机 token：只放在环境变量和 0600 的请求头文件里，不出现在命令行
    umask 077
    DFWD_E2E_ADMIN_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    DFWD_E2E_TOKEN_USER0=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    DFWD_E2E_TOKEN_USER1=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    export DFWD_E2E_ADMIN_TOKEN DFWD_E2E_TOKEN_USER0 DFWD_E2E_TOKEN_USER1
    HDR_ADMIN=$WORK/.hdr-admin
    HDR_USER0=$WORK/.hdr-user0
    printf 'Authorization: Bearer %s\n' "$DFWD_E2E_ADMIN_TOKEN" > "$HDR_ADMIN"
    printf 'Authorization: Bearer %s\n' "$DFWD_E2E_TOKEN_USER0" > "$HDR_USER0"
    umask 022

    # DPDK 运行时目录放在工作目录里（不依赖 /var/run 或 /tmp）
    export RUNTIME_DIRECTORY=$WORK/run
    mkdir -p "$RUNTIME_DIRECTORY"

    log "生成测试报文"
    python3 "$E2E_DIR/gen_pcap.py" --out-dir "$WORK"
    log "校验配置"
    ( cd "$WORK" && "$DFWD" -c "$CFG" --check ) || fail "dfwd --check 没有通过"

    # 第一次运行：只下发规则。输入口改读空 pcap，输出写到 prov-*.pcap
    python3 - "$CFG" "$WORK/dfwd.prov.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
rep = {"rx_pcap=in.pcap": "rx_pcap=empty.pcap", "tx_pcap=out1.pcap": "tx_pcap=prov-out1.pcap",
       "tx_pcap=out2.pcap": "tx_pcap=prov-out2.pcap"}
for i, a in enumerate(c["eal"]):
    for k, v in rep.items():
        a = a.replace(k, v)
    c["eal"][i] = a
json.dump(c, open(sys.argv[2], "w", encoding="utf-8"), indent=1)
EOF
    log "第一次运行：下发规则并快照"
    start_dfwd "$WORK/dfwd.prov.json" "$WORK/dfwd-run1.log" 120
    wait_ready
    provision
    kill -TERM "$DFWD_PID"
    rc=0
    wait_exit 20 || rc=$?
    [[ $rc -ne 124 ]] || fail "dfwd 收到 SIGTERM 后 20 秒内没有退出"
    [[ $rc -eq 0 ]] || fail "dfwd 第一次运行退出码 $rc"
    log "第一次运行正常退出"

    log "第二次运行：回放日志后收包"
    start_dfwd "$CFG" "$WORK/dfwd-run2.log" "$DURATION"
    wait_ready
    check_rules_live user0 "$E2E_DIR/rules_user0.json"
    check_rules_live user1 "$E2E_DIR/rules_user1.json"
    sleep 2                                   # worker 每 100ms 把命中统计写回
    collect
    api GET /api/v1/users/user0/dynamic
    n=$(py_get "$RESP" 'd["total"]') || fail "动态规则查询的响应格式不对：$(head -c 200 "$RESP")"
    [[ $n -ge 1 ]] || fail "user0 没有动态规则（关键字命中后应绑定 1 条）：$(head -c 300 "$RESP")"
    log "user0 动态规则 $n 条"
    rc=0
    wait_exit $((DURATION + 30)) || rc=$?
    [[ $rc -ne 124 ]] || fail "dfwd 没有在 --duration 到期后退出"
    [[ $rc -eq 0 ]] || fail "dfwd 第二次运行退出码 $rc"
    log "第二次运行正常退出"

    log "比对输出"
    rc=0
    python3 "$E2E_DIR/check_pcap.py" --dir "$WORK" --rule-stats "$WORK" | tee "$WORK/check.txt" || rc=$?
    if [[ $rc -ne 0 ]]; then
        show_log
        log "失败：输出与期望不符（详见上面的 FAIL 行和 $WORK/check.txt）"
        exit 1
    fi
    log "通过"
}

need python3
prepare_work
if [[ $SELFTEST -eq 1 ]]; then
    selftest
else
    run_e2e
fi
