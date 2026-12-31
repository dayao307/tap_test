#!/usr/bin/env bash
# 控制面命令行端到端测试：启动真实 dfwd（net_null 虚拟网卡，不需要网卡和大页），
# 逐个执行 dfctl 的全部命令并检查结果，最后重启 dfwd 验证持久化恢复。
#
# 用法：tests/e2e/dfctl_session.sh [build目录]
set -euo pipefail

BUILD=${1:-build}
DFWD=$BUILD/dfwd
DFCTL=$BUILD/dfctl
[ -x "$DFWD" ] && [ -x "$DFCTL" ] || { echo "skip: $DFWD or $DFCTL not built"; exit 77; }

WORK=$(mktemp -d "$BUILD/dfctl-session.XXXXXX")
PORT=$((20000 + RANDOM % 20000))
ADDR=127.0.0.1:$PORT
export RUNTIME_DIRECTORY=$WORK/run
mkdir -p "$RUNTIME_DIRECTORY"
PASS=0
FAIL=0
PID=

cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null || true
}
trap cleanup EXIT

ok()   { PASS=$((PASS + 1)); echo "  ok   $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL $*"; }

# 期望 dfctl 成功并且输出满足 python 表达式（变量 d 是解析后的 JSON）
expect() {
    local desc=$1 expr=$2; shift 2
    local out
    if ! out=$("$DFCTL" -s "$ADDR" "$@" 2>&1); then
        bad "$desc: dfctl $* -> exit $? : $out"
        return
    fi
    if [ -z "$expr" ]; then ok "$desc"; return; fi
    if printf '%s' "$out" | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($expr) else 1)" 2>/dev/null; then
        ok "$desc"
    else
        bad "$desc: dfctl $* -> $out"
    fi
}

# 期望 dfctl 以指定退出码失败，错误输出含指定文字
expect_fail() {
    local desc=$1 code=$2 text=$3; shift 3
    local out rc=0
    out=$("$DFCTL" -s "$ADDR" "$@" 2>&1) || rc=$?
    if [ "$rc" = "$code" ] && printf '%s' "$out" | grep -q -- "$text"; then
        ok "$desc"
    else
        bad "$desc: want exit $code with '$text', got exit $rc: $out"
    fi
}

start_dfwd() {
    python3 - "$WORK" "$PORT" <<'EOF'
import json, sys
work, port = sys.argv[1], sys.argv[2]
c = json.load(open("conf/dfwd.vdev.json"))
c["mgmt"]["listen"] = "127.0.0.1:" + port
c["mgmt"]["data_dir"] = work + "/data"
c["mgmt"]["admin_token"] = "session-admin-token"
c["users"] = [{"name": "user0", "token": "session-user0-token"},
              {"name": "user1", "token": "session-user1-token"}]
c["netflow"]["enabled"] = False
json.dump(c, open(work + "/dfwd.json", "w"), indent=1)
EOF
    "$DFWD" -c "$WORK/dfwd.json" --duration 120 > "$WORK/dfwd.$1.log" 2>&1 &
    PID=$!
    for _ in $(seq 1 100); do
        if DFCTL_TOKEN=session-admin-token "$DFCTL" -s "$ADDR" -T 2 status > /dev/null 2>&1; then return 0; fi
        kill -0 "$PID" 2>/dev/null || { cat "$WORK/dfwd.$1.log"; echo "dfwd exited"; exit 1; }
        sleep 0.2
    done
    cat "$WORK/dfwd.$1.log"
    echo "dfwd not ready"
    exit 1
}

stop_dfwd() {
    kill -TERM "$PID"
    wait "$PID" || true
    PID=
}

cat > "$WORK/rules0.json" <<'EOF'
{"rules": [
  {"id": 1, "type": "exact", "prio": 100, "sip": "10.0.0.1", "dip": "10.0.0.2", "sport": 1000, "dport": 80,
   "proto": "tcp", "bidir": true, "action": {"port": "out0"}},
  {"id": 2, "type": "mask", "prio": 200, "dip": "10.1.0.0/16", "dport": "1-1024", "proto": "tcp",
   "action": {"group": "lb", "truncate": 128, "mark": "smac"}},
  {"id": 3, "type": "keyword", "prio": 50, "pattern": "str:SECRET", "offset": "window:0-200",
   "action": {"port": "out1", "bind_dynamic": true, "dynamic_timeout": 60}},
  {"id": 4, "type": "host", "prio": 300, "pattern": "*.example.com", "action": {"port": "out0"}},
  {"id": 5, "type": "url", "prio": 301, "match": "prefix", "pattern": "example.com/api/", "action": {"port": "out0"}},
  {"id": 6, "type": "sni", "prio": 302, "pattern": "secure.example.net", "action": {"port": "out1"}},
  {"id": 7, "type": "combo", "prio": 10,
   "any": [[{"type": "keyword", "pattern": "str:ALPHA"}, {"type": "mask", "dport": 9000}],
           [{"type": "host", "pattern": "bad.example.org"}]],
   "action": {"verdict": "drop"}}
]}
EOF
cat > "$WORK/staged.json" <<'EOF'
{"id": 8, "type": "keyword", "pattern": "hex:deadbeef", "action": {"port": "out1"}}
EOF
cat > "$WORK/bad.json" <<'EOF'
{"id": 9, "type": "mask", "dprot": 80, "action": {"port": "out1"}}
EOF
cat > "$WORK/encap.json" <<'EOF'
{"name": "vx", "hex": "ffffffffffff00000000000108004500000000000000401100000101010102020202100012b500000000",
 "fields": [{"field": "len_from", "off": 16, "arg": 14}, {"field": "ipv4_csum", "off": 14},
            {"field": "len_from", "off": 38, "arg": 34}, {"field": "rule_id", "off": 0, "width": 4}]}
EOF
cat > "$WORK/config1.json" <<'EOF'
{"enabled": true, "default_action": {"group": "lb", "session_dmac": true}}
EOF

echo "== start dfwd (port $PORT)"
start_dfwd 1
export DFCTL_TOKEN=session-admin-token

echo "== system"
expect "status"                      'd["version"] and d["workers"] >= 1 and d["totals"]["rx_pkts"] > 0' status
expect "workers"                     'len(d["workers"]) >= 1 and "load_permille" in d["workers"][0]' workers
expect "users"                       'len(d["users"]) == 2' users

echo "== rules (user0)"
expect "add 7 rules with commit"     'd["added"] == 7' add user0 "$WORK/rules0.json" --commit
expect "list all"                    'd["total"] == 7 and len(d["rules"]) == 7' list user0
expect "list by type"                'd["total"] == 1 and d["rules"][0]["id"] == 2' list user0 --type mask
expect "list paging"                 'len(d["rules"]) == 2' list user0 --offset 2 --limit 2
expect "get rule"                    'd["id"] == 3 and d["state"] == "live" and "stats" in d' get user0 3
expect "get combo keeps OR branches" '"any" in d and len(d["any"]) == 2' get user0 7
expect "change priority"             '' prio user0 2 5
expect "priority applied"            'd["prio"] == 5' get user0 2
expect "stage a rule"                '' add user0 "$WORK/staged.json"
expect "pending shown"               'd["pending"] == 1' user user0
expect "rollback"                    '' rollback user0
expect "pending cleared"             'd["pending"] == 0' user user0
expect "delete with commit"          '' del user0 6 --commit
expect "deleted"                     'd["total"] == 6' list user0
expect "commit with nothing pending" '' commit user0
expect_fail "unknown field rejected" 1 "unknown field 'dprot'" add user0 "$WORK/bad.json"
expect_fail "missing rule 404"       1 "not found" get user0 999

echo "== stats and dynamic rules"
expect "stats top"                   'isinstance(d, dict)' stats user0 --top 5
expect "stats by id"                 'isinstance(d, dict)' stats user0 1 2
expect "clear stats"                 '' clear-stats user0
expect "dynamic rules"               'isinstance(d, dict)' dyn user0 --limit 10
expect "clear dynamic rules"         '' dyn-clear user0
expect "clear dynamic by rule"       '' dyn-clear user0 --rule 3

echo "== user1: encap and config"
expect "create encap"                '' encap user1 "$WORK/encap.json"
expect "list encaps"                 'len(d["encaps"]) == 1' encap user1
expect_fail "duplicate encap 409"    1 "already exists" encap user1 "$WORK/encap.json"
expect "user config"                 '' config user1 "$WORK/config1.json"
expect "default action shown"        'd["enabled"] and d["default_action"]["group"] == "lb"' user user1

echo "== authorization"
DFCTL_TOKEN=session-user0-token expect "user token: own user"   'd["index"] == 0' user user0
DFCTL_TOKEN=session-user0-token expect_fail "user token: other user 403" 1 "403" user user1
DFCTL_TOKEN=session-user0-token expect_fail "user token: admin endpoint 403" 1 "403" workers
DFCTL_TOKEN=wrong-token-xxxx   expect_fail "bad token 401" 1 "401" status

echo "== update rules in place and batch priority (user0)"
cat > "$WORK/upd2.json" <<'EOF'
{"id": 2, "type": "mask", "prio": 5, "dip": "10.1.0.0/16", "dport": "1-2048", "proto": "tcp",
 "action": {"group": "lb", "truncate": 128, "mark": "smac"}}
EOF
cat > "$WORK/upd_batch.json" <<'EOF'
{"rules": [
  {"id": 1, "type": "exact", "prio": 100, "sip": "10.0.0.1", "dip": "10.0.0.2", "sport": 1000, "dport": 80,
   "proto": "tcp", "bidir": true, "action": {"port": "out1"}},
  {"id": 4, "type": "host", "prio": 300, "pattern": "*.example.com", "action": {"port": "out1"}}
]}
EOF
cat > "$WORK/upd_bad.json" <<'EOF'
{"id": 3, "type": "mask", "dport": 1, "action": {"port": "out1"}}
EOF
cat > "$WORK/prio_items.json" <<'EOF'
[{"id": 3, "prio": 52}, {"id": 5, "prio": 302}]
EOF
expect "update: match changed, staged"  'd["updated"] == 1 and d["immediate"] is False and d["pending"] == 1' update user0 "$WORK/upd2.json"
expect "update: pending_update state"  'd["state"] == "pending_update" and d["dport"] == "1-2048"' get user0 2
expect "update: commit"                 '' commit user0
expect "update: live after commit"     'd["state"] == "live" and d["dport"] == "1-2048" and d["prio"] == 5' get user0 2
expect "update batch with --commit"    'd["updated"] == 2 and d["immediate"] is True and d["committed"]' update user0 "$WORK/upd_batch.json" --commit
expect "update batch applied"          'd["action"]["port"] == "out1"' get user0 1
expect_fail "update: type change 400"  1 "type cannot be changed" update user0 "$WORK/upd_bad.json"
expect_fail "update: missing rule 404" 1 "not found" update user0 - <<< '{"id": 99, "type": "mask", "dport": 1, "action": {"port": "out1"}}'
expect "prio: several pairs"           'd["updated"] == 2' prio user0 3 51 4 301
expect "prio: pairs applied"           'd["prio"] == 51' get user0 3
expect "prio: --file"                  'd["updated"] == 2' prio user0 --file "$WORK/prio_items.json"
expect "prio: file applied"            'd["prio"] == 302' get user0 5
expect_fail "prio: odd arguments"      2 "usage" prio user0 3 51 4

echo "== raw and snapshot"
expect "raw GET"                     'd["flows"]["capacity"] > 0' raw GET /api/v1/status
expect "snapshot"                    '' snapshot

echo "== restart: rules, priority, encap and user config restored from the journal"
stop_dfwd
start_dfwd 2
expect "rules restored"              'd["total"] == 6' list user0
expect "priority restored"           'd["prio"] == 5' get user0 2
expect "encap restored"              'len(d["encaps"]) == 1' encap user1
expect "user config restored"        'd["default_action"]["group"] == "lb"' user user1
expect "update restored"             'd["dport"] == "1-2048" and d["state"] == "live"' get user0 2
expect "batch prio restored"         'd["prio"] == 302' get user0 5

# 期望 python 代码（变量 W 是工作目录）返回真
check_py() {
    local desc=$1 code=$2
    if python3 - "$WORK" <<EOF 2>/dev/null
import json, sys
W = sys.argv[1]
def rules_of(path):
    return sorted(json.dumps(r, sort_keys=True) for r in json.load(open(path))["rules"])
sys.exit(0 if ($code) else 1)
EOF
    then ok "$desc"; else bad "$desc"; fi
}

echo "== export / import"
expect "export to file"              'd["rules"] == 6 and d["bytes"] > 500' export user0 -o "$WORK/u0.export"
check_py "export is valid JSON"      'json.load(open(W + "/u0.export"))["format"] == "dfwd-export" and len(json.load(open(W + "/u0.export"))["rules"]) == 6'
check_py "export line layout"        'open(W + "/u0.export").read().split("\n")[1] == "\"rules\":[" and open(W + "/u0.export").read().endswith("\n]}\n") and open(W + "/u0.export").read().split("\n")[0].endswith(",")'
expect "export --type to stdout"     'd["type"] == "exact" and len(d["rules"]) == 1 and d["rules"][0]["id"] == 1' export user0 --type exact
expect "import into user1"           'd["rules"] == 6 and d["exact"] == 1 and d["committed"] and d["config"]' import user1 "$WORK/u0.export" --batch 2
expect "export user1"                'd["rules"] == 6' export user1 -o "$WORK/u1.export"
check_py "imported rules identical"  'rules_of(W + "/u0.export") == rules_of(W + "/u1.export")'
expect_fail "import conflict undone" 1 "import undone" import user1 "$WORK/u0.export"
expect "user1 unchanged"             'd["rules"]["total"] == 6 and d["pending"] == 0' user user1
expect "clear user1"                 '' del user1 1 2 3 4 5 7 --commit
head -n -1 "$WORK/u0.export" > "$WORK/trunc.export"
expect_fail "truncated export"       2 "truncated" import user1 "$WORK/trunc.export"
expect "truncated import undone"     'd["rules"]["total"] == 0 and d["pending"] == 0' user user1
expect "import add-format file"      'd["rules"] == 1 and d["committed"] is False' import user1 "$WORK/staged.json" --no-commit
expect "no-commit leaves pending"    'd["pending"] == 1' user user1
expect "rollback import"             '' rollback user1
expect_fail "export bad type"        2 "type" export user0 --type bogus
DFCTL_TOKEN=session-user1-token expect_fail "export other user 403" 1 "403" export user0

echo "== netflow"
expect "netflow get"                 'd["enabled"] is False and d["source"] == "config"' netflow
expect "netflow set key=value"       'd["netflow"]["enabled"] and d["netflow"]["version"] == 10 and d["netflow"]["running"]' netflow set enabled=true version=ipfix collectors=127.0.0.1:2055 active_timeout=30
echo '{"template_interval": 20}' > "$WORK/nf.json"
expect "netflow set file"            'd["netflow"]["template_interval"] == 20 and d["netflow"]["active_timeout"] == 30' netflow set "$WORK/nf.json"
expect_fail "netflow bad version"    1 "netflow.version" netflow set version=7
expect_fail "netflow unknown key"    2 "unknown key" netflow set bogus=1
DFCTL_TOKEN=session-user0-token expect_fail "netflow needs admin" 1 "403" netflow

echo "== trace"
cat > "$WORK/trace.json" <<'EOF'
{"packets": [
  {"sip": "10.9.0.1", "dip": "10.9.0.2", "sport": 4000, "dport": 5000, "payload": "str:xxSECRETxx"},
  {"sip": "10.9.0.2", "dip": "10.9.0.1", "sport": 5000, "dport": 4000, "payload": "str:reply"}
]}
EOF
expect "trace --tcp exact rule"      'd["packets"][0]["users"][0]["winner"]["id"] == 1 and d["packets"][0]["users"][0]["output"]["port"] == "out1"' trace --tcp 10.0.0.1:1000 10.0.0.2:80 --payload hi
expect "trace file: dynamic rule"    'd["packets"][0]["users"][0]["dynamic_bound"]["id"] == 3 and any(c["source"] == "dynamic" for c in d["packets"][1]["users"][0]["candidates"])' trace "$WORK/trace.json"
DFCTL_TOKEN=session-user0-token expect "trace: user view" 'len(d["packets"][0]["users"]) == 1 and d["user"] == 0' trace --tcp 10.0.0.1:1000 10.0.0.2:80 --user user0
DFCTL_TOKEN=session-user0-token expect_fail "trace: admin endpoint 403" 1 "403" trace --tcp 10.0.0.1:1000 10.0.0.2:80
expect_fail "trace: bad endpoint"    2 "endpoint" trace --tcp 10.0.0.1 10.0.0.2:80
expect_fail "trace: bad packet"      1 "unknown field" trace - <<< '{"bogus": 1}'

echo "== flow queries (net_null frames are not IP: no flows)"
expect "flow not found"              'd["flows"] == [] and d["workers"] >= 1' flow 10.0.0.1 10.0.0.2 1000 80 tcp
expect "flows --top"                 'd["flows"] == [] and "scanned" in d' flows --top 5
expect_fail "flow bad proto"         1 "proto" flow 10.0.0.1 10.0.0.2 1000 80 icmp
expect_fail "flow bad port"          2 "sport" flow 10.0.0.1 10.0.0.2 70000 80 tcp
expect_fail "flows bad top"          2 "top" flows --top 101
stop_dfwd

echo "== restart: netflow settings kept (system journal overrides the config file)"
start_dfwd 3
expect "netflow restored"            'd["enabled"] and d["version"] == 10 and d["template_interval"] == 20 and d["source"] == "runtime" and d["running"]' netflow
expect "netflow disable"             'd["netflow"]["running"] is False' netflow set enabled=false
if grep -q "netflow settings changed at runtime override" "$WORK/dfwd.3.log"; then ok "override logged"; else bad "override logged"; fi
stop_dfwd

echo "== $PASS passed, $FAIL failed (work dir $WORK)"
[ "$FAIL" = 0 ] && rm -rf "$WORK"
[ "$FAIL" = 0 ]
