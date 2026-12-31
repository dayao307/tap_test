#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# 在 RPM 系发行版容器里用 packaging/rpm/dfwd.spec 构建、安装并检查 dfwd。CI 的 package-rpm 任务调用：
#
#   docker run --rm -v "$PWD:/src" -w /src -e VER=<版本> <镜像> bash packaging/ci/rpm-container.sh
#
# 源码包要事先放在 build/rpm/SOURCES/tap-<版本>.tar.gz（git archive 生成）。
# 退出码：0 成功；3 镜像不合适（没有 dpdk-devel、版本低于 23.11、构建依赖装不上），可以换镜像重试；
# 其他值是构建、安装或检查失败。
set -euo pipefail

: "${VER:?VER (package version) is not set}"
top=/src/build/rpm
spec=/src/packaging/rpm/dfwd.spec
min_dpdk=23.11

. /etc/os-release
echo "== ${PRETTY_NAME:-$ID} ($(uname -m))"

unsuitable() {
    echo "unsuitable image ${PRETTY_NAME:-$ID}: $*" >&2
    exit 3
}
fail() {
    echo "::error title=package-rpm::$*"
    exit 1
}

echo "== dnf info dpdk-devel"
dnf -q info dpdk-devel || true
dpdk_ver=$(dnf -q repoquery --qf '%{version}' dpdk-devel 2> /dev/null | sort -V | tail -n 1)
[ -n "$dpdk_ver" ] || unsuitable "no dpdk-devel package in the enabled repositories"
if [ "$(printf '%s\n' "$min_dpdk" "$dpdk_ver" | sort -V | head -n 1)" != "$min_dpdk" ]; then
    unsuitable "dpdk-devel $dpdk_ver is older than $min_dpdk"
fi
echo "dpdk-devel $dpdk_ver"

# Hyperscan 只在 x86_64 上默认启用；仓库里没有时改用内置关键字引擎，并在 CI 里告警
rpmbuild_opts=()
builddep_opts=()
if [ "$(uname -m)" = x86_64 ]; then
    if dnf -q repoquery hyperscan-devel 2> /dev/null | grep . > /dev/null; then
        echo "hyperscan-devel available"
    else
        echo "::warning title=package-rpm::hyperscan-devel is not available on ${PRETTY_NAME:-$ID}; building --without hyperscan (builtin keyword engine)"
        rpmbuild_opts+=(--without hyperscan)
        builddep_opts+=(--define "_without_hyperscan --without-hyperscan")
    fi
fi

echo "== build dependencies"
dnf -y -q install rpm-build dnf-plugins-core || unsuitable "cannot install rpm-build and dnf-plugins-core"
dnf -y builddep "${builddep_opts[@]}" "$spec" || unsuitable "dnf builddep failed (missing build dependencies)"
# BuildRequires 里是 (systemd-rpm-macros or systemd)：确认宏真的装上了
[ -n "$(rpm --eval '%{?_unitdir}')" ] && [ "$(rpm --eval '%{?systemd_post:yes}')" = yes ] \
    || unsuitable "the systemd rpm macros (_unitdir, systemd_post) are not available after builddep"
echo "pkg-config libdpdk: $(pkg-config --modversion libdpdk); _unitdir $(rpm --eval '%{_unitdir}')"

echo "== rpmbuild"
mkdir -p "$top/SOURCES"
[ -f "$top/SOURCES/tap-$VER.tar.gz" ] || fail "source tarball $top/SOURCES/tap-$VER.tar.gz is missing"
rpmbuild -ba "${rpmbuild_opts[@]}" --define "_topdir $top" "$spec" || fail "rpmbuild failed on ${PRETTY_NAME:-$ID}"

mapfile -t rpms < <(find "$top/RPMS" -name "dfwd-$VER-*.rpm" ! -name '*debuginfo*' ! -name '*debugsource*' | sort)
[ "${#rpms[@]}" = 1 ] || fail "expected one binary dfwd RPM, found: ${rpms[*]:-none}"
rpm=${rpms[0]}
echo "== $rpm"
rpm -qpi "$rpm"
rpm -qplv "$rpm"
echo "== requires"
rpm -qpR "$rpm"
rpm -qpR "$rpm" | grep '^librte_eal\.so' > /dev/null || fail "automatic dependencies do not include librte_eal"
echo "== config files"
rpm -qp --qf '[%{FILENAMES} %{FILEFLAGS:fflags}\n]' "$rpm" | grep -x '/etc/dfwd/dfwd.json cn' \
    || fail "/etc/dfwd/dfwd.json is not %config(noreplace)"

echo "== install"
dnf -y install "$rpm" || fail "dnf install failed"
out=$(dfwd -V)
[ "$out" = "dfwd $VER" ] || fail "dfwd -V printed '$out', expected 'dfwd $VER'"
echo "$out"

# %post 生成的 token：0600 root，5 个不同的 48 位十六进制值（不打印 token 本身）
tok=/etc/dfwd/tokens.env
[ -f "$tok" ] || fail "$tok was not created by %post"
[ "$(stat -c '%a %U:%G' "$tok")" = "600 root:root" ] || fail "$tok: $(stat -c '%a %U:%G' "$tok"), expected 600 root:root"
n=$(grep -cE '^DFWD_(ADMIN_TOKEN|TOKEN_USER[0-3])=[0-9a-f]{48}$' "$tok" || true)
u=$(sed -n 's/^DFWD_[A-Z0-9_]*=//p' "$tok" | sort -u | wc -l)
[ "$n" = 5 ] && [ "$u" = 5 ] || fail "$tok: $n well-formed tokens, $u distinct values (expected 5 and 5)"
[ "$(stat -c '%a' /var/lib/dfwd)" = 700 ] || fail "/var/lib/dfwd is not mode 0700"
echo "tokens.env: 5 random tokens, mode 600 root:root; /var/lib/dfwd mode 700"

echo "== dfwd --check"
(
    set -a
    . "$tok"
    set +a
    dfwd -c /usr/share/dfwd/dfwd.example.json --check
    dfwd -c /etc/dfwd/dfwd.json --check
) || fail "dfwd --check failed"

echo "== reinstall keeps a modified configuration, erase keeps tokens and data"
sed -i 's/"device_id": 1,/"device_id": 2,/' /etc/dfwd/dfwd.json
grep -q '"device_id": 2,' /etc/dfwd/dfwd.json || fail "could not modify /etc/dfwd/dfwd.json for the test"
sum=$(sha256sum < /etc/dfwd/dfwd.json)
toksum=$(sha256sum < "$tok")
dnf -y reinstall "$rpm" > /dev/null || fail "dnf reinstall failed"
[ "$(sha256sum < /etc/dfwd/dfwd.json)" = "$sum" ] || fail "reinstall replaced the modified /etc/dfwd/dfwd.json"
[ "$(sha256sum < "$tok")" = "$toksum" ] || fail "reinstall changed $tok"
dnf -y remove dfwd > /dev/null || fail "dnf remove failed"
[ -f "$tok" ] || fail "erase removed $tok"
[ -d /var/lib/dfwd ] || fail "erase removed /var/lib/dfwd"
[ -f /etc/dfwd/dfwd.json.rpmsave ] || fail "erase did not keep the modified configuration as dfwd.json.rpmsave"
ls -la /etc/dfwd
echo "package-rpm checks passed on ${PRETTY_NAME:-$ID}"
