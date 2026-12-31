# SPDX-License-Identifier: BSD-3-Clause
#
# dfwd 原生 RPM spec：openEuler 24.03 LTS、Fedora 40+、RHEL 9 系（需要 DPDK 23.11 的 dpdk-devel）。
#
# 源码包（仓库根目录执行，版本号与 CMakeLists.txt 的 project(VERSION) 一致）：
#   git archive --format=tar.gz --prefix=tap-0.3.0/ -o ~/rpmbuild/SOURCES/tap-0.3.0.tar.gz HEAD
#   dnf builddep packaging/rpm/dfwd.spec
#   rpmbuild -ba packaging/rpm/dfwd.spec
#
# 开关：
#   --without hyperscan   x86_64 上不用 Hyperscan（默认用，需要 hyperscan-devel），关键字匹配用内置引擎；
#                         其他架构默认不用，--with hyperscan 时要求 pkgconfig(libhs)（Vectorscan）
#   --without dpdk_tests  %%check 只跑不依赖 DPDK 的单元测试（test_parse、test_core、test_http）。
#                         DPDK 单元测试用无大页模式（--no-huge -m 3072，运行时目录在 /dev/shm），
#                         普通容器里能跑；每个测试要约 3GB 内存，构建机内存不够或没有可写的 /dev/shm 时关掉
#   --nocheck             完全跳过 %%check

%global srcname tap

%ifarch x86_64
%bcond_without hyperscan
%else
%bcond_with hyperscan
%endif
%bcond_without dpdk_tests

# 上游 CI 不开 LTO；项目用 -Werror，LTO 链接阶段的诊断与普通编译不同，不冒这个险
%global _lto_cflags %{nil}

Name:           dfwd
Version:        0.3.0
Release:        1%{?dist}
Summary:        DPDK-based traffic distribution (network TAP) data plane
License:        BSD-3-Clause
Source0:        %{srcname}-%{version}.tar.gz

# 项目的 -march 基线和 DPDK 23.11 只覆盖这两个架构
ExclusiveArch:  x86_64 aarch64

BuildRequires:  cmake >= 3.16
BuildRequires:  gcc
BuildRequires:  ninja-build
BuildRequires:  pkgconfig
BuildRequires:  pkgconfig(libdpdk) >= 23.11
# Fedora/RHEL 9 的宏在 systemd-rpm-macros 里，有的发行版直接由 systemd 提供
BuildRequires:  (systemd-rpm-macros or systemd)
%if %{with hyperscan}
%ifarch x86_64
BuildRequires:  hyperscan-devel
%else
BuildRequires:  pkgconfig(libhs)
%endif
%endif
# %%post 里的 dfwd-setup 用 od、tr 生成 token
Requires(post): coreutils

%description
dfwd receives mirrored traffic on DPDK ports, matches it against exact 5-tuple,
masked, keyword, HTTP host/URL, TLS SNI and combined rules for up to four users,
and forwards, truncates, samples, strips tunnels or re-encapsulates the matched
packets. It exports NetFlow v5/v9/IPFIX and is managed through a REST API.

The package contains the dfwd daemon with a systemd unit (not enabled by
default), the dfctl command line client and the dfbench benchmark.

%prep
%autosetup -n %{srcname}-%{version}

%build
%if 0%{!?_unitdir:1}
echo "error: the systemd rpm macros (%%_unitdir, %%systemd_post) are not installed (systemd-rpm-macros)" >&2
exit 1
%endif
export CMAKE_GENERATOR=Ninja
# Release 的 -O3 与上游 CI、性能测试一致（%%cmake 默认把 CMAKE_C_FLAGS_RELEASE 设成只有 -DNDEBUG）
%cmake \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS_RELEASE:STRING="-O3 -DNDEBUG" \
    -DCMAKE_INSTALL_BINDIR:PATH=%{_bindir} \
    -DCMAKE_INSTALL_LIBEXECDIR:PATH=%{_libexecdir} \
    -DCMAKE_INSTALL_SYSCONFDIR:PATH=%{_sysconfdir} \
    -DCMAKE_INSTALL_DATADIR:PATH=%{_datadir} \
    -DCMAKE_INSTALL_DOCDIR:PATH=%{_docdir}/%{name} \
    -DDF_SYSTEMD_UNITDIR:PATH=%{_unitdir} \
    -DDF_INSTALL_RPATH=OFF \
    -DDF_INSTALL_BENCH=ON
# 找不到 DPDK 时 CMake 只编不依赖 DPDK 的部分，这里直接报错
grep -q '^DPDK_FOUND:INTERNAL=1' %{__cmake_builddir}/CMakeCache.txt || {
    echo "error: CMake did not find libdpdk" >&2; exit 1; }
%if %{with hyperscan}
grep -q '^HS_FOUND:INTERNAL=1' %{__cmake_builddir}/CMakeCache.txt || {
    echo "error: CMake did not find libhs (build --without hyperscan to use the builtin engine)" >&2; exit 1; }
%endif
%cmake_build

%install
%cmake_install

%check
# DPDK 测试串行跑：每个进程按 -m 3072 预留内存
(
cd %{__cmake_builddir}
%if %{with dpdk_tests}
ctest --output-on-failure --force-new-ctest-process -j1 --timeout 900
%else
ctest --output-on-failure --force-new-ctest-process -j1 --timeout 900 -R '^test_(parse|core|http)$'
%endif
)
# 装出来的程序：版本号与 spec 一致；默认配置能通过校验（--check 不初始化 EAL，token 用占位值）
%{buildroot}%{_bindir}/dfwd -V | grep -qx 'dfwd %{version}'
DFWD_ADMIN_TOKEN=check-admin-0000 DFWD_TOKEN_USER0=check-user0-0000 DFWD_TOKEN_USER1=check-user1-0000 \
DFWD_TOKEN_USER2=check-user2-0000 DFWD_TOKEN_USER3=check-user3-0000 \
    %{buildroot}%{_bindir}/dfwd -c %{buildroot}%{_sysconfdir}/dfwd/dfwd.json --check

%post
%systemd_post dfwd.service
# 生成 /etc/dfwd/tokens.env（已存在则不动）、创建 /var/lib/dfwd
%{_libexecdir}/dfwd/dfwd-setup

%preun
%systemd_preun dfwd.service

%postun
%systemd_postun dfwd.service
# 升级不自动重启（停机时间由管理员决定）
if [ $1 -ge 1 ] && [ -d /run/systemd/system ] && systemctl is-active --quiet dfwd.service; then
    echo "dfwd: dfwd.service is still running the previous version; restart it with 'systemctl restart dfwd' when convenient" >&2
fi

# tokens.env 和 /var/lib/dfwd 由 dfwd-setup 生成，不属于本包：卸载后保留
%files
%doc %{_docdir}/%{name}
%{_bindir}/dfwd
%{_bindir}/dfctl
%{_bindir}/dfbench
%dir %{_libexecdir}/dfwd
%{_libexecdir}/dfwd/dfwd-setup
%{_unitdir}/dfwd.service
%dir %{_datadir}/dfwd
%{_datadir}/dfwd/dfwd.example.json
%dir %{_sysconfdir}/dfwd
%config(noreplace) %attr(0640,root,root) %{_sysconfdir}/dfwd/dfwd.json

%changelog
* Thu Dec 31 2026 tap maintainers <tap-maintainers@localhost> - 0.3.0-1
- Native package: dfwd, dfctl, dfbench, systemd unit, default configuration,
  random REST tokens generated at installation
