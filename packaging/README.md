# dfwd 打包、安装与部署

本目录是 dfwd 的安装规则、systemd 单元、软件包维护脚本和 RPM spec。顶层 `CMakeLists.txt` 最后一行 `include(packaging/install.cmake)` 引入安装规则和 CPack 配置。

| 文件 | 作用 |
|---|---|
| `install.cmake` | `cmake --install` 安装规则（GNUInstallDirs）、安装后 RPATH、CPack（DEB/RPM/TGZ）配置 |
| `cpack-options.cmake` | cpack 运行时按生成器调整的设置（归档包用 DESTDIR） |
| `systemd/dfwd.service.in` | systemd 单元模板，配置时填入安装路径 |
| `scripts/dfwd-setup.in` | 首次安装脚本：生成 token 文件、创建持久化目录，装到 `libexec/dfwd/dfwd-setup` |
| `deb/postinst.in`、`prerm.in`、`postrm.in`、`conffiles.in` | DEB 维护脚本与 conffiles |
| `rpm/cpack-post.sh.in`、`cpack-preun.sh.in`、`cpack-postun.sh.in` | CPack 生成的 RPM 的脚本 |
| `rpm/dfwd.spec` | openEuler / RHEL / Fedora 原生 spec（rpmbuild） |
| `ci/rpm-container.sh` | CI 在 RPM 发行版容器里构建、安装并检查原生 RPM |

## 1. 出包

### 1.1 CPack：DEB、RPM、TGZ

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build
cd build
cpack -G DEB    # dfwd_0.3.0_amd64.deb，Depends 由 dpkg-shlibdeps 生成（dpkg-dev）
cpack -G RPM    # dfwd-0.3.0-1.x86_64.rpm，需要 rpmbuild（Ubuntu 上 apt install rpm）
cpack -G TGZ    # dfwd-0.3.0-Linux-x86_64.tar.gz
```

- 软件包要用 `-DCMAKE_INSTALL_PREFIX=/usr` 配置：单元文件、`dfwd-setup`、维护脚本里的路径在配置时写死，包内路径与配置时的 prefix 相同（`CPACK_PACKAGING_INSTALL_PREFIX = CMAKE_INSTALL_PREFIX`）。不要用 `cmake --install --prefix` 改安装位置。
- 不带 `-G` 的 `cpack` 生成 TGZ 和 DEB，找得到 rpmbuild 时再加 RPM。CPack 的 DEB 生成器不需要 dpkg-deb；没有 dpkg-shlibdeps 时包里没有 Depends（cpack 会提示）。
- 包名 `dfwd`，版本取 `project(tap VERSION ...)`。
- CPack 生成的 RPM 依赖由 rpmbuild 自动生成，依赖的是构建机上的 DPDK 库。给 openEuler / RHEL / Fedora 用的 RPM 请用 1.2 节的原生 spec 在目标发行版上构建。
- TGZ 里是与 DEB/RPM 相同的绝对路径布局（`usr/bin/dfwd`、`etc/dfwd/dfwd.json` …，放在顶层目录 `dfwd-<版本>-Linux-<架构>/` 下），没有维护脚本，用于查看或手工部署。以 root 解包时加 `--no-same-owner`，不要直接解到 `/` 覆盖已有的 `/etc/dfwd/dfwd.json`，复制后执行一次 `dfwd-setup`。

### 1.2 原生 RPM（openEuler 24.03 LTS、Fedora 40+、RHEL 9 系）

需要 DPDK 23.11 的 `dpdk-devel`（`pkgconfig(libdpdk) >= 23.11`）。源码包 Source0 是 `git archive` 生成的 `tap-<版本>.tar.gz`：

```sh
ver=$(sed -n 's/^project(tap VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)
mkdir -p ~/rpmbuild/SOURCES
git archive --format=tar.gz --prefix=tap-$ver/ -o ~/rpmbuild/SOURCES/tap-$ver.tar.gz HEAD
sudo dnf install -y rpm-build dnf-plugins-core
sudo dnf builddep -y packaging/rpm/dfwd.spec
rpmbuild -ba packaging/rpm/dfwd.spec
```

| 开关 | 说明 |
|---|---|
| `--without hyperscan` | x86_64 默认用 Hyperscan（BuildRequires `hyperscan-devel`），仓库里没有时用这个开关改用内置关键字引擎。其他架构默认不用；`--with hyperscan` 时要求 `pkgconfig(libhs)`（Vectorscan） |
| `--without dpdk_tests` | `%check` 只跑不依赖 DPDK 的 `test_parse`、`test_core`、`test_http`。DPDK 单元测试是无大页模式（`--no-huge -m 3072`，运行时目录在 `/dev/shm`），普通容器里能跑；构建机内存不足 3GB 或没有可写的 `/dev/shm` 时用这个开关 |
| `--nocheck` | 跳过整个 `%check` |

`dnf builddep` 对应的写法是 `-D '_without_hyperscan --without-hyperscan'`。

spec 用发行版的编译选项（`%optflags`，加固选项），但 Release 优化级别保持 `-O3`（与上游 CI、性能测试一致），关闭 LTO（项目带 `-Werror`，上游没有验证过 LTO 构建）。安装后的程序不带 RPATH（`-DDF_INSTALL_RPATH=OFF`，DPDK 在 `%{_libdir}`）。

升级版本时同时改 `CMakeLists.txt` 的 `project(VERSION)` 和 spec 的 `Version`、`%changelog`；CI 的 package-rpm 任务检查两者一致，`%check` 检查 `dfwd -V` 与 spec 版本一致。

### 1.3 CMake 选项

| 选项 | 默认 | 说明 |
|---|---|---|
| `CMAKE_INSTALL_PREFIX` | `/usr/local` | 打包用 `/usr` |
| `DF_INSTALL_BENCH` | `ON` | 安装 `dfbench` |
| `DF_INSTALL_RPATH` | `AUTO` | 安装后程序的 RPATH 是否包含 DPDK（以及 Hyperscan）的库目录。`AUTO`：库目录不是系统库目录（例如 `/opt/dpdk/lib`）时写入；`ON`：总是写；`OFF`：不写，要靠 `ld.so.conf.d` 找库。写入的是 DT_RPATH（链接选项 `--disable-new-dtags`），间接依赖也生效 |
| `DF_SYSTEMD_UNITDIR` | 空 | 空：`pkg-config systemd` 的 `systemdsystemunitdir`（一般是 `/usr/lib/systemd/system`），没有 `systemd.pc` 时用 `lib/systemd/system`（相对 prefix） |
| `DF_CONFDIR` | 空 | 配置目录，最后一级必须是 `dfwd`。空：`${CMAKE_INSTALL_FULL_SYSCONFDIR}/dfwd`，prefix 为 `/usr` 时是 `/etc/dfwd`，为 `/usr/local` 时是 `/usr/local/etc/dfwd` |
| `DF_PACKAGE_CONTACT` | `tap maintainers <tap-maintainers@localhost>` | DEB Maintainer / RPM Packager，正式发布前改成实际的维护者 |

### 1.4 不打包，直接 cmake --install

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local -DDF_CONFDIR=/etc/dfwd
cmake --build build
sudo cmake --install build
sudo /usr/local/libexec/dfwd/dfwd-setup     # 生成 /etc/dfwd/tokens.env、创建 /var/lib/dfwd
sudo systemctl daemon-reload
```

- 目标位置已有 `dfwd.json` 时不覆盖（输出 `Keeping existing: ...`），重复安装、升级都保留修改；
- 单元文件装到 `DF_SYSTEMD_UNITDIR`（默认 `/usr/lib/systemd/system`，可能在 prefix 之外）；
- `cmake --install` 不生成 token：token 只在目标机器上由 `dfwd-setup` 生成，不会进入软件包或镜像。

## 2. 安装布局（prefix `/usr`）

| 路径 | 内容 | 权限 | 归属 |
|---|---|---|---|
| `/usr/bin/dfwd`、`dfctl`、`dfbench` | 程序（`dfbench` 受 `DF_INSTALL_BENCH` 控制） | 0755 | 包 |
| `/usr/libexec/dfwd/dfwd-setup` | 首次安装脚本 | 0755 | 包 |
| `/usr/lib/systemd/system/dfwd.service` | systemd 单元（RPM 为 `%{_unitdir}`） | 0644 | 包 |
| `/etc/dfwd/dfwd.json` | 默认配置 = `conf/dfwd.example.json`；DEB conffile，RPM `%config(noreplace)` | 0640 root | 包（配置文件） |
| `/etc/dfwd/tokens.env` | 5 个随机 token：`DFWD_ADMIN_TOKEN`、`DFWD_TOKEN_USER0..3` | 0600 root:root | 安装脚本生成，不属于包 |
| `/var/lib/dfwd/` | `mgmt.data_dir`：规则持久化日志 `user<N>.journal` | 0700 root | 安装脚本创建，不属于包 |
| `/run/dfwd/` | DPDK 运行时目录（`RuntimeDirectory=`） | 0700 | 服务运行时由 systemd 创建 |
| `/usr/share/dfwd/dfwd.example.json` | 示例配置原件 | 0644 | 包 |
| `/usr/share/doc/dfwd/` | `README.md`、`docs/*.md`、本文件（`README.packaging.md`） | 0644 | 包 |

默认配置里的 `data_dir` 是 `/var/lib/dfwd`，`admin_token_env` 是 `DFWD_ADMIN_TOKEN`，用户 `token_env` 是 `DFWD_TOKEN_USER0..3`，与 `tokens.env` 对应。`dfwd.json` 是 0640：配置本身不含 token，但管理员改成内联 `admin_token`/`token` 时也不会被其他用户读到。

## 3. 维护脚本行为

| 操作 | DEB | RPM（原生 spec 与 CPack 相同） |
|---|---|---|
| 首次安装 | `dfwd-setup` 生成 `tokens.env`、创建 `/var/lib/dfwd`，打印后续步骤；`systemctl daemon-reload`。服务不启用、不启动 | 同左。原生 spec 另有 `%systemd_post`（按发行版 preset 策略，openEuler/Fedora/RHEL 默认 disable） |
| 升级、重装 | `tokens.env`、`/var/lib/dfwd` 不动；改过的 `dfwd.json` 保留。新版本的默认配置也变了时 dpkg 会询问，无人值守升级加 `-o Dpkg::Options::=--force-confold`（保留现有文件，新默认配置存为 `dfwd.json.dpkg-dist`）。运行中的 dfwd 不重启，只提示 `systemctl restart dfwd` | `%config(noreplace)`：改过的 `dfwd.json` 保留，新默认配置为 `dfwd.json.rpmnew`。不重启（`%systemd_postun`），只提示 |
| 卸载 | `dpkg -r`：先 `systemctl stop dfwd`（运行中或自动重启等待中都停）；保留 `/etc/dfwd`（`dfwd.json`、`tokens.env`）和 `/var/lib/dfwd`；`enable` 建的链接留着，重装后恢复原来的启用状态 | 停止并 disable 服务（`%systemd_preun`）；没改过的 `dfwd.json` 删除，改过的另存为 `dfwd.json.rpmsave`；`tokens.env`、`/var/lib/dfwd` 保留 |
| 彻底删除 | `dpkg -P`：删除 `/etc/dfwd`、`/var/lib/dfwd`（规则日志）和 `enable` 留下的链接 | 无 purge，需要时手工删除 `/etc/dfwd`、`/var/lib/dfwd` |

- 没有 systemd 的容器、chroot（`/run/systemd/system` 不存在）里所有 `systemctl` 调用都跳过，安装照常成功。
- token：`/dev/urandom` 的 24 字节转成 48 个小写十六进制字符（`od`、`tr`，不依赖 openssl），先在内存里生成全部 5 个，写临时文件（umask 077）、`chown 0:0` 后改名，已存在的 `tokens.env` 不会被改。
- `dfwd-setup` 可以反复执行；`DFWD_ROOT=<目录>` 指定替代根目录（制作镜像、测试）。

## 4. 首次部署

1. 安装：`sudo apt install ./dfwd_0.3.0_amd64.deb` 或 `sudo dnf install ./dfwd-0.3.0-1.*.rpm`。DPDK 的网卡驱动（PMD）是运行时加载的，不在自动依赖里：Ubuntu 装 `dpdk`（含 `dpdk-devbind.py`）或至少 `librte-net-ice24`，openEuler/Fedora 的 `dpdk` 包已含 PMD，`dpdk-devbind.py` 在 `dpdk-tools`。
2. 改 `/etc/dfwd/dfwd.json`（见 `/usr/share/doc/dfwd/04-部署与配置.md` 第 8、9 节）。**默认配置里的 PCI 地址（`eal` 的 `-a`、`ports[].dev`）、lcore（`eal` 的 `-l`、`workers`）和 NetFlow 采集器地址都是示例，必须按本机修改。** 校验：

   ```sh
   sudo sh -c 'set -a; . /etc/dfwd/tokens.env; exec dfwd -c /etc/dfwd/dfwd.json --check'
   ```

3. token 已在 `/etc/dfwd/tokens.env`。dfctl 使用管理员 token（不要把 token 写进 shell 历史）：

   ```sh
   sudo sh -c '. /etc/dfwd/tokens.env; DFCTL_TOKEN=$DFWD_ADMIN_TOKEN exec dfctl status'
   ```

   换 token：把对应行改成新值（`od -An -tx1 -N24 /dev/urandom | tr -d ' \n'`），`systemctl restart dfwd`。
4. 预留 1GB 大页、核隔离、IOMMU（第 3 节），网卡绑定 vfio-pci（第 4.2 节）。这些要在 dfwd 启动前完成。
5. 启动并设为开机启动：

   ```sh
   sudo systemctl enable --now dfwd
   systemctl status dfwd
   journalctl -u dfwd -f
   ```

配置有错时 `ExecStartPre` 的 `--check` 失败，`Restart=always` 会每 3 秒重试一次，`journalctl -u dfwd` 里有带字段路径的错误；改好配置后服务自动起来，或者先 `systemctl stop dfwd`。

## 5. systemd 单元

在第 11 节手写单元的基础上：`EnvironmentFile=-/etc/dfwd/tokens.env`（文件缺失由 `--check` 报出缺哪个变量）、`ExecStartPre=... --check`、`Restart=always`、`RestartSec=3`、`RuntimeDirectory=dfwd`、`StateDirectory=dfwd`（均 0700）、`LimitMEMLOCK=infinity`、`LimitNOFILE=65536`、`TimeoutStopSec=30`。

沙箱只加不影响 DPDK 的选项：`NoNewPrivileges=yes`、`UMask=0077`、`PrivateTmp=yes`、`ProtectHome=yes`、`ProtectSystem=full`（`/usr`、`/boot`、`/etc` 只读，所以 `data_dir` 不能放在这些目录下）、`ProtectControlGroups=yes`。没有加 `ProtectSystem=strict`（`/mnt/huge` 等 hugetlbfs 挂载点会变只读）、`PrivateDevices=`/`DeviceAllow=`/`ProtectClock=`（挡住 `/dev/vfio`）、`ProtectKernelTunables=`（sysfs 只读）、`PrivateNetwork=`、非 root 用户和能力裁剪（vfio、大页、`/proc/self/pagemap` 需要 root），以及基于 seccomp 的过滤，原因写在单元文件注释里。

因为 `ProtectSystem=full` 和 `ProtectHome=yes`，`mgmt.data_dir` 不能放在 `/usr`、`/boot`、`/etc`、`/home`、`/root` 下；`/var/lib/dfwd` 以外的普通目录（例如 `/data/dfwd`）不需要改单元。

本地修改用 `systemctl edit dfwd`（drop-in），不要改 `/usr/lib/systemd/system/dfwd.service`，升级会覆盖它。例如开机时由另一个服务绑定网卡、预留大页，让 dfwd 排在它后面：

```ini
[Unit]
Requires=dpdk-prep.service
After=dpdk-prep.service
```

## 6. CI

`.github/workflows/ci.yml` 里的两个打包任务：

- `package-deb`（ubuntu-24.04）：Release、prefix `/usr` 构建，cpack 出 DEB、RPM、TGZ 并检查内容（Depends 含 DPDK 库、conffiles、RPM 的 `%config(noreplace)`）；安装 DEB 后检查 `dfwd -V`、`tokens.env`（600 root:root、5 个不同的 48 位十六进制 token、三次生成互不相同）、服务未启用未启动、`systemd-analyze verify`、`dfwd --check`；用 net_null 虚拟网卡在 systemd 下真正启动 dfwd（REST 应答、`/run/dfwd`、`/var/lib/dfwd/user0.journal`）；重装不覆盖改过的配置、不重启服务；`dpkg -r` 停服务并保留配置和数据，`dpkg -P` 删除。三种包作为 artifact `packages-cpack` 上传。
- `package-rpm`：在容器里用原生 spec 构建。先试 `openeuler/openeuler:24.03-lts`，没有 `dpdk-devel >= 23.11` 或构建依赖装不上时告警并换 `fedora:40`，都不行则失败。构建（含 `%check`）后安装，检查 `dfwd -V`、`tokens.env`、两份配置的 `--check`、重装保留配置、卸载保留 token 和数据并生成 `.rpmsave`。RPM 和 SRPM 作为 artifact `packages-rpm-native` 上传。
