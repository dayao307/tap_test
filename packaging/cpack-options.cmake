# SPDX-License-Identifier: BSD-3-Clause
# CPACK_PROJECT_CONFIG_FILE：cpack 对每个生成器都会读一次，此时 CPACK_GENERATOR 是当前生成器。

# 配置文件（/etc/dfwd）、单元文件可能是绝对路径的安装目标。DEB、RPM 内部总是用 DESTDIR 安装到
# 临时目录；归档生成器（TGZ 等）不设 CPACK_SET_DESTDIR 时会把绝对路径的文件直接装到本机的
# /etc/dfwd 下而不进包，所以这里强制用 DESTDIR。包里的路径因此与 DEB/RPM 相同（usr/bin/dfwd、
# etc/dfwd/dfwd.json ...），放在顶层目录 dfwd-<版本>-Linux-<架构>/ 下。
# 源码包（CPackSourceConfig.cmake，不执行安装，CPACK_INSTALL_CMAKE_PROJECTS 为空）不受影响。
if(CPACK_INSTALL_CMAKE_PROJECTS AND NOT CPACK_GENERATOR MATCHES "^(DEB|RPM)$")
  set(CPACK_SET_DESTDIR ON)
endif()
