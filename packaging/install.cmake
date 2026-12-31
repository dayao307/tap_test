# SPDX-License-Identifier: BSD-3-Clause
#
# 安装规则与 CPack 打包（DEB、RPM、TGZ）。由顶层 CMakeLists.txt 在定义完所有目标之后 include，
# 用法见 packaging/README.md。
#
# 缓存选项：
#   DF_INSTALL_BENCH    安装 dfbench（默认 ON）
#   DF_INSTALL_RPATH    AUTO / ON / OFF：把 DPDK（以及 Hyperscan）的库目录写进安装后程序的 RPATH。
#                       AUTO：库目录不是系统库目录时才写（例如 /opt/dpdk/lib）；ON：总是写；OFF：不写
#   DF_SYSTEMD_UNITDIR  systemd 系统单元目录。空：pkg-config systemd 的 systemdsystemunitdir，
#                       没有 systemd.pc 时用 lib/systemd/system（相对路径都相对 CMAKE_INSTALL_PREFIX）
#   DF_CONFDIR          配置目录，最后一级必须是 dfwd。空：${CMAKE_INSTALL_FULL_SYSCONFDIR}/dfwd
#                       （prefix 为 /usr 时是 /etc/dfwd，为 /usr/local 时是 /usr/local/etc/dfwd）
#   DF_PACKAGE_CONTACT  DEB Maintainer / RPM Packager
#
# 单元文件、dfwd-setup、维护脚本里的路径在配置时写死，换安装位置请在配置时设 CMAKE_INSTALL_PREFIX
# 等变量，不要用 cmake --install --prefix。

# 文档目录用包名：GNUInstallDirs 默认是 share/doc/${PROJECT_NAME}，即 share/doc/tap
if(NOT CMAKE_INSTALL_DOCDIR)
  if(CMAKE_INSTALL_DATAROOTDIR)
    set(CMAKE_INSTALL_DOCDIR "${CMAKE_INSTALL_DATAROOTDIR}/doc/dfwd")
  else()
    set(CMAKE_INSTALL_DOCDIR "share/doc/dfwd")
  endif()
endif()
include(GNUInstallDirs)

option(DF_INSTALL_BENCH "Install the dfbench benchmark tool" ON)
set(DF_INSTALL_RPATH "AUTO" CACHE STRING
    "RPATH of installed programs for DPDK/Hyperscan library directories: AUTO (only non-system directories), ON, OFF")
set_property(CACHE DF_INSTALL_RPATH PROPERTY STRINGS AUTO ON OFF)
set(DF_SYSTEMD_UNITDIR "" CACHE PATH
    "systemd system unit directory (empty: pkg-config systemd systemdsystemunitdir, else lib/systemd/system)")
set(DF_CONFDIR "" CACHE PATH "Configuration directory, must end in /dfwd (empty: CMAKE_INSTALL_FULL_SYSCONFDIR/dfwd)")
set(DF_PACKAGE_CONTACT "tap maintainers <tap-maintainers@localhost>" CACHE STRING
    "Package maintainer (DEB Maintainer, RPM Packager)")

# 目录 -> <out>_DEST（install(DESTINATION) 用：在 CMAKE_INSTALL_PREFIX 下时是相对路径，CPack 和
# DESTDIR 都按 prefix 处理）与 <out>_FULL（安装后的绝对路径）
function(_df_install_path out dir)
  string(REGEX REPLACE "/+$" "" dir "${dir}")
  string(REGEX REPLACE "/+$" "" pfx "${CMAKE_INSTALL_PREFIX}")
  if(IS_ABSOLUTE "${dir}")
    set(full "${dir}")
    set(dest "${dir}")
    string(LENGTH "${pfx}/" plen)
    string(LENGTH "${dir}" dlen)
    if(dlen GREATER plen)
      string(SUBSTRING "${dir}" 0 ${plen} head)
      if(head STREQUAL "${pfx}/")
        string(SUBSTRING "${dir}" ${plen} -1 dest)
      endif()
    endif()
  else()
    set(dest "${dir}")
    set(full "${pfx}/${dir}")
  endif()
  set(${out}_DEST "${dest}" PARENT_SCOPE)
  set(${out}_FULL "${full}" PARENT_SCOPE)
endfunction()

# 路径及其所有上级目录（不含 /）
function(_df_path_ancestors out)
  set(res)
  foreach(p ${ARGN})
    while(p AND NOT p STREQUAL "/")
      list(APPEND res "${p}")
      get_filename_component(p "${p}" DIRECTORY)
    endwhile()
  endforeach()
  if(res)
    list(REMOVE_DUPLICATES res)
  endif()
  set(${out} "${res}" PARENT_SCOPE)
endfunction()

# ---------------- 程序 ----------------
set(_df_programs)
foreach(_t dfwd dfctl)
  if(TARGET ${_t})
    list(APPEND _df_programs ${_t})
  endif()
endforeach()
if(DF_INSTALL_BENCH AND TARGET dfbench)
  list(APPEND _df_programs dfbench)
endif()

# 安装后的 RPATH。目标已经定义，CMAKE_INSTALL_RPATH 只对之后定义的目标生效，所以同时直接设目标属性。
# 链接选项里已有 -Wl,--disable-new-dtags，写进去的是 DT_RPATH，对间接依赖（librte_eal -> librte_kvargs）也生效。
string(TOUPPER "${DF_INSTALL_RPATH}" _df_rpath_mode)
if(NOT _df_rpath_mode MATCHES "^(AUTO|ON|OFF)$")
  message(FATAL_ERROR "DF_INSTALL_RPATH must be AUTO, ON or OFF, not '${DF_INSTALL_RPATH}'")
endif()
set(_df_rpath)
if(NOT _df_rpath_mode STREQUAL "OFF")
  set(_df_sysdirs)
  foreach(_d ${CMAKE_C_IMPLICIT_LINK_DIRECTORIES} ${CMAKE_PLATFORM_IMPLICIT_LINK_DIRECTORIES}
             /lib /lib64 /usr/lib /usr/lib64)
    get_filename_component(_d "${_d}" REALPATH)
    list(APPEND _df_sysdirs "${_d}")
  endforeach()
  foreach(_pkg DPDK HS)
    if(${_pkg}_FOUND)
      # pkg-config 会去掉系统目录的 -L，这时用 .pc 里的 libdir 判断
      set(_dirs ${${_pkg}_LIBRARY_DIRS})
      if(NOT _dirs AND ${_pkg}_LIBDIR)
        set(_dirs "${${_pkg}_LIBDIR}")
      endif()
      foreach(_d ${_dirs})
        get_filename_component(_rd "${_d}" REALPATH)
        if(_df_rpath_mode STREQUAL "ON" OR NOT _rd IN_LIST _df_sysdirs)
          list(APPEND _df_rpath "${_d}")
        endif()
      endforeach()
    endif()
  endforeach()
  if(_df_rpath)
    list(REMOVE_DUPLICATES _df_rpath)
  endif()
endif()
if(_df_rpath)
  list(APPEND CMAKE_INSTALL_RPATH ${_df_rpath})
  foreach(_t ${_df_programs})
    set_property(TARGET ${_t} APPEND PROPERTY INSTALL_RPATH ${_df_rpath})
    # 构建目录里的 RPATH 本来就只有这些目录。直接用安装 RPATH 链接，安装时不用改写：否则 CMake
    # 会在构建目录程序的 RPATH 末尾补一个 ":"，glibc 把这个空项当成当前目录来搜索库
    set_property(TARGET ${_t} PROPERTY BUILD_WITH_INSTALL_RPATH ON)
  endforeach()
  message(STATUS "Install RPATH (DF_INSTALL_RPATH=${_df_rpath_mode}): ${_df_rpath}")
else()
  message(STATUS "Install RPATH (DF_INSTALL_RPATH=${_df_rpath_mode}): none")
endif()

if(NOT DEFINED CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS)
  set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
      OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()

# 目录可以是绝对路径（例如 -DCMAKE_INSTALL_BINDIR=/usr/bin）；在 prefix 下的一律换成相对路径，
# 否则 CPack RPM 会把绝对路径的安装目标都标成 %config
_df_install_path(_df_bin "${CMAKE_INSTALL_BINDIR}")
_df_install_path(_df_doc "${CMAKE_INSTALL_DOCDIR}")
_df_install_path(_df_data "${CMAKE_INSTALL_DATADIR}/dfwd")

if(_df_programs)
  install(TARGETS ${_df_programs} RUNTIME DESTINATION "${_df_bin_DEST}")
endif()

# ---------------- 文档与示例配置 ----------------
file(GLOB _df_docs CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/docs/*.md")
install(FILES "${PROJECT_SOURCE_DIR}/README.md" ${_df_docs} DESTINATION "${_df_doc_DEST}")
install(FILES "${CMAKE_CURRENT_LIST_DIR}/README.md" DESTINATION "${_df_doc_DEST}" RENAME README.packaging.md)
install(FILES "${PROJECT_SOURCE_DIR}/conf/dfwd.example.json" DESTINATION "${_df_data_DEST}")

if(NOT TARGET dfwd)
  message(STATUS "dfwd is not built: no systemd unit, default configuration or packages")
  return()
endif()

# ---------------- dfwd 服务：单元、默认配置、首次安装脚本 ----------------
if(DF_CONFDIR)
  set(_df_confdir "${DF_CONFDIR}")
else()
  set(_df_confdir "${CMAKE_INSTALL_FULL_SYSCONFDIR}/dfwd")
endif()
_df_install_path(_df_conf "${_df_confdir}")
get_filename_component(_df_conf_name "${_df_conf_FULL}" NAME)
if(NOT _df_conf_name STREQUAL "dfwd")
  # DEB purge 会整目录删除配置目录
  message(FATAL_ERROR "DF_CONFDIR must end in /dfwd, not '${_df_conf_FULL}'")
endif()

if(DF_SYSTEMD_UNITDIR)
  set(_df_unitdir "${DF_SYSTEMD_UNITDIR}")
else()
  set(_df_unitdir "lib/systemd/system")
  if(PkgConfig_FOUND)
    pkg_get_variable(_df_pc_unitdir systemd systemdsystemunitdir)
    if(_df_pc_unitdir)
      set(_df_unitdir "${_df_pc_unitdir}")
    endif()
  endif()
endif()
_df_install_path(_df_unit "${_df_unitdir}")
_df_install_path(_df_libexec "${CMAKE_INSTALL_LIBEXECDIR}/dfwd")

# 模板里用到的路径（都是安装后的绝对路径）
set(DF_BINDIR "${_df_bin_FULL}")
set(DF_DOCDIR "${_df_doc_FULL}")
set(DF_CONFDIR_FULL "${_df_conf_FULL}")
# systemd 的 StateDirectory=dfwd 固定是 /var/lib/dfwd，与默认配置的 mgmt.data_dir 一致
set(DF_STATEDIR "/var/lib/dfwd")
set(DF_SETUP "${_df_libexec_FULL}/dfwd-setup")

set(_df_gen "${PROJECT_BINARY_DIR}/packaging")
set(_df_tpl "${CMAKE_CURRENT_LIST_DIR}")
function(_df_configure in out)
  # 模板里写 @DF_CONFDIR@，值取完整路径
  set(DF_CONFDIR "${DF_CONFDIR_FULL}")
  configure_file("${_df_tpl}/${in}" "${_df_gen}/${out}" @ONLY)
endfunction()
_df_configure(systemd/dfwd.service.in dfwd.service)
_df_configure(scripts/dfwd-setup.in dfwd-setup)
_df_configure(deb/postinst.in deb/postinst)
_df_configure(deb/prerm.in deb/prerm)
_df_configure(deb/postrm.in deb/postrm)
_df_configure(deb/conffiles.in deb/conffiles)
_df_configure(rpm/cpack-post.sh.in rpm/post.sh)
_df_configure(rpm/cpack-preun.sh.in rpm/preun.sh)
_df_configure(rpm/cpack-postun.sh.in rpm/postun.sh)
foreach(_f post preun postun)
  # CPack 把这些脚本原样嵌进 spec，百分号会被当成 rpm 宏展开
  file(READ "${_df_gen}/rpm/${_f}.sh" _c)
  if(_c MATCHES "%")
    message(FATAL_ERROR "${_df_gen}/rpm/${_f}.sh contains '%' (rpm macro); check the install paths")
  endif()
endforeach()

install(FILES "${_df_gen}/dfwd.service" DESTINATION "${_df_unit_DEST}")
install(PROGRAMS "${_df_gen}/dfwd-setup" DESTINATION "${_df_libexec_DEST}")

# 默认配置 = conf/dfwd.example.json（data_dir /var/lib/dfwd，token 来自 DFWD_ADMIN_TOKEN、
# DFWD_TOKEN_USER0..3）。目标位置已有 dfwd.json 时不覆盖：cmake --install 升级时保留用户的修改；
# CPack 每次在空的临时目录里安装，包里总有这个文件。权限 0640：管理员改成内联 token 时也不泄露。
if(IS_ABSOLUTE "${_df_conf_DEST}")
  set(_df_conf_code_dir "${_df_conf_DEST}")
else()
  set(_df_conf_code_dir "\${CMAKE_INSTALL_PREFIX}/${_df_conf_DEST}")
endif()
install(CODE "
  set(_df_dir \"${_df_conf_code_dir}\")
  if(IS_ABSOLUTE \"${_df_conf_DEST}\")
    list(APPEND CMAKE_ABSOLUTE_DESTINATION_FILES \"\${_df_dir}/dfwd.json\")
    if(CMAKE_WARN_ON_ABSOLUTE_INSTALL_DESTINATION)
      message(WARNING \"ABSOLUTE path INSTALL DESTINATION : \${_df_dir}/dfwd.json\")
    endif()
    if(CMAKE_ERROR_ON_ABSOLUTE_INSTALL_DESTINATION)
      message(FATAL_ERROR \"ABSOLUTE path INSTALL DESTINATION forbidden (by caller): \${_df_dir}/dfwd.json\")
    endif()
  endif()
  if(EXISTS \"\$ENV{DESTDIR}\${_df_dir}/dfwd.json\")
    message(STATUS \"Keeping existing: \$ENV{DESTDIR}\${_df_dir}/dfwd.json\")
  else()
    file(INSTALL DESTINATION \"\${_df_dir}\" TYPE FILE
         PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ
         RENAME dfwd.json FILES \"${PROJECT_SOURCE_DIR}/conf/dfwd.example.json\")
  endif()
")

message(STATUS "Install layout: programs ${DF_BINDIR}, unit ${_df_unit_FULL}/dfwd.service, "
               "config ${DF_CONFDIR_FULL}/dfwd.json, setup ${DF_SETUP}")

# ---------------- CPack ----------------
set(CPACK_PACKAGE_NAME "dfwd")
set(CPACK_PACKAGE_VENDOR "tap")
set(CPACK_PACKAGE_CONTACT "${DF_PACKAGE_CONTACT}")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "DPDK-based traffic distribution (network TAP) data plane")
set(CPACK_PACKAGE_DESCRIPTION
"dfwd receives mirrored traffic on DPDK ports, matches it against exact 5-tuple, masked,
keyword, HTTP host/URL, TLS SNI and combined rules for up to four users, and forwards,
truncates, samples, strips tunnels or re-encapsulates the matched packets. It exports
NetFlow v5/v9/IPFIX and is managed through a REST API. The package contains the dfwd
daemon with a systemd unit, the dfctl command line client and the dfbench benchmark.")
# 包内路径与配置时的 CMAKE_INSTALL_PREFIX 一致（单元文件里的 ExecStart 等路径在配置时写死）
set(CPACK_PACKAGING_INSTALL_PREFIX "${CMAKE_INSTALL_PREFIX}")
set(CPACK_PACKAGE_RELOCATABLE OFF)
set(CPACK_PACKAGE_FILE_NAME "dfwd-${PROJECT_VERSION}-Linux-${CMAKE_SYSTEM_PROCESSOR}")
set(CPACK_PROJECT_CONFIG_FILE "${CMAKE_CURRENT_LIST_DIR}/cpack-options.cmake")
set(CPACK_GENERATOR "TGZ;DEB")
find_program(DF_RPMBUILD rpmbuild)
mark_as_advanced(DF_RPMBUILD)
if(DF_RPMBUILD)
  list(APPEND CPACK_GENERATOR RPM)
endif()
set(CPACK_SOURCE_GENERATOR "TGZ")
set(CPACK_SOURCE_IGNORE_FILES "/\\\\.git/" "/build[^/]*/" "/crash-" "/leak-" "/timeout-")

# DEB：依赖由 dpkg-shlibdeps 生成；维护脚本和 conffiles 放进 control 归档
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${_df_gen}/deb/conffiles;${_df_gen}/deb/postinst;${_df_gen}/deb/prerm;${_df_gen}/deb/postrm")
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)
find_program(DF_DPKG dpkg)
mark_as_advanced(DF_DPKG)
if(NOT DF_DPKG)
  # 没有 dpkg 时 CPack 不知道 Debian 架构名（会退回 i386）
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE amd64)
  elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
    set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE arm64)
  endif()
endif()

# RPM：rpmbuild 自动生成库依赖；dfwd.json 是 %config(noreplace)
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_LICENSE "BSD-3-Clause")
set(CPACK_RPM_PACKAGE_GROUP "System Environment/Daemons")
set(CPACK_RPM_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
set(CPACK_RPM_PACKAGE_RELOCATABLE OFF)
set(CPACK_RPM_PACKAGE_AUTOREQPROV "yes")
set(CPACK_RPM_USER_FILELIST "%config(noreplace) ${DF_CONFDIR_FULL}/dfwd.json")
if(IS_ABSOLUTE "${_df_unit_DEST}")
  # 绝对路径的安装目标默认被 CPack 标成 %config，单元文件不是配置文件
  list(APPEND CPACK_RPM_USER_FILELIST "${_df_unit_FULL}/dfwd.service")
endif()
# 不属于本包的上级目录（/usr/bin、/usr/libexec、/usr/lib/systemd/system、/etc 等）不写进 %files
get_filename_component(_df_docparent "${_df_doc_FULL}" DIRECTORY)
get_filename_component(_df_confparent "${DF_CONFDIR_FULL}" DIRECTORY)
_df_path_ancestors(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
  "${_df_bin_FULL}" "${CMAKE_INSTALL_FULL_LIBEXECDIR}" "${CMAKE_INSTALL_FULL_DATADIR}"
  "${_df_docparent}" "${_df_unit_FULL}" "${_df_confparent}")
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE "${_df_gen}/rpm/post.sh")
set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE "${_df_gen}/rpm/preun.sh")
set(CPACK_RPM_POST_UNINSTALL_SCRIPT_FILE "${_df_gen}/rpm/postun.sh")

include(CPack)
