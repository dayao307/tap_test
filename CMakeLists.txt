cmake_minimum_required(VERSION 3.16)
project(tap VERSION 0.3.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)   # DPDK 头文件需要 GNU 扩展

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(DF_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(DF_FUZZ "Build libFuzzer targets (requires clang)" OFF)
option(DF_NATIVE "Optimize for the build machine (-march=native)" OFF)
set(DF_MARCH "" CACHE STRING "Explicit -march value, e.g. icelake-server, sapphirerapids, armv8.2-a+crc")

add_compile_options(-Wall -Wextra -Wshadow -Wpointer-arith -Werror)
add_compile_definitions(DF_VERSION="${PROJECT_VERSION}")

if(DF_MARCH)
  add_compile_options(-march=${DF_MARCH})
elseif(DF_NATIVE)
  add_compile_options(-march=native)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  add_compile_options(-march=armv8.2-a+crc)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  # x86 默认基线：SSE4.2（CRC32 指令）+ AVX2
  add_compile_options(-march=haswell)
endif()

if(DF_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(PkgConfig)
find_package(Threads REQUIRED)
if(PkgConfig_FOUND)
  pkg_check_modules(DPDK IMPORTED_TARGET libdpdk)
  pkg_check_modules(HS IMPORTED_TARGET libhs)
endif()
if(DPDK_FOUND)
  # 非系统路径安装的 DPDK：可执行文件带上 rpath
  list(APPEND CMAKE_BUILD_RPATH ${DPDK_LIBRARY_DIRS})
  # DT_RPATH 对间接依赖（librte_eal -> librte_kvargs）也生效，DT_RUNPATH 不行
  add_link_options(-Wl,--disable-new-dtags)
endif()

set(SRC ${CMAKE_CURRENT_SOURCE_DIR})

# 文件存在时才加入（多人并行开发时新文件陆续出现）
macro(df_add_if_exists list)
  foreach(f ${ARGN})
    if(EXISTS ${SRC}/${f})
      list(APPEND ${list} ${f})
    endif()
  endforeach()
endmacro()

function(df_exe name src)
  if(EXISTS ${SRC}/${src})
    add_executable(${name} ${src})
    target_link_libraries(${name} PRIVATE ${ARGN})
  endif()
endfunction()

function(df_test name src)
  if(EXISTS ${SRC}/${src})
    add_executable(${name} ${src})
    target_link_libraries(${name} PRIVATE ${ARGN})
    add_test(NAME ${name} COMMAND ${name})
  endif()
endfunction()

# ---------------- 不依赖 DPDK 的核心库 ----------------
set(CORE_SRC
  src/common/df_util.c
  src/common/df_json.c
  src/parse/df_parse.c
  src/proto/df_proto.c
  src/rule/df_rule.c
  src/rule/df_kw.c
  src/rule/df_info.c
  src/rule/df_combo.c
  src/ctrl/df_http.c
  src/ctrl/df_rulejson.c
)
add_library(df_core STATIC ${CORE_SRC})
target_include_directories(df_core PUBLIC ${SRC}/src)
target_link_libraries(df_core PUBLIC Threads::Threads m)
if(HS_FOUND)
  message(STATUS "Hyperscan ${HS_VERSION}: keyword engine = hyperscan")
  target_compile_definitions(df_core PUBLIC DF_HAVE_HYPERSCAN=1)
  target_link_libraries(df_core PUBLIC PkgConfig::HS)
else()
  message(STATUS "Hyperscan not found: keyword engine = builtin")
endif()

enable_testing()

df_test(test_parse tests/test_parse.c df_core)
df_test(test_core  tests/test_core.c  df_core)
df_test(test_http  tests/test_http.c  df_core)
df_exe(dfctl tools/dfctl.c df_core)

# ---------------- 依赖 DPDK 的数据面与控制面 ----------------
if(DPDK_FOUND)
  message(STATUS "DPDK ${DPDK_VERSION} found: building dfwd")
  set(DP_SRC
    src/rule/df_exact.c
    src/rule/df_acl.c
    src/flow/df_flow.c
    src/dp/df_action.c
    src/dp/df_worker.c
    src/ctrl/df_store.c
    src/export/df_nf.c
  )
  add_library(df_dp STATIC ${DP_SRC})
  target_include_directories(df_dp PUBLIC ${SRC}/src)
  target_link_libraries(df_dp PUBLIC df_core PkgConfig::DPDK)
  # DPDK 头文件里有 -Wshadow 等告警，按系统头文件处理
  target_include_directories(df_dp SYSTEM PUBLIC ${DPDK_INCLUDE_DIRS})

  # 运行时：配置、端口、lcore 循环
  set(RT_SRC)
  df_add_if_exists(RT_SRC src/ctrl/df_config.c src/dp/df_port.c src/dp/df_lcore.c)
  if(RT_SRC)
    add_library(df_runtime STATIC ${RT_SRC})
    target_link_libraries(df_runtime PUBLIC df_dp)
  endif()

  # 管理面：REST 接口、持久化日志
  set(API_SRC)
  df_add_if_exists(API_SRC src/ctrl/df_api.c src/ctrl/df_journal.c src/ctrl/df_trace.c)
  if(API_SRC)
    add_library(df_api STATIC ${API_SRC})
    target_link_libraries(df_api PUBLIC df_dp)
  endif()

  df_test(test_dp   tests/test_dp.c   df_dp)
  df_test(test_pipe tests/test_pipe.c df_dp)
  df_test(test_nf   tests/test_nf.c   df_dp)
  df_test(test_store tests/test_store.c df_dp)
  df_test(test_prio  tests/test_prio.c  df_dp)
  df_exe(dfbench tools/dfbench.c df_dp)
  if(TARGET df_api)
    df_test(test_api tests/test_api.c df_api)
  endif()
  if(TARGET df_runtime)
    df_test(test_config tests/test_config.c df_runtime)
  endif()
  if(TARGET df_runtime AND TARGET df_api)
    df_exe(dfwd src/main.c df_runtime df_api)
  endif()
else()
  message(STATUS "DPDK not found: only building DPDK-independent libraries")
endif()

if(DF_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "DF_FUZZ requires clang")
  endif()
  # 被测代码需要覆盖率插桩，libFuzzer 才能按覆盖率引导变异
  add_library(df_core_fuzz STATIC ${CORE_SRC})
  target_include_directories(df_core_fuzz PUBLIC ${SRC}/src)
  target_compile_options(df_core_fuzz PRIVATE -fsanitize=fuzzer-no-link)
  target_link_libraries(df_core_fuzz PUBLIC Threads::Threads m)
  if(HS_FOUND)
    target_compile_definitions(df_core_fuzz PUBLIC DF_HAVE_HYPERSCAN=1)
    target_link_libraries(df_core_fuzz PUBLIC PkgConfig::HS)
  endif()
  foreach(f fuzz_parse fuzz_proto fuzz_json fuzz_http)
    if(EXISTS ${SRC}/tests/${f}.c)
      add_executable(${f} tests/${f}.c)
      target_link_libraries(${f} PRIVATE df_core_fuzz)
      target_compile_options(${f} PRIVATE -fsanitize=fuzzer)
      target_link_options(${f} PRIVATE -fsanitize=fuzzer)
    endif()
  endforeach()
endif()

# ---------------- 安装规则与打包（packaging/install.cmake，见 packaging/README.md） ----------------
# 放在最后：只安装上面已经定义的目标
include(${CMAKE_CURRENT_SOURCE_DIR}/packaging/install.cmake)
