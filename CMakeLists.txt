cmake_minimum_required(VERSION 3.16)
project(tap LANGUAGES C)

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
)
add_library(df_core STATIC ${CORE_SRC})
target_include_directories(df_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(df_core PUBLIC Threads::Threads m)
if(HS_FOUND)
  message(STATUS "Hyperscan ${HS_VERSION}: keyword engine = hyperscan")
  target_compile_definitions(df_core PUBLIC DF_HAVE_HYPERSCAN=1)
  target_link_libraries(df_core PUBLIC PkgConfig::HS)
else()
  message(STATUS "Hyperscan not found: keyword engine = builtin")
endif()

enable_testing()

add_executable(test_parse tests/test_parse.c)
target_link_libraries(test_parse PRIVATE df_core)
add_test(NAME parse COMMAND test_parse)

add_executable(test_core tests/test_core.c)
target_link_libraries(test_core PRIVATE df_core)
add_test(NAME core COMMAND test_core)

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
    src/ctrl/df_rulejson.c
  )
  add_library(df_dp STATIC ${DP_SRC})
  target_include_directories(df_dp PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(df_dp PUBLIC df_core PkgConfig::DPDK)
  # DPDK 头文件里有 -Wshadow 等告警，按系统头文件处理
  target_include_directories(df_dp SYSTEM PUBLIC ${DPDK_INCLUDE_DIRS})

  add_executable(test_dp tests/test_dp.c)
  target_link_libraries(test_dp PRIVATE df_dp)
  add_test(NAME dp COMMAND test_dp)

  add_executable(test_pipe tests/test_pipe.c)
  target_link_libraries(test_pipe PRIVATE df_dp)
  add_test(NAME pipeline COMMAND test_pipe)
else()
  message(STATUS "DPDK not found: only building DPDK-independent libraries")
endif()

if(DF_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "DF_FUZZ requires clang")
  endif()
  # 被测代码需要覆盖率插桩，libFuzzer 才能按覆盖率引导变异
  add_library(df_core_fuzz STATIC ${CORE_SRC})
  target_include_directories(df_core_fuzz PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_options(df_core_fuzz PRIVATE -fsanitize=fuzzer-no-link)
  target_link_libraries(df_core_fuzz PUBLIC m)
  foreach(f fuzz_parse fuzz_proto fuzz_json)
    add_executable(${f} tests/${f}.c)
    target_link_libraries(${f} PRIVATE df_core_fuzz)
    target_compile_options(${f} PRIVATE -fsanitize=fuzzer)
    target_link_options(${f} PRIVATE -fsanitize=fuzzer)
  endforeach()
endif()
