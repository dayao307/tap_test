cmake_minimum_required(VERSION 3.16)
project(tap LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(DF_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(DF_FUZZ "Build libFuzzer targets (requires clang)" OFF)

add_compile_options(-Wall -Wextra -Wshadow -Wpointer-arith -Wstrict-prototypes -Werror)

# 鲲鹏 920：ARMv8.2，启用 CRC32 指令（后续 hash 使用）
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  add_compile_options(-march=armv8.2-a+crc)
endif()

if(DF_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

# 协议解析库：不依赖 DPDK，可在任意 Linux 上编译测试
add_library(df_parse STATIC src/parse/df_parse.c)
target_include_directories(df_parse PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

enable_testing()

add_executable(test_parse tests/test_parse.c)
target_link_libraries(test_parse PRIVATE df_parse)
add_test(NAME parse COMMAND test_parse)

if(DF_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "DF_FUZZ requires clang")
  endif()
  # 被测代码需要覆盖率插桩，libFuzzer 才能按覆盖率引导变异
  add_library(df_parse_fuzz STATIC src/parse/df_parse.c)
  target_include_directories(df_parse_fuzz PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_options(df_parse_fuzz PRIVATE -fsanitize=fuzzer-no-link)

  add_executable(fuzz_parse tests/fuzz_parse.c)
  target_link_libraries(fuzz_parse PRIVATE df_parse_fuzz)
  target_compile_options(fuzz_parse PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_parse PRIVATE -fsanitize=fuzzer)
endif()
