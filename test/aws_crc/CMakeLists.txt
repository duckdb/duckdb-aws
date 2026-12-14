# Conformance tests for the portable fast CRC32C / CRC-64/NVMe unit: builds
# src/aws_sdk_models/aws_crc.cpp with no DuckDB and no aws-sdk-cpp (the unit
# includes nothing beyond <cstddef>/<cstdint>) and runs the aws-checksums
# known-answer vectors plus the property suite.
#
# cmake -S test/aws_crc -B build/components/aws_crc && cmake --build
# build/components/aws_crc && ctest --test-dir build/components/aws_crc
# --output-on-failure
cmake_minimum_required(VERSION 3.5...3.29)
project(aws_crc_tests CXX)

if(NOT CMAKE_CXX_STANDARD)
  set(CMAKE_CXX_STANDARD 17)
endif()
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(REPO ${CMAKE_CURRENT_LIST_DIR}/../..)
add_library(aws_crc STATIC ${REPO}/src/aws_sdk_models/aws_crc.cpp)
target_include_directories(aws_crc PUBLIC ${REPO}/src/include)

enable_testing()
add_executable(aws_crc_tests ${CMAKE_CURRENT_LIST_DIR}/aws_crc_tests.cpp)
target_link_libraries(aws_crc_tests PRIVATE aws_crc)
add_test(NAME aws_crc_conformance COMMAND aws_crc_tests)

# The micro-benchmark (not a test; scripts/aws_crc_bench.sh drives it).
add_executable(aws_crc_bench ${CMAKE_CURRENT_LIST_DIR}/aws_crc_bench.cpp)
target_link_libraries(aws_crc_bench PRIVATE aws_crc)
