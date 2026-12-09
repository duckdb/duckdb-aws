# The native SigV4 signer's conformance runner: builds the signer (the
# aws_sdk_models library's sources) with no DuckDB and no aws-sdk-cpp, and runs
# botocore's vendored aws4_testsuite plus the worked S3 SigV4 examples.
#
# cmake -S test/aws_sigv4 -B build/components/aws_sigv4 && cmake --build
# build/components/aws_sigv4 ctest --test-dir build/components/aws_sigv4
# --output-on-failure
cmake_minimum_required(VERSION 3.5...3.29)
project(aws_sigv4_tests CXX)

if(NOT CMAKE_CXX_STANDARD)
  set(CMAKE_CXX_STANDARD 11)
endif()

set(REPO ${CMAKE_CURRENT_LIST_DIR}/../..)
add_library(aws_sigv4 STATIC ${REPO}/src/aws_sdk_models/aws_sigv4.cpp
                             ${REPO}/src/aws_sdk_models/aws_sha256.cpp)
target_include_directories(aws_sigv4 PUBLIC ${REPO}/src/include)

enable_testing()
add_executable(aws_sigv4_tests ${CMAKE_CURRENT_LIST_DIR}/aws_sigv4_tests.cpp)
target_link_libraries(aws_sigv4_tests PRIVATE aws_sigv4)
# The runner walks the vendored suite with std::filesystem; the signer itself
# stays C++11
set_property(TARGET aws_sigv4_tests PROPERTY CXX_STANDARD 17)
add_test(NAME aws_sigv4_conformance COMMAND aws_sigv4_tests
                                            ${CMAKE_CURRENT_LIST_DIR})

add_executable(aws_sha256_tests ${CMAKE_CURRENT_LIST_DIR}/aws_sha256_tests.cpp)
target_link_libraries(aws_sha256_tests PRIVATE aws_sigv4)
add_test(NAME aws_sha256_conformance COMMAND aws_sha256_tests)
