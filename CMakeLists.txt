cmake_minimum_required(VERSION 3.5...3.29)

# Set extension name here
set(TARGET_NAME aws)

set(EXTENSION_NAME ${TARGET_NAME}_extension)
project(${TARGET_NAME})
include_directories(src/include)

# Capture the duckdb-aws extension's git short SHA at build time. Surfaced at
# runtime as the `created-by-version` auto-tag on every stack the
# cloudformation_* functions create.
execute_process(
  COMMAND git rev-parse --short HEAD
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  OUTPUT_VARIABLE DUCKDB_AWS_GIT_SHA
  OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NOT DUCKDB_AWS_GIT_SHA)
  set(DUCKDB_AWS_GIT_SHA "unknown")
endif()
add_compile_definitions(DUCKDB_AWS_GIT_SHA="${DUCKDB_AWS_GIT_SHA}")

# The aws_sdk_models source lists (library core + extension-only part) live next
# to the library.
include(${CMAKE_CURRENT_SOURCE_DIR}/src/aws_sdk_models/sources.cmake)

set(EXTENSION_SOURCES
    src/arn.cpp
    src/arn_storage.cpp
    src/aws_default_secret_storage.cpp
    src/aws_extension.cpp
    src/aws_http_client.cpp
    src/aws_secret.cpp
    src/cloudformation_functions.cpp
    src/create_aws_legacy_function_stubs.cpp
    src/rds/rds_utils.cpp
    src/rds/rds_storage.cpp
    src/cloudformation_stack_resource.cpp
    src/s3tables_functions.cpp
    src/s3_metadata_functions.cpp
    src/s3tables_resource.cpp
    src/system_tables_functions.cpp
    src/system_tables_resource.cpp
    src/redshift/redshift_utils.cpp
    src/redshift/redshift_serverless_utils.cpp
    src/redshift/redshift_storage.cpp
    src/s3_functions.cpp
    src/s3_resource.cpp
    src/utils/host_extension.cpp
    src/utils/utils.cpp)
foreach(src IN LISTS AWS_SDK_MODELS_EXTENSION_SOURCES_REL)
  list(APPEND EXTENSION_SOURCES src/aws_sdk_models/${src})
endforeach()

# The fixed test-suite table functions (aws_sdk_call_api_tests,
# aws_sdk_call_api_probe, aws_xml_tests, aws_sdk_customizations_tests) are a
# development surface: OFF by default, so release builds ship without them. Test
# builds (CI, local development) enable them with
# -DAWS_SDK_CALL_TEST_FUNCTIONS=ON (e.g. make
# EXT_FLAGS=-DAWS_SDK_CALL_TEST_FUNCTIONS=ON).
option(AWS_SDK_CALL_TEST_FUNCTIONS
       "Compile and register the aws_sdk_call test-suite table functions" OFF)
if(AWS_SDK_CALL_TEST_FUNCTIONS)
  # Directory-scoped on purpose: the aws_sdk_customizations_tests body lives in
  # the library core, which is created by the include() below.
  add_compile_definitions(DUCKDB_AWS_SDK_CALL_TEST_FUNCTIONS=1)
  foreach(src IN LISTS AWS_SDK_MODELS_TEST_FUNCTION_SOURCES_REL)
    list(APPEND EXTENSION_SOURCES src/aws_sdk_models/${src})
  endforeach()
endif()

# AWS_BAKED_SERVICES restricts which generated service models compile in: a
# semicolon list of service names, or "all". Default: all services (~4.5 MB
# compressed); on wasm the six the typed functions use, because the extra
# download matters in a browser and the rest stays reachable via
# aws_sdk_models_path.
if(EMSCRIPTEN)
  set(AWS_BAKED_SERVICES_DEFAULT
      "cloudformation;rds;redshift;redshift-serverless;s3;s3tables")
else()
  set(AWS_BAKED_SERVICES_DEFAULT "all")
endif()
set(AWS_BAKED_SERVICES
    "${AWS_BAKED_SERVICES_DEFAULT}"
    CACHE
      STRING
      "Baked AWS service models: a semicolon list of botocore service names, or \"all\""
)

# The aws_sdk_models library core, baked models and per-service model targets;
# see src/aws_sdk_models/aws_sdk_models.cmake.
if(DUCKDB_EXPORT_SET)
  set_property(GLOBAL PROPERTY AWS_SDK_MODELS_EXPORT_SET "${DUCKDB_EXPORT_SET}")
endif()
include(${CMAKE_CURRENT_SOURCE_DIR}/src/aws_sdk_models/aws_sdk_models.cmake)
if(AWS_BAKED_SERVICES STREQUAL "all" OR AWS_BAKED_SERVICES STREQUAL "")
  set(AWS_SELECTED_BAKED_SERVICES "all")
else()
  set(AWS_SELECTED_BAKED_SERVICES ${AWS_BAKED_SERVICES})
endif()

add_library(${EXTENSION_NAME} STATIC ${EXTENSION_SOURCES})

# On wasm the loadable target is an archive and DuckDB produces the side module
# in a separate emcc step that links only what this variable names;
# target_link_libraries below does not reach it. Without the SDK archives the
# module imports every out-of-line Aws:: symbol from the host and fails to load;
# the aws_sdk_models archives (core + selected models) ride the same way.
if(EMSCRIPTEN)
  set(DUCKDB_EXTENSION_AWS_LINKED_LIBS
      "../../vcpkg_installed/${VCPKG_TARGET_TRIPLET}/lib/lib*.a;${CMAKE_CURRENT_BINARY_DIR}/libduckdb_aws*.a"
  )
endif()

set(PARAMETERS "-warnings")
build_loadable_extension(${TARGET_NAME} ${PARAMETERS} ${EXTENSION_SOURCES})

# Weirdly we need to manually do this; otherwise, linking against
# ${AWSSDK_LINK_LIBRARIES} fails for some reason
find_package(ZLIB REQUIRED)
find_package(
  AWSSDK REQUIRED
  COMPONENTS core
             sso
             sts
             identity-management
             rds
             redshift
             redshift-serverless
             cloudformation
             s3tables
             s3)

# The aws_sdk_models library core carries no aws-sdk-cpp: it needs only DuckDB
# headers and zlib (the baked model blobs decompress through it).
target_link_libraries(duckdb_aws_sdk_models ZLIB::ZLIB)

# Build static lib
target_include_directories(${EXTENSION_NAME}
                           PUBLIC $<BUILD_INTERFACE:${AWSSDK_INCLUDE_DIRS}>)
target_link_libraries(${EXTENSION_NAME} ${AWSSDK_LINK_LIBRARIES} ZLIB::ZLIB)
duckdb_aws_sdk_models_link(${EXTENSION_NAME} SERVICES
                           ${AWS_SELECTED_BAKED_SERVICES})

# Build loadable binary
target_include_directories(aws_loadable_extension
                           PRIVATE $<BUILD_INTERFACE:${AWSSDK_INCLUDE_DIRS}>)
target_link_libraries(aws_loadable_extension ${AWSSDK_LINK_LIBRARIES}
                      ZLIB::ZLIB)
duckdb_aws_sdk_models_link(aws_loadable_extension SERVICES
                           ${AWS_SELECTED_BAKED_SERVICES})

install(
  TARGETS ${EXTENSION_NAME}
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
