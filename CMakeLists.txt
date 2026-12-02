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

set(EXTENSION_SOURCES
    src/arn.cpp
    src/arn_storage.cpp
    src/aws_default_secret_storage.cpp
    src/aws_extension.cpp
    src/aws_http_client.cpp
    src/aws_sdk_call.cpp
    src/aws_sdk_call_api.cpp
    src/aws_sdk_cbor.cpp
    src/aws_sdk_endpoint_rules.cpp
    src/aws_sdk_eventstream.cpp
    src/aws_sdk_interpreter.cpp
    src/aws_sdk_models.cpp
    src/aws_sdk_models_generated.cpp
    src/aws_sdk_reference.cpp
    src/aws_sdk_trait_gate.cpp
    src/aws_sdk_xml_protocols.cpp
    src/aws_secret.cpp
    src/aws_xml.cpp
    src/aws_xml_tests.cpp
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
add_library(${EXTENSION_NAME} STATIC ${EXTENSION_SOURCES})

# On wasm the loadable target is an archive and DuckDB produces the side module
# in a separate emcc step that links only what this variable names;
# target_link_libraries below does not reach it. Without the SDK archives the
# module imports every out-of-line Aws:: symbol from the host and fails to load.
if(EMSCRIPTEN)
  set(DUCKDB_EXTENSION_AWS_LINKED_LIBS
      "../../vcpkg_installed/${VCPKG_TARGET_TRIPLET}/lib/lib*.a")
endif()

set(PARAMETERS "-warnings")
build_loadable_extension(${TARGET_NAME} ${PARAMETERS} ${EXTENSION_SOURCES})

# Weirdly we need to manually do this; otherwise, linking against
# ${AWSSDK_LINK_LIBRARIES} fails for some reason
find_package(ZLIB REQUIRED)
# Only the auth surface remains: credential providers
# (sso/sts/identity-management) and core (SigV4 signer, JSON/URI/DateTime
# utilities). Every service call goes through the model-driven interpreter
# (docs/aws_sdk_call_replacements.md).
find_package(AWSSDK REQUIRED COMPONENTS core sso sts identity-management)

# Build static lib
target_include_directories(${EXTENSION_NAME}
                           PUBLIC $<BUILD_INTERFACE:${AWSSDK_INCLUDE_DIRS}>)
target_link_libraries(${EXTENSION_NAME} ${AWSSDK_LINK_LIBRARIES} ZLIB::ZLIB)

# Build loadable binary
target_include_directories(aws_loadable_extension
                           PRIVATE $<BUILD_INTERFACE:${AWSSDK_INCLUDE_DIRS}>)
target_link_libraries(aws_loadable_extension ${AWSSDK_LINK_LIBRARIES}
                      ZLIB::ZLIB)

install(
  TARGETS ${EXTENSION_NAME}
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
