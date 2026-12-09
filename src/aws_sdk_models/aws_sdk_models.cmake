# duckdb_aws_sdk_models: the model-driven interpreter as an includable source library.
#
# A consumer (the aws extension itself, or another extension such as aws-glue vendoring this
# directory) does:
#
#     include(<path>/src/aws_sdk_models/aws_sdk_models.cmake)
#     duckdb_aws_sdk_models_link(<target> SERVICES sts s3 ...)   # or SERVICES all
#
# Guarantees:
#
#  - ONE core target. The first include creates `duckdb_aws_sdk_models` (static: interpreter,
#    wire protocols, trait gate, endpoint rules, customization overlay, baked-model support);
#    every later include just links it. So two extensions statically linked into one duckdb
#    binary share a single copy; in loadable builds each extension's own build tree has its own.
#  - One OBJECT-equivalent target per service model, `duckdb_aws_model_<service>` (tiny static
#    libraries from the generated units). A consumer links the core plus the model targets it
#    names; the union across consumers is linked once, with no configure-order merging and no
#    global service list.
#  - The baked lookup table is written ONCE, at the end of configure, from the union of every
#    consumer's selection (a deferred call at the root directory scope), and compiled into the
#    core target.
#  - A version pin. The pin is the SHA-256 of this library's manifest and source list, so two
#    vendored checkouts of identical content are compatible by definition; a second include
#    whose pin differs is a CONFIGURE-TIME error, never a silent first-wins.
#
# What the core pulls in: DuckDB headers (types, HTTPUtil, utf8proc) and ZLIB (the baked
# model blobs decompress through it) - no aws-sdk-cpp, at the symbol level or the include
# level. The consumer's extension must provide the seam symbols declared in
# src/include/aws_sdk_models_seams.hpp - ResolveAwsRegion, ResolveAwsCredentialsSource and
# Documented - plus the HTTP transport behind src/include/aws_http_client.hpp. Inside the aws
# extension those come from src/utils and src/aws_http_client.cpp.

include_guard(GLOBAL)

set(_AWS_SDK_MODELS_DIR ${CMAKE_CURRENT_LIST_DIR})

# ---- version pin ---------------------------------------------------------------------------
# The pin must vary with CONTENT, not just with the file lists: a botocore data refresh keeps
# the same service names, and a code change keeps the same source list, yet either one makes
# two checkouts incompatible (the second consumer would compile against its own headers and
# link the first checkout's core - silent ODR skew, the exact failure the pin guards). So the
# pin digests the manifest, the source lists, every core source and header, and every
# generated model unit (~15 MB; measured well under a second at configure).
include(${_AWS_SDK_MODELS_DIR}/sources.cmake)
# This file digests ITSELF too: two checkouts with identical sources but divergent cmake
# logic would otherwise compare equal, and the second include would silently redefine
# duckdb_aws_sdk_models_link for every consumer (cmake functions are last-definition-wins).
set(_aws_sdk_models_pin_files ${CMAKE_CURRENT_LIST_FILE}
                              ${_AWS_SDK_MODELS_DIR}/aws_models/baked_manifest.cmake
                              ${_AWS_SDK_MODELS_DIR}/sources.cmake)
foreach(src IN LISTS AWS_SDK_MODELS_CORE_SOURCES_REL)
  list(APPEND _aws_sdk_models_pin_files ${_AWS_SDK_MODELS_DIR}/${src})
endforeach()
foreach(hdr IN LISTS AWS_SDK_MODELS_CORE_HEADERS_REL)
  # Header paths are repo-root-relative (they live in the flat contract directory).
  list(APPEND _aws_sdk_models_pin_files ${_AWS_SDK_MODELS_DIR}/../../${hdr})
endforeach()
file(GLOB _aws_sdk_models_pin_units ${_AWS_SDK_MODELS_DIR}/aws_models/*.cpp)
list(SORT _aws_sdk_models_pin_units)
list(APPEND _aws_sdk_models_pin_files ${_aws_sdk_models_pin_units})
set(_aws_sdk_models_pin_acc "")
foreach(pin_file IN LISTS _aws_sdk_models_pin_files)
  file(SHA256 ${pin_file} _aws_sdk_models_pin_one)
  string(APPEND _aws_sdk_models_pin_acc "${_aws_sdk_models_pin_one}")
endforeach()
string(SHA256 AWS_SDK_MODELS_PIN "${_aws_sdk_models_pin_acc}")
get_property(_aws_sdk_models_seen_pin GLOBAL PROPERTY AWS_SDK_MODELS_PIN_SEEN)
if(_aws_sdk_models_seen_pin)
  if(NOT _aws_sdk_models_seen_pin STREQUAL "${AWS_SDK_MODELS_PIN}")
    message(
      FATAL_ERROR
        "aws_sdk_models.cmake included from two DIFFERENT pins in one build tree:\n"
        "  first:  ${_aws_sdk_models_seen_pin}\n"
        "  second: ${AWS_SDK_MODELS_PIN} (${_AWS_SDK_MODELS_DIR})\n"
        "Every consumer in a static build must vendor the SAME aws_sdk_models revision; "
        "align the submodule pins.")
  endif()
else()
  set_property(GLOBAL PROPERTY AWS_SDK_MODELS_PIN_SEEN "${AWS_SDK_MODELS_PIN}")
endif()

include(${_AWS_SDK_MODELS_DIR}/aws_models/baked_manifest.cmake)
include(${_AWS_SDK_MODELS_DIR}/sources.cmake)

# The full service list goes into a GLOBAL property because include_guard(GLOBAL) skips this
# whole file for a SECOND consumer including the SAME path: that consumer's directory scope
# never gets AWS_ALL_BAKED_SERVICES, so a variable-based `SERVICES all` silently expanded to
# the EMPTY list there (zero model targets linked, nothing registered in the union, failures
# only at runtime as missing-model lookups). The link function reads the property instead.
set_property(GLOBAL PROPERTY AWS_SDK_MODELS_ALL_SERVICES "${AWS_ALL_BAKED_SERVICES}")

# ---- the one core target -------------------------------------------------------------------
if(NOT TARGET duckdb_aws_sdk_models)
  set(_aws_sdk_models_core_sources "")
  foreach(src IN LISTS AWS_SDK_MODELS_CORE_SOURCES_REL)
    list(APPEND _aws_sdk_models_core_sources ${_AWS_SDK_MODELS_DIR}/${src})
  endforeach()
  add_library(duckdb_aws_sdk_models STATIC ${_aws_sdk_models_core_sources})
  target_include_directories(
    duckdb_aws_sdk_models PUBLIC ${_AWS_SDK_MODELS_DIR}/include
                                 ${_AWS_SDK_MODELS_DIR}/../include)
  target_compile_definitions(duckdb_aws_sdk_models
                             PUBLIC DUCKDB_AWS_SDK_MODELS_VERSION="${AWS_SDK_MODELS_PIN}")
  set_property(GLOBAL PROPERTY AWS_SDK_MODELS_BINARY_DIR ${CMAKE_CURRENT_BINARY_DIR})
  set_property(GLOBAL PROPERTY AWS_SDK_MODELS_SOURCE_DIR ${_AWS_SDK_MODELS_DIR})

  # One tiny static library per generated service model. Created up front (they are cheap
  # one-object archives) so a consumer can name any baked service without ordering concerns.
  foreach(service IN LISTS AWS_ALL_BAKED_SERVICES)
    # EXCLUDE_FROM_ALL: only the model targets a consumer actually links get built.
    add_library(duckdb_aws_model_${service} STATIC EXCLUDE_FROM_ALL
                ${_AWS_SDK_MODELS_DIR}/aws_models/${service}.cpp)
    target_include_directories(duckdb_aws_model_${service}
                               PRIVATE ${_AWS_SDK_MODELS_DIR}/../include)
  endforeach()

  # The baked lookup table: written once, after every consumer has declared its services.
  function(_duckdb_aws_sdk_models_finalize)
    # Deferred to the end of configure, in the root directory scope: the manifest's
    # variables from the include above are not visible here, so load them again.
    get_property(_srcdir GLOBAL PROPERTY AWS_SDK_MODELS_SOURCE_DIR)
    include(${_srcdir}/aws_models/baked_manifest.cmake)
    get_property(_services GLOBAL PROPERTY AWS_SDK_MODELS_SELECTED_SERVICES)
    if(_services)
      list(REMOVE_DUPLICATES _services)
      list(SORT _services)
    endif()
    set(_externs "")
    set(_table "")
    list(LENGTH _services _count)
    foreach(service IN LISTS _services)
      set(_ident "${AWS_BAKED_IDENT_${service}}")
      if(NOT _ident)
        message(FATAL_ERROR "aws_sdk_models: no baked model for service '${service}' "
                            "(see src/aws_sdk_models/aws_models/baked_manifest.cmake)")
      endif()
      string(APPEND _externs "extern const BakedAwsModel BAKED_AWS_MODEL_${_ident};\n")
      string(APPEND _table "    &BAKED_AWS_MODEL_${_ident},\n")
    endforeach()
    if(_count EQUAL 0)
      set(_table "    nullptr,\n")
    endif()
    get_property(_bindir GLOBAL PROPERTY AWS_SDK_MODELS_BINARY_DIR)
    file(
      WRITE ${_bindir}/aws_baked_manifest.cpp.in
      "// Written by aws_sdk_models.cmake from every consumer's selection - do not edit.
#include \"aws_baked_models.hpp\"

namespace duckdb {

${_externs}
const BakedAwsModel *const BAKED_AWS_MODELS[] = {
${_table}};

const uint32_t BAKED_AWS_MODEL_COUNT = ${_count};

} // namespace duckdb
")
    execute_process(COMMAND ${CMAKE_COMMAND} -E copy_if_different
                            ${_bindir}/aws_baked_manifest.cpp.in
                            ${_bindir}/aws_baked_manifest.cpp)
    target_sources(duckdb_aws_sdk_models PRIVATE ${_bindir}/aws_baked_manifest.cpp)
    # When the enclosing build exports an install set (duckdb static builds), the targets the
    # exported extension links must be in it too.
    get_property(_export_set GLOBAL PROPERTY AWS_SDK_MODELS_EXPORT_SET)
    if(_export_set)
      install(
        TARGETS duckdb_aws_sdk_models
        EXPORT "${_export_set}"
        LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
        ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
      foreach(service IN LISTS _services)
        install(
          TARGETS duckdb_aws_model_${service}
          EXPORT "${_export_set}"
          LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
          ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
      endforeach()
    endif()
  endfunction()
  cmake_language(DEFER DIRECTORY ${CMAKE_SOURCE_DIR} CALL _duckdb_aws_sdk_models_finalize)
endif()

# ---- consumer entry point ------------------------------------------------------------------
# duckdb_aws_sdk_models_link(<target> SERVICES <service...|all>): registers the services in
# the build-wide union (the lookup table) and links the core plus those model targets.
function(duckdb_aws_sdk_models_link target)
  cmake_parse_arguments(ARG "" "" "SERVICES" ${ARGN})
  set(_services ${ARG_SERVICES})
  if(_services STREQUAL "all" OR NOT _services)
    # From the GLOBAL property, not the AWS_ALL_BAKED_SERVICES variable: include_guard
    # skips the manifest include for a second same-path consumer, whose scope would see
    # the variable empty (see the property's definition above).
    get_property(_services GLOBAL PROPERTY AWS_SDK_MODELS_ALL_SERVICES)
    if(NOT _services)
      message(FATAL_ERROR "aws_sdk_models: the baked service list is empty - was "
                          "aws_sdk_models.cmake included before calling "
                          "duckdb_aws_sdk_models_link?")
    endif()
  endif()
  set_property(GLOBAL APPEND PROPERTY AWS_SDK_MODELS_SELECTED_SERVICES ${_services})
  get_target_property(_type ${target} TYPE)
  if(_type STREQUAL "INTERFACE_LIBRARY")
    set(_kw INTERFACE)
  else()
    set(_kw "")
  endif()
  target_link_libraries(${target} ${_kw} duckdb_aws_sdk_models)
  foreach(service IN LISTS _services)
    if(NOT TARGET duckdb_aws_model_${service})
      message(FATAL_ERROR "aws_sdk_models: unknown baked service '${service}'")
    endif()
    target_link_libraries(${target} ${_kw} duckdb_aws_model_${service})
  endforeach()
endfunction()
