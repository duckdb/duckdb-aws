# aws_sdk_models source lists. This is the ONE set of lists: aws_sdk_models.cmake builds the
# library core from it and the extension's CMakeLists.txt compiles the extension-only part
# from it, so a new or renamed source cannot silently drop out of either. Paths are relative
# to this file.

# The library core: what `duckdb_aws_sdk_models` compiles - the interpreter, its wire
# protocols, the trait gate, the endpoint rules, the customization overlay and the baked-model
# support units. A consumer vendoring the library gets exactly these (plus the per-service
# model units it selects). The core's outward needs are documented in aws_sdk_models.cmake.
set(AWS_SDK_MODELS_CORE_SOURCES_REL
    aws_body_stats.cpp
    aws_bucket_region_cache.cpp
    aws_checksums.cpp
    aws_crc.cpp
    aws_json.cpp
    aws_sdk_call_api.cpp
    aws_sha256.cpp
    aws_sigv4.cpp
    aws_sdk_cbor.cpp
    aws_sdk_customizations.cpp
    aws_sdk_endpoint_rules.cpp
    aws_sdk_eventstream.cpp
    aws_sdk_interpreter.cpp
    aws_sdk_models.cpp
    aws_sdk_trait_gate.cpp
    aws_sdk_xml_protocols.cpp
    aws_xml.cpp
    aws_models/aws_baked_support.cpp
    aws_models/aws_baked_customizations.cpp)

# Extension-only sources: the SQL function surface and the test registrations. These stay
# out of the consumer library - they presume the aws extension (its secrets, settings and
# registrations) around them.
set(AWS_SDK_MODELS_EXTENSION_SOURCES_REL aws_sdk_call.cpp aws_sdk_reference.cpp
    aws_xml_tests.cpp)

# Headers are not compiled on their own but their includes are checked too. Relative to the
# repository root because they live in the flat contract directory - except the consumer
# umbrella header, which lives under the library's own include/ and is listed here so the
# one header a vendoring consumer includes is digested by the pin and closed over by the
# checker (nothing in-repo includes it otherwise).
set(AWS_SDK_MODELS_CORE_HEADERS_REL
    src/aws_sdk_models/include/duckdb_aws/aws_sdk_models.hpp
    src/include/aws_bucket_region_cache.hpp
    src/include/aws_sdk_call.hpp
    src/include/aws_sdk_call_functions.hpp
    src/include/aws_sdk_models_seams.hpp
    src/include/aws_sdk_cbor.hpp
    src/include/aws_sdk_customizations.hpp
    src/include/aws_sdk_endpoint_rules.hpp
    src/include/aws_sdk_eventstream.hpp
    src/include/aws_sdk_interpreter.hpp
    src/include/aws_sdk_models.hpp
    src/include/aws_sdk_wire.hpp
    src/include/aws_xml.hpp
    src/include/aws_sha256.hpp
    src/include/aws_body_stats.hpp
    src/include/aws_checksums.hpp
    src/include/aws_crc.hpp
    src/include/aws_sigv4.hpp
    src/include/aws_json.hpp
    src/include/aws_uri.hpp
    src/include/aws_time_util.hpp
    src/include/aws_baked_models.hpp)
