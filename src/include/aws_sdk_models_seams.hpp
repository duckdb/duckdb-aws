#pragma once

// The seam of the aws_sdk_models library (src/aws_sdk_models): the symbols the library
// CALLS but does not define. Inside the aws extension they are implemented in
// src/utils/utils.cpp; another extension vendoring src/aws_sdk_models must supply them (see
// aws_sdk_models.cmake).
//
// This header must stay free of aws-sdk-cpp includes: it is part of the library's include
// closure, and the library compiles against DuckDB headers and zlib alone. SDK-typed
// declarations (credentials providers, secrets) belong in utils/utils.hpp, which is
// extension-only.

#include "duckdb.hpp"
#include "aws_sigv4.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"
#include "duckdb/parser/parsed_data/create_table_function_info.hpp"

namespace duckdb {

//! Resolve the AWS region to use, taking the first of these that yields a value:
//!
//!   1. `explicit_region`, i.e. whatever the statement itself specified
//!   2. DuckDB's `s3_region` setting (SET s3_region='us-east-1')
//!   3. the AWS_REGION / AWS_DEFAULT_REGION environment variables
//!   4. the region configured on the AWS profile (the 'default' profile when unnamed)
//!
//! Returns "" when no source supplies one. The SDK requires a region for every client, so
//! callers must either supply a default or fail; see
//! https://docs.aws.amazon.com/sdkref/latest/guide/feature-region.html
string ResolveAwsRegion(ClientContext &context, const string &explicit_region, const string &profile_name);

//! Extension-supplied credentials resolution for the library: a named `secret` must
//! resolve; unnamed, secrets are scored by scope against `target_path` - the S3 path the
//! call acts on, or the type's root path when empty - with the default credential-chain
//! secret as the fallback (FindAwsSecret's rules). `secret_region` gets the secret's own
//! region.
AwsCredentialsSource ResolveAwsCredentialsSource(ClientContext &context, const string &secret_name, const char *who,
                                                 string &secret_region, const string &target_path = string());

//! Empty description parameter types apply the metadata to every overload.
CreateTableFunctionInfo Documented(TableFunctionSet set, const string &description, const string &example,
                                   const string &category);
CreateTableFunctionInfo Documented(TableFunction function, const string &description, const string &example,
                                   const string &category);
CreateScalarFunctionInfo Documented(ScalarFunctionSet set, const string &description, const string &example,
                                    const string &category);
CreateScalarFunctionInfo Documented(ScalarFunction function, const string &description, const string &example,
                                    const string &category);

} // namespace duckdb
