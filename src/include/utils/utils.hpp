#pragma once

#include "duckdb.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/parser/parsed_data/create_table_function_info.hpp"
#include "duckdb/storage/storage_extension.hpp"

#include <aws/core/auth/AWSCredentialsProvider.h>
#include <memory>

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

//! The default-enabled commercial AWS regions, used as the sweep set for multi-region listing functions
//! (e.g. the no-argument cloudformation_describe_stacks). Hardcoded for now — see the FIXME in utils.cpp.
const vector<string> &GetDefaultAwsRegions();

//! Secret types that carry an AWS identity, in the order they should be preferred: 'aws' is the
//! generic one, 's3' holds the same credentials alongside bucket settings.
const vector<string> &AwsSecretTypes();

//! Whether a secret of this type can be used to authenticate an AWS API call.
bool IsAwsSecretType(const string &type);

//! The aws_use_model_interpreter setting: route the typed functions' service calls through the
//! model-driven interpreter (AwsSdkCall) instead of the aws-sdk-cpp clients. GLOBAL-scoped and
//! read off the DatabaseInstance, since recipe callbacks run on their own connections.
bool UseModelInterpreter(DatabaseInstance &db);

class AwsServiceModel;
//! Typed functions resolve their service model like aws_sdk_call does, so an
//! aws_sdk_models_path that contains the same service overrides the baked model for them too.
//! That is deliberate (it is how a newer model can be tried out against the typed surface),
//! but never silent: this logs a warning naming the overriding directory.
void WarnOnUserModelOverride(ClientContext &context, const AwsServiceModel &model);

//! Readers for the typed page Values AwsSdkCall::Execute returns, used by the typed functions'
//! interpreter path. Struct child by member name; Value() / "" when the struct is NULL or the
//! member absent.
Value StructFieldByName(const Value &strct, const char *name);
string StructFieldString(const Value &strct, const char *name);
//! A TIMESTAMPTZ member formatted through the SDK's DateTime::ToGmtString(ISO_8601), so the
//! interpreter path prints timestamps exactly as the SDK path does (the epoch when unset).
string StructFieldIsoTime(const Value &strct, const char *name);

//! Find the secret holding the AWS identity to authenticate with. A named secret must be one of
//! AwsSecretTypes(); when unnamed, there must be exactly one secret of the most-preferred type
//! that is present. Throws rather than returning null.
unique_ptr<SecretEntry> FindAwsSecret(ClientContext &context, const string &secret_name);

//! Read a string field out of a key-value secret, "" when the field is not set.
string GetSecretString(const KeyValueSecret &secret, const string &key);

//! A credentials provider for the AWS identity the secret resolved to. `service` only names the
//! caller in SDK allocation tags. Throws when the secret carries no credentials.
std::shared_ptr<Aws::Auth::AWSCredentialsProvider> CredentialsProviderFromSecret(const KeyValueSecret &secret,
                                                                                 const string &service);

//! Empty description parameter types apply the metadata to every overload.
CreateTableFunctionInfo Documented(TableFunctionSet set, const string &description, const string &example,
                                   const string &category);
CreateTableFunctionInfo Documented(TableFunction function, const string &description, const string &example,
                                   const string &category);

//! Quote a value for a libpq connection string. Backslashes and single quotes must be escaped
//! with a backslash; quoting the whole value keeps empty values and embedded spaces valid.
string EscapeConnectionValue(const string &value);

//! The name of the postgres extension, for autoloading it.
extern const char *const POSTGRES_EXTENSION_NAME;

//! The postgres extension's storage extension, or null when it is not loaded. Redshift and RDS's
//! postgres engines speak the Postgres wire protocol, so attaching one hands off to postgres once
//! the endpoint is resolved.
optional_ptr<StorageExtension> FindPostgresStorageExtension(const DBConfig &config);

//! The postgres storage extension, autoloading the postgres extension if it is not loaded yet.
//! `attach_type` only names the caller in the error thrown when it cannot be loaded.
optional_ptr<StorageExtension> RequirePostgresStorageExtension(ClientContext &context, const string &attach_type);

//! The message to report for a failed postgres attach. Postgres quotes the entire connection
//! string back, which buries the server's own diagnostic and puts `password` - for Redshift and
//! RDS a live, AWS-generated credential - in the error and in whatever log it lands in. Returns
//! the server's message alone when the connection got far enough to produce one, and otherwise
//! the full message with the password redacted.
string PostgresAttachErrorMessage(std::exception &ex, const string &password);

} // namespace duckdb
