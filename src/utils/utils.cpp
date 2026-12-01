#include "utils/utils.hpp"
#include "aws_default_secret_storage.hpp"
#include "aws_sdk_models.hpp"

#include "aws_client.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension_helper.hpp"

#include <aws/core/utils/DateTime.h>

#include <cstdlib>

namespace duckdb {

namespace {

string RegionFromSetting(ClientContext &context) {
	Value s3_region_setting;
	if (context.TryGetCurrentSetting("s3_region", s3_region_setting)) {
		return s3_region_setting.ToString();
	}
	return "";
}

string RegionFromEnvironment() {
	if (const char *env = getenv("AWS_REGION")) {
		return env;
	}
	if (const char *env = getenv("AWS_DEFAULT_REGION")) {
		return env;
	}
	return "";
}

string RegionFromProfile(const string &profile_name) {
	auto profile = GetAwsProfile(profile_name.empty() ? "default" : profile_name, false);
	return profile.GetRegion().c_str();
}

} // namespace

bool UseModelInterpreter(DatabaseInstance &db) {
	Value value;
	if (db.TryGetCurrentSetting("aws_use_model_interpreter", value) && !value.IsNull()) {
		return BooleanValue::Get(value);
	}
	return false;
}

void WarnOnUserModelOverride(ClientContext &context, const AwsServiceModel &model) {
	if (model.source_path.empty()) {
		return;
	}
	DUCKDB_LOG_WARNING(context,
	                   "aws.ModelInterpreter: the typed %s functions are using the service model from "
	                   "aws_sdk_models_path '%s' instead of the baked-in one",
	                   model.service_name, model.source_path);
}

Value StructFieldByName(const Value &strct, const char *name) {
	if (strct.IsNull()) {
		return Value();
	}
	auto &type = strct.type();
	for (idx_t i = 0; i < StructType::GetChildCount(type); i++) {
		if (StructType::GetChildName(type, i).GetIdentifierName() == name) {
			return StructValue::GetChildren(strct)[i];
		}
	}
	return Value();
}

string StructFieldString(const Value &strct, const char *name) {
	auto value = StructFieldByName(strct, name);
	return value.IsNull() ? string() : StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
}

string StructFieldIsoTime(const Value &strct, const char *name) {
	auto value = StructFieldByName(strct, name);
	Aws::Utils::DateTime dt;
	if (!value.IsNull()) {
		auto micros = value.DefaultCastAs(LogicalType::TIMESTAMP_TZ).GetValue<timestamp_tz_t>().value;
		dt = Aws::Utils::DateTime(static_cast<int64_t>(micros / 1000));
	}
	auto iso = dt.ToGmtString(Aws::Utils::DateFormat::ISO_8601);
	return {iso.data(), iso.size()};
}

string ResolveAwsRegion(ClientContext &context, const string &explicit_region, const string &profile_name) {
	if (!explicit_region.empty()) {
		return explicit_region;
	}
	auto region = RegionFromSetting(context);
	if (!region.empty()) {
		return region;
	}
	region = RegionFromEnvironment();
	if (!region.empty()) {
		return region;
	}
	return RegionFromProfile(profile_name);
}

const vector<string> &GetDefaultAwsRegions() {
	// FIXME: hardcoded, default-enabled commercial regions only. Replace with live enumeration
	// (ec2:DescribeRegions or account:ListRegions) so newly-enabled opt-in regions are picked up automatically
	// and aws-cn / aws-us-gov callers get their own partition's regions (a client's credentials are partition-
	// scoped, so DescribeRegions run from the caller's region is inherently partition-correct). Blocked on
	// linking the ec2 (or account) SDK component, which is not currently built. Until then, a caller using
	// non-commercial credentials sees every region below fail as an `error` sentinel row.
	static const vector<string> regions = {
	    "us-east-1",      "us-east-2",      "us-west-1",      "us-west-2",      "ca-central-1",  "sa-east-1",
	    "eu-west-1",      "eu-west-2",      "eu-west-3",      "eu-central-1",   "eu-north-1",    "ap-south-1",
	    "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2"};
	return regions;
}

const vector<string> &AwsSecretTypes() {
	static const vector<string> aws_secret_types = {"aws", "s3"};
	return aws_secret_types;
}

bool IsAwsSecretType(const string &type) {
	for (const auto &candidate : AwsSecretTypes()) {
		if (type == candidate) {
			return true;
		}
	}
	return false;
}

//! The default AWS secret when the default credential chain found credentials, otherwise nullptr
static unique_ptr<SecretEntry> DefaultAwsSecretWithCredentials(ClientContext &context) {
	auto entry = AwsDefaultSecretStorage::GetDefaultAwsSecret(context);
	if (!entry || entry->secret->Cast<KeyValueSecret>().TryGetValue("key_id").IsNull()) {
		return nullptr;
	}
	return entry;
}

unique_ptr<SecretEntry> FindAwsSecret(ClientContext &context, const string &secret_name) {
	auto &secret_manager = SecretManager::Get(context);
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);

	if (!secret_name.empty()) {
		auto secret_entry = secret_manager.GetSecretByName(transaction, secret_name);
		if (!secret_entry) {
			throw BinderException("Secret with name \"%s\" not found", secret_name);
		}
		if (AwsDefaultSecretStorage::IsDefaultSecret(*secret_entry)) {
			secret_entry = DefaultAwsSecretWithCredentials(context);
			if (!secret_entry) {
				throw BinderException("No AWS credentials found: the default credential chain found none");
			}
		}
		const auto &type = secret_entry->secret->GetType().GetIdentifierName();
		if (!IsAwsSecretType(type)) {
			throw BinderException("Secret \"%s\" is of type \"%s\", but an AWS identity is required; pass a secret of "
			                      "type \"aws\" or \"s3\"",
			                      secret_name, type);
		}
		return secret_entry;
	}

	auto all_secrets = secret_manager.AllSecrets(transaction);
	for (const auto &wanted_type : AwsSecretTypes()) {
		vector<const SecretEntry *> matches;
		for (const auto &entry : all_secrets) {
			// the default secrets only apply when there is no explicit one
			if (AwsDefaultSecretStorage::IsDefaultSecret(entry)) {
				continue;
			}
			if (entry.secret->GetType().GetIdentifierName() == wanted_type) {
				matches.push_back(&entry);
			}
		}
		if (matches.size() > 1) {
			throw BinderException("Found %d secrets of type \"%s\"; name the one to use with a SECRET option",
			                      matches.size(), wanted_type);
		}
		if (matches.size() == 1) {
			return make_uniq<SecretEntry>(*matches[0]);
		}
	}
	auto default_secret = DefaultAwsSecretWithCredentials(context);
	if (default_secret) {
		return default_secret;
	}
	throw BinderException("No AWS credentials found. Create a secret holding them, e.g. "
	                      "CREATE SECRET (TYPE aws, PROVIDER credential_chain, REGION '<region>')");
}

string GetSecretString(const KeyValueSecret &secret, const string &key) {
	auto value = secret.TryGetValue(Identifier(key));
	if (value.IsNull()) {
		return "";
	}
	return value.ToString();
}

std::shared_ptr<Aws::Auth::AWSCredentialsProvider> CredentialsProviderFromSecret(const KeyValueSecret &secret,
                                                                                 const string &service) {
	auto key_id = GetSecretString(secret, "key_id");
	auto secret_key = GetSecretString(secret, "secret");
	auto session_token = GetSecretString(secret, "session_token");
	if (key_id.empty() || secret_key.empty()) {
		throw InvalidConfigurationException(
		    "Secret \"%s\" holds no AWS credentials (no 'key_id'/'secret'), so it cannot be used to reach %s",
		    secret.GetName().GetIdentifierName(), service);
	}
	return Aws::MakeShared<Aws::Auth::SimpleAWSCredentialsProvider>(service.c_str(), key_id.c_str(), secret_key.c_str(),
	                                                                session_token.c_str());
}

CreateTableFunctionInfo Documented(TableFunctionSet set, const string &description, const string &example,
                                   const string &category) {
	CreateTableFunctionInfo info(std::move(set));
	FunctionDescription doc;
	doc.description = description;
	doc.examples.push_back(example);
	doc.categories.push_back(category);
	info.descriptions.push_back(std::move(doc));
	return info;
}

CreateTableFunctionInfo Documented(TableFunction function, const string &description, const string &example,
                                   const string &category) {
	TableFunctionSet set(function.name);
	set.AddFunction(std::move(function));
	return Documented(std::move(set), description, example, category);
}

string EscapeConnectionValue(const string &value) {
	string result = "'";
	for (auto c : value) {
		if (c == '\\' || c == '\'') {
			result += '\\';
		}
		result += c;
	}
	result += "'";
	return result;
}

const char *const POSTGRES_EXTENSION_NAME = "postgres";

optional_ptr<StorageExtension> FindPostgresStorageExtension(const DBConfig &config) {
	// Registered as "postgres_scanner", which is what "postgres" aliases to.
	return StorageExtension::Find(config, ExtensionHelper::ApplyExtensionAlias(POSTGRES_EXTENSION_NAME));
}

optional_ptr<StorageExtension> RequirePostgresStorageExtension(ClientContext &context, const string &attach_type) {
	auto &instance = DatabaseInstance::GetDatabase(context);
	auto &db_config = DBConfig::GetConfig(context);

	ExtensionHelper::AutoLoadExtension(instance, POSTGRES_EXTENSION_NAME);
	auto postgres_extension = FindPostgresStorageExtension(db_config);
	if (!postgres_extension || !postgres_extension->attach) {
		throw InvalidConfigurationException("Attaching %s requires the postgres extension, which could not be loaded. "
		                                    "Run 'INSTALL postgres; LOAD postgres;' and retry",
		                                    attach_type);
	}
	return postgres_extension;
}

string PostgresAttachErrorMessage(std::exception &ex, const string &password) {
	ErrorData error(ex);
	auto message = StringUtil::Replace(error.RawMessage(), password, "...");
	// Everything the server says is prefixed with its severity, and everything before that is the
	// connection string we passed in - including the password, which is why cutting here is enough
	// on its own. A connection that never reached the server has no such message, and there the
	// redaction above is what removes the password.
	auto server_message = message.find("FATAL:");
	if (server_message != string::npos) {
		return message.substr(server_message);
	}
	return message;
}

} // namespace duckdb
