#include "utils/utils.hpp"
#include "aws_default_secret_storage.hpp"

#include "aws_client.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension_helper.hpp"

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

//! The paths a secret's scope is scored against: the target itself and, when it is an S3 URL, the
//! same path in the other S3 scheme spellings — bucket-level SDK operations are scheme-agnostic,
//! so a secret scoped to 's3n://bucket' or 's3a://bucket' covers that bucket just as well.
static vector<string> ScopeCandidates(const string &target_path) {
	vector<string> candidates {target_path};
	const string s3_scheme = "s3://";
	if (StringUtil::StartsWith(target_path, s3_scheme)) {
		auto rest = target_path.substr(s3_scheme.size());
		candidates.push_back("s3n://" + rest);
		candidates.push_back("s3a://" + rest);
	}
	return candidates;
}

unique_ptr<SecretEntry> FindAwsSecret(ClientContext &context, const string &secret_name, const string &target_path) {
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

	// Resolve by scope, the way the rest of DuckDB picks a secret: score each secret against the call's
	// target path — the bucket (or object) a bucket-level operation acts on, or the type's root path for
	// account-level calls, which have no narrower target. An unscoped secret matches everything (longest
	// scope wins), one scoped to specific buckets or paths claims only the calls on them. Only a genuine
	// tie — several secrets with equally specific matching scopes — is ambiguous and refused. The default
	// secrets only apply when no explicit one matches, so they stay out of this pass.
	// With a REAL target path (an S3 bucket or object the call acts on), the most specific
	// matching scope wins across BOTH types: a bucket-scoped s3 secret beats a broad aws
	// secret for calls on its bucket. The type order (AwsSecretTypes(); aws before s3) only
	// breaks exact score ties. Account-level calls (no target) keep the type-ordered pick:
	// an aws-type identity outranks every s3 one there, however the s3 ones are scoped.
	auto all_secrets = secret_manager.AllSecrets(transaction);
	auto &type_order = AwsSecretTypes();
	bool cross_type = !target_path.empty();
	for (idx_t pass = 0; pass < (cross_type ? idx_t(1) : type_order.size()); pass++) {
		vector<const SecretEntry *> best_matches;
		int64_t best_score = NumericLimits<int64_t>::Minimum();
		idx_t best_type_rank = type_order.size();
		for (const auto &entry : all_secrets) {
			if (AwsDefaultSecretStorage::IsDefaultSecret(entry)) {
				continue;
			}
			const auto &type = entry.secret->GetType().GetIdentifierName();
			idx_t type_rank = type_order.size();
			for (idx_t rank = 0; rank < type_order.size(); rank++) {
				if (type_order[rank] == type) {
					type_rank = rank;
					break;
				}
			}
			if (type_rank == type_order.size() || (!cross_type && type_rank != pass)) {
				continue;
			}
			const string root_path = type == "s3" ? "s3://" : "";
			auto candidates = ScopeCandidates(target_path.empty() ? root_path : target_path);
			auto score = NumericLimits<int64_t>::Minimum();
			for (const auto &candidate : candidates) {
				score = MaxValue(score, entry.secret->MatchScore(candidate));
			}
			if (score == NumericLimits<int64_t>::Minimum()) {
				continue;
			}
			bool better =
			    best_matches.empty() || score > best_score || (score == best_score && type_rank < best_type_rank);
			if (better) {
				best_score = score;
				best_type_rank = type_rank;
				best_matches = {&entry};
			} else if (score == best_score && type_rank == best_type_rank) {
				best_matches.push_back(&entry);
			}
		}
		if (best_matches.size() > 1) {
			throw BinderException("Found %d secrets of type \"%s\" with equally specific scopes; name the one to "
			                      "use with a SECRET option",
			                      best_matches.size(), type_order[best_type_rank]);
		}
		if (best_matches.size() == 1) {
			return make_uniq<SecretEntry>(*best_matches[0]);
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
	// Deliberately NOT EnsureAwsSdkInitialized(): SimpleAWSCredentialsProvider is an inline
	// value holder (three strings, GetAWSCredentials returns the member; no logging, no
	// custom memory management in this build), so the static-key path - which includes every
	// interpreted aws_sdk_call with a config-style secret - stays SDK-init-free
	// (test/sql/env/aws_sdk_lazy_init.test pins this).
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

CreateScalarFunctionInfo Documented(ScalarFunctionSet set, const string &description, const string &example,
                                    const string &category) {
	CreateScalarFunctionInfo info(std::move(set));
	FunctionDescription doc;
	doc.description = description;
	doc.examples.push_back(example);
	doc.categories.push_back(category);
	info.descriptions.push_back(std::move(doc));
	return info;
}

CreateScalarFunctionInfo Documented(ScalarFunction function, const string &description, const string &example,
                                    const string &category) {
	ScalarFunctionSet set(function.name);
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

AwsCredentialsSource ResolveAwsCredentialsSource(ClientContext &context, const string &secret_name, const char *who,
                                                 string &secret_region, const string &target_path) {
	auto entry = FindAwsSecret(context, secret_name, target_path);
	auto &secret = entry->secret->Cast<KeyValueSecret>();
	secret_region = GetSecretString(secret, "region");
	return AwsCredentialsFromProvider(CredentialsProviderFromSecret(secret, who));
}

AwsCredentialsSource AwsCredentialsFromProvider(std::shared_ptr<Aws::Auth::AWSCredentialsProvider> provider) {
	if (!provider) {
		return AwsCredentialsSource();
	}
	return [provider]() {
		auto resolved = provider->GetAWSCredentials();
		aws_sigv4::Credentials out;
		out.access_key_id = std::string(resolved.GetAWSAccessKeyId().c_str());
		out.secret_access_key = std::string(resolved.GetAWSSecretKey().c_str());
		out.session_token = std::string(resolved.GetSessionToken().c_str());
		return out;
	};
}

} // namespace duckdb
