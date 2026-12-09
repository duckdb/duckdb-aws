//! duckdb_aws/aws_sdk_models.hpp: the consumer-facing surface of the aws_sdk_models library.
//!
//! A consumer vendors src/aws_sdk_models (see aws_sdk_models.cmake), links
//! `duckdb_aws_sdk_models` plus the `duckdb_aws_model_<service>` targets it selects, and
//! includes this one header. The C++ entry points are AwsSdkCall::Resolve / Execute
//! (aws_sdk_call.hpp); the model loader, trait gate and customization overlay come along.
//!
//! Current link requirements beyond this library are documented in aws_sdk_models.cmake
//! ("What the core pulls in").

#pragma once

#include "aws_sdk_call.hpp"
#include "aws_sdk_models.hpp"
#include "aws_sdk_customizations.hpp"
