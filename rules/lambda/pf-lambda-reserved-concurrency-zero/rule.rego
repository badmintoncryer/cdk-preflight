package cdk_preflight

import rego.v1

# ReservedConcurrentExecutions 0 lets no instance of the function run: the function
# deploys and every invocation is throttled. Setting 0 is also the documented way
# to stop a function on purpose, so this is a WARN.
violation contains make_diag_full("pf-lambda-reserved-concurrency-zero", "WARN", name,
	"Properties.ReservedConcurrentExecutions",
	"ReservedConcurrentExecutions is 0, so no invocation of this function can run; every invoke is throttled",
	"Remove ReservedConcurrentExecutions, or set it to at least 1; keep 0 only if the function is meant to be switched off",
	"https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html") if {
	some name in resources_of_type("AWS::Lambda::Function")
	_pf_onum(input.resources[name].properties, "ReservedConcurrentExecutions") == 0
}
