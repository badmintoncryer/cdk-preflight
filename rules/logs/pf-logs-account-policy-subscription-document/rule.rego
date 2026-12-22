package cdk_preflight

import rego.v1

# Since 2026-12-16 a subscription policy can deliver to an OTLP endpoint instead:
# the document then carries OtlpDestination and no DestinationArn (PutAccountPolicy
# API reference: "Specify either DestinationArn or OtlpDestination, not both"). The
# rule judges only a document that has neither.
violation contains make_diag_full("pf-logs-account-policy-subscription-document", "ERROR", name,
	"Properties.PolicyDocument",
	"The subscription policy document has neither DestinationArn nor OtlpDestination; PutAccountPolicy fails with \"MissingDestinationArnfield in policy document\"",
	"Add DestinationArn (a Kinesis stream, Firehose stream or Lambda function in this account, or a cross-account Logs destination) or OtlpDestination (an OTLP endpoint) to the policy document, with FilterPattern",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutAccountPolicy.html") if {
	some name in resources_of_type("AWS::Logs::AccountPolicy")
	resolve(name, "Properties.PolicyType") == "SUBSCRIPTION_FILTER_POLICY"
	obj := _pf_lglib_json(resolve(name, "Properties.PolicyDocument"))
	object.get(obj, "DestinationArn", "__pf_absent") == "__pf_absent"
	object.get(obj, "OtlpDestination", "__pf_absent") == "__pf_absent"
}
