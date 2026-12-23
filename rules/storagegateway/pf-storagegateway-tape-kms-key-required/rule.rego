package cdk_preflight

import rego.v1

# Tape.KMSKey: "This value must be set if KMSEncrypted is true." The CreateTapes reference states the converse
# ("can only be set when KMSEncrypted is true"), but the service takes a key without KMSEncrypted, so only this
# direction is a rule (measured 2026-12-22).
violation contains make_diag_full("pf-storagegateway-tape-kms-key-required", "ERROR", name,
	"Properties.KMSKey",
	"KMSEncrypted is true but KMSKey is not set; Storage Gateway has no default key for a tape",
	"Set KMSKey to the ARN of a symmetric KMS key, or drop KMSEncrypted to encrypt the tape with keys managed by Amazon S3",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-storagegateway-tape.html") if {
	some name in resources_of_type("AWS::StorageGateway::Tape")
	_pf_sgwtkr_true(_pf_lit(name, "Properties.KMSEncrypted"))
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "KMSKey", "__pf_absent") == "__pf_absent"
}

_pf_sgwtkr_true(v) if v == true

_pf_sgwtkr_true(v) if v == "true"
