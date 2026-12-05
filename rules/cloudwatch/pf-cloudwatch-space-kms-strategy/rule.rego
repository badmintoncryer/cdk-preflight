package cdk_preflight

import rego.v1

# EncryptionConfiguration.KmsKeyArn: "Required when encryptionStrategy is CUSTOMER_MANAGED, and must
# be omitted when it is AWS_OWNED." (registry schema prose).

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_cwsks_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwsks_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwsks_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-space-kms-strategy", "ERROR", name,
	"Properties.EncryptionConfiguration.KmsKeyArn",
	"EncryptionStrategy is CUSTOMER_MANAGED but KmsKeyArn is not set; CloudWatch has no key to encrypt the space with",
	"Set KmsKeyArn to a symmetric customer managed key in this account and Region, or use EncryptionStrategy AWS_OWNED",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-space-encryptionconfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::Space")
	_pf_lit(name, "Properties.EncryptionConfiguration.EncryptionStrategy") == "CUSTOMER_MANAGED"
	o := _pf_cwsks_raw(name, ["EncryptionConfiguration"])
	_pf_cwsks_absent(o, "KmsKeyArn")
}

violation contains make_diag_full("pf-cloudwatch-space-kms-strategy", "ERROR", name,
	"Properties.EncryptionConfiguration.KmsKeyArn",
	"EncryptionStrategy is AWS_OWNED but KmsKeyArn is set; a space with an AWS owned key takes no key ARN",
	"Remove KmsKeyArn, or use EncryptionStrategy CUSTOMER_MANAGED",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-space-encryptionconfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::Space")
	_pf_lit(name, "Properties.EncryptionConfiguration.EncryptionStrategy") == "AWS_OWNED"
	o := _pf_cwsks_raw(name, ["EncryptionConfiguration"])
	_pf_cwsks_present(o, "KmsKeyArn")
}
