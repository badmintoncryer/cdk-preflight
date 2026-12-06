package cdk_preflight

import rego.v1

# EncryptionConfiguration.KmsKeyArn: "Required when encryptionStrategy is CUSTOMER_MANAGED" (registry
# schema prose; the schema requires only EncryptionStrategy).

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_cwsckr_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwsckr_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwsckr_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-space-cmk-key-required", "ERROR", name,
	"Properties.EncryptionConfiguration.KmsKeyArn",
	"EncryptionStrategy is CUSTOMER_MANAGED but KmsKeyArn is not set; CloudWatch has no key to encrypt the space with",
	"Set KmsKeyArn to a symmetric customer managed key in this account and Region, or use EncryptionStrategy AWS_OWNED",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-space-encryptionconfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::Space")
	_pf_lit(name, "Properties.EncryptionConfiguration.EncryptionStrategy") == "CUSTOMER_MANAGED"
	o := _pf_cwsckr_raw(name, ["EncryptionConfiguration"])
	_pf_cwsckr_absent(o, "KmsKeyArn")
}
