package cdk_preflight

import rego.v1

# EncryptionConfiguration.KmsKeyArn: "must be omitted when it is AWS_OWNED" (registry schema prose).

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_cwsaon_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwsaon_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwsaon_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-space-aws-owned-no-key", "ERROR", name,
	"Properties.EncryptionConfiguration.KmsKeyArn",
	"EncryptionStrategy is AWS_OWNED but KmsKeyArn is set; a space with an AWS owned key takes no key ARN",
	"Remove KmsKeyArn, or use EncryptionStrategy CUSTOMER_MANAGED",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-space-encryptionconfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::Space")
	_pf_lit(name, "Properties.EncryptionConfiguration.EncryptionStrategy") == "AWS_OWNED"
	o := _pf_cwsaon_raw(name, ["EncryptionConfiguration"])
	_pf_cwsaon_present(o, "KmsKeyArn")
}
