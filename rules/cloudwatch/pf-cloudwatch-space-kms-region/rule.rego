package cdk_preflight

import rego.v1

# EncryptionConfiguration.KmsKeyArn: "Must be a symmetric ENCRYPT_DECRYPT key in the caller's
# account and region." (registry schema prose; the pattern accepts any Region). Judged only when
# the ARN's Region field is a literal Region name; data.cdk_preflight.deploy_region is injected
# only in enforce mode, so the rule stays silent otherwise.
_pf_cwskr_region(s) := r if {
	is_string(s)
	parts := split(s, ":")
	count(parts) >= 6
	parts[0] == "arn"
	r := parts[3]
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, r)
}

violation contains make_diag_full("pf-cloudwatch-space-kms-region", "ERROR", name,
	"Properties.EncryptionConfiguration.KmsKeyArn",
	sprintf("KmsKeyArn names Region %v but the space deploys to %v; a space's key must be in its own Region", [r, reg]),
	"Use a customer managed key in the Region the space deploys into",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-space-encryptionconfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::Space")
	_pf_lit(name, "Properties.EncryptionConfiguration.EncryptionStrategy") == "CUSTOMER_MANAGED"
	reg := data.cdk_preflight.deploy_region
	is_string(reg)
	not _pf_ll_conditional(object.get(input.resources[name].properties, ["EncryptionConfiguration", "KmsKeyArn"], null))
	r := _pf_cwskr_region(resolve(name, "Properties.EncryptionConfiguration.KmsKeyArn"))
	r != reg
}
