package cdk_preflight

import rego.v1

# Not documented: the CloudFormation handler rejects it, and so does CreateChannel ("Elastic channels do not
# support expiration settings based on LastMessageTimestamp", 2026-12-22).
violation contains make_diag_full("pf-chime-channel-elastic-expiration-criterion", "ERROR", name,
	"Properties.ExpirationSettings.ExpirationCriterion",
	"ExpirationCriterion is LAST_MESSAGE_TIMESTAMP on an elastic channel; an elastic channel only expires by its creation time",
	"Set ExpirationCriterion to CREATED_TIMESTAMP (ExpirationDays then counts from the creation), or remove ExpirationSettings",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-chime-channel.html") if {
	some name in resources_of_type("AWS::Chime::Channel")
	_pf_chimelib_elastic(name)
	_pf_lit(name, "Properties.ExpirationSettings.ExpirationCriterion") == "LAST_MESSAGE_TIMESTAMP"
}
