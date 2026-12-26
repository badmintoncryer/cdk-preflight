package cdk_preflight

import rego.v1

# ElasticChannelConfiguration: "cannot be created with MemberArns" (registry schema prose).
violation contains make_diag_full("pf-chime-channel-elastic-member-arns", "ERROR", name,
	"Properties.MemberArns",
	"MemberArns is set together with ElasticChannelConfiguration; an elastic channel is created empty and assigns its members to sub-channels itself",
	"Remove MemberArns and add the members after the channel exists (CreateChannelMembership); ModeratorArns can stay",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-chime-channel.html") if {
	some name in resources_of_type("AWS::Chime::Channel")
	_pf_chimelib_elastic(name)
	_pf_unconditional_list(name, "Properties.MemberArns")
	count(flatten_list(name, "Properties.MemberArns")) > 0
}
