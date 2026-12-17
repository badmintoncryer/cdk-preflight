package cdk_preflight

import rego.v1

# ResourcesToReplicateTags copies the canary's own Tags onto its Lambda function, so
# CreateCanary refuses the list when the canary has no Tags to copy. Only an omitted
# Tags key or a literal empty list is judged; a Tags value the template cannot read
# (a Ref, an Fn::If) is left alone.
violation contains make_diag_full("pf-synthetics-canary-replicate-tags-need-tags", "ERROR", name,
	"Properties.ResourcesToReplicateTags",
	"ResourcesToReplicateTags asks CloudWatch Synthetics to copy the canary's tags onto its Lambda function, but the canary has no Tags, and CreateCanary answers \"Tags must be present when ResourcesToReplicateTags is specified.\"",
	"Add at least one entry to the canary's Tags (in CDK, Tags.of(canary).add(...)), or remove ResourcesToReplicateTags",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-synthetics-canary.html") if {
	some name in resources_of_type("AWS::Synthetics::Canary")
	r := object.get(_pf_synlib_props(name), "ResourcesToReplicateTags", null)
	is_array(r)
	count(r) > 0
	_pf_synthetics_rtt_no_tags(name)
}

_pf_synthetics_rtt_no_tags(name) if _pf_synlib_absent(name, ["Tags"])

_pf_synthetics_rtt_no_tags(name) if object.get(_pf_synlib_props(name), "Tags", null) == []
