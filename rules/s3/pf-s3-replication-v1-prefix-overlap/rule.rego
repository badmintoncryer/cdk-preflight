package cdk_preflight

import rego.v1

# V1 replication rules (rule-level Prefix, no Filter) select objects by prefix
# alone and have no Priority to break ties, so S3 rejects two of them whose
# prefixes overlap (one starts with the other, case-sensitive; '' overlaps
# everything), whatever their Status. V2 rules (Filter) may overlap: Priority
# decides. Only literal prefixes are compared.
_pf_s3rpo_fix := "Give the rules disjoint prefixes, or move them to the V2 schema (Filter + Priority + DeleteMarkerReplication)"

_pf_s3rpo_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-replicationrule.html"

_pf_s3rpo_v1_prefix(v) := p if {
	is_object(v)
	object.get(v, "Filter", "__pf_absent") == "__pf_absent"
	p := _pf_s3lib_lit(object.get(v, "Prefix", null))
}

_pf_s3rpo_overlap(a, b) if startswith(a, b)

_pf_s3rpo_overlap(a, b) if startswith(b, a)

violation contains make_diag_full("pf-s3-replication-v1-prefix-overlap", "ERROR", name,
	sprintf("Properties.ReplicationConfiguration.Rules.%d.Prefix", [r2.index]),
	sprintf("rules %d and %d have no Filter and overlapping prefixes '%s' and '%s'; S3 rejects the configuration with \"Found overlapping prefixes\"", [r1.index, r2.index, p1, p2]),
	_pf_s3rpo_fix, _pf_s3rpo_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_static_list(name, "Properties.ReplicationConfiguration.Rules")
	some r1 in flatten_list(name, "Properties.ReplicationConfiguration.Rules")
	some r2 in flatten_list(name, "Properties.ReplicationConfiguration.Rules")
	r1.index < r2.index
	p1 := _pf_s3rpo_v1_prefix(r1.value)
	p2 := _pf_s3rpo_v1_prefix(r2.value)
	_pf_s3rpo_overlap(p1, p2)
}
