package cdk_preflight

import rego.v1

# An empty Rules list reaches PutBucketReplication as a configuration without
# a Rule element, which fails the XML schema. Only a literal [] in the raw
# document is judged (flatten_list cannot tell it from an absent list).
violation contains make_diag_full("pf-s3-replication-rules-empty", "ERROR", name,
	"Properties.ReplicationConfiguration.Rules",
	"ReplicationConfiguration.Rules is empty; S3 rejects the configuration as MalformedXML",
	"Add at least one replication rule, or drop ReplicationConfiguration",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-replicationconfiguration.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	props := input.resources[name].properties
	is_object(props)
	rc := object.get(props, "ReplicationConfiguration", null)
	is_object(rc)
	rs := object.get(rc, "Rules", null)
	is_array(rs)
	count(rs) == 0
}
