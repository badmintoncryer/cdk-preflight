package cdk_preflight

import rego.v1

# A replication subnet group needs subnets in at least two Availability Zones,
# so that a replication instance can be Multi-AZ. Judged only when the list is a
# literal array without Fn::If and every entry is an AWS::EC2::Subnet of the
# template whose AvailabilityZone resolves. An expression the engine cannot
# evaluate (Fn::Select over Fn::GetAZs) still compares equal to itself, so two
# subnets with the same expression are in the same zone (the reasoning of
# pf-ec2-vpce-subnet-az-unique); different expressions count as different zones,
# which can only miss.
_pf_dmssgaz_az(name, i) := az if {
	s := resolve(name, sprintf("Properties.SubnetIds.%d", [i]))
	is_string(s)
	s in resources_of_type("AWS::EC2::Subnet")
	az := resolve(s, "Properties.AvailabilityZone")
}

violation contains make_diag_full("pf-dms-subnet-group-az-coverage", "ERROR", name,
	path,
	sprintf("All %d subnets of the replication subnet group are in one Availability Zone; CreateReplicationSubnetGroup fails with \"doesn't meet availability zone coverage requirement\" (at least 2 Availability Zones)", [count(items)]),
	"Add a subnet in a second Availability Zone of the same VPC to SubnetIds (a VPC built with ec2.Vpc and maxAzs >= 2 gives one per zone)",
	"https://docs.aws.amazon.com/dms/latest/userguide/CHAP_ReplicationInstance.VPC.html") if {
	some name in resources_of_type("AWS::DMS::ReplicationSubnetGroup")
	path := "Properties.SubnetIds"
	_pf_countable_list(name, path)
	items := flatten_list(name, path)
	count(items) > 0
	every it in items {
		_pf_dmssgaz_az(name, it.index)
	}
	azs := {_pf_dmssgaz_az(name, it.index) | some it in items}
	count(azs) < 2
}
