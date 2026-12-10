package cdk_preflight

import rego.v1

# Iops は Multi-AZ DB クラスター（mysql / postgres エンジンの DBCluster）だけのもの。Aurora のクラスターに書くと
# CreateDBCluster が拒否する（2026-12-10 us-east-1）。StorageType aurora-iopt1 でも Aurora の I/O は指定できない。
violation contains make_diag_full("pf-rds-cluster-iops-aurora", "ERROR", name,
	"Properties.Iops",
	sprintf("Iops is set on engine %v (\"Iops isn't supported for DB engine %v.\")", [e, e]),
	"Remove Iops from the Aurora cluster: Aurora storage scales its I/O by itself, and StorageType aurora-iopt1 (I/O-Optimized) is the setting that changes how I/O is billed. Iops applies only to Multi-AZ DB clusters (Engine mysql or postgres).",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbcluster.html") if {
	some name in resources_of_type("AWS::RDS::DBCluster")
	_pf_rds_has(name, "Iops")
	e := _pf_rds_engine(name)
	_pf_rds_engine_in(name, {"aurora-mysql", "aurora-postgresql"})
}
