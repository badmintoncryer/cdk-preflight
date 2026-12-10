package cdk_preflight

import rego.v1

# CreateDBInstance は MaxAllocatedStorage を AllocatedStorage の 1.1 倍以上か、AllocatedStorage と同値のときだけ受け付ける。
# 下回る側（mx < al）は pf-rds-max-allocated-storage が見るので、ここは上回っているのに 10% に届かない帯だけ。
# 境界は切り上げ（2026-12-10 us-east-1 の API: 25 -> 27 は拒否、20 -> 22 は受理）なので、整数のまま 10 * mx < 11 * al で比べる。
violation contains make_diag_full("pf-rds-max-allocated-storage-increment", "ERROR", name,
	"Properties.MaxAllocatedStorage",
	sprintf("MaxAllocatedStorage %v is above AllocatedStorage %v by less than 10 percent (\"The maximum allocated storage must be increased by at least 10 percent.\")", [mx, al]),
	sprintf("Set MaxAllocatedStorage to at least %v GiB (AllocatedStorage plus 10 percent, rounded up), or leave it out to turn storage autoscaling off. A value equal to AllocatedStorage is also accepted, but leaves autoscaling no room to grow.", [least]),
	"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIOPS.Autoscaling.html") if {
	some name in resources_of_type("AWS::RDS::DBInstance")
	mx := _pf_num(name, "Properties.MaxAllocatedStorage")
	al := _pf_num(name, "Properties.AllocatedStorage")
	mx > al
	10 * mx < 11 * al
	least := ceil((11 * al) / 10)
}
