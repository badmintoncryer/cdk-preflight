package cdk_preflight

import rego.v1

_pf_voliops_fix := "Match Iops/Throughput to the volume type: gp3 100-80000 IOPS (anything under 3000 is provisioned as 3000, max 500/GiB, throughput at most 2000 MiB/s and at most IOPS/4), io1 100-64000 (max 50/GiB), io2 100-256000 (max 1000/GiB); gp2/st1/sc1/standard accept neither property"

_pf_voliops_url := "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-volume-types.html"

# 下限はどの型も 100。gp3 の「最小 3000 IOPS」は拒否される値ではない——100..2999 は
# 受け付けられて黙って 3000 に引き上げられるので、ここで弾くと誤検出になる
# （2026-09-13 us-east-1: --iops 2999 が Iops=3000 で作成、--iops 99 は
# "Volume iops of 99 is too low; minimum is 100." で拒否）。
_pf_voliops_range := {"gp3": [100, 80000], "io1": [100, 64000], "io2": [100, 256000]}

_pf_voliops_per_gib := {"gp3": 500, "io1": 50, "io2": 1000}

_pf_voliops_out(n, lo, hi) if n < lo

_pf_voliops_out(n, lo, hi) if n > hi

_pf_voliops_has_iops(name) if resolve(name, "Properties.Iops")

# IOPS が型ごとの絶対レンジ外
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Iops",
	sprintf("Iops %v is outside the supported range %d-%d for %s volumes", [n, r[0], r[1], vt]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	vt := resolve(name, "Properties.VolumeType")
	r := _pf_voliops_range[vt]
	n := _pf_num(name, "Properties.Iops")
	_pf_voliops_out(n, r[0], r[1])
}

# IOPS : サイズ比の超過
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Iops",
	sprintf("Iops %v exceeds the maximum ratio of %d IOPS per GiB for %s (Size %v GiB allows at most %v)", [n, ratio, vt, s, s * ratio]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	vt := resolve(name, "Properties.VolumeType")
	ratio := _pf_voliops_per_gib[vt]
	n := _pf_num(name, "Properties.Iops")
	s := _pf_num(name, "Properties.Size")
	n > s * ratio
}

# Iops を受け付けない型に Iops を指定
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Iops",
	sprintf("Iops is not supported for %s volumes (valid only for gp3, io1, io2); EC2 rejects the CreateVolume call", [vt]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	vt := resolve(name, "Properties.VolumeType")
	vt in {"gp2", "st1", "sc1", "standard"}
	resolve(name, "Properties.Iops")
}

# Throughput は gp3 専用
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Throughput",
	sprintf("Throughput is not supported for %s volumes (valid only for gp3); EC2 rejects the CreateVolume call", [vt]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	vt := resolve(name, "Properties.VolumeType")
	is_string(vt)
	not input.resources[vt]
	vt in {"gp2", "io1", "io2", "st1", "sc1", "standard"}
	resolve(name, "Properties.Throughput")
}

# gp3 Throughput の上限。下限 125 は入れない: 125 未満は拒否ではなく 125 に丸められる
# （2026-09-13 us-east-1: --throughput 0/1/124 はいずれも Throughput=125 で作成）
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Throughput",
	sprintf("Throughput %v MiB/s exceeds the maximum of 2000 MiB/s for gp3 volumes", [t]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	resolve(name, "Properties.VolumeType") == "gp3"
	t := _pf_num(name, "Properties.Throughput")
	t > 2000
}

# gp3 Throughput : IOPS 比（最大 0.25 MiB/s per IOPS）
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Throughput",
	sprintf("Throughput %v MiB/s exceeds the maximum ratio of 0.25 MiB/s per provisioned IOPS (%v IOPS allows at most %v)", [t, n, n / 4]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	resolve(name, "Properties.VolumeType") == "gp3"
	t := _pf_num(name, "Properties.Throughput")
	n := _pf_num(name, "Properties.Iops")
	t * 4 > n
}

# gp3 で Iops 未指定（デフォルト 3000）のときの Throughput 比
violation contains make_diag_full("pf-ec2-volume-iops", "ERROR", name, "Properties.Throughput",
	sprintf("Throughput %v MiB/s exceeds 750, the maximum for the default 3000 IOPS (0.25 MiB/s per IOPS); provision Iops explicitly or lower the throughput", [t]),
	_pf_voliops_fix, _pf_voliops_url) if {
	some name in resources_of_type("AWS::EC2::Volume")
	resolve(name, "Properties.VolumeType") == "gp3"
	not _pf_voliops_has_iops(name)
	not _pf_unknown(name, "Properties.Iops")
	t := _pf_num(name, "Properties.Throughput")
	t > 750
}
