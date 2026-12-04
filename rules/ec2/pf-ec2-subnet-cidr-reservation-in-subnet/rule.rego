package cdk_preflight

import rego.v1

# A subnet CIDR reservation must lie inside the subnet's CIDR block. Judged only when
# SubnetId references an AWS::EC2::Subnet in the same template and both CIDRs are
# literal IPv4 blocks with no host bits set.
_pf_scr_block(c) := b if {
	is_string(c)
	not contains(c, ":")
	b := _pf_ec2lib_cidr(c)
	_pf_ec2lib_ip_int(split(c, "/")[0]) == b[0]
}

violation contains make_diag_full("pf-ec2-subnet-cidr-reservation-in-subnet", "ERROR", name,
	"Properties.Cidr",
	sprintf("reservation %s is not inside subnet '%s' (%s); a subnet CIDR reservation must lie within the subnet's CIDR block", [rc, sn, sc]),
	"Pick a range inside the subnet's CidrBlock",
	"https://docs.aws.amazon.com/vpc/latest/userguide/subnet-cidr-reservation.html") if {
	some name in resources_of_type("AWS::EC2::SubnetCidrReservation")
	sn := resolve(name, "Properties.SubnetId")
	is_string(sn)
	sn in resources_of_type("AWS::EC2::Subnet")
	rc := _pf_lit(name, "Properties.Cidr")
	sc := _pf_lit(sn, "Properties.CidrBlock")
	r := _pf_scr_block(rc)
	b := _pf_scr_block(sc)
	not _pf_scr_inside(r, b)
}

_pf_scr_inside(r, b) if {
	r[0] >= b[0]
	r[0] + r[1] <= b[0] + b[1]
}
