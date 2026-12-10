package cdk_preflight

import rego.v1

# EBSOptions.VolumeType is an enum on the OpenSearch API: gp2, gp3, io1 and
# standard, in lower case. The registry schema leaves it an open string, so a
# value from another service's list (io2, st1) or in another case (GP3) reaches
# CreateDomain, which refuses it with a model validation error. Read as a literal
# only: a Ref resolves to a logical id, which is not a volume type either.
_pf_osvv_types := {"gp2", "gp3", "io1", "standard"}

violation contains make_diag_full("pf-opensearch-ebs-volume-type-valid", "ERROR", name,
	"Properties.EBSOptions.VolumeType",
	sprintf("VolumeType %v is not an OpenSearch volume type; CreateDomain answers \"Member must satisfy enum value set: [gp2, gp3, io1, standard]\"", [vt]),
	"Use gp3 (or io1 for provisioned IOPS), in lower case; io2, st1 and sc1 are not offered for OpenSearch domains",
	"https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_EBSOptions.html") if {
	some name in _pf_os_domains
	vt := _pf_lit(name, "Properties.EBSOptions.VolumeType")
	is_string(vt)
	not vt in _pf_osvv_types
}
