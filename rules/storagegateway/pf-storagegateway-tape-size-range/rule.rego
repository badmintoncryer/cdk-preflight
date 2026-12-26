package cdk_preflight

import rego.v1

# Tape Gateway quotas: minimum size of a virtual tape 100 GiB, maximum 15 TiB. Neither is adjustable. A size that
# is not a whole number of GiB belongs to pf-storagegateway-tape-size-gib-aligned.
violation contains make_diag_full("pf-storagegateway-tape-size-range", "ERROR", name,
	"Properties.TapeSizeInBytes",
	sprintf("TapeSizeInBytes is %v (%v GiB); a virtual tape is at least 100 GiB", [size, size / 1073741824]),
	"Set TapeSizeInBytes to 107374182400 (100 GiB) or more; only the data written to the tape is billed, so a larger tape costs nothing extra",
	"https://docs.aws.amazon.com/storagegateway/latest/tgw/resource-gateway-limits.html") if {
	some name in resources_of_type("AWS::StorageGateway::Tape")
	size := _pf_num(name, "Properties.TapeSizeInBytes")
	size < 107374182400
	size % 1073741824 == 0
}

violation contains make_diag_full("pf-storagegateway-tape-size-range", "ERROR", name,
	"Properties.TapeSizeInBytes",
	sprintf("TapeSizeInBytes is %v (%v GiB); a virtual tape is at most 15 TiB", [size, size / 1073741824]),
	"Set TapeSizeInBytes to 16492674416640 (15 TiB) or less and spread the data over several tapes",
	"https://docs.aws.amazon.com/storagegateway/latest/tgw/resource-gateway-limits.html") if {
	some name in resources_of_type("AWS::StorageGateway::Tape")
	size := _pf_num(name, "Properties.TapeSizeInBytes")
	size > 16492674416640
	size % 1073741824 == 0
}
