package cdk_preflight

import rego.v1

# CreateTapes, TapeSizeInBytes: "The size must be aligned by gigabyte (1024*1024*1024 bytes)."
violation contains make_diag_full("pf-storagegateway-tape-size-gib-aligned", "ERROR", name,
	"Properties.TapeSizeInBytes",
	sprintf("TapeSizeInBytes is %v, which is not a multiple of 1073741824 (1 GiB)", [size]),
	"Use GiB times 1073741824: 107374182400 for 100 GiB, 1099511627776 for 1 TiB; decimal sizes such as 100000000000 are not aligned",
	"https://docs.aws.amazon.com/storagegateway/latest/APIReference/API_CreateTapes.html") if {
	some name in resources_of_type("AWS::StorageGateway::Tape")
	size := _pf_num(name, "Properties.TapeSizeInBytes")
	size % 1073741824 != 0
}
