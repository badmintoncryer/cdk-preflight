package cdk_preflight

import rego.v1

# The registry schema leaves HostPath optional; RegisterJobDefinition refuses
# a device without it (measured for ContainerProperties and ECS task containers).
violation contains make_diag_full("pf-batch-jd-device-host-path-required", "ERROR", name,
	x.path,
	"this Devices entry has no HostPath (\"HostPath must be provided in Device.\")",
	"Set HostPath to the device on the host",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_Device.html") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	some x in _pf_batch_device_entries(name)
	not _pf_batch_ohas(x.e, "HostPath")
}
