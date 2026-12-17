package cdk_preflight

import rego.v1

_pf_cfgrnl_err := "the recorder create fails: PutConfigurationRecorder takes a name of at most 256 characters"

violation contains make_diag_full("pf-config-recorder-name-length", "ERROR", name,
	"Properties.Name",
	sprintf("Name is %d characters; %s", [n, _pf_cfgrnl_err]),
	"Shorten Name to 256 characters or fewer, or leave it out (a Region has one recorder; the console names it default)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_ConfigurationRecorder.html") if {
	some name in resources_of_type("AWS::Config::ConfigurationRecorder")
	v := _pf_lit(name, "Properties.Name")
	is_string(v)
	n := count(v)
	n > 256
}
