package cdk_preflight

import rego.v1

# An empty string in Limits or Requests (measured for memory and cpu) is
# refused as a missing value.
violation contains make_diag_full("pf-batch-jd-eks-resource-value-empty", "ERROR", name,
	sprintf("Properties.EksProperties.PodProperties.Containers.%d.Resources.%s.%s", [c.index, side, k]),
	sprintf("Resources.%s.%s is an empty string (\"Value must be provided in resources.\")", [side, k]),
	"Give the resource a value, or remove the key",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_EksContainerResourceRequirements.html") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	some c in flatten_list(name, "Properties.EksProperties.PodProperties.Containers")
	some side in ["Limits", "Requests"]
	some k, v in _pf_batch_eks_res(c.value, side)
	v == ""
}
