package cdk_preflight

import rego.v1

# The account already holds these system keyspaces, and CreateKeyspace refuses
# their names in any case ("System_Schema keyspace is not user-modifiable",
# measured 2026-12-17). Other system_* names such as system_auth, system_traces
# and system_x are accepted, so only the four that exist are named here.
_pf_cassksr_reserved := {"system", "system_schema", "system_schema_mcs", "system_multiregion_info"}

violation contains make_diag_full("pf-cassandra-keyspace-name-reserved", "ERROR", name, "Properties.KeyspaceName",
	sprintf("KeyspaceName '%s' is the name of a system keyspace every account already has; CreateKeyspace answers \"%s keyspace is not user-modifiable\"", [n, n]),
	"Pick another name; system, system_schema, system_schema_mcs and system_multiregion_info are taken in every account, whatever their case",
	"https://docs.aws.amazon.com/keyspaces/latest/devguide/working-with-keyspaces.html") if {
	some name in resources_of_type("AWS::Cassandra::Keyspace")
	n := _pf_lit(name, "Properties.KeyspaceName")
	is_string(n)
	lower(n) in _pf_cassksr_reserved
}
