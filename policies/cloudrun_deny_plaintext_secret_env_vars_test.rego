package compliance_framework.cloudrun_deny_plaintext_secret_env_vars

import rego.v1

# One secret read from Secret Manager and one ordinary literal variable.
compliant_current := {"env_vars": [
	{"container": "app", "name": "DB_PASSWORD", "has_literal_value": false, "has_secret_ref": true},
	{"container": "app", "name": "LOG_LEVEL", "has_literal_value": true, "has_secret_ref": false},
]}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

literal(container, name) := {"container": container, "name": name, "has_literal_value": true, "has_secret_ref": false}

test_no_violation_when_secret_uses_secret_manager if {
	violation == {} with input as service({}, {})
	not skip_reason with input as service({}, {})
}

test_no_violation_when_there_are_no_env_vars if {
	violation == {} with input as service({"env_vars": []}, {})
}

test_violation_when_secret_has_a_literal_value if {
	violations := violation with input as service({"env_vars": [literal("app", "DB_PASSWORD")]}, {})
	count(violations) == 1
	violations[{"id": "plaintext_secret_env_var", "container": "app", "name": "DB_PASSWORD"}]
}

test_violation_when_name_matches_a_default_pattern if {
	every name in ["db_passwd", "ClientSecret", "GITHUB_TOKEN", "APIKEY", "API_KEY", "PRIVATE_KEY", "PRIVATEKEY", "GCP_CREDENTIALS"] {
		violations := violation with input as service({"env_vars": [literal("app", name)]}, {})
		count(violations) == 1
		violations[{"id": "plaintext_secret_env_var", "container": "app", "name": name}]
	}
}

test_violation_when_several_containers_have_plaintext_secrets if {
	env_vars := [literal("app", "API_KEY"), literal("app", "DB_PASSWORD"), literal("sidecar", "API_KEY"), literal("sidecar", "PORT")]
	violations := violation with input as service({"env_vars": env_vars}, {})
	count(violations) == 3
	violations[{"id": "plaintext_secret_env_var", "container": "app", "name": "API_KEY"}]
	violations[{"id": "plaintext_secret_env_var", "container": "app", "name": "DB_PASSWORD"}]
	violations[{"id": "plaintext_secret_env_var", "container": "sidecar", "name": "API_KEY"}]
}

# The mapping fails only a literal value, so absence is not a finding or a skip.
test_no_violation_when_env_vars_field_is_absent if {
	violation == {} with input as service_without("env_vars", {})
	not skip_reason with input as service_without("env_vars", {})
}

test_no_violation_when_variable_has_no_value if {
	env_vars := [{"container": "app", "name": "API_KEY", "has_literal_value": false, "has_secret_ref": false}]
	violation == {} with input as service({"env_vars": env_vars}, {})
}

test_violation_when_name_matches_a_configured_pattern if {
	violations := violation with input as service({}, {}) with data.secret_env_var_name_patterns as ["^LOG_"]
	count(violations) == 1
	violations[{"id": "plaintext_secret_env_var", "container": "app", "name": "LOG_LEVEL"}]
}

test_no_violation_when_name_matches_no_configured_pattern if {
	violation == {} with input as service({"env_vars": [literal("app", "DB_PASSWORD")]}, {})
		with data.secret_env_var_name_patterns as ["^LOG_"]
}

test_no_violation_when_check_is_disabled if {
	insecure := service({"env_vars": [literal("app", "DB_PASSWORD")]}, {})
	violation == {} with input as insecure with data.require_secret_manager_for_secret_env_vars as false
	skip_reason == "Plaintext secret environment variable check is disabled" with input as insecure
		with data.require_secret_manager_for_secret_env_vars as false
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service({"env_vars": [literal("app", "DB_PASSWORD")]}, {})
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
