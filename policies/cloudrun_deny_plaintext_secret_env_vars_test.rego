package compliance_framework.cloudrun_deny_plaintext_secret_env_vars_test

import data.compliance_framework.cloudrun_deny_plaintext_secret_env_vars
import rego.v1

patterns := ["(?i)(password|passwd|secret|token|api_?key|private_?key|credential)"]

service(env_vars) := {
	"service": {"name": "api"},
	"service_context": {"current": {"plaintext_env_vars": env_vars}},
}

# Literal env vars with ordinary names pass.
test_no_violation_when_plaintext_vars_are_not_secrets if {
	violations := cloudrun_deny_plaintext_secret_env_vars.violation with input as service([{"container": "app", "name": "LOG_LEVEL"}])
		with data.require_secret_manager_for_secret_env_vars as true
		with data.secret_env_var_name_patterns as patterns
	violations == {}
}

# Each secret-looking literal env var is reported with its container and name.
test_violation_when_secret_env_var_is_plaintext if {
	violations := cloudrun_deny_plaintext_secret_env_vars.violation with input as service([
		{"container": "app", "name": "DB_PASSWORD"},
		{"container": "sidecar", "name": "stripe_api_key"},
		{"container": "app", "name": "PORT"},
	])
		with data.require_secret_manager_for_secret_env_vars as true
		with data.secret_env_var_name_patterns as patterns
	count(violations) == 2
	violations[{"id": "plaintext_secret_env_var", "container": "app", "name": "DB_PASSWORD"}]
	violations[{"id": "plaintext_secret_env_var", "container": "sidecar", "name": "stripe_api_key"}]
}

# No literal env vars at all, or the field absent, passes.
test_no_violation_when_no_plaintext_vars if {
	violations := cloudrun_deny_plaintext_secret_env_vars.violation with input as {"service": {"name": "api"}, "service_context": {"current": {}}}
		with data.require_secret_manager_for_secret_env_vars as true
		with data.secret_env_var_name_patterns as patterns
	violations == {}
}

# Boundary: the name patterns come from data, and a var matching several
# patterns is reported once.
test_patterns_come_from_data if {
	custom := cloudrun_deny_plaintext_secret_env_vars.violation with input as service([{"container": "app", "name": "SIGNING_SEED"}])
		with data.require_secret_manager_for_secret_env_vars as true
		with data.secret_env_var_name_patterns as ["SEED$", "^SIGNING"]
	count(custom) == 1
	none := cloudrun_deny_plaintext_secret_env_vars.violation with input as service([{"container": "app", "name": "DB_PASSWORD"}])
		with data.require_secret_manager_for_secret_env_vars as true
		with data.secret_env_var_name_patterns as []
	none == {}
}

# The check can be switched off through policy data.
test_no_violation_when_check_disabled if {
	violations := cloudrun_deny_plaintext_secret_env_vars.violation with input as service([{"container": "app", "name": "DB_PASSWORD"}])
		with data.require_secret_manager_for_secret_env_vars as false
		with data.secret_env_var_name_patterns as patterns
	violations == {}
}

test_policy_result_metadata_present if {
	cloudrun_deny_plaintext_secret_env_vars.title != ""
	cloudrun_deny_plaintext_secret_env_vars.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_deny_plaintext_secret_env_vars.risk_templates[0]
	template.violation_ids == ["plaintext_secret_env_var"]
}
