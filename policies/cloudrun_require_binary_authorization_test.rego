package compliance_framework.cloudrun_require_binary_authorization_test

import data.compliance_framework.cloudrun_require_binary_authorization
import rego.v1

service(enforced, breakglass, labels) := {
	"service": {"name": "api"},
	"service_context": {
		"current": {"binary_authorization_enforced": enforced, "binary_authorization_breakglass": breakglass},
		"labels": labels,
	},
}

# A scoped service enforcing Binary Authorization without breakglass passes.
test_no_violation_when_enforced if {
	violations := cloudrun_require_binary_authorization.violation with input as service(true, false, {"production": ""})
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as ["production"]
	violations == {}
}

# A scoped service without Binary Authorization is reported.
test_violation_when_not_enforced if {
	violations := cloudrun_require_binary_authorization.violation with input as service(false, false, {"production": ""})
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as ["production"]
	count(violations) == 1
	violations[{"id": "binauthz_not_enforced"}]
}

# A breakglass deployment is reported even though a policy is set.
test_violation_when_breakglass_used if {
	violations := cloudrun_require_binary_authorization.violation with input as service(true, true, {"production": ""})
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as ["production"]
	count(violations) == 1
	violations[{"id": "binauthz_breakglass_used"}]
}

# Absent fields read as not enforced and no breakglass.
test_violation_when_fields_absent if {
	violations := cloudrun_require_binary_authorization.violation with input as {"service": {"name": "api"}, "service_context": {"current": {}, "labels": {"production": ""}}}
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as ["production"]
	count(violations) == 1
	violations[{"id": "binauthz_not_enforced"}]
}

# A service without a scoping label is not in scope.
test_no_violation_when_service_not_in_scope if {
	violations := cloudrun_require_binary_authorization.violation with input as service(false, true, {})
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as ["production"]
	violations == {}
}

# require_binary_authorization_for_all brings every service into scope.
test_violation_when_required_for_all if {
	violations := cloudrun_require_binary_authorization.violation with input as service(false, false, {})
		with data.require_binary_authorization_for_all as true
		with data.binary_authorization_required_service_label_keys as []
	count(violations) == 1
	violations[{"id": "binauthz_not_enforced"}]
}

test_policy_result_metadata_present if {
	cloudrun_require_binary_authorization.title != ""
	cloudrun_require_binary_authorization.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_require_binary_authorization.risk_templates[0]
	template.violation_ids == ["binauthz_not_enforced", "binauthz_breakglass_used"]
}
