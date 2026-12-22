package compliance_framework.cloudrun_require_cmek_for_scoped_services_test

import data.compliance_framework.cloudrun_require_cmek_for_scoped_services
import rego.v1

service(uses_cmek, labels) := {
	"service": {"name": "api"},
	"service_context": {"current": {"uses_cmek": uses_cmek}, "labels": labels},
}

# A scoped service with a CMEK key passes.
test_no_violation_when_scoped_service_uses_cmek if {
	violations := cloudrun_require_cmek_for_scoped_services.violation with input as service(true, {"confidential": "true"})
		with data.require_cmek_for_all as false
		with data.cmek_required_service_label_keys as ["confidential", "privacy"]
	violations == {}
}

# A scoped service without a CMEK key is reported.
test_violation_when_scoped_service_has_no_cmek if {
	violations := cloudrun_require_cmek_for_scoped_services.violation with input as service(false, {"privacy": "pii"})
		with data.require_cmek_for_all as false
		with data.cmek_required_service_label_keys as ["confidential", "privacy"]
	count(violations) == 1
	violations[{"id": "service_cmek_required"}]
}

# An absent uses_cmek field reads as no CMEK.
test_violation_when_cmek_field_absent if {
	violations := cloudrun_require_cmek_for_scoped_services.violation with input as {"service": {"name": "api"}, "service_context": {"current": {}, "labels": {"confidential": ""}}}
		with data.require_cmek_for_all as false
		with data.cmek_required_service_label_keys as ["confidential"]
	count(violations) == 1
}

# A service without a scoping label is not in scope.
test_no_violation_when_service_not_in_scope if {
	violations := cloudrun_require_cmek_for_scoped_services.violation with input as service(false, {"team": "web"})
		with data.require_cmek_for_all as false
		with data.cmek_required_service_label_keys as ["confidential", "privacy"]
	violations == {}
}

# require_cmek_for_all brings every service into scope.
test_violation_when_required_for_all if {
	violations := cloudrun_require_cmek_for_scoped_services.violation with input as service(false, {})
		with data.require_cmek_for_all as true
		with data.cmek_required_service_label_keys as []
	count(violations) == 1
	violations[{"id": "service_cmek_required"}]
}

test_policy_result_metadata_present if {
	cloudrun_require_cmek_for_scoped_services.title != ""
	cloudrun_require_cmek_for_scoped_services.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_require_cmek_for_scoped_services.risk_templates[0]
	template.violation_ids == ["service_cmek_required"]
}
