package compliance_framework.cloudrun_require_binary_authorization

import rego.v1

# A service gated by the project's default Binary Authorization policy.
compliant_current := {
	"binary_authorization_use_default": true,
	"binary_authorization_policy": "",
	"binary_authorization_breakglass_used": false,
}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

production := {"production": "true"}

test_no_violation_when_default_policy_is_used if {
	violation == {} with input as service({}, production)
	not skip_reason with input as service({}, production)
}

test_no_violation_when_named_policy_is_used if {
	fields := {
		"binary_authorization_use_default": false,
		"binary_authorization_policy": "projects/example/platforms/cloudRun/policies/prod",
	}
	violation == {} with input as service(fields, production)
}

test_violation_when_no_policy_applies if {
	violations := violation with input as service({"binary_authorization_use_default": false}, {"production": ""})
	count(violations) == 1
	violations[{"id": "binauthz_not_enforced"}]
	not skip_reason with input as service({"binary_authorization_use_default": false}, {"production": ""})
}

test_violation_when_breakglass_was_used if {
	violations := violation with input as service({"binary_authorization_breakglass_used": true}, production)
	count(violations) == 1
	violations[{"id": "binauthz_breakglass_used"}]
}

test_violation_when_not_enforced_and_breakglass_was_used if {
	fields := {"binary_authorization_use_default": false, "binary_authorization_breakglass_used": true}
	violations := violation with input as service(fields, production)
	count(violations) == 2
	violations[{"id": "binauthz_not_enforced"}]
	violations[{"id": "binauthz_breakglass_used"}]
}

test_violation_when_policy_fields_are_absent if {
	labelled := {"service_context": {"current": {}, "labels": production}}
	violations := violation with input as labelled
	count(violations) == 1
	violations[{"id": "binauthz_not_enforced"}]
	not skip_reason with input as labelled
}

# The mapping fails only a recorded breakglass, so absence is not a finding.
test_no_violation_when_breakglass_field_is_absent if {
	violation == {} with input as service_without("binary_authorization_breakglass_used", production)
}

test_no_violation_when_service_is_out_of_scope if {
	fields := {"binary_authorization_use_default": false, "binary_authorization_breakglass_used": true}
	violation == {} with input as service(fields, {"team": "orders"})
	skip_reason == "Service is not in scope for Binary Authorization" with input as service(fields, {"team": "orders"})
}

test_violation_when_required_for_all if {
	unlabelled := service({"binary_authorization_use_default": false}, {})
	violations := violation with input as unlabelled
		with data.require_binary_authorization_for_all as true
		with data.binary_authorization_required_service_label_keys as []
	count(violations) == 1
	violations[{"id": "binauthz_not_enforced"}]
	not skip_reason with input as unlabelled
		with data.require_binary_authorization_for_all as true
		with data.binary_authorization_required_service_label_keys as []
}

test_violation_when_label_key_is_configured if {
	violations := violation with input as service({"binary_authorization_use_default": false}, {"team": "orders"})
		with data.binary_authorization_required_service_label_keys as ["team"]
	count(violations) == 1
}

# This check has no enable switch: with no scope configured it is off.
test_no_violation_when_check_is_disabled if {
	labelled := service({"binary_authorization_use_default": false}, production)
	violation == {} with input as labelled
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as []
	skip_reason == "Service is not in scope for Binary Authorization" with input as labelled
		with data.require_binary_authorization_for_all as false
		with data.binary_authorization_required_service_label_keys as []
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service({"binary_authorization_use_default": false, "binary_authorization_breakglass_used": true}, production)
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
