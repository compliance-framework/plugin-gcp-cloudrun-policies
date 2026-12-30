package compliance_framework.cloudrun_restrict_ingress

import rego.v1

# An internal-only service.
compliant_current := {"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

test_no_violation_when_ingress_is_allowed_by_default if {
	every ingress in ["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "INGRESS_TRAFFIC_NONE"] {
		violation == {} with input as service({"ingress": ingress}, {})
		not skip_reason with input as service({"ingress": ingress}, {})
	}
}

test_violation_when_ingress_allows_all_traffic if {
	violations := violation with input as service({"ingress": "INGRESS_TRAFFIC_ALL"}, {})
	count(violations) == 1
	violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_ALL"}]
}

test_violation_when_ingress_is_unset if {
	every ingress in ["", "INGRESS_TRAFFIC_UNSPECIFIED"] {
		violations := violation with input as service({"ingress": ingress}, {})
		count(violations) == 1
		violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_ALL"}]
	}
}

test_violation_when_ingress_field_is_absent if {
	violations := violation with input as service_without("ingress", {})
	count(violations) == 1
	violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_ALL"}]
	not skip_reason with input as service_without("ingress", {})
}

test_violation_when_input_has_no_service_context if {
	violations := violation with input as {}
	count(violations) == 1
	violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_ALL"}]
}

test_violation_when_ingress_is_removed_from_allowed_settings if {
	violations := violation with input as service({"ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"}, {})
		with data.allowed_ingress_settings as ["INGRESS_TRAFFIC_INTERNAL_ONLY"]
	count(violations) == 1
	violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"}]
}

test_violation_when_no_ingress_setting_is_allowed if {
	violations := violation with input as service({}, {}) with data.allowed_ingress_settings as []
	count(violations) == 1
}

test_no_violation_when_unset_ingress_and_all_traffic_is_allowed if {
	violations := violation with input as service({"ingress": ""}, {})
		with data.allowed_ingress_settings as ["INGRESS_TRAFFIC_ALL"]
	violations == {}
}

test_no_violation_when_check_is_disabled if {
	violation == {} with input as service({"ingress": "INGRESS_TRAFFIC_ALL"}, {})
		with data.require_restricted_ingress as false
	skip_reason == "Ingress check is disabled" with input as service({"ingress": "INGRESS_TRAFFIC_ALL"}, {})
		with data.require_restricted_ingress as false
}

test_no_violation_when_service_is_exempt if {
	exempt_service := service({"ingress": "INGRESS_TRAFFIC_ALL"}, {"public-endpoint": ""})
	violation == {} with input as exempt_service
	skip_reason == "Service is exempt from the ingress check by label" with input as exempt_service
}

test_no_violation_when_service_is_exempt_and_check_is_disabled if {
	exempt_service := service({"ingress": "INGRESS_TRAFFIC_ALL"}, {"public-endpoint": "true"})
	violation == {} with input as exempt_service with data.require_restricted_ingress as false
	skip_reason == "Ingress check is disabled" with input as exempt_service
		with data.require_restricted_ingress as false
}

test_violation_when_label_is_not_an_exemption if {
	labelled := service({"ingress": "INGRESS_TRAFFIC_ALL"}, {"public-endpoint": "true"})
	violations := violation with input as labelled with data.ingress_exempt_service_label_keys as []
	count(violations) == 1
	not skip_reason with input as labelled with data.ingress_exempt_service_label_keys as []
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service({"ingress": "INGRESS_TRAFFIC_ALL"}, {})
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
