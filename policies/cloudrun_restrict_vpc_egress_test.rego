package compliance_framework.cloudrun_restrict_vpc_egress

import rego.v1

# A service that sends all its egress through the VPC.
compliant_current := {"vpc_access_configured": true, "vpc_egress": "ALL_TRAFFIC"}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

test_no_violation_when_all_traffic_uses_the_vpc if {
	violation == {} with input as service({}, {})
	not skip_reason with input as service({}, {})
}

test_violation_when_only_private_ranges_use_the_vpc if {
	violations := violation with input as service({"vpc_egress": "PRIVATE_RANGES_ONLY"}, {})
	count(violations) == 1
	violations[{"id": "vpc_egress_not_allowed", "egress": "PRIVATE_RANGES_ONLY"}]
	not skip_reason with input as service({"vpc_egress": "PRIVATE_RANGES_ONLY"}, {})
}

test_violation_when_egress_is_unset if {
	every egress in ["", "VPC_EGRESS_UNSPECIFIED"] {
		violations := violation with input as service({"vpc_egress": egress}, {})
		count(violations) == 1
		violations[{"id": "vpc_egress_not_allowed", "egress": "PRIVATE_RANGES_ONLY"}]
	}
}

test_violation_when_egress_field_is_absent if {
	violations := violation with input as service_without("vpc_egress", {})
	count(violations) == 1
	violations[{"id": "vpc_egress_not_allowed", "egress": "PRIVATE_RANGES_ONLY"}]
}

test_violation_when_vpc_access_field_is_absent if {
	violations := violation with input as {"service_context": {"current": {}, "labels": {}}}
	count(violations) == 1
	violations[{"id": "vpc_egress_not_allowed", "egress": "PRIVATE_RANGES_ONLY"}]
	not skip_reason with input as {"service_context": {"current": {}, "labels": {}}}
}

test_no_violation_when_service_has_no_vpc_access if {
	detached := service({"vpc_access_configured": false, "vpc_egress": ""}, {})
	violation == {} with input as detached
	skip_reason == "Service has no VPC access" with input as detached
}

test_no_violation_when_private_ranges_are_allowed if {
	every egress in ["PRIVATE_RANGES_ONLY", ""] {
		violation == {} with input as service({"vpc_egress": egress}, {})
			with data.allowed_vpc_egress_settings as ["PRIVATE_RANGES_ONLY"]
	}
}

test_violation_when_no_egress_setting_is_allowed if {
	violations := violation with input as service({}, {}) with data.allowed_vpc_egress_settings as []
	count(violations) == 1
	violations[{"id": "vpc_egress_not_allowed", "egress": "ALL_TRAFFIC"}]
}

test_no_violation_when_check_is_disabled if {
	violation == {} with input as service({"vpc_egress": ""}, {})
		with data.require_restricted_vpc_egress as false
	skip_reason == "VPC egress check is disabled" with input as service({"vpc_egress": ""}, {})
		with data.require_restricted_vpc_egress as false
}

test_no_violation_when_check_is_disabled_and_service_has_no_vpc_access if {
	detached := service({"vpc_access_configured": false}, {})
	violation == {} with input as detached with data.require_restricted_vpc_egress as false
	skip_reason == "VPC egress check is disabled" with input as detached
		with data.require_restricted_vpc_egress as false
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service({"vpc_egress": "PRIVATE_RANGES_ONLY"}, {})
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
