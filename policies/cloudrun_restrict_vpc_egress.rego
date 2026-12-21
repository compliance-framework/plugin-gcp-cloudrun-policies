# METADATA
# title: Cloud Run service VPC egress should match the allowed settings
# description: When a Cloud Run service is attached to a VPC, through a connector or Direct VPC egress, its egress setting should be one the organization allows, so outbound traffic passes through the VPC's controls. An unset egress setting routes only private ranges and fails unless allowed. Services without VPC access pass.
# custom:
#   controls:
#     - cis-controls-v8-3.1
#     - cis-controls-v8-3.8
#     - cis-controls-v8-6.8
#     - cis-controls-v8-12.2
#     - cis-controls-v8-13.6
#     - cis-controls-v8-13.9
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_restrict_vpc_egress

import rego.v1

title := "Cloud Run service VPC egress should match the allowed settings"

description := "When a Cloud Run service is attached to a VPC, through a connector or Direct VPC egress, its egress setting should be one the organization allows, so outbound traffic passes through the VPC's controls. An unset egress setting routes only private ranges and fails unless allowed. Services without VPC access pass."

risk_templates := [{
	"name": "Cloud Run service VPC egress bypasses network controls",
	"title": "Cloud Run service uncontrolled egress risk",
	"statement": "Part of the service's outbound traffic leaves directly to the internet instead of through the VPC, bypassing the firewall rules, Cloud NAT and logging the organization relies on to control and observe egress.",
	"likelihood_hint": "low",
	"impact_hint": "medium",
	"violation_ids": ["vpc_egress_not_allowed"],
	"remediation": {
		"title": "Route the service's egress through the VPC",
		"description": "Set the service's VPC egress to an allowed value, normally all traffic, so outbound requests go through the VPC's firewall rules and Cloud NAT.",
		"tasks": [
			{"title": "Set the service's VPC egress to all traffic"},
			{"title": "Confirm the VPC has a route and Cloud NAT for internet-bound traffic"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(object.get(input, "service_context", {}), "current", {})

# An unset egress setting on a VPC-attached service routes only private ranges.
default egress := "PRIVATE_RANGES_ONLY"

egress := value if {
	value := object.get(current, "vpc_egress", "")
	value != ""
}

violation[{"egress": egress, "id": "vpc_egress_not_allowed"}] if {
	data.require_restricted_vpc_egress == true # regal ignore:unresolved-reference
	current.vpc_access_configured == true
	not egress in data.allowed_vpc_egress_settings # regal ignore:unresolved-reference
}
