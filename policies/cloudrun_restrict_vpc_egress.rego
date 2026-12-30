# METADATA
# title: Cloud Run service VPC egress should be limited to allowed settings
# description: Cloud Run services attached to a VPC should send outbound traffic through it as the organization requires. An unset egress setting counts as PRIVATE_RANGES_ONLY, the API default, which sends internet traffic around the VPC. Services without VPC access are skipped.
# custom:
#   controls:
#     - "3.1"
#     - "3.8"
#     - "6.8"
#     - "12.2"
#     - "13.6"
#     - "13.9"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_restrict_vpc_egress

import rego.v1

title := "Cloud Run service VPC egress should be limited to allowed settings"

description := "Cloud Run services attached to a VPC should send outbound traffic through it as the organization requires. An unset egress setting counts as PRIVATE_RANGES_ONLY, the API default, which sends internet traffic around the VPC. Services without VPC access are skipped."

risk_templates := [{
	"name": "Cloud Run VPC egress not restricted",
	"title": "Cloud Run service uncontrolled egress risk",
	"statement": "Some of the service's outbound traffic bypasses the VPC, so firewall rules, Cloud NAT and flow logs do not see it and a compromised container can send data out unnoticed.",
	"likelihood_hint": "medium",
	"impact_hint": "medium",
	"violation_ids": ["vpc_egress_not_allowed"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-923",
		"title": "Improper Restriction of Communication Channel to Intended Endpoints",
		"url": "https://cwe.mitre.org/data/definitions/923.html",
	}],
	"remediation": {
		"title": "Set the service's VPC egress to an allowed setting",
		"description": "Change the VPC egress setting on the service so that its outbound traffic goes through the VPC as the organization requires.",
		"tasks": [
			{"title": "List the external destinations the service calls"},
			{"title": "Make sure the VPC gives the service a route to them, for example through Cloud NAT"},
			{"title": "Set the service's VPC egress to one of the settings in allowed_vpc_egress_settings and deploy a new revision"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(input, ["service_context", "current"], {})

unset_vpc_egress_settings := {"", "VPC_EGRESS_UNSPECIFIED"}

configured_egress := object.get(current, "vpc_egress", "")

effective_egress := configured_egress if not configured_egress in unset_vpc_egress_settings

# The API default when egress is not set.
effective_egress := "PRIVATE_RANGES_ONLY" if configured_egress in unset_vpc_egress_settings

# Only an explicit false means no VPC access: a missing field must not skip the check.
vpc_access if object.get(current, "vpc_access_configured", true) != false

skip_reason := "VPC egress check is disabled" if data.require_restricted_vpc_egress == false # regal ignore:unresolved-reference

skip_reason := "Service has no VPC access" if {
	data.require_restricted_vpc_egress # regal ignore:unresolved-reference
	not vpc_access
}

violation[{"egress": effective_egress, "id": "vpc_egress_not_allowed"}] if {
	data.require_restricted_vpc_egress # regal ignore:unresolved-reference
	vpc_access
	not effective_egress in data.allowed_vpc_egress_settings # regal ignore:unresolved-reference
}
