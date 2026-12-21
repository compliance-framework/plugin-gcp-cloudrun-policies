# METADATA
# title: Cloud Run service ingress should be restricted to allowed sources
# description: Cloud Run services should accept traffic only from the ingress sources the organization allows, such as internal traffic or an internal load balancer, unless the service carries an exemption label. An unset ingress setting serves all traffic and fails.
# custom:
#   controls:
#     - cis-controls-v8-4.1
#     - cis-controls-v8-4.2
#     - cis-controls-v8-12.2
#     - cis-controls-v8-13.4
#     - cis-controls-v8-13.7
#     - cis-controls-v8-16.11
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_restrict_ingress

import rego.v1

title := "Cloud Run service ingress should be restricted to allowed sources"

description := "Cloud Run services should accept traffic only from the ingress sources the organization allows, such as internal traffic or an internal load balancer, unless the service carries an exemption label. An unset ingress setting serves all traffic and fails."

risk_templates := [{
	"name": "Cloud Run service ingress not restricted",
	"title": "Cloud Run service network exposure risk",
	"statement": "The service accepts traffic from sources the organization does not allow, such as the public internet, which widens its attack surface beyond its intended callers.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["ingress_not_restricted"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-668",
		"title": "Exposure of Resource to Wrong Sphere",
		"url": "https://cwe.mitre.org/data/definitions/668.html",
	}],
	"remediation": {
		"title": "Restrict the service's ingress setting",
		"description": "Set the service's ingress to internal, or internal and Cloud Load Balancing, and route public traffic through a load balancer. If the service is meant to be public, add the exemption label.",
		"tasks": [
			{"title": "Decide whether the service must be reachable from the internet"},
			{"title": "Set ingress to internal or internal-and-cloud-load-balancing"},
			{"title": "For an intentionally public service, add an exemption label key from ingress_exempt_service_label_keys"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

service_context := object.get(input, "service_context", {})

current := object.get(service_context, "current", {})

labels := object.get(service_context, "labels", {})

# An unset ingress setting serves all traffic.
default ingress := "INGRESS_TRAFFIC_ALL"

ingress := value if {
	value := object.get(current, "ingress", "")
	value != ""
}

exempt if {
	some key in data.ingress_exempt_service_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, null) != null
}

violation[{"id": "ingress_not_restricted", "ingress": ingress}] if {
	data.require_restricted_ingress == true # regal ignore:unresolved-reference
	not exempt
	not ingress in data.allowed_ingress_settings # regal ignore:unresolved-reference
}
