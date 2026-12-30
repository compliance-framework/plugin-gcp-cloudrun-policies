# METADATA
# title: Cloud Run service ingress should be limited to allowed settings
# description: Cloud Run services should accept requests only from the ingress sources the organization allows. An unset ingress setting counts as INGRESS_TRAFFIC_ALL, the API default, which accepts requests from the whole internet. Services with an ingress exemption label are skipped.
# custom:
#   controls:
#     - "4.1"
#     - "4.2"
#     - "12.2"
#     - "13.4"
#     - "13.7"
#     - "16.11"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_restrict_ingress

import rego.v1

title := "Cloud Run service ingress should be limited to allowed settings"

description := "Cloud Run services should accept requests only from the ingress sources the organization allows. An unset ingress setting counts as INGRESS_TRAFFIC_ALL, the API default, which accepts requests from the whole internet. Services with an ingress exemption label are skipped."

risk_templates := [{
	"name": "Cloud Run ingress not restricted",
	"title": "Cloud Run service network exposure risk",
	"statement": "The service accepts requests from network sources the organization does not allow, so attackers can reach it directly and bypass the load balancer, web application firewall or network perimeter meant to protect it.",
	"likelihood_hint": "high",
	"impact_hint": "medium",
	"violation_ids": ["ingress_not_restricted"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-668",
		"title": "Exposure of Resource to Wrong Sphere",
		"url": "https://cwe.mitre.org/data/definitions/668.html",
	}],
	"remediation": {
		"title": "Set the service's ingress to an allowed setting",
		"description": "Change the ingress setting on the service itself to internal, or to internal and Cloud Load Balancing when external users reach it through a load balancer.",
		"tasks": [
			{"title": "Identify who calls the service and from which networks"},
			{"title": "Put an external Application Load Balancer in front of the service if internet users need it"},
			{"title": "Set the service's ingress to one of the settings in allowed_ingress_settings"},
			{"title": "If direct internet access is approved, record the approval and add an ingress exemption label to the service"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(input, ["service_context", "current"], {})

labels := object.get(input, ["service_context", "labels"], {})

unset_ingress_settings := {"", "INGRESS_TRAFFIC_UNSPECIFIED"}

configured_ingress := object.get(current, "ingress", "")

effective_ingress := configured_ingress if not configured_ingress in unset_ingress_settings

# The API default when ingress is not set.
effective_ingress := "INGRESS_TRAFFIC_ALL" if configured_ingress in unset_ingress_settings

exempt if {
	some key in data.ingress_exempt_service_label_keys # regal ignore:unresolved-reference
	key in object.keys(labels)
}

skip_reason := "Ingress check is disabled" if data.require_restricted_ingress == false # regal ignore:unresolved-reference

skip_reason := "Service is exempt from the ingress check by label" if {
	data.require_restricted_ingress # regal ignore:unresolved-reference
	exempt
}

violation[{"id": "ingress_not_restricted", "ingress": effective_ingress}] if {
	data.require_restricted_ingress # regal ignore:unresolved-reference
	not exempt
	not effective_ingress in data.allowed_ingress_settings # regal ignore:unresolved-reference
}
