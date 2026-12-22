# METADATA
# title: Cloud Run service should enforce Binary Authorization for scoped services
# description: Scoped Cloud Run services should enforce a Binary Authorization policy, without a breakglass override, so only images the organization has approved can be deployed. A service is in scope when require_binary_authorization_for_all is set or it carries one of the binary_authorization_required_service_label_keys labels.
# custom:
#   controls:
#     - cis-controls-v8-2.5
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_require_binary_authorization

import rego.v1

title := "Cloud Run service should enforce Binary Authorization for scoped services"

description := "Scoped Cloud Run services should enforce a Binary Authorization policy, without a breakglass override, so only images the organization has approved can be deployed. A service is in scope when require_binary_authorization_for_all is set or it carries one of the binary_authorization_required_service_label_keys labels."

risk_templates := [{
	"name": "Cloud Run service deploys unverified images",
	"title": "Cloud Run software supply chain risk",
	"statement": "The service can run container images that were not built, scanned or approved through the organization's process, so a tampered or vulnerable image can reach production.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["binauthz_not_enforced", "binauthz_breakglass_used"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-494",
		"title": "Download of Code Without Integrity Check",
		"url": "https://cwe.mitre.org/data/definitions/494.html",
	}],
	"remediation": {
		"title": "Enforce Binary Authorization on the service",
		"description": "Enable Binary Authorization on the service with the project's default policy or a named policy, and redeploy without a breakglass justification once the emergency is over.",
		"tasks": [
			{"title": "Define a Binary Authorization policy with the required attestors"},
			{"title": "Enable Binary Authorization on the service"},
			{"title": "Redeploy without a breakglass justification"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

service_context := object.get(input, "service_context", {})

current := object.get(service_context, "current", {})

labels := object.get(service_context, "labels", {})

binary_authorization_required if {
	data.require_binary_authorization_for_all == true # regal ignore:unresolved-reference
}

binary_authorization_required if {
	some key in data.binary_authorization_required_service_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, null) != null
}

violation[{"id": "binauthz_not_enforced"}] if {
	binary_authorization_required
	object.get(current, "binary_authorization_enforced", false) == false
}

violation[{"id": "binauthz_breakglass_used"}] if {
	binary_authorization_required
	current.binary_authorization_breakglass == true
}
