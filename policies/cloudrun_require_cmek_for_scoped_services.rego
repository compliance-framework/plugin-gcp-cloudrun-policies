# METADATA
# title: Cloud Run service should use a customer-managed encryption key for scoped services
# description: Scoped Cloud Run services should encrypt their revision data with a Cloud KMS key (CMEK) instead of relying on Google-managed encryption. A service is in scope when require_cmek_for_all is set or it carries one of the cmek_required_service_label_keys labels.
# custom:
#   controls:
#     - cis-controls-v8-3.11
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_require_cmek_for_scoped_services

import rego.v1

title := "Cloud Run service should use a customer-managed encryption key for scoped services"

description := "Scoped Cloud Run services should encrypt their revision data with a Cloud KMS key (CMEK) instead of relying on Google-managed encryption. A service is in scope when require_cmek_for_all is set or it carries one of the cmek_required_service_label_keys labels."

risk_templates := [{
	"name": "Cloud Run service not using CMEK",
	"title": "Cloud Run service key control risk",
	"statement": "A service handling sensitive data relies on Google-managed keys, so the organization cannot rotate, disable or audit use of the key that protects its container images and data.",
	"likelihood_hint": "low",
	"impact_hint": "medium",
	"violation_ids": ["service_cmek_required"],
	"remediation": {
		"title": "Encrypt the service with a Cloud KMS key",
		"description": "Create or choose a Cloud KMS key in the service's region, grant the Cloud Run service agent permission to use it, and deploy the service with the key.",
		"tasks": [
			{"title": "Create or select a Cloud KMS key in the service's region"},
			{"title": "Grant the Cloud Run service agent the encrypter/decrypter role on the key"},
			{"title": "Redeploy the service with the key set"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

service_context := object.get(input, "service_context", {})

current := object.get(service_context, "current", {})

labels := object.get(service_context, "labels", {})

cmek_required if {
	data.require_cmek_for_all == true # regal ignore:unresolved-reference
}

cmek_required if {
	some key in data.cmek_required_service_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, null) != null
}

violation[{"id": "service_cmek_required"}] if {
	cmek_required
	object.get(current, "uses_cmek", false) == false
}
