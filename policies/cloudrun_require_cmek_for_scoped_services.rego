# METADATA
# title: Cloud Run service should use a customer-managed encryption key when in scope
# description: Scoped Cloud Run services should set a Cloud KMS key (CMEK) for their revisions instead of relying on Google-managed encryption, so the organization controls and audits the key. A service is in scope when require_cmek_for_all is set or it carries one of the cmek_required_service_label_keys labels.
# custom:
#   controls:
#     - "3.11"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_require_cmek_for_scoped_services

import rego.v1

title := "Cloud Run service should use a customer-managed encryption key when in scope"

description := "Scoped Cloud Run services should set a Cloud KMS key (CMEK) for their revisions instead of relying on Google-managed encryption, so the organization controls and audits the key. A service is in scope when require_cmek_for_all is set or it carries one of the cmek_required_service_label_keys labels."

risk_templates := [{
	"name": "Cloud Run service not using CMEK",
	"title": "Cloud Run service key control risk",
	"statement": "A service handling sensitive data relies on Google-managed keys, so the organization cannot rotate, disable or audit use of the key that protects its revision data.",
	"likelihood_hint": "low",
	"impact_hint": "medium",
	"violation_ids": ["service_cmek_required"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-320",
		"title": "Key Management Errors",
		"url": "https://cwe.mitre.org/data/definitions/320.html",
	}],
	"remediation": {
		"title": "Set a Cloud KMS key on the service",
		"description": "Create or choose a Cloud KMS key in the service's region, let the Cloud Run service agent use it, and set it as the service's encryption key.",
		"tasks": [
			{"title": "Create or select a symmetric Cloud KMS key in the service's region"},
			{"title": "Grant the Cloud Run service agent the Cloud KMS CryptoKey Encrypter/Decrypter role on the key"},
			{"title": "Set the key as the service's encryption key and deploy a new revision"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(input, ["service_context", "current"], {})

labels := object.get(input, ["service_context", "labels"], {})

in_scope if data.require_cmek_for_all # regal ignore:unresolved-reference

in_scope if {
	some key in data.cmek_required_service_label_keys # regal ignore:unresolved-reference
	key in object.keys(labels)
}

# The agent sends no Evidence for skipped services, so an out-of-scope service
# isn't reported as passing.
skip_reason := "Service is not in scope for CMEK" if not in_scope

violation[{"id": "service_cmek_required"}] if {
	in_scope
	object.get(current, "encryption_key", "") == ""
}
