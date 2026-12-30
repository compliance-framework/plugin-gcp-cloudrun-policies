# METADATA
# title: Cloud Run service should enforce Binary Authorization when in scope
# description: Scoped Cloud Run services should have a Binary Authorization policy that decides which images they can deploy, and should not be deployed with a breakglass override. A service is in scope when require_binary_authorization_for_all is set or it carries one of the binary_authorization_required_service_label_keys labels.
# custom:
#   controls:
#     - "2.5"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_require_binary_authorization

import rego.v1

title := "Cloud Run service should enforce Binary Authorization when in scope"

description := "Scoped Cloud Run services should have a Binary Authorization policy that decides which images they can deploy, and should not be deployed with a breakglass override. A service is in scope when require_binary_authorization_for_all is set or it carries one of the binary_authorization_required_service_label_keys labels."

risk_templates := [
	{
		"name": "Cloud Run service without Binary Authorization",
		"title": "Cloud Run service untrusted image risk",
		"statement": "No Binary Authorization policy applies to the service, so anyone who can deploy it can run an image that was not built, scanned or approved by the organization.",
		"likelihood_hint": "medium",
		"impact_hint": "high",
		"violation_ids": ["binauthz_not_enforced"],
		"threat_refs": [{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-494",
			"title": "Download of Code Without Integrity Check",
			"url": "https://cwe.mitre.org/data/definitions/494.html",
		}],
		"remediation": {
			"title": "Turn on Binary Authorization for the service",
			"description": "Set the service to use the project's default Binary Authorization policy or a named platform policy.",
			"tasks": [
				{"title": "Define the Binary Authorization policy that lists the allowed images or required attestations"},
				{"title": "Confirm the service's current image satisfies the policy"},
				{"title": "Set Binary Authorization on the service to the default policy or to a named policy"},
				{"title": "Re-run policy evaluation to confirm the setting"},
			],
		},
	},
	{
		"name": "Cloud Run Binary Authorization breakglass used",
		"title": "Cloud Run service image control bypass risk",
		"statement": "The service was deployed with a breakglass justification, so the running image bypassed the Binary Authorization policy and may not be an approved one.",
		"likelihood_hint": "medium",
		"impact_hint": "high",
		"violation_ids": ["binauthz_breakglass_used"],
		"threat_refs": [{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-693",
			"title": "Protection Mechanism Failure",
			"url": "https://cwe.mitre.org/data/definitions/693.html",
		}],
		"remediation": {
			"title": "Redeploy the service without breakglass",
			"description": "Get the image approved under the Binary Authorization policy, then redeploy the service with the breakglass justification removed.",
			"tasks": [
				{"title": "Review why breakglass was used and which image it deployed"},
				{"title": "Build or attest an image that satisfies the Binary Authorization policy"},
				{"title": "Redeploy the service with that image and no breakglass justification"},
				{"title": "Re-run policy evaluation to confirm breakglass is no longer set"},
			],
		},
	},
]

current := object.get(input, ["service_context", "current"], {})

labels := object.get(input, ["service_context", "labels"], {})

in_scope if data.require_binary_authorization_for_all # regal ignore:unresolved-reference

in_scope if {
	some key in data.binary_authorization_required_service_label_keys # regal ignore:unresolved-reference
	key in object.keys(labels)
}

enforced if current.binary_authorization_use_default == true

enforced if object.get(current, "binary_authorization_policy", "") != ""

# The agent sends no Evidence for skipped services, so an out-of-scope service
# isn't reported as passing.
skip_reason := "Service is not in scope for Binary Authorization" if not in_scope

violation[{"id": "binauthz_not_enforced"}] if {
	in_scope
	not enforced
}

violation[{"id": "binauthz_breakglass_used"}] if {
	in_scope
	object.get(current, "binary_authorization_breakglass_used", false) != false
}
