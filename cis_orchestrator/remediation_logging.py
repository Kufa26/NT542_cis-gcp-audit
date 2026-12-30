"""Read-only, one-control remediation planning for CIS logging controls.

Configuration under ``remediation.logging``:
  notification_channel: full same-project notification-channel resource name
  resource_types: {control: reviewed monitored resource type or list of types}
  existing_metrics: {control: metric name explicitly approved for adoption}
  existing_alerts: {control: full alert-policy name explicitly approved for adoption}

The planner never executes mutations. It returns argument vectors and writes the
reviewable policy JSON under workdir. The orchestrator must approve, revalidate
the observations and artifact hashes, then execute the plan and re-audit.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path


LOGGING_RULES = {
    "2.5": {
        "title": "Project Owner changes",
        "filter": (
            'protoPayload.serviceName="cloudresourcemanager.googleapis.com" AND '
            '((ProjectOwnership OR projectOwnerInvitee) '
            'OR (protoPayload.methodName=~"(?i)(^|[.])setiampolicy$" AND '
            '(protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner" '
            'OR protoPayload.metadata.policyDelta.bindingDeltas.role="roles/owner")))'
        ),
    },
    "2.6": {
        "title": "Audit configuration changes",
        "filter": (
            'protoPayload.methodName=~"(?i)(^|[.])setiampolicy$" AND '
            '(protoPayload.serviceData.policyDelta.auditConfigDeltas:* '
            'OR protoPayload.metadata.policyDelta.auditConfigDeltas:*)'
        ),
    },
    "2.7": {
        "title": "Custom role changes",
        "filter": (
            'protoPayload.serviceName="iam.googleapis.com" AND '
            'protoPayload.methodName=~"google[.]iam[.]admin[.]v1[.]'
            '(Create|Delete|Update|Undelete)Role$"'
        ),
    },
    "2.8": {
        "title": "Firewall rule changes",
        "filter": (
            'protoPayload.serviceName="compute.googleapis.com" AND '
            'protoPayload.methodName=~"compute[.]firewalls[.](insert|patch|update|delete)$"'
        ),
    },
    "2.9": {
        "title": "Route changes",
        "filter": (
            'protoPayload.serviceName="compute.googleapis.com" AND '
            'protoPayload.methodName=~"compute[.]routes[.](insert|delete)$"'
        ),
    },
    "2.10": {
        "title": "VPC network changes",
        "filter": (
            'protoPayload.serviceName="compute.googleapis.com" AND '
            'protoPayload.methodName=~"compute[.]networks[.]'
            '(insert|patch|update|delete|addPeering|removePeering|updatePeering|switchToCustomMode)$"'
        ),
    },
}


def _short_name(name):
    return str(name or "").rstrip("/").split("/")[-1]


def _read_only_policy_fields(policy):
    """Preserve writable unrelated settings; strip server-owned metadata."""
    result = copy.deepcopy(policy)
    for key in ("creationRecord", "mutationRecord", "validity"):
        result.pop(key, None)
    return result


def _policy_matches(existing, desired):
    # Conditions are fully managed within this dedicated, explicitly selected
    # policy. Do not let unrelated project policies influence this comparison.
    keys = ("displayName", "enabled", "combiner", "conditions",
            "notificationChannels", "userLabels", "documentation")
    return all(existing.get(key) == desired.get(key) for key in keys)


def _enabled_metric_payload(metric, name, log_filter, description):
    """Preserve writable LogMetric settings without sending output-only fields."""
    writable = ("bucketName", "valueExtractor", "labelExtractors", "bucketOptions")
    result = {key: copy.deepcopy(metric[key]) for key in writable if key in metric}
    descriptor = metric.get("metricDescriptor", {})
    descriptor_fields = ("metricKind", "valueType", "unit", "labels", "displayName")
    if descriptor:
        result["metricDescriptor"] = {key: copy.deepcopy(descriptor[key])
                                      for key in descriptor_fields if key in descriptor}
    result.update({"name": name, "filter": log_filter,
                   "description": description, "disabled": False})
    return result


def build_logging_plan(control: str, config: dict, g, workdir: Path) -> dict:
    """Return a reviewable plan, refusing ambiguous or unapproved targets."""
    plan = {"actions": [], "blockers": [], "notes": []}
    if control not in LOGGING_RULES:
        plan["blockers"].append("Unsupported logging control: " + control)
        return plan
    project = config["project_id"]
    settings = config.get("remediation", {}).get("logging", {})
    metric_name = config.get("logging_metrics", {}).get(control)
    channel_name = settings.get("notification_channel", "")
    configured_types = settings.get("resource_types", {}).get(control, "")
    resource_types = [configured_types] if isinstance(configured_types, str) else configured_types
    if not isinstance(metric_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", metric_name):
        plan["blockers"].append("Configure a valid logging_metrics name for " + control)
    if not isinstance(channel_name, str) or not re.fullmatch(
            re.escape("projects/" + project + "/notificationChannels/") + r"[A-Za-z0-9_-]+", channel_name):
        plan["blockers"].append("Configure remediation.logging.notification_channel in the same Project")
    if (not isinstance(resource_types, list) or not resource_types
            or any(not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", value)
                   for value in resource_types)):
        plan["blockers"].append("Configure remediation.logging.resource_types[" + control + "] explicitly")
    selected_alert = settings.get("existing_alerts", {}).get(control)
    if selected_alert and (not isinstance(selected_alert, str) or not re.fullmatch(
            re.escape("projects/" + project + "/alertPolicies/") + r"[A-Za-z0-9_-]+", selected_alert)):
        plan["blockers"].append("The explicitly selected alert policy must belong to the same Project")
    if plan["blockers"]:
        return plan
    resource_types = sorted(set(resource_types))

    channel = g.json("beta", "monitoring", "channels", "describe", channel_name)
    if channel.get("name") != channel_name:
        plan["blockers"].append("Notification channel response does not match the selected channel")
    if channel.get("enabled") is not True:
        plan["blockers"].append("Selected notification channel is disabled; enable it separately before remediation")
    verification = channel.get("verificationStatus", "VERIFICATION_STATUS_UNSPECIFIED")
    if verification not in ("VERIFIED", "UNVERIFIED", "VERIFICATION_STATUS_UNSPECIFIED"):
        plan["blockers"].append("Notification channel verification state is not recognized")
    # Cloud Monitoring explicitly treats UNSPECIFIED as an exempt channel or a
    # type not requiring verification. UNVERIFIED is the non-functioning state;
    # do not infer verification requirements from the channel type.
    if verification == "UNVERIFIED":
        plan["blockers"].append("Selected notification channel must complete verification before remediation")
    if not channel.get("type"):
        plan["blockers"].append("Selected notification channel has no verifiable channel type")
    if plan["blockers"]:
        return plan

    metrics = g.json("logging", "metrics", "list")
    policies = g.json("monitoring", "policies", "list")
    matching_metrics = [m for m in metrics if _short_name(m.get("name")) == metric_name]
    if len(matching_metrics) > 1:
        plan["blockers"].append("Multiple metrics match the selected name; inspect manually")
        return plan
    metric = matching_metrics[0] if matching_metrics else None
    if metric:
        descriptor = metric.get("metricDescriptor", {})
        if metric.get("bucketOptions") or descriptor.get("valueType", "INT64") != "INT64" or descriptor.get("metricKind", "DELTA") != "DELTA":
            plan["blockers"].append("Existing metric is not a DELTA INT64 counter; do not overwrite its descriptor")
        supported = descriptor.get("monitoredResourceTypes", [])
        if supported and not set(resource_types).issubset(supported):
            plan["blockers"].append("Configured monitored resource type is not supported by the existing metric descriptor")

    rule = LOGGING_RULES[control]
    log_filter = rule["filter"]
    description = "NT542 managed CIS " + control + ": " + rule["title"]
    display_name = "CIS " + control + " - " + rule["title"] + " (NT542 managed)"
    label = control.replace(".", "_")
    managed = [p for p in policies if p.get("userLabels", {}).get("nt542_cis") == label]
    if len(managed) > 1:
        plan["blockers"].append("Multiple managed alert policies exist for this control; select and clean them up manually")
    selected = next((p for p in policies if p.get("name") == selected_alert), None) if selected_alert else None
    if selected_alert and selected is None:
        plan["blockers"].append("The explicitly selected existing alert policy was not found")
    if selected is not None and managed and selected.get("name") != managed[0].get("name"):
        plan["blockers"].append("Selected alert conflicts with an already managed alert for this control")
    existing = selected or (managed[0] if len(managed) == 1 else None)
    if existing is not None and not re.fullmatch(
            re.escape("projects/" + project + "/alertPolicies/") + r"[A-Za-z0-9_-]+", existing.get("name", "")):
        plan["blockers"].append("Managed policy has no valid same-project resource name")
    if existing is not None:
        existing_label = existing.get("userLabels", {}).get("nt542_cis")
        if existing_label and existing_label != label:
            plan["blockers"].append("Selected policy is managed by a different CIS control")
        if len(existing.get("conditions", [])) > 1:
            plan["blockers"].append("Selected alert has multiple conditions; use a dedicated one-condition policy to avoid removing unrelated conditions")
    if existing is None and any(p.get("displayName") == display_name for p in policies):
        plan["blockers"].append("An unowned policy has the planned display name; explicitly select it for adoption")

    metric_disabled = metric is not None and metric.get("disabled", False) is True
    metric_change = metric is None or metric.get("filter", "").strip() != log_filter or metric_disabled
    if metric is not None and metric_change:
        owned = str(metric.get("description", "")).startswith("NT542 managed CIS " + control + ":")
        adopted = settings.get("existing_metrics", {}).get(control) == metric_name
        if not owned and not adopted:
            plan["blockers"].append("Existing metric needs a filter update or enabling; explicitly select remediation.logging.existing_metrics[" + control + "] to adopt it")
    if plan["blockers"]:
        return plan

    common = ["--project=" + project, "--quiet"]
    if metric_change:
        if metric_disabled:
            workdir.mkdir(parents=True, exist_ok=True)
            metric_file = workdir / ("metric_" + label + ".json")
            metric_payload = _enabled_metric_payload(metric, metric_name, log_filter, description)
            metric_file.write_text(json.dumps(metric_payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            metric_args = ["--config-from-file=" + str(metric_file)]
        else:
            metric_args = ["--log-filter=" + log_filter, "--description=" + description]
        plan["actions"].append({
            "description": ("Enable and update" if metric_disabled else ("Update" if metric else "Create")) + " log-based counter " + metric_name + " for CIS " + control,
            "argv": ["gcloud", "logging", "metrics", "update" if metric else "create", metric_name,
                     *metric_args, *common],
        })

    resource_filter = " OR ".join('resource.type="' + value + '"' for value in resource_types)
    desired = _read_only_policy_fields(existing) if existing else {}
    desired.update({
        "displayName": display_name,
        "enabled": True,
        "combiner": "OR",
        "notificationChannels": [channel_name],
        "userLabels": {**desired.get("userLabels", {}), "nt542_cis": label},
        "documentation": {
            "content": "NT542 CIS " + control + ". Investigate the matching administrative change in Cloud Logging. Configuration and delivery must be validated separately.",
            "mimeType": "text/markdown",
        },
        "conditions": [{
            "displayName": "Detect CIS " + control + " changes",
            "conditionThreshold": {
                "filter": 'metric.type="logging.googleapis.com/user/' + metric_name + '" AND (' + resource_filter + ')',
                "comparison": "COMPARISON_GT",
                "thresholdValue": 0,
                "duration": "0s",
                "aggregations": [{"alignmentPeriod": "60s", "perSeriesAligner": "ALIGN_SUM"}],
                "trigger": {"count": 1},
            },
        }],
    })
    # Retain the condition identity for a one-condition managed policy update.
    if existing and len(existing.get("conditions", [])) == 1 and existing["conditions"][0].get("name"):
        desired["conditions"][0]["name"] = existing["conditions"][0]["name"]
    if existing is None or not _policy_matches(existing, desired):
        workdir.mkdir(parents=True, exist_ok=True)
        filename = workdir / ("alert_policy_" + label + ".json")
        filename.write_text(json.dumps(desired, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        command = ["gcloud", "monitoring", "policies", "update" if existing else "create"]
        if existing:
            command.append(existing["name"])
        command.extend(["--policy-from-file=" + str(filename), *common])
        plan["actions"].append({
            "description": ("Update selected" if existing else "Create dedicated managed") + " alert policy for CIS " + control,
            "argv": command,
        })
    plan["notes"].extend([
        "Only CIS " + control + " is planned; unrelated metrics, policies and notification channels remain outside this change.",
        "Alert is limited to explicitly selected monitored resource types: " + ", ".join(resource_types) + ". Matching logs with other resource types will not trigger this policy; validate coverage, metric ingestion and delivery on GCP.",
        "Notification channel is existing, enabled and not UNVERIFIED. UNSPECIFIED is accepted for exempt channels as documented by Monitoring; delivery still requires testing.",
        "Policy JSON is reviewable. Monitoring policy updates rely on the orchestrator's fresh-plan check; the API has no policy etag precondition here.",
    ])
    return plan
