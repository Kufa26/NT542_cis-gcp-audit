"""Read-only remediation planning for IAM, Compute Engine and Cloud Storage.

Explicit selections live in config['remediation']:
  iam.key_names: full key resource names; key_action: disable|delete
  iam.acknowledge_key_disable / acknowledge_key_delete: true for chosen action
  iam.remove_bindings: [{role, member, condition: object|null}]
  compute.instances: [{name, zone}]
  compute.acknowledge_ssh_access_change / acknowledge_external_ip_removal: true
  storage.buckets: bare bucket names
  storage.remove_project_public_bindings: true (only for project IAM removals)
  storage.acknowledge_public_access_removal / acknowledge_ubla_enable: true

All mutations are returned as argv arrays, never executed here. A blocker removes
all actions from the returned plan. IAM policy payloads preserve etag, version,
conditions, audit configuration and unrelated grants. The execution layer must
rebuild and compare the plan immediately before applying it.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re

from audit_engine import is_admin_role, short_name, true


RESOURCE_CONTROLS = {"1.5", "1.6", "1.7", "4.3", "4.8", "4.9", "5.1", "5.2"}
TOKEN_ROLES = {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"}
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


def _result() -> dict:
    return {"actions": [], "blockers": [], "notes": []}


def _section(config: dict, name: str) -> dict:
    remediation = config.get("remediation", {})
    if not isinstance(remediation, dict):
        raise ValueError("remediation must be an object")
    section = remediation.get(name, {})
    if not isinstance(section, dict):
        raise ValueError("remediation.%s must be an object" % name)
    return section


def _selection(section: dict, key: str) -> list:
    value = section.get(key, [])
    if not isinstance(value, list):
        raise ValueError("%s must be a list" % key)
    return value


def _finish(plan: dict) -> dict:
    if plan["blockers"]:
        plan["actions"] = []
    return plan


def _command(plan: dict, project: str, description: str, *args: str) -> None:
    plan["actions"].append({
        "description": description,
        "argv": ["gcloud", *args, "--project=" + project, "--quiet"],
    })


def _payload(workdir: Path, filename: str, content: dict) -> str:
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / filename
    path.write_text(json.dumps(content, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return str(path.resolve())


def _identity_members(g, plan: dict) -> set[str]:
    accounts = g.json("auth", "list", "--filter=status:ACTIVE")
    properties = g.json("config", "list")
    if not isinstance(accounts, list) or not isinstance(properties, dict):
        raise ValueError("Cannot determine the active gcloud identity")
    names = {x.get("account", "") for x in accounts if x.get("account")}
    core = properties.get("core", {})
    if core.get("account"):
        names.add(core["account"])
    impersonated = properties.get("auth", {}).get("impersonate_service_account", "")
    if impersonated:
        # A delegate chain can be a comma-separated list. Protect all identities.
        names.update(x.strip() for x in impersonated.split(",") if x.strip())
    if not names:
        plan["blockers"].append("Cannot identify the active caller; IAM changes are blocked")
    return {("serviceAccount:" if x.endswith("gserviceaccount.com") else "user:") + x for x in names}


def _keys(config: dict, g, project: str) -> dict:
    plan = _result()
    settings = _section(config, "iam")
    selected = _selection(settings, "key_names")
    action = settings.get("key_action")
    if action not in {"disable", "delete"}:
        plan["blockers"].append("Set remediation.iam.key_action explicitly to disable or delete")
    if any(not isinstance(x, str) or not re.fullmatch(r"projects/[^/]+/serviceAccounts/[^/]+/keys/[^/]+", x)
           for x in selected):
        raise ValueError("iam.key_names must contain full service-account key resource names")
    accounts = g.json("iam", "service-accounts", "list")
    for account in sorted(accounts, key=lambda x: x.get("email", "")):
        email = account.get("email")
        if not email:
            raise ValueError("Service account has no email")
        if account.get("projectId", project) != project:
            plan["blockers"].append("Service account inventory references another project: " + email)
            continue
        keys = g.json("iam", "service-accounts", "keys", "list", "--iam-account=" + email, "--managed-by=user")
        for key in sorted(keys, key=lambda x: x.get("name", "")):
            if action == "disable" and true(key.get("disabled")):
                continue
            name = key.get("name", "")
            match = re.fullmatch(r"projects/([^/]+)/serviceAccounts/([^/]+)/keys/([^/]+)", name)
            if not match:
                raise ValueError("Key response has an invalid resource name")
            key_project, key_account, _ = match.groups()
            if key_project != project:
                # APIs can identify the same project by its number. Resolve
                # that alias only when encountered; arbitrary projects and '-'
                # never authorize an operation on a different scope.
                if key_project.isdigit():
                    project_info = g.json("projects", "describe", project)
                    same_project = str(project_info.get("projectNumber", "")) == key_project
                else:
                    same_project = False
                if not same_project:
                    plan["blockers"].append("Key resource references another project: " + name)
                    continue
            identities = {email, account.get("uniqueId", ""), short_name(account.get("name", ""))} - {""}
            if key_account not in identities:
                plan["blockers"].append("Key resource does not belong to the listed service account: " + name)
                continue
            if key.get("keyType", "USER_MANAGED") != "USER_MANAGED":
                plan["blockers"].append("Refuse to disable a system-managed or unknown key: " + name)
                continue
            if name not in selected:
                plan["blockers"].append("Select key explicitly in remediation.iam.key_names: " + name)
                continue
            acknowledgment = "acknowledge_key_" + str(action)
            if settings.get(acknowledgment) is not True:
                plan["blockers"].append("Set remediation.iam.%s=true after reviewing workload credentials" % acknowledgment)
                continue
            _command(plan, project, str(action).capitalize() + " user-managed key " + name,
                     "iam", "service-accounts", "keys", str(action), name.rsplit("/", 1)[-1], "--iam-account=" + email)
    plan["notes"].append("Deleting a selected key is irreversible and affects workloads using it. Disabling is staged mitigation only: retained disabled user-managed keys still FAIL the strict no-user-managed-keys audit.")
    return _finish(plan)


def _binding_selections(settings: dict) -> list[dict]:
    selected = _selection(settings, "remove_bindings")
    for item in selected:
        if not isinstance(item, dict) or not isinstance(item.get("role"), str) or not isinstance(item.get("member"), str):
            raise ValueError("iam.remove_bindings entries require role and member strings")
        if "condition" not in item or (item["condition"] is not None and not isinstance(item["condition"], dict)):
            raise ValueError("Each IAM removal must specify condition as an exact object or null")
    return selected


def _iam_bindings(control: str, config: dict, g, project: str, workdir: Path) -> dict:
    plan = _result()
    selected = _binding_selections(_section(config, "iam"))
    policy = g.json("projects", "get-iam-policy", project)
    revised = deepcopy(policy)
    violations = []
    for index, binding in enumerate(policy.get("bindings", [])):
        role = binding.get("role", "")
        for member in binding.get("members", []):
            bad = ((control == "1.6" and member.startswith("serviceAccount:") and is_admin_role(role))
                   or (control == "1.7" and role in TOKEN_ROLES))
            if bad:
                violations.append((index, binding, member))
    if not violations:
        plan["notes"].append("No direct project IAM violation detected for this control")
        return plan
    if not policy.get("etag"):
        plan["blockers"].append("Project policy lacks etag; refuse a read-modify-write without concurrency protection")
    protected = _identity_members(g, plan)
    removed = []
    for index, binding, member in violations:
        selection = {"role": binding.get("role", ""), "member": member, "condition": binding.get("condition")}
        if selection not in selected:
            plan["blockers"].append("Select exact IAM binding in remediation.iam.remove_bindings: " + json.dumps(selection, sort_keys=True))
            continue
        if member in protected:
            plan["blockers"].append("Refuse to revoke the active or impersonated caller's grant: " + member)
            continue
        revised["bindings"][index]["members"].remove(member)
        removed.append(selection)
    revised["bindings"] = [b for b in revised.get("bindings", []) if b.get("members")]
    if removed and not plan["blockers"]:
        filename = _payload(workdir, "project_iam_%s.json" % control.replace(".", "_"), revised)
        _command(plan, project, "Remove selected direct project IAM grants: " + json.dumps(removed, sort_keys=True),
                 "projects", "set-iam-policy", project, filename)
    plan["notes"].append("Preserves unrelated grants, conditions, auditConfigs, version and etag; inherited/custom-role permissions are outside this change.")
    return _finish(plan)


def _instance_selections(settings: dict) -> set[tuple[str, str]]:
    selected = set()
    for item in _selection(settings, "instances"):
        if not isinstance(item, dict):
            raise ValueError("compute.instances entries require name and zone")
        name, zone = item.get("name", ""), item.get("zone", "")
        if not isinstance(name, str) or not isinstance(zone, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", name) or not re.fullmatch(r"[a-z][a-z0-9-]*", zone):
            raise ValueError("Instance selections require bare name and zone strings")
        selected.add((name, zone))
    return selected


def _compute(control: str, config: dict, g, project: str) -> dict:
    plan = _result()
    settings = _section(config, "compute")
    selected = _instance_selections(settings)
    project_metadata = {}
    if control == "4.3":
        info = g.json("compute", "project-info", "describe")
        project_metadata = {x.get("key"): str(x.get("value", "")) for x in info.get("commonInstanceMetadata", {}).get("items", [])}
    instances = g.json("compute", "instances", "list")
    for instance in sorted(instances, key=lambda x: (x.get("name", ""), x.get("zone", ""))):
        name, zone = instance.get("name", ""), short_name(instance.get("zone", ""))
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or not re.fullmatch(r"[a-z][a-z0-9-]*", zone):
            raise ValueError("Instance inventory lacks a valid name/zone")
        zone_project = re.search(r"(?:^|/)projects/([^/]+)/zones/", instance.get("zone", ""))
        if zone_project and zone_project.group(1) != project:
            plan["blockers"].append("Instance zone inventory references another project: " + name)
            continue
        info = g.json("compute", "instances", "describe", name, "--zone=" + zone)
        metadata = {x.get("key"): str(x.get("value", "")) for x in info.get("metadata", {}).get("items", [])}
        shield = info.get("shieldedInstanceConfig", {})
        interfaces = info.get("networkInterfaces", [])
        if control == "4.3":
            oslogin = metadata.get("enable-oslogin", project_metadata.get("enable-oslogin", "")).strip().lower() == "true"
            bad = not (oslogin or metadata.get("block-project-ssh-keys", "").strip().lower() == "true")
        elif control == "4.8":
            bad = not true(shield.get("enableVtpm")) or not true(shield.get("enableIntegrityMonitoring"))
        else:
            bad = any(nic.get("accessConfigs") or nic.get("ipv6AccessConfigs") or nic.get("externalIpv6") or nic.get("externalIPv6") for nic in interfaces)
        if not bad:
            continue
        label = name + " (" + zone + ")"
        if (name, zone) not in selected:
            plan["blockers"].append("Select instance explicitly in remediation.compute.instances: " + label)
            continue
        if control == "4.3":
            if settings.get("acknowledge_ssh_access_change") is not True:
                plan["blockers"].append("Set remediation.compute.acknowledge_ssh_access_change=true after verifying an alternate login method")
                continue
            _command(plan, project, "Block project-wide SSH keys on " + label,
                     "compute", "instances", "add-metadata", name, "--zone=" + zone, "--metadata=block-project-ssh-keys=TRUE")
        elif control == "4.8":
            if info.get("status") not in {"TERMINATED", "STOPPED"}:
                plan["blockers"].append("Stop instance through an approved maintenance process before Shielded VM changes: " + label)
                continue
            if not shield:
                plan["blockers"].append("Instance does not expose Shielded VM configuration; review image/machine support: " + label)
                continue
            _command(plan, project, "Enable Shielded VM vTPM and integrity monitoring on " + label,
                     "compute", "instances", "update", name, "--zone=" + zone,
                     "--shielded-vtpm", "--shielded-integrity-monitoring")
        else:
            if settings.get("acknowledge_external_ip_removal") is not True:
                plan["blockers"].append("Set remediation.compute.acknowledge_external_ip_removal=true after reviewing ingress, egress and IAP access")
                continue
            for nic in interfaces:
                if nic.get("ipv6AccessConfigs") or nic.get("externalIpv6") or nic.get("externalIPv6"):
                    plan["blockers"].append("External IPv6 requires an explicit network migration; automatic removal is unsupported: " + label)
                if nic.get("accessConfigs") and not nic.get("name"):
                    raise ValueError("Network interface name missing on " + label)
                for access in nic.get("accessConfigs", []):
                    if not access.get("name") or not isinstance(access["name"], str):
                        raise ValueError("External IPv4 access configuration lacks a name")
                    _command(plan, project, "Remove external IPv4 access config " + access["name"] + " on " + label + "/" + nic["name"],
                             "compute", "instances", "delete-access-config", name, "--zone=" + zone,
                             "--network-interface=" + nic["name"], "--access-config-name=" + access["name"])
    if control == "4.3":
        plan["notes"].append("Only instance block-project-ssh-keys metadata changes; instance SSH keys and all other metadata remain intact.")
    elif control == "4.8":
        plan["notes"].append("No automatic stop/start or image conversion; Secure Boot is preserved. Selected VMs must already be stopped.")
    else:
        plan["notes"].append("Removing IPv4 access configs can interrupt connections/Internet egress and release ephemeral addresses; static address reservations are not deleted.")
    return _finish(plan)


def _bucket_selections(settings: dict) -> set[str]:
    buckets = _selection(settings, "buckets")
    if any(not isinstance(x, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", x) for x in buckets):
        raise ValueError("storage.buckets must contain bare bucket names")
    return set(buckets)


def _remove_public(policy: dict) -> tuple[dict, list[dict]]:
    revised, removed = deepcopy(policy), []
    for binding in revised.get("bindings", []):
        public = [member for member in binding.get("members", []) if member in PUBLIC_MEMBERS]
        if public:
            removed.append({"role": binding.get("role", ""), "members": public, "condition": binding.get("condition")})
            binding["members"] = [member for member in binding["members"] if member not in PUBLIC_MEMBERS]
    revised["bindings"] = [b for b in revised.get("bindings", []) if b.get("members")]
    return revised, removed


def _storage(control: str, config: dict, g, project: str, workdir: Path) -> dict:
    plan = _result()
    settings = _section(config, "storage")
    selected = _bucket_selections(settings)
    buckets = g.json("storage", "buckets", "list")
    if control == "5.1":
        policy = g.json("projects", "get-iam-policy", project)
        revised, removed = _remove_public(policy)
        if removed:
            if settings.get("remove_project_public_bindings") is not True:
                plan["blockers"].append("Select project-level public IAM removal with remediation.storage.remove_project_public_bindings=true")
            elif settings.get("acknowledge_public_access_removal") is not True:
                plan["blockers"].append("Set remediation.storage.acknowledge_public_access_removal=true after reviewing public consumers")
            elif not policy.get("etag"):
                plan["blockers"].append("Project policy lacks etag; refuse unprotected IAM update")
            else:
                filename = _payload(workdir, "project_public_iam.json", revised)
                _command(plan, project, "Remove project public IAM members: " + json.dumps(removed, sort_keys=True),
                         "projects", "set-iam-policy", project, filename)
    for bucket in sorted(buckets, key=lambda x: x.get("name", "")):
        name = short_name(bucket.get("name", ""))
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", name):
            raise ValueError("Bucket inventory lacks a valid name")
        url = "gs://" + name
        info = g.json("storage", "buckets", "describe", url, "--raw")
        uniform = true(info.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled"))
        if control == "5.2":
            if uniform:
                continue
            if name not in selected:
                plan["blockers"].append("Select bucket explicitly in remediation.storage.buckets: " + name)
            elif settings.get("acknowledge_ubla_enable") is not True:
                plan["blockers"].append("Set remediation.storage.acknowledge_ubla_enable=true after reviewing ACL-based access")
            else:
                _command(plan, project, "Enable Uniform Bucket-Level Access on " + url,
                         "storage", "buckets", "update", url, "--uniform-bucket-level-access")
            continue
        policy = g.json("storage", "buckets", "get-iam-policy", url)
        revised, removed = _remove_public(policy)
        if not uniform:
            plan["blockers"].append("Enable UBLA via control 5.2 after reviewing ACL access before 5.1: " + name)
        if not removed:
            continue
        if name not in selected:
            plan["blockers"].append("Select public bucket explicitly in remediation.storage.buckets: " + name)
        elif settings.get("acknowledge_public_access_removal") is not True:
            plan["blockers"].append("Set remediation.storage.acknowledge_public_access_removal=true after reviewing public consumers")
        elif not policy.get("etag"):
            plan["blockers"].append("Bucket policy lacks etag; refuse unprotected IAM update: " + name)
        else:
            filename = _payload(workdir, "bucket_%s_iam.json" % name, revised)
            _command(plan, project, "Remove public IAM members on " + url + ": " + json.dumps(removed, sort_keys=True),
                     "storage", "buckets", "set-iam-policy", url, filename)
    if control == "5.1":
        plan["notes"].append("Removes only allUsers/allAuthenticatedUsers at explicitly selected bucket/project scopes, preserving conditions and other grants; inherited organization grants/object ACL migration are not changed.")
    else:
        plan["notes"].append("UBLA disables ACL-based access; after 90 consecutive days it cannot be disabled. No object ACLs are translated or deleted by this planner.")
    return _finish(plan)


def build_resource_plan(control: str, config: dict, g, workdir: Path) -> dict:
    """Collect a complete per-control plan without changing GCP resources."""
    project = config["project_id"]
    if control not in RESOURCE_CONTROLS:
        raise ValueError("Unsupported resource remediation control: " + control)
    if control == "1.5":
        return _keys(config, g, project)
    if control in {"1.6", "1.7"}:
        return _iam_bindings(control, config, g, project, workdir)
    if control.startswith("4."):
        return _compute(control, config, g, project)
    return _storage(control, config, g, project, workdir)
