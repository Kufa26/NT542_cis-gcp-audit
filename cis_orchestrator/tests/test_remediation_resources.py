"""Offline coverage of resource scope, conditional IAM and disruptive changes."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from remediation_resources import build_resource_plan


class Inventory:
    def __init__(self):
        self.accounts = [{"email": "worker@demo-project.iam.gserviceaccount.com"}]
        self.keys = []
        self.policy = {"etag": "current-etag", "version": 3, "bindings": []}
        self.instances = []
        self.vm = {}
        self.project_metadata = {}
        self.buckets = []
        self.bucket_info = {}
        self.bucket_policy = {}
        self.active = "operator@example.com"
        self.impersonated = ""
        self.calls = []

    def json(self, *args):
        self.calls.append(args)
        if args == ("iam", "service-accounts", "list"):
            return deepcopy(self.accounts)
        if args[:4] == ("iam", "service-accounts", "keys", "list"):
            return deepcopy(self.keys)
        if args == ("projects", "get-iam-policy", "demo-project"):
            return deepcopy(self.policy)
        if args == ("projects", "describe", "demo-project"):
            return {"projectId": "demo-project", "projectNumber": "123456789"}
        if args == ("auth", "list", "--filter=status:ACTIVE"):
            return [{"account": self.active, "status": "ACTIVE"}] if self.active else []
        if args == ("config", "list"):
            return {"core": {"account": self.active}, "auth": {"impersonate_service_account": self.impersonated}}
        if args == ("compute", "project-info", "describe"):
            return {"commonInstanceMetadata": {"items": [{"key": k, "value": v} for k, v in self.project_metadata.items()]}}
        if args == ("compute", "instances", "list"):
            return deepcopy(self.instances)
        if args[:3] == ("compute", "instances", "describe"):
            return deepcopy(self.vm[(args[3], args[4].removeprefix("--zone="))])
        if args == ("storage", "buckets", "list"):
            return deepcopy(self.buckets)
        if args[:3] == ("storage", "buckets", "describe"):
            return deepcopy(self.bucket_info[args[3]])
        if args[:3] == ("storage", "buckets", "get-iam-policy"):
            return deepcopy(self.bucket_policy[args[3]])
        raise AssertionError("Unexpected READ: " + repr(args))


class TestResourcePlans(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.config = {"project_id": "demo-project", "remediation": {}}
        self.g = Inventory()

    def plan(self, control):
        result = build_resource_plan(control, self.config, self.g, self.folder)
        for action in result["actions"]:
            self.assertEqual(action["argv"][0], "gcloud")
            self.assertIn("--project=demo-project", action["argv"])
            self.assertIn("--quiet", action["argv"])
        return result

    def add_vm(self, name="target", zone="us-central1-a", **changes):
        info = {"name": name, "status": "TERMINATED", "metadata": {"items": []},
                "shieldedInstanceConfig": {"enableVtpm": False, "enableIntegrityMonitoring": False},
                "networkInterfaces": []}
        info.update(changes)
        self.g.instances.append({"name": name, "zone": "projects/demo-project/zones/" + zone})
        self.g.vm[(name, zone)] = info
        return info

    def select_vm(self, name="target", zone="us-central1-a", **settings):
        self.config["remediation"]["compute"] = {"instances": [{"name": name, "zone": zone}], **settings}

    def add_bucket(self, name="lab-bucket", uniform=True, bindings=None):
        url = "gs://" + name
        self.g.buckets.append({"name": name})
        self.g.bucket_info[url] = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": uniform}}}
        self.g.bucket_policy[url] = {"etag": "bucket-etag", "version": 3, "bindings": bindings or []}

    def test_key_action_must_be_explicit_and_all_keys_selected(self):
        name = "projects/demo-project/serviceAccounts/worker@demo-project.iam.gserviceaccount.com/keys/123"
        self.g.keys = [{"name": name, "keyType": "USER_MANAGED"}]
        self.config["remediation"]["iam"] = {"key_names": [name], "acknowledge_key_delete": True}
        result = self.plan("1.5")
        self.assertTrue(result["blockers"])
        self.assertFalse(result["actions"])
        self.config["remediation"]["iam"]["key_action"] = "delete"
        self.g.keys.append({"name": name + "456", "keyType": "USER_MANAGED"})
        result = self.plan("1.5")
        self.assertTrue(any("456" in b for b in result["blockers"]))
        self.assertFalse(result["actions"])

    def test_key_disable_is_reversible_staged_action(self):
        name = "projects/demo-project/serviceAccounts/worker@demo-project.iam.gserviceaccount.com/keys/123"
        self.g.keys = [{"name": name, "keyType": "USER_MANAGED"}]
        self.config["remediation"]["iam"] = {
            "key_names": [name], "key_action": "disable", "acknowledge_key_disable": True}
        result = self.plan("1.5")
        self.assertFalse(result["blockers"])
        self.assertEqual(result["actions"][0]["argv"][4:6], ["disable", "123"])
        self.assertIn("still FAIL", result["notes"][0])
        self.g.keys[0]["disabled"] = True
        self.assertFalse(self.plan("1.5")["actions"])

    def test_key_delete_includes_retained_disabled_keys_only_after_ack(self):
        name = "projects/demo-project/serviceAccounts/worker@demo-project.iam.gserviceaccount.com/keys/123"
        self.g.keys = [{"name": name, "keyType": "USER_MANAGED", "disabled": True}]
        self.config["remediation"]["iam"] = {"key_names": [name], "key_action": "delete"}
        self.assertFalse(self.plan("1.5")["actions"])
        self.config["remediation"]["iam"]["acknowledge_key_delete"] = True
        result = self.plan("1.5")
        self.assertFalse(result["blockers"])
        self.assertIn("delete", result["actions"][0]["argv"])

    def test_system_key_never_selected_for_mutation(self):
        name = "projects/demo-project/serviceAccounts/worker@demo-project.iam.gserviceaccount.com/keys/123"
        self.g.keys = [{"name": name, "keyType": "SYSTEM_MANAGED"}]
        self.config["remediation"]["iam"] = {
            "key_names": [name], "key_action": "delete", "acknowledge_key_delete": True}
        result = self.plan("1.5")
        self.assertFalse(result["actions"])
        self.assertIn("system-managed", result["blockers"][0])

    def test_key_resource_project_and_account_must_match_inventory(self):
        for name in [
            "projects/foreign-project/serviceAccounts/worker@demo-project.iam.gserviceaccount.com/keys/123",
            "projects/987654321/serviceAccounts/worker@demo-project.iam.gserviceaccount.com/keys/123",
            "projects/demo-project/serviceAccounts/other@demo-project.iam.gserviceaccount.com/keys/123",
        ]:
            with self.subTest(name=name):
                self.g.keys = [{"name": name, "keyType": "USER_MANAGED"}]
                self.config["remediation"]["iam"] = {
                    "key_names": [name], "key_action": "delete", "acknowledge_key_delete": True}
                result = self.plan("1.5")
                self.assertFalse(result["actions"])
                self.assertTrue(result["blockers"])

    def test_key_numeric_project_and_unique_account_id_resolve_to_same_project(self):
        name = "projects/123456789/serviceAccounts/555555555/keys/123"
        self.g.accounts[0]["uniqueId"] = "555555555"
        self.g.keys = [{"name": name, "keyType": "USER_MANAGED"}]
        self.config["remediation"]["iam"] = {
            "key_names": [name], "key_action": "delete", "acknowledge_key_delete": True}
        result = self.plan("1.5")
        self.assertFalse(result["blockers"])
        self.assertEqual(len(result["actions"]), 1)

    def test_owner_removal_preserves_etag_conditions_and_unrelated_members(self):
        member = "serviceAccount:worker@demo-project.iam.gserviceaccount.com"
        condition = {"title": "expires", "expression": 'request.time < timestamp("2030-01-01T00:00:00Z")'}
        self.g.policy = {"etag": "etag-123", "version": 3, "auditConfigs": [{"service": "allServices"}], "bindings": [
            {"role": "roles/owner", "members": [member, "user:admin@example.com"], "condition": condition},
            {"role": "roles/viewer", "members": [member]},
        ]}
        original = deepcopy(self.g.policy)
        self.config["remediation"]["iam"] = {"remove_bindings": [{"role": "roles/owner", "member": member, "condition": condition}]}
        result = self.plan("1.6")
        self.assertFalse(result["blockers"])
        self.assertEqual(len(result["actions"]), 1)
        payload = json.loads(Path(result["actions"][0]["argv"][4]).read_text())
        self.assertEqual(payload["etag"], "etag-123")
        self.assertEqual(payload["version"], 3)
        self.assertEqual(payload["auditConfigs"], original["auditConfigs"])
        self.assertEqual(payload["bindings"][0]["condition"], condition)
        self.assertEqual(payload["bindings"][0]["members"], ["user:admin@example.com"])
        self.assertEqual(payload["bindings"][1], original["bindings"][1])
        self.assertEqual(self.g.policy, original)

    def test_binding_condition_must_match_exactly(self):
        member = "serviceAccount:worker@demo-project.iam.gserviceaccount.com"
        self.g.policy["bindings"] = [{"role": "roles/editor", "members": [member], "condition": {"title": "scope", "expression": "true"}}]
        self.config["remediation"]["iam"] = {"remove_bindings": [{"role": "roles/editor", "member": member, "condition": None}]}
        result = self.plan("1.6")
        self.assertFalse(result["actions"])
        self.assertIn("Select exact", result["blockers"][0])

    def test_current_caller_and_impersonated_caller_are_protected(self):
        role = "roles/iam.serviceAccountTokenCreator"
        for member in ["user:operator@example.com", "serviceAccount:impersonated@demo-project.iam.gserviceaccount.com"]:
            with self.subTest(member=member):
                self.g.impersonated = "impersonated@demo-project.iam.gserviceaccount.com"
                self.g.policy["bindings"] = [{"role": role, "members": [member]}]
                self.config["remediation"]["iam"] = {"remove_bindings": [{"role": role, "member": member, "condition": None}]}
                result = self.plan("1.7")
                self.assertFalse(result["actions"])
                self.assertTrue(any("caller" in b for b in result["blockers"]))

    def test_iam_requires_etag_and_complete_selection(self):
        role, member = "roles/iam.serviceAccountUser", "user:other@example.com"
        self.g.policy = {"bindings": [{"role": role, "members": [member]}]}
        self.config["remediation"]["iam"] = {"remove_bindings": [{"role": role, "member": member, "condition": None}]}
        self.assertFalse(self.plan("1.7")["actions"])
        self.g.policy["etag"] = "current"
        result = self.plan("1.7")
        self.assertFalse(result["blockers"])
        payload = json.loads(Path(result["actions"][0]["argv"][4]).read_text())
        self.assertEqual(payload["bindings"], [])

    def test_payload_write_error_stops_planning(self):
        member = "serviceAccount:worker@demo-project.iam.gserviceaccount.com"
        self.g.policy["bindings"] = [{"role": "roles/owner", "members": [member]}]
        self.config["remediation"]["iam"] = {"remove_bindings": [{"role": "roles/owner", "member": member, "condition": None}]}
        with patch.object(Path, "write_text", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.plan("1.6")

    def test_compute_scope_includes_zone_and_blocks_unselected_violation(self):
        self.add_vm(name="same", zone="us-central1-a")
        self.add_vm(name="same", zone="us-central1-b")
        self.select_vm(name="same", zone="us-central1-a", acknowledge_ssh_access_change=True)
        result = self.plan("4.3")
        self.assertFalse(result["actions"])
        self.assertTrue(any("us-central1-b" in b for b in result["blockers"]))

    def test_instance_foreign_project_zone_is_blocked(self):
        self.add_vm()
        self.g.instances[0]["zone"] = "projects/foreign-project/zones/us-central1-a"
        self.select_vm(acknowledge_ssh_access_change=True)
        result = self.plan("4.3")
        self.assertFalse(result["actions"])
        self.assertTrue(any("another project" in b for b in result["blockers"]))

    def test_ssh_metadata_keeps_unrelated_metadata_and_honors_effective_oslogin(self):
        self.add_vm(metadata={"items": [{"key": "startup-script", "value": "echo hello"}]})
        self.select_vm(acknowledge_ssh_access_change=True)
        result = self.plan("4.3")
        self.assertFalse(result["blockers"])
        argv = result["actions"][0]["argv"]
        self.assertIn("add-metadata", argv)
        self.assertIn("--metadata=block-project-ssh-keys=TRUE", argv)
        self.assertIn("--zone=us-central1-a", argv)
        self.g.project_metadata["enable-oslogin"] = "TRUE"
        self.assertFalse(self.plan("4.3")["actions"])

    def test_shielded_changes_require_stopped_vm_and_preserve_secure_boot(self):
        info = self.add_vm(status="RUNNING")
        self.select_vm()
        result = self.plan("4.8")
        self.assertFalse(result["actions"])
        self.assertTrue(any("Stop instance" in b for b in result["blockers"]))
        info["status"] = "TERMINATED"
        result = self.plan("4.8")
        self.assertFalse(result["blockers"])
        argv = result["actions"][0]["argv"]
        self.assertIn("--shielded-vtpm", argv)
        self.assertIn("--shielded-integrity-monitoring", argv)
        self.assertFalse(any("secure-boot" in x for x in argv))
        self.assertFalse(any("stop" == x or "start" == x for x in argv))

    def test_external_ipv4_removal_requires_ack_and_names_each_interface(self):
        self.add_vm(networkInterfaces=[
            {"name": "nic0", "accessConfigs": [{"name": "External NAT", "type": "ONE_TO_ONE_NAT"}]},
            {"name": "nic1", "accessConfigs": [{"name": "other"}]},
        ])
        self.select_vm()
        self.assertFalse(self.plan("4.9")["actions"])
        self.config["remediation"]["compute"]["acknowledge_external_ip_removal"] = True
        result = self.plan("4.9")
        self.assertFalse(result["blockers"])
        self.assertEqual(len(result["actions"]), 2)
        self.assertIn("--access-config-name=External NAT", result["actions"][0]["argv"])
        self.assertIn("--network-interface=nic1", result["actions"][1]["argv"])

    def test_external_ipv6_blocks_whole_plan(self):
        self.add_vm(networkInterfaces=[{"name": "nic0", "accessConfigs": [{"name": "External NAT"}],
                                        "ipv6AccessConfigs": [{"name": "external-v6"}]}])
        self.select_vm(acknowledge_external_ip_removal=True)
        result = self.plan("4.9")
        self.assertFalse(result["actions"])
        self.assertTrue(any("IPv6" in b for b in result["blockers"]))

    def test_external_ipv6_direct_fields_also_block(self):
        for field in ["externalIpv6", "externalIPv6"]:
            with self.subTest(field=field):
                self.g.instances = []
                self.add_vm(networkInterfaces=[{"name": "nic0", field: "2001:db8::1"}])
                self.select_vm(acknowledge_external_ip_removal=True)
                result = self.plan("4.9")
                self.assertFalse(result["actions"])
                self.assertTrue(any("IPv6" in b for b in result["blockers"]))

    def test_bucket_public_removal_preserves_conditions_and_other_members(self):
        condition = {"title": "limited", "expression": "true"}
        self.add_bucket(bindings=[{"role": "roles/storage.objectViewer", "members": ["allUsers", "user:reader@example.com"], "condition": condition}])
        self.config["remediation"]["storage"] = {"buckets": ["lab-bucket"], "acknowledge_public_access_removal": True}
        result = self.plan("5.1")
        self.assertFalse(result["blockers"])
        payload = json.loads(Path(result["actions"][0]["argv"][5]).read_text())
        self.assertEqual(payload["etag"], "bucket-etag")
        self.assertEqual(payload["version"], 3)
        self.assertEqual(payload["bindings"][0]["condition"], condition)
        self.assertEqual(payload["bindings"][0]["members"], ["user:reader@example.com"])

    def test_public_project_grants_need_distinct_selection_and_ubla_prerequisite(self):
        self.g.policy["bindings"] = [{"role": "roles/storage.objectViewer", "members": ["allAuthenticatedUsers"]}]
        self.add_bucket(uniform=False)
        self.config["remediation"]["storage"] = {"buckets": ["lab-bucket"], "acknowledge_public_access_removal": True}
        result = self.plan("5.1")
        self.assertFalse(result["actions"])
        self.assertTrue(any("project-level" in b for b in result["blockers"]))
        self.assertTrue(any("UBLA" in b for b in result["blockers"]))
        self.config["remediation"]["storage"]["remove_project_public_bindings"] = True
        self.g.bucket_info["gs://lab-bucket"]["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"] = True
        result = self.plan("5.1")
        self.assertFalse(result["blockers"])
        self.assertEqual(result["actions"][0]["argv"][1:3], ["projects", "set-iam-policy"])

    def test_ubla_requires_explicit_bucket_and_acknowledgment(self):
        self.add_bucket(uniform=False)
        self.config["remediation"]["storage"] = {"buckets": ["lab-bucket"]}
        self.assertFalse(self.plan("5.2")["actions"])
        self.config["remediation"]["storage"]["acknowledge_ubla_enable"] = True
        result = self.plan("5.2")
        self.assertFalse(result["blockers"])
        self.assertIn("--uniform-bucket-level-access", result["actions"][0]["argv"])
        self.assertIn("90", result["notes"][0])
        self.add_bucket(name="another-bucket", uniform=False)
        self.assertFalse(self.plan("5.2")["actions"])


if __name__ == "__main__":
    unittest.main()
