"""Offline tests for scope, ownership and monitoring preconditions."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from remediation_logging import LOGGING_RULES, build_logging_plan


class FakeLoggingCloud:
    def __init__(self):
        self.calls = []
        self.channel = {"name": "projects/demo-project/notificationChannels/123", "type": "email",
                        "enabled": True, "verificationStatus": "VERIFIED"}
        self.metrics = []
        self.policies = []

    def json(self, *args):
        self.calls.append(args)
        if args[:4] == ("beta", "monitoring", "channels", "describe"):
            return copy.deepcopy(self.channel)
        if args == ("logging", "metrics", "list"):
            return copy.deepcopy(self.metrics)
        if args == ("monitoring", "policies", "list"):
            return copy.deepcopy(self.policies)
        raise AssertionError("Unexpected read or mutation: " + repr(args))


class TestLoggingRemediation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)
        self.config = {
            "project_id": "demo-project",
            "logging_metrics": {c: "cis_" + c.replace(".", "") + "_changes" for c in LOGGING_RULES},
            "remediation": {"logging": {
                "notification_channel": "projects/demo-project/notificationChannels/123",
                "resource_types": {c: "gce_firewall_rule" for c in LOGGING_RULES},
            }},
        }
        self.g = FakeLoggingCloud()

    def plan(self, control="2.8"):
        return build_logging_plan(control, self.config, self.g, self.workdir)

    def test_all_six_controls_plan_only_the_selected_metric_and_policy(self):
        for control in LOGGING_RULES:
            with self.subTest(control=control):
                result = self.plan(control)
                self.assertEqual(result["blockers"], [])
                self.assertEqual(len(result["actions"]), 2)
                metric_action, alert_action = result["actions"]
                self.assertEqual(metric_action["argv"][4], self.config["logging_metrics"][control])
                self.assertIn("--project=demo-project", metric_action["argv"])
                self.assertEqual(alert_action["argv"][:4], ["gcloud", "monitoring", "policies", "create"])
                filename = next(a.split("=", 1)[1] for a in alert_action["argv"] if a.startswith("--policy-from-file="))
                policy = json.loads(Path(filename).read_text(encoding="utf-8"))
                threshold = policy["conditions"][0]["conditionThreshold"]
                self.assertIn('resource.type="gce_firewall_rule"', threshold["filter"])
                self.assertEqual(threshold["thresholdValue"], 0)
                self.assertEqual(policy["notificationChannels"], [self.g.channel["name"]])
        self.assertTrue(all(args[-1] != "create" for args in self.g.calls))

    def test_missing_channel_or_resource_type_blocks_before_reads(self):
        self.config["remediation"]["logging"] = {}
        result = self.plan()
        self.assertEqual(result["actions"], [])
        self.assertGreaterEqual(len(result["blockers"]), 2)
        self.assertEqual(self.g.calls, [])

    def test_foreign_channel_is_rejected(self):
        self.config["remediation"]["logging"]["notification_channel"] = "projects/another-project/notificationChannels/123"
        self.assertTrue(self.plan()["blockers"])
        self.assertEqual(self.g.calls, [])

    def test_disabled_and_unverified_channels_have_no_mutations(self):
        for changes in ({"enabled": False}, {"verificationStatus": "UNVERIFIED"}, {"verificationStatus": "unexpected"}):
            with self.subTest(changes=changes):
                self.g = FakeLoggingCloud()
                self.g.channel.update(changes)
                result = self.plan()
                self.assertTrue(result["blockers"])
                self.assertEqual(result["actions"], [])

    def test_verification_exempt_channel_is_accepted_without_assuming_delivery(self):
        self.g.channel["verificationStatus"] = "VERIFICATION_STATUS_UNSPECIFIED"
        result = self.plan()
        self.assertEqual(result["blockers"], [])
        self.assertEqual(len(result["actions"]), 2)
        self.assertTrue(any("exempt" in note and "delivery" in note for note in result["notes"]))

    def test_channel_without_enabled_evidence_is_rejected(self):
        del self.g.channel["enabled"]
        result = self.plan()
        self.assertTrue(result["blockers"])
        self.assertEqual(result["actions"], [])

    def test_descriptor_resource_mismatch_blocks_every_action(self):
        self.g.metrics = [{"name": "cis_28_changes", "filter": "wrong",
                           "metricDescriptor": {"monitoredResourceTypes": ["global"]}}]
        self.config["remediation"]["logging"]["existing_metrics"] = {"2.8": "cis_28_changes"}
        result = self.plan()
        self.assertTrue(any("not supported" in reason for reason in result["blockers"]))
        self.assertEqual(result["actions"], [])

    def test_wrong_existing_filter_requires_explicit_adoption_then_updates(self):
        self.g.metrics = [{"name": "cis_28_changes", "filter": "wrong"}]
        self.assertTrue(self.plan()["blockers"])
        self.config["remediation"]["logging"]["existing_metrics"] = {"2.8": "cis_28_changes"}
        result = self.plan()
        self.assertEqual(result["blockers"], [])
        self.assertEqual(result["actions"][0]["argv"][:5], ["gcloud", "logging", "metrics", "update", "cis_28_changes"])
        self.assertIn("--log-filter=" + LOGGING_RULES["2.8"]["filter"], result["actions"][0]["argv"])

    def test_distribution_metric_is_not_replaced_with_counter(self):
        self.g.metrics = [{"name": "cis_28_changes", "filter": "wrong",
                           "metricDescriptor": {"metricKind": "DELTA", "valueType": "DISTRIBUTION"}}]
        self.config["remediation"]["logging"]["existing_metrics"] = {"2.8": "cis_28_changes"}
        self.assertTrue(any("counter" in b for b in self.plan()["blockers"]))

    def test_disabled_metric_with_matching_filter_is_enabled_using_config_file(self):
        self.g.metrics = [{
            "name": "cis_28_changes", "filter": LOGGING_RULES["2.8"]["filter"], "disabled": True,
            "description": "NT542 managed CIS 2.8: Firewall rule changes", "createTime": "old", "updateTime": "old",
            "metricDescriptor": {"name": "server-owned", "type": "server-owned", "description": "server-owned",
                                 "metricKind": "DELTA", "valueType": "INT64", "unit": "1",
                                 "labels": [{"key": "actor", "valueType": "STRING"}], "monitoredResourceTypes": ["gce_firewall_rule"]},
            "labelExtractors": {"actor": "EXTRACT(protoPayload.authenticationInfo.principalEmail)"},
        }]
        result = self.plan()
        self.assertEqual(result["blockers"], [])
        action = result["actions"][0]
        self.assertIn("Enable and update", action["description"])
        self.assertIn("--config-from-file=" + str(self.workdir / "metric_2_8.json"), action["argv"])
        self.assertFalse(any(arg.startswith("--log-filter=") for arg in action["argv"]))
        payload = json.loads((self.workdir / "metric_2_8.json").read_text(encoding="utf-8"))
        self.assertIs(payload["disabled"], False)
        self.assertEqual(payload["labelExtractors"], self.g.metrics[0]["labelExtractors"])
        self.assertEqual(payload["metricDescriptor"]["labels"], self.g.metrics[0]["metricDescriptor"]["labels"])
        self.assertNotIn("createTime", payload)
        self.assertNotIn("name", payload["metricDescriptor"])
        self.assertNotIn("monitoredResourceTypes", payload["metricDescriptor"])

    def test_unowned_disabled_metric_requires_adoption_even_with_matching_filter(self):
        self.g.metrics = [{"name": "cis_28_changes", "filter": LOGGING_RULES["2.8"]["filter"], "disabled": True}]
        result = self.plan()
        self.assertTrue(any("explicitly select" in b for b in result["blockers"]))
        self.assertEqual(result["actions"], [])

    def test_explicitly_adopted_policy_retains_identity_labels_and_settings(self):
        policy_name = "projects/demo-project/alertPolicies/42"
        self.g.policies = [{"name": policy_name, "displayName": "Legacy alert", "enabled": False,
                            "creationRecord": {"mutateTime": "old"}, "mutationRecord": {"mutateTime": "old"},
                            "userLabels": {"team": "security"}, "alertStrategy": {"autoClose": "3600s"},
                            "conditions": [{"name": policy_name + "/conditions/99"}]}]
        self.config["remediation"]["logging"]["existing_alerts"] = {"2.8": policy_name}
        result = self.plan()
        self.assertEqual(result["blockers"], [])
        action = result["actions"][-1]
        self.assertEqual(action["argv"][:5], ["gcloud", "monitoring", "policies", "update", policy_name])
        payload = json.loads((self.workdir / "alert_policy_2_8.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["name"], policy_name)
        self.assertEqual(payload["conditions"][0]["name"], policy_name + "/conditions/99")
        self.assertEqual(payload["userLabels"], {"team": "security", "nt542_cis": "2_8"})
        self.assertNotIn("mutationRecord", payload)
        self.assertNotIn("creationRecord", payload)
        self.assertEqual(payload["alertStrategy"]["autoClose"], "3600s")

    def test_duplicate_managed_policies_block_without_changing_metric(self):
        self.g.policies = [{"name": "projects/demo-project/alertPolicies/" + n,
                            "userLabels": {"nt542_cis": "2_8"}} for n in ("1", "2")]
        result = self.plan()
        self.assertTrue(any("Multiple managed" in b for b in result["blockers"]))
        self.assertEqual(result["actions"], [])

    def test_another_control_policy_cannot_be_adopted(self):
        name = "projects/demo-project/alertPolicies/1"
        self.g.policies = [{"name": name, "userLabels": {"nt542_cis": "2_9"}}]
        self.config["remediation"]["logging"]["existing_alerts"] = {"2.8": name}
        self.assertTrue(any("different CIS" in b for b in self.plan()["blockers"]))

    def test_second_plan_is_idempotent_when_managed_state_matches(self):
        self.plan()
        payload = json.loads((self.workdir / "alert_policy_2_8.json").read_text(encoding="utf-8"))
        payload["name"] = "projects/demo-project/alertPolicies/42"
        self.g.policies = [payload]
        self.g.metrics = [{"name": "cis_28_changes", "filter": LOGGING_RULES["2.8"]["filter"]}]
        result = self.plan()
        self.assertEqual(result["blockers"], [])
        self.assertEqual(result["actions"], [])

    def test_owner_filter_covers_ownership_text_and_groups_owner_binding_changes(self):
        log_filter = LOGGING_RULES["2.5"]["filter"]
        self.assertTrue(log_filter.startswith('protoPayload.serviceName="cloudresourcemanager.googleapis.com" AND ('))
        self.assertIn("(ProjectOwnership OR projectOwnerInvitee)", log_filter)
        self.assertIn('protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner"', log_filter)
        self.assertIn('protoPayload.metadata.policyDelta.bindingDeltas.role="roles/owner"', log_filter)
        self.assertIn('(?i)(^|[.])setiampolicy$', log_filter)

    def test_multiple_resource_types_are_explicitly_grouped_and_validated(self):
        self.config["remediation"]["logging"]["resource_types"]["2.8"] = ["gce_firewall_rule", "global"]
        result = self.plan()
        self.assertEqual(result["blockers"], [])
        payload = json.loads((self.workdir / "alert_policy_2_8.json").read_text(encoding="utf-8"))
        self.assertIn('AND (resource.type="gce_firewall_rule" OR resource.type="global")', payload["conditions"][0]["conditionThreshold"]["filter"])
        self.g.metrics = [{"name": "cis_28_changes", "filter": LOGGING_RULES["2.8"]["filter"],
                           "metricDescriptor": {"monitoredResourceTypes": ["global"]}}]
        self.assertTrue(any("not supported" in b for b in self.plan()["blockers"]))

    def test_multi_condition_policy_is_not_overwritten(self):
        name = "projects/demo-project/alertPolicies/42"
        self.g.policies = [{"name": name, "conditions": [{"displayName": "Unrelated"}, {"displayName": "CIS"}]}]
        self.config["remediation"]["logging"]["existing_alerts"] = {"2.8": name}
        result = self.plan()
        self.assertTrue(any("multiple conditions" in b for b in result["blockers"]))
        self.assertEqual(result["actions"], [])


if __name__ == "__main__":
    unittest.main()
