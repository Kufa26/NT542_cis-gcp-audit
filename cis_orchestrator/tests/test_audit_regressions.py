"""Audit regressions using project fixtures; no network or cloud commands."""
import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from audit_engine import AuditEngine, is_admin_role
from remediation_logging import LOGGING_RULES


SA_EMAIL = "worker@demo-project.iam.gserviceaccount.com"


class FakeIAM:
    def __init__(self, bindings=None, keys=None):
        self.bindings = bindings or []
        self.keys = keys or []

    def json(self, *args):
        if args == ("iam", "service-accounts", "list"):
            return [{"email": SA_EMAIL}]
        if args[:4] == ("iam", "service-accounts", "keys", "list"):
            return copy.deepcopy(self.keys)
        if args == ("projects", "get-iam-policy", "demo-project"):
            return {"bindings": copy.deepcopy(self.bindings)}
        raise AssertionError("Unexpected cloud read: " + repr(args))


class FakeCompute:
    def __init__(self, interface):
        self.interface = interface

    def json(self, *args):
        if args == ("compute", "instances", "list"):
            return [{"name": "test-vm", "zone": "zones/us-central1-a"}]
        if args == ("compute", "project-info", "describe"):
            return {}
        if args == ("compute", "instances", "describe", "test-vm", "--zone=us-central1-a"):
            return {"metadata": {"items": [{"key": "block-project-ssh-keys", "value": "TRUE"}]},
                    "shieldedInstanceConfig": {"enableVtpm": True, "enableIntegrityMonitoring": True},
                    "networkInterfaces": [copy.deepcopy(self.interface)]}
        raise AssertionError("Unexpected cloud read: " + repr(args))


class FakeMonitoring:
    def __init__(self):
        self.metric = {"name": "cis_28_changes", "filter": LOGGING_RULES["2.8"]["filter"]}
        self.threshold = {
            "filter": 'metric.type="logging.googleapis.com/user/cis_28_changes"',
            "comparison": "COMPARISON_GT", "thresholdValue": 0, "duration": "0s",
            "aggregations": [{"alignmentPeriod": "60s", "perSeriesAligner": "ALIGN_SUM"}],
            "trigger": {"count": 1},
        }
        self.enabled = True
        self.channel = {"name": "projects/demo-project/notificationChannels/123", "enabled": True,
                        "verificationStatus": "VERIFIED"}
        self.channel_error = None
        self.linked_channels = [self.channel["name"]]

    def json(self, *args):
        if args == ("logging", "metrics", "list"):
            return [copy.deepcopy(self.metric)]
        if args == ("monitoring", "policies", "list"):
            return [{"enabled": self.enabled, "notificationChannels": copy.deepcopy(self.linked_channels),
                     "conditions": [{"conditionThreshold": copy.deepcopy(self.threshold)}]}]
        if args == ("beta", "monitoring", "channels", "list"):
            if self.channel_error:
                raise RuntimeError(self.channel_error)
            return [copy.deepcopy(self.channel)]
        raise AssertionError("Unexpected cloud read: " + repr(args))


class TestAuditRegressions(unittest.TestCase):
    def run_iam(self, **kwargs):
        with tempfile.TemporaryDirectory() as temp:
            engine = AuditEngine({"project_id": "demo-project"}, Path(temp))
            engine.g = FakeIAM(**kwargs)
            engine.iam()
            return engine.results

    def test_owner_editor_and_predefined_admin_grants_fail(self):
        for role in ("roles/owner", "roles/editor", "roles/compute.admin",
                     "roles/iam.serviceAccountAdmin", "roles/iam.serviceAccountKeyAdmin"):
            with self.subTest(role=role):
                results = self.run_iam(bindings=[{"role": role,
                                                 "members": ["serviceAccount:" + SA_EMAIL]}])
                self.assertEqual(results["1.6"].status, "FAIL")

    def test_reader_grant_does_not_count_as_admin(self):
        self.assertFalse(is_admin_role("roles/viewer"))
        self.assertFalse(is_admin_role("projects/demo-project/roles/AdminNamedCustomRole"))
        results = self.run_iam(bindings=[{"role": "roles/viewer",
                                         "members": ["serviceAccount:" + SA_EMAIL]}])
        self.assertEqual(results["1.6"].status, "PASS")

    def test_unknown_custom_role_requires_review(self):
        for role in ("projects/demo-project/roles/limited", "organizations/123/roles/limited"):
            with self.subTest(role=role):
                results = self.run_iam(bindings=[{"role": role,
                                                 "members": ["serviceAccount:" + SA_EMAIL]}])
                self.assertEqual(results["1.6"].status, "REVIEW")

    def test_definite_admin_violation_takes_precedence_over_custom_role(self):
        results = self.run_iam(bindings=[
            {"role": "projects/demo-project/roles/unknown", "members": ["serviceAccount:" + SA_EMAIL]},
            {"role": "roles/owner", "members": ["serviceAccount:" + SA_EMAIL]},
        ])
        self.assertEqual(results["1.6"].status, "FAIL")

    def test_disabled_keys_still_fail_and_report_inactive_count(self):
        for disabled in (True, "true", "TRUE"):
            with self.subTest(disabled=disabled):
                results = self.run_iam(keys=[{"name": "keys/disabled", "disabled": disabled}])
                result = results["1.5"]
                self.assertEqual(result.status, "FAIL")
                self.assertIn("User-managed keys: 1; active: 0; disabled: 1", result.detail)
                self.assertIn("disabled user-managed keys still count", result.scope)

    def test_active_key_still_fails_alongside_disabled_key(self):
        results = self.run_iam(keys=[{"name": "keys/disabled", "disabled": True},
                                    {"name": "keys/active", "disabled": "false"}])
        self.assertEqual(results["1.5"].status, "FAIL")
        self.assertIn("User-managed keys: 2; active: 1; disabled: 1", results["1.5"].detail)

    def test_missing_disabled_flag_is_treated_as_active(self):
        results = self.run_iam(keys=[{"name": "keys/active"}])
        self.assertEqual(results["1.5"].status, "FAIL")

    def test_ipv6_external_access_is_detected(self):
        for interface in ({"ipv6AccessConfigs": [{"externalIpv6": "2001:db8::1"}]},
                          {"externalIpv6": "2001:db8::1"},
                          {"externalIPv6": "2001:db8::1"},
                          {"accessConfigs": [{"natIP": "203.0.113.1"}]}):
            with self.subTest(interface=interface), tempfile.TemporaryDirectory() as temp:
                engine = AuditEngine({"project_id": "demo-project"}, Path(temp))
                engine.g = FakeCompute(interface)
                engine.compute()
                self.assertEqual(engine.results["4.9"].status, "FAIL")

    def test_internal_ipv6_does_not_count_as_external(self):
        with tempfile.TemporaryDirectory() as temp:
            engine = AuditEngine({"project_id": "demo-project"}, Path(temp))
            engine.g = FakeCompute({"ipv6Address": "fd20::1", "networkIP": "10.0.0.2"})
            engine.compute()
            self.assertEqual(engine.results["4.9"].status, "PASS")


class TestManagedLoggingAudit(unittest.TestCase):
    def setUp(self):
        self.g = FakeMonitoring()
        self.settings = {"enforce_managed_filters": True}

    def result(self):
        config = {"project_id": "demo-project", "logging_metrics": {"2.8": "cis_28_changes"},
                  "remediation": {"logging": copy.deepcopy(self.settings)}}
        with tempfile.TemporaryDirectory() as temp:
            engine = AuditEngine(config, Path(temp))
            engine.g = self.g
            engine.monitoring()
            return engine.results["2.8"]

    def test_canonical_managed_metric_and_threshold_pass(self):
        self.assertEqual(self.result().status, "PASS")

    def test_nonempty_dummy_filter_fails_managed_template_check(self):
        self.g.metric["filter"] = 'protoPayload.methodName="method"'
        result = self.result()
        self.assertEqual(result.status, "FAIL")
        self.assertIn("managed filter template", result.detail)

    def test_legacy_flag_false_preserves_presence_check(self):
        self.settings["enforce_managed_filters"] = False
        self.g.metric["filter"] = 'protoPayload.methodName="method"'
        self.g.threshold = {"filter": self.g.threshold["filter"]}
        self.assertEqual(self.result().status, "PASS")

    def test_wrong_alert_threshold_parameters_fail(self):
        original = copy.deepcopy(self.g.threshold)
        cases = [
            {"comparison": "COMPARISON_LT"}, {"thresholdValue": 1},
            {"thresholdValue": False}, {"thresholdValue": "0"}, {"duration": "300s"},
            {"aggregations": [{"alignmentPeriod": "60s", "perSeriesAligner": "ALIGN_MEAN"}]},
            {"aggregations": [{"alignmentPeriod": "300s", "perSeriesAligner": "ALIGN_SUM"}]},
            {"trigger": {"count": True}}, {"trigger": {"percent": 1}},
            {"filter": 'metric.type="logging.googleapis.com/user/cis_28_changes_other"'},
        ]
        for changes in cases:
            with self.subTest(changes=changes):
                self.g.threshold = {**copy.deepcopy(original), **changes}
                self.assertEqual(self.result().status, "FAIL")

    def test_missing_threshold_parameters_fail_instead_of_defaulting_to_pass(self):
        original = copy.deepcopy(self.g.threshold)
        for name in ("comparison", "thresholdValue", "duration", "aggregations", "trigger"):
            with self.subTest(missing=name):
                self.g.threshold = copy.deepcopy(original)
                del self.g.threshold[name]
                self.assertEqual(self.result().status, "FAIL")

    def test_configured_resource_types_must_match_reviewed_selector(self):
        self.settings["resource_types"] = {"2.8": ["global", "gce_firewall_rule"]}
        self.assertEqual(self.result().status, "FAIL")
        self.g.threshold["filter"] += ' AND (resource.type="gce_firewall_rule" OR resource.type="global")'
        self.assertEqual(self.result().status, "PASS")
        self.g.threshold["filter"] = self.g.threshold["filter"].replace('resource.type="global"', 'resource.type="gce_instance"')
        self.assertEqual(self.result().status, "FAIL")

    def test_string_false_enabled_alert_does_not_pass(self):
        self.g.enabled = "false"
        self.assertEqual(self.result().status, "FAIL")

    def test_disabled_metric_fails_strict_audit(self):
        for disabled in (True, "true"):
            with self.subTest(disabled=disabled):
                self.g.metric["disabled"] = disabled
                self.assertEqual(self.result().status, "FAIL")

    def test_disabled_unverified_or_unknown_channel_fails_strict_audit(self):
        original = copy.deepcopy(self.g.channel)
        for changes in ({"enabled": False}, {"enabled": "false"}, {"enabled": None},
                        {"verificationStatus": "UNVERIFIED"}, {"verificationStatus": "unknown"}):
            with self.subTest(changes=changes):
                self.g.channel = {**copy.deepcopy(original), **changes}
                self.assertEqual(self.result().status, "FAIL")

    def test_configured_channel_must_be_linked_and_eligible(self):
        self.settings["notification_channel"] = "projects/demo-project/notificationChannels/456"
        self.assertEqual(self.result().status, "FAIL")
        self.settings["notification_channel"] = self.g.channel["name"]
        self.assertEqual(self.result().status, "PASS")
        self.g.linked_channels = ["projects/demo-project/notificationChannels/456"]
        self.assertEqual(self.result().status, "FAIL")

    def test_channel_read_error_remains_review(self):
        self.g.channel_error = "PERMISSION_DENIED"
        self.assertEqual(self.result().status, "REVIEW")


if __name__ == "__main__":
    unittest.main()
