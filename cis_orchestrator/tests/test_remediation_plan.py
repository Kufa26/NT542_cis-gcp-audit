"""Offline contract tests for reviewed plans and the apply boundary."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main as app
import remediation as rm
from audit_engine import Result


class FakeReader:
    def __init__(self, value=1):
        self.value = value

    def json(self, *args):
        return {"etag": str(self.value)}


def fake_builder(control, config, g, workdir):
    policy = g.json("projects", "get-iam-policy", config["project_id"])
    payload = workdir / "policy.json"
    payload.write_text(json.dumps(policy), encoding="utf-8")
    return {"actions": [{
        "description": "Apply reviewed policy",
        "argv": ["gcloud", "projects", "set-iam-policy", config["project_id"], str(payload),
                 "--project=" + config["project_id"], "--quiet"],
    }], "blockers": [], "notes": []}


class TestReviewedPlans(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = {"project_id": "demo-project", "controls": ["1.6"]}
        self.builder = patch("remediation_resources.build_resource_plan", side_effect=fake_builder)
        self.builder.start()
        self.addCleanup(self.builder.stop)

    def plan(self, name="plan", reader=None):
        folder = self.root / name
        result = rm.build_plan(self.config, "1.6", folder, reader or FakeReader())
        return result, folder / "plan.json"

    def apply(self, plan, path, **kwargs):
        return rm.apply_reviewed_plan(self.config, path, plan["plan_id"], "1.6", "demo-project", **kwargs)

    def test_preview_never_executes_actions_and_digest_is_path_independent(self):
        with patch.object(rm.subprocess, "run") as execute:
            first, _ = self.plan("first")
            second, _ = self.plan("second")
        execute.assert_not_called()
        self.assertEqual(first, second)
        self.assertIn("{payload_dir}", first["actions"][0]["argv"][4])

    def test_apply_rebuilds_plan_and_uses_fresh_payload(self):
        plan, path = self.plan()
        def run(argv, **kwargs):
            self.assertEqual(json.loads(Path(argv[4]).read_text()), {"etag": "1"})
            self.assertNotIn(str(path.parent / "payloads"), argv[4])
            self.assertNotIn("shell", kwargs)
            return SimpleNamespace(returncode=0, stdout="updated", stderr="")
        count = self.apply(plan, path, client=FakeReader(), runner=run, audit_check=lambda _: "FAIL")
        self.assertEqual(count, 1)
        record = json.loads((path.parent / "execution.json").read_text())
        self.assertEqual(record["status"], "completed")

    def test_live_state_drift_blocks_every_mutation(self):
        plan, path = self.plan()
        runner = unittest.mock.Mock()
        with self.assertRaisesRegex(ValueError, "Live state changed"):
            self.apply(plan, path, client=FakeReader(2), runner=runner, audit_check=lambda _: "FAIL")
        runner.assert_not_called()

    def test_payload_tampering_is_rejected(self):
        plan, path = self.plan()
        (path.parent / "payloads" / "policy.json").write_text('{}')
        with self.assertRaisesRegex(ValueError, "Payload changed"):
            self.apply(plan, path)

    def test_plan_tampering_is_rejected_even_if_commands_look_valid(self):
        plan, path = self.plan()
        edited = copy.deepcopy(plan)
        edited["actions"][0]["description"] = "Different change"
        path.write_text(json.dumps(edited))
        with self.assertRaisesRegex(ValueError, "Plan changed"):
            self.apply(plan, path)

    def test_configuration_drift_is_rejected(self):
        plan, path = self.plan()
        self.config["remediation"] = {"iam": {"remove_bindings": []}}
        with self.assertRaisesRegex(ValueError, "Configuration changed"):
            self.apply(plan, path)

    def test_pass_review_error_and_na_never_execute(self):
        plan, path = self.plan()
        for status in ["PASS", "REVIEW", "ERROR", "N/A"]:
            with self.subTest(status=status):
                runner = unittest.mock.Mock()
                with self.assertRaisesRegex(ValueError, "not FAIL"):
                    self.apply(plan, path, client=FakeReader(), runner=runner,
                               audit_check=lambda _: status)
                runner.assert_not_called()

    def test_failed_action_logs_status_and_stops(self):
        plan, path = self.plan()
        runner = unittest.mock.Mock(return_value=SimpleNamespace(returncode=1, stdout="", stderr="denied"))
        with self.assertRaisesRegex(RuntimeError, "Action 1 failed"):
            self.apply(plan, path, client=FakeReader(), runner=runner, audit_check=lambda _: "FAIL")
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(json.loads((path.parent / "execution.json").read_text())["status"], "failed")

    def test_cross_project_action_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "configured Project"):
            rm.validate_action({"argv": ["gcloud", "services", "enable", "x",
                                         "--project=other", "--quiet"]}, "demo-project")

    def test_config_maps_all_18_controls_to_existing_playbooks(self):
        config = json.loads((app.HERE / "config.json").read_text())
        self.assertEqual(set(config["controls"]), set(config["playbooks"]))
        self.assertEqual(len(rm.PLANNED_CONTROLS), 14)
        for relative in config["playbooks"].values():
            self.assertTrue((app.HERE / relative).is_file(), relative)


class FakeProcess:
    def __init__(self, *args, **kwargs):
        self.stdout = iter(["PLAY [offline]\n"])

    def wait(self):
        return 0


class TestPlannedOrchestration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.pb = self.base / "play.yml"
        self.pb.write_text("---\n- hosts: localhost\n  tasks: []\n")
        self.config = {"project_id": "demo-project", "controls": ["1.6"]}
        self.args = SimpleNamespace(control="1.6", apply=True, reason="Approved lab change")
        self.plan = {"plan_id": "a" * 64, "actions": [{"description": "x"}], "blockers": []}

    def test_declined_confirmation_never_starts_ansible(self):
        with patch.object(app, "audit", return_value=[Result("1.6", "FAIL", "bad")]), \
             patch.object(app, "build_plan", return_value=self.plan), \
             patch.object(app, "show_plan"), \
             patch.object(app.shutil, "which", return_value="ansible-playbook"), \
             patch("builtins.input", return_value="NO"), \
             patch.object(app.subprocess, "Popen") as execute:
            self.assertEqual(app.planned_remediation(self.args, self.config, self.base, self.pb), 2)
        execute.assert_not_called()

    def test_control_excluded_from_audit_is_rejected_before_execution(self):
        config = dict(self.config, controls=["1.5"], playbooks={"1.6": str(self.pb)})
        with patch.object(app, "audit") as audit:
            with self.assertRaisesRegex(ValueError, "config.controls"):
                app.guarded_remediation(self.args, config, self.base)
        audit.assert_not_called()

    def test_interrupt_terminates_ansible_process(self):
        def interrupted_output():
            raise KeyboardInterrupt()
            yield "unreachable"
        process = unittest.mock.Mock()
        process.stdout = interrupted_output()
        process.poll.return_value = None
        process.pid = 9876
        with patch.object(app.subprocess, "Popen", return_value=process), \
             patch.object(app.os, "killpg", create=True) as kill_group:
            with self.assertRaises(KeyboardInterrupt):
                app.run_playbook(["ansible-playbook", "offline.yml"], self.base / "interrupt.log")
        if app.os.name == "nt":
            process.terminate.assert_called_once()
        else:
            kill_group.assert_called_once_with(process.pid, app.signal.SIGTERM)
        process.wait.assert_called_once_with(timeout=5)

    def test_applied_plan_supplies_control_digest_and_reaudits(self):
        with patch.object(app, "audit", side_effect=[
                [Result("1.6", "FAIL", "before")], [Result("1.6", "PASS", "after")]]) as audit, \
             patch.object(app, "build_plan", return_value=self.plan), \
             patch.object(app, "show_plan"), \
             patch.object(app.shutil, "which", return_value="ansible-playbook"), \
             patch("builtins.input", return_value="APPLY 1.6 demo-project " + "a" * 12), \
             patch.object(app.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="ok", stderr="")), \
             patch.object(app.subprocess, "Popen", side_effect=FakeProcess):
            self.assertEqual(app.planned_remediation(self.args, self.config, self.base, self.pb), 0)
        self.assertEqual([call.args[2] for call in audit.call_args_list], ["before_apply", "after_apply"])
        variables = json.loads((self.base / "ansible_vars.json").read_text())
        self.assertEqual(variables["remediation_control"], "1.6")
        self.assertEqual(variables["remediation_expected_plan"], "a" * 64)
        self.assertTrue(variables["approve_change"])


if __name__ == "__main__":
    unittest.main()
