"""Reviewable remediation plans. Planning only reads GCP; apply is explicit.

Only the planners generate commands. Saved commands are never executed directly:
apply rebuilds the plan from live reads and requires an exact match first.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from audit_engine import AuditEngine, GCloud

PLANNED_CONTROLS = frozenset({
    "1.5", "1.6", "1.7", "2.5", "2.6", "2.7", "2.8", "2.9", "2.10",
    "4.3", "4.8", "4.9", "5.1", "5.2",
})
PAYLOAD_TOKEN = "{payload_dir}"


def digest(value) -> str:
    data = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReadRecorder:
    def __init__(self, delegate):
        self.delegate = delegate
        self.observations = []

    def json(self, *args):
        value = self.delegate.json(*args)
        self.observations.append({"args": list(args), "value": value})
        return value


def validate_action(action: dict, project: str):
    argv = action.get("argv")
    if not isinstance(argv, list) or not argv or argv[0] != "gcloud":
        raise ValueError("Planned actions must use gcloud argv, never a shell")
    if not all(isinstance(arg, str) and "\x00" not in arg for arg in argv):
        raise ValueError("Invalid command argument")
    project_args = [arg for arg in argv if arg.startswith("--project")]
    if project_args != [f"--project={project}"]:
        raise ValueError("Every action must target exactly the configured Project")
    if "--quiet" not in argv:
        raise ValueError("Every approved action must be noninteractive")
    # The apply executor compares these commands against freshly generated ones.
    if any(arg.startswith(("--impersonate-service-account", "--access-token-file",
                           "--account", "--configuration")) for arg in argv):
        raise ValueError("Authentication overrides are not allowed in action argv")


def build_plan(config: dict, control: str, folder: Path, client=None) -> dict:
    if control not in PLANNED_CONTROLS:
        raise ValueError(f"No planned remediator for CIS {control}")
    folder = Path(folder).resolve()
    payloads = folder / "payloads"
    payloads.mkdir(parents=True, exist_ok=True)
    if any(payloads.iterdir()):
        raise ValueError("Plan payload directory must be empty; create a new plan")
    project = config["project_id"]
    recorder = ReadRecorder(client or GCloud(project, folder / "evidence"))
    if control.startswith("2."):
        from remediation_logging import build_logging_plan
        result = build_logging_plan(control, config, recorder, payloads)
    else:
        from remediation_resources import build_resource_plan
        result = build_resource_plan(control, config, recorder, payloads)
    actions = []
    for action in result.get("actions", []):
        validate_action(action, project)
        action = dict(action)
        action["argv"] = [arg.replace(str(payloads), PAYLOAD_TOKEN) for arg in action["argv"]]
        actions.append(action)
    artifacts = {}
    for path in sorted(payloads.rglob("*")):
        if path.is_file():
            if path.is_symlink() or not path.resolve().is_relative_to(payloads):
                raise ValueError("Payload must stay inside the plan directory")
            artifacts[path.relative_to(payloads).as_posix()] = file_digest(path)
    plan = {
        "version": 1,
        "project_id": project,
        "control": control,
        "config_hash": digest(config),
        "snapshot_hash": digest(recorder.observations),
        "actions": actions,
        "artifacts": artifacts,
        "blockers": result.get("blockers", []),
        "notes": result.get("notes", []),
    }
    plan["plan_id"] = digest(plan)
    (folder / "observations.json").write_text(
        json.dumps(recorder.observations, indent=2, ensure_ascii=False), encoding="utf-8")
    (folder / "plan.json").write_text(
        json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return plan


def show_plan(plan: dict, folder: Path):
    print(f"\nPLAN: {plan['plan_id']}")
    print(f"PROJECT: {plan['project_id']} | CIS {plan['control']}")
    for note in plan["notes"]:
        print(f"NOTE: {note}")
    for index, action in enumerate(plan["actions"], 1):
        print(f"  {index}. {action['description']}")
        print("     argv=" + json.dumps(action["argv"], ensure_ascii=False))
    if not plan["actions"]:
        print("No changes planned.")
    for blocker in plan["blockers"]:
        print(f"BLOCKED: {blocker}")
    print(f"Review complete plan and JSON payloads: {folder}")


def load_reviewed_plan(path: Path, expected: str, config: dict) -> dict:
    plan = json.loads(path.read_text(encoding="utf-8"))
    plan_id = plan.get("plan_id")
    unsigned = {key: value for key, value in plan.items() if key != "plan_id"}
    if not expected or expected != plan_id or digest(unsigned) != expected:
        raise ValueError("Plan changed or approval digest missing; generate and review a new plan")
    if plan.get("version") != 1 or plan.get("config_hash") != digest(config):
        raise ValueError("Configuration changed since the plan was reviewed")
    if plan.get("project_id") != config["project_id"]:
        raise ValueError("Plan Project mismatch")
    if plan.get("blockers"):
        raise ValueError("Plan has unresolved blockers; no changes permitted")
    payload_root = (path.parent / "payloads").resolve()
    for name, checksum in plan.get("artifacts", {}).items():
        payload = (payload_root / name).resolve()
        if not payload.is_relative_to(payload_root) or not payload.is_file():
            raise ValueError("Invalid or missing payload file")
        if file_digest(payload) != checksum:
            raise ValueError("Payload changed after review; no changes permitted")
    return plan


def apply_reviewed_plan(config: dict, path: Path, expected: str,
                        control: str, project: str, client=None, runner=None,
                        audit_check=None) -> int:
    """Called by the guarded Ansible wrappers, and testable without cloud access."""
    path = path.resolve()
    saved = load_reviewed_plan(path, expected, config)
    if saved["control"] != control or saved["project_id"] != project:
        raise ValueError("Requested control/Project does not match the approved plan")
    if not saved["actions"]:
        print("APPLIED_ACTIONS=0")
        return 0
    if audit_check is None:
        selected = dict(config, controls=[control])
        rows = AuditEngine(selected, path.parent / "executor_before").execute()
        status = next(row.status for row in rows if row.cis == control)
    else:
        status = audit_check(control)
    if status != "FAIL":
        raise ValueError(f"CIS {control} is {status}, not FAIL; no changes permitted")
    # Rebuild all commands and policy payloads in a separate directory. Any config,
    # IAM etag, target inventory or command change requires a new review. Rebuild
    # after the independent audit to minimize the gap before the first action.
    with tempfile.TemporaryDirectory(prefix="cis-remediation-") as temp:
        fresh_dir = Path(temp)
        fresh = build_plan(config, control, fresh_dir, client=client)
        if fresh != saved:
            raise ValueError("Live state changed since preview; generate and review a new plan")
        log = {"plan_id": expected, "control": control, "completed_actions": [], "status": "running"}
        log_path = path.parent / "execution.json"
        run = runner or subprocess.run
        try:
            for index, action in enumerate(fresh["actions"], 1):
                argv = [arg.replace(PAYLOAD_TOKEN, str(fresh_dir / "payloads"))
                        for arg in action["argv"]]
                validate_action(dict(action, argv=argv), project)
                result = run(argv, capture_output=True, text=True, timeout=300)
                output = (result.stdout or "") + (result.stderr or "")
                (path.parent / f"action_{index:02d}.log").write_text(output, encoding="utf-8")
                if result.returncode:
                    raise RuntimeError(f"Action {index} failed; see action_{index:02d}.log. "
                                       "Earlier completed actions are recorded; no automatic rollback.")
                log["completed_actions"].append(action["description"])
            log["status"] = "completed"
        except Exception:
            log["status"] = "failed"
            raise
        finally:
            log_path.write_text(json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"APPLIED_ACTIONS={len(log['completed_actions'])}")
        return len(log["completed_actions"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--control", choices=sorted(PLANNED_CONTROLS), required=True)
    ap.add_argument("--project", required=True)
    ap.add_argument("--expected-plan")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    try:
        config = json.loads(args.config.read_text(encoding="utf-8"))
        if args.project != config["project_id"]:
            raise ValueError("Configured Project mismatch")
        from main import guard_project
        guard_project(args.project)
        if not args.apply:
            plan = json.loads(args.plan.read_text(encoding="utf-8"))
            show_plan(plan, args.plan.parent)
            print("PREVIEW ONLY. APPLIED_ACTIONS=0")
            return 0
        apply_reviewed_plan(config, args.plan, args.expected_plan, args.control, args.project)
        return 0
    except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
