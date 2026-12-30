#!/usr/bin/env python3
"""One-command CIS GCP audit orchestrator (read-only by default)."""
import argparse
import json
import os
import signal
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from audit_engine import AuditEngine, CONTROLS
from remediation import PLANNED_CONTROLS, build_plan, show_plan

HERE = Path(__file__).resolve().parent


def load_config(filename: Path) -> dict:
    data = json.loads(filename.read_text(encoding="utf-8"))
    if not data.get("project_id") or not data.get("controls"):
        raise ValueError("Missing project_id / controls in config.json")
    if len(data["controls"]) != len(set(data["controls"])):
        raise ValueError("Duplicate controls")
    unknown = set(data["controls"]) - CONTROLS.keys()
    if unknown:
        raise ValueError(f"Unsupported control IDs: {sorted(unknown)}")
    return data


def guard_project(project: str):
    if not shutil.which("gcloud"):
        raise RuntimeError("gcloud not found. Run in authenticated Google Cloud Shell")
    p = subprocess.run(["gcloud", "config", "get-value", "project"],
                       capture_output=True, text=True, timeout=20)
    active = p.stdout.strip()
    if p.returncode or active != project:
        raise RuntimeError(f"Project mismatch: configured={project}, active={active or 'UNSET'}; NO ACTION")


def audit(config: dict, root: Path, label: str):
    folder = root / label
    engine = AuditEngine(config, folder)
    rows = engine.execute()
    print(f"\nPROJECT: {config['project_id']}")
    print("CIS    STATUS    DETAILS")
    for row in rows:
        print(f"{row.cis:<6} {row.status:<9} {row.detail[:105]}")
    counts = {s: sum(r.status == s for r in rows) for s in ("PASS", "FAIL", "REVIEW", "N/A", "ERROR")}
    print("\nRESULTS: " + ", ".join(f"{x}={n}" for x,n in counts.items()))
    print(f"PASS-only report: {folder / 'PASS_ONLY_REPORT.md'}")
    print(f"Full audit:       {folder / 'results.csv'}")
    print(f"Evidence:         {folder / 'evidence'}")
    return rows


def run_playbook(command: list[str], log_path: Path) -> int:
    """Keep interruption from leaving an unattended Ansible process running."""
    with log_path.open("w", encoding="utf-8") as fh:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, start_new_session=(os.name != "nt"))
        try:
            for line in proc.stdout:
                print(line, end="")
                fh.write(line)
            return proc.wait()
        except BaseException:
            if proc.poll() is None:
                if os.name != "nt":
                    os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if os.name != "nt":
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                    proc.wait(timeout=5)
            raise


def guarded_remediation(args, config: dict, base: Path):
    playbooks = config.get("playbooks", {})
    if not args.control:
        print("Available manual-approved remediation playbooks:")
        for cid, p in playbooks.items():
            print(f"  CIS {cid}: {p}")
        print("No changes. Specify --control CIS_ID for preview.")
        return 0
    if args.control not in playbooks:
        raise ValueError(f"CIS {args.control} is not in the remediation allowlist")
    if args.control not in config.get("controls", CONTROLS):
        raise ValueError(f"CIS {args.control} must be included in config.controls before remediation")
    pb = (HERE / playbooks[args.control]).resolve()
    if args.control in PLANNED_CONTROLS:
        return planned_remediation(args, config, base, pb)
    print(f"CONTROL: CIS {args.control} - {CONTROLS[args.control]}")
    print(f"PLAYBOOK: {pb}")
    print(f"PROJECT:  {config['project_id']}")
    print("DEFAULT:  NO CHANGES. The playbook itself has approve_change guard.")
    if not args.apply:
        print("PREVIEW ONLY. To apply, use --apply --reason 'approved change'.")
        if not pb.is_file():
            print("Note: playbook missing at this path; keep your existing file in ~/cis-gcp-audit/")
        return 0
    if not args.reason or len(args.reason.strip()) < 6:
        raise ValueError("--apply requires a meaningful --reason (>= 6 chars)")
    if not pb.is_file():
        raise FileNotFoundError(f"Playbook not found: {pb}")
    if not shutil.which("ansible-playbook"):
        raise RuntimeError("ansible-playbook not found")
    # A security change must have been explicitly approved by the project owner.
    phrase = f"APPLY {args.control} {config['project_id']}"
    print(f"\nWARNING: changing shared GCP resources could cause outages or charges.")
    print("Ansible script may modify more than one VPC/firewall target.")
    answer = input(f"Enter exactly '{phrase}' after owner approval: ").strip()
    if answer != phrase:
        print("Cancelled without applying changes.")
        return 2
    before = audit(config, base, "before_apply")
    current = next(r for r in before if r.cis == args.control)
    if current.status != "FAIL":
        print(f"STOP: CIS {args.control} is {current.status}, not FAIL; no remediation invoked.")
        return 2
    print("\nChecking playbook syntax...")
    syntax = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(pb), "--syntax-check"],
                            text=True, capture_output=True)
    (base / "ansible_syntax.txt").write_text(syntax.stdout + syntax.stderr, encoding="utf-8")
    if syntax.returncode:
        raise RuntimeError("Ansible syntax check failed. See ansible_syntax.txt")
    cmd = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(pb),
           "-e", "approve_change=true"]
    print("\nRunning authorized Ansible playbook...")
    try:
        exit_code = run_playbook(cmd, base / "ansible_remediation.log")
    except KeyboardInterrupt:
        print("Interrupted; Ansible stopped. An in-flight API operation may finish; auditing current state.")
        audit(config, base, "after_interrupted")
        raise
    (base / "change_reason.txt").write_text(args.reason.strip() + "\n", encoding="utf-8")
    print("\nRe-auditing after Ansible execution...")
    try:
        after = audit(config, base, "after_apply")
    except Exception as exc:
        raise RuntimeError(f"Ansible exit={exit_code}; re-audit failed: {exc}") from exc
    updated = next(r for r in after if r.cis == args.control)
    if exit_code or updated.status != "PASS":
        print(f"REMEDIATION NEEDS REVIEW: ansible_exit={exit_code}, CIS {args.control}={updated.status}")
        return 1
    print(f"SUCCESS: CIS {args.control} FAIL -> PASS (project configuration scope)")
    return 0


def planned_remediation(args, config: dict, base: Path, playbook: Path):
    """Plan first; approval is bound to the exact commands and live snapshot."""
    base.mkdir(parents=True, exist_ok=True)
    config_path = base / "config_snapshot.json"
    config_path.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.apply:
        if not args.reason or len(args.reason.strip()) < 6:
            raise ValueError("--apply requires a meaningful --reason (>= 6 chars)")
        before = audit(config, base, "before_apply")
        current = next(row for row in before if row.cis == args.control)
        if current.status != "FAIL":
            print(f"STOP: CIS {args.control} is {current.status}, not FAIL; no remediation invoked.")
            return 2
    folder = base / "remediation_plan"
    plan = build_plan(config, args.control, folder)
    show_plan(plan, folder)
    if plan["blockers"]:
        print("Resolve the listed target/configuration requirements and generate a new plan.")
        return 2
    if not args.apply:
        print("PREVIEW ONLY: no resources changed. Use --apply --reason after reviewing the plan.")
        return 0
    if not plan["actions"]:
        print("No eligible changes; no Ansible playbook invoked.")
        return 2
    if not playbook.is_file():
        raise FileNotFoundError(f"Playbook not found: {playbook}")
    if not shutil.which("ansible-playbook"):
        raise RuntimeError("ansible-playbook not found")
    phrase = f"APPLY {args.control} {config['project_id']} {plan['plan_id'][:12]}"
    answer = input(f"After owner approval, enter exactly '{phrase}': ").strip()
    if answer != phrase:
        print("Cancelled without applying changes.")
        return 2
    # Record the approved plan and reason before any mutating child is started.
    (base / "change_reason.txt").write_text(args.reason.strip() + "\n", encoding="utf-8")
    variables = {
        "approve_change": True,
        "remediation_control": args.control,
        "target_project": config["project_id"],
        "remediation_plan": str((folder / "plan.json").resolve()),
        "remediation_config": str(config_path.resolve()),
        "remediation_python": sys.executable,
        "remediation_expected_plan": plan["plan_id"],
    }
    vars_path = base / "ansible_vars.json"
    vars_path.write_text(json.dumps(variables, indent=2), encoding="utf-8")
    command = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook),
               "--extra-vars", "@" + str(vars_path.resolve())]
    syntax = subprocess.run(command + ["--syntax-check"], text=True, capture_output=True)
    (base / "ansible_syntax.txt").write_text(syntax.stdout + syntax.stderr, encoding="utf-8")
    if syntax.returncode:
        raise RuntimeError("Ansible syntax check failed. See ansible_syntax.txt")
    print("\nRunning the approved plan through Ansible...")
    try:
        exit_code = run_playbook(command, base / "ansible_remediation.log")
    except KeyboardInterrupt:
        print("Interrupted; Ansible stopped. An in-flight API operation may finish; auditing current state.")
        audit(config, base, "after_interrupted")
        raise
    # Ansible failure may follow a partial apply: always attempt the independent audit.
    print("\nRe-auditing after Ansible execution...")
    after = audit(config, base, "after_apply")
    updated = next(row for row in after if row.cis == args.control)
    if exit_code or updated.status != "PASS":
        print(f"REMEDIATION NEEDS REVIEW: ansible_exit={exit_code}, CIS {args.control}={updated.status}")
        return 1
    print(f"SUCCESS: CIS {args.control} FAIL -> PASS (project configuration scope)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="CIS GCP: automated audit and explicitly-approved remediation")
    ap.add_argument("--mode", choices=("audit", "remediate"), default="audit")
    ap.add_argument("--config", type=Path, default=HERE / "config.json")
    ap.add_argument("--control", help="single CIS control for remediation preview/apply")
    ap.add_argument("--apply", action="store_true", help="apply one allowlisted playbook (interactive approval required)")
    ap.add_argument("--reason", help="reason / owner approval reference for change log")
    args = ap.parse_args()
    try:
        config = load_config(args.config.resolve())
        guard_project(config["project_id"])
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = HERE / "runs" / f"{stamp}_{os.getpid()}"
        if args.mode == "audit":
            if args.apply:
                raise ValueError("--apply only permitted with --mode remediate")
            rows = audit(config, output, "audit")
            # Fail-closed CI exit code: PASS-only report still produced.
            return 0 if all(r.status == "PASS" for r in rows) else 3
        if args.apply:
            output.mkdir(parents=True, exist_ok=True)
        return guarded_remediation(args, config, output)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
