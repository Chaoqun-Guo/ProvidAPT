#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA = "providapt.vm_capture_correlation_gate.v1"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def iter_event_files(values: list[str]) -> list[Path]:
    files: list[Path] = []
    for value in values:
        path = Path(value)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.ndjson")))
            files.extend(sorted(path.rglob("*.jsonl")))
        elif path.exists():
            files.append(path)
        else:
            raise SystemExit(f"event input not found: {value}")
    return sorted(dict.fromkeys(files))


def event_texts(paths: list[Path]) -> tuple[list[str], list[str]]:
    texts: list[str] = []
    failures: list[str] = []
    for path in paths:
        for line_number, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                json.loads(stripped)
            except json.JSONDecodeError as exc:
                failures.append(f"{path}:{line_number}: invalid JSON: {exc}")
                continue
            texts.append(stripped.lower())
    return texts, failures


def scenario_tokens(marker: str, scenario: str) -> list[str]:
    marker_lower = marker.lower()
    scenario_lower = scenario.lower()
    return [
        f"{marker_lower}-{scenario_lower}",
        f"{marker_lower}_{scenario_lower}",
        f"{marker_lower}/{scenario_lower}",
        f"{marker_lower} {scenario_lower}",
    ]


def count_observed(texts: list[str], marker: str, scenario: str) -> int:
    tokens = scenario_tokens(marker, scenario)
    return sum(any(token in text for token in tokens) for text in texts)


def load_json(path_value: str) -> dict[str, Any]:
    data = json.loads(Path(path_value).read_text(encoding="utf-8-sig"))
    return data if isinstance(data, dict) else {}


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    scenario_report = load_json(args.scenario_report)
    files = iter_event_files(args.events)
    texts, failures = event_texts(files)
    expected = scenario_report.get("expected_scenarios")
    expected_scenarios = [str(item) for item in expected] if isinstance(expected, list) else []
    hosts: list[dict[str, Any]] = []
    for host in scenario_report.get("hosts", []):
        if not isinstance(host, dict):
            continue
        marker = str(host.get("marker") or "")
        statuses = host.get("scenario_statuses") if isinstance(host.get("scenario_statuses"), dict) else {}
        scenario_names = expected_scenarios or [str(name) for name in statuses]
        observed = {scenario: count_observed(texts, marker, scenario) for scenario in scenario_names}
        host_failures = [
            f"missing correlated event for {host.get('host', 'unknown')} {scenario}"
            for scenario, count in observed.items()
            if count <= 0 and statuses.get(scenario) == "pass"
        ]
        hosts.append({
            "host": host.get("host", ""),
            "marker": marker,
            "status": "blocked" if host_failures else "pass",
            "observed_scenarios": observed,
            "failures": host_failures,
        })
        failures.extend(host_failures)
    if scenario_report.get("status") != "pass":
        failures.append("scenario runner report did not pass")
    return {
        "schema": SCHEMA,
        "generated_at": utc_now(),
        "status": "blocked" if failures else "pass",
        "scenario_report": args.scenario_report,
        "event_inputs": [str(path) for path in files],
        "event_count": len(texts),
        "hosts": hosts,
        "failures": failures,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# VM Capture Correlation Gate",
        "",
        f"- Status: `{report['status']}`",
        f"- Events scanned: `{report['event_count']}`",
        "",
        "| Host | Status | Observed scenarios |",
        "| --- | --- | --- |",
    ]
    for host in report["hosts"]:
        observed = host.get("observed_scenarios") or {}
        details = ", ".join(f"{name}={count}" for name, count in sorted(observed.items()))
        lines.append(f"| {host.get('host', '')} | `{host.get('status', 'unknown')}` | {details} |")
    if report["failures"]:
        lines.extend(["", "## Failures", ""])
        lines.extend(f"- {item}" for item in report["failures"])
    lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_json: str, out_md: str) -> None:
    json_path = Path(out_json)
    md_path = Path(out_md)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Correlate VM capture scenario markers with collected NDJSON/JSONL events.")
    parser.add_argument("--scenario-report", required=True)
    parser.add_argument("--events", action="append", required=True)
    parser.add_argument("--out-json", default="build/vm-capture-correlation/vm-capture-correlation-gate.json")
    parser.add_argument("--out-md", default="build/vm-capture-correlation/vm-capture-correlation-gate.md")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    report = build_report(args)
    write_outputs(report, args.out_json, args.out_md)
    print(f"vm capture correlation: status={report['status']} events={report['event_count']} hosts={len(report['hosts'])}")
    return 1 if report["status"] == "blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
