import importlib.util
import json
import shutil
import unittest
from argparse import Namespace
from pathlib import Path


SCRIPT = Path(__file__).with_name("vm-capture-correlation-gate.py")
SPEC = importlib.util.spec_from_file_location("vm_capture_correlation_gate", SCRIPT)
subject = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(subject)


class VMCaptureCorrelationGateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path.cwd() / ".tmp-vm-capture-correlation-gate-test"
        if self.tmp.exists():
            shutil.rmtree(self.tmp)
        self.tmp.mkdir()

    def tearDown(self):
        if self.tmp.exists():
            shutil.rmtree(self.tmp)

    def write_json(self, name, payload):
        path = self.tmp / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return str(path)

    def write_events(self, lines):
        path = self.tmp / "events.ndjson"
        path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
        return str(path)

    def test_correlates_scenario_markers_to_event_text(self):
        scenario_report = self.write_json("scenarios.json", {
            "status": "pass",
            "expected_scenarios": ["shell_activity", "file_mutation"],
            "hosts": [{
                "host": "ubuntu@vm-ubuntu-master",
                "marker": "providapt-capture-scenario-ubuntu_vm-ubuntu-master",
                "status": "pass",
                "scenario_statuses": {
                    "shell_activity": "pass",
                    "file_mutation": "pass",
                },
            }],
        })
        events = self.write_events([
            {"type": "proc_exec", "cmdline": "sh providapt-capture-scenario-ubuntu_vm-ubuntu-master-shell_activity"},
            {"type": "file_open", "pathname": "/tmp/providapt-capture-scenario-ubuntu_vm-ubuntu-master-file_mutation/file.txt"},
        ])

        report = subject.build_report(Namespace(
            scenario_report=scenario_report,
            events=[events],
            out_json=str(self.tmp / "out.json"),
            out_md=str(self.tmp / "out.md"),
        ))

        self.assertEqual(report["status"], "pass")
        host = report["hosts"][0]
        self.assertEqual(host["observed_scenarios"]["shell_activity"], 1)
        self.assertEqual(host["observed_scenarios"]["file_mutation"], 1)

    def test_blocks_missing_correlated_events(self):
        scenario_report = self.write_json("scenarios.json", {
            "status": "pass",
            "expected_scenarios": ["shell_activity"],
            "hosts": [{
                "host": "ubuntu@vm-ubuntu-master",
                "marker": "providapt-capture-scenario-ubuntu_vm-ubuntu-master",
                "status": "pass",
                "scenario_statuses": {"shell_activity": "pass"},
            }],
        })
        events = self.write_events([{"type": "proc_exec", "cmdline": "unrelated"}])

        report = subject.build_report(Namespace(
            scenario_report=scenario_report,
            events=[events],
            out_json=str(self.tmp / "out.json"),
            out_md=str(self.tmp / "out.md"),
        ))

        self.assertEqual(report["status"], "blocked")
        self.assertIn("missing correlated event", "\n".join(report["failures"]))


if __name__ == "__main__":
    unittest.main()
