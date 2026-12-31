#!/usr/bin/env python3
"""Unit tests for root-cause issue grouping and migration."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
import importlib.util

SPEC = importlib.util.spec_from_file_location(
    "sync_security_issues",
    Path(__file__).resolve().parent / "sync-security-issues.py",
)
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)

FIXTURE = Path(__file__).resolve().parents[2] / "security/fixtures/issue-sync"


def load_findings() -> list[dict]:
    return json.loads((FIXTURE / "findings.json").read_text(encoding="utf-8"))


def load_issues() -> list[dict]:
    return json.loads((FIXTURE / "issues.json").read_text(encoding="utf-8"))


class GroupingTests(unittest.TestCase):
    def test_orjson_aliases_collapse_to_four_advisories(self):
        groups = sync.group_findings(load_findings(), fetch_osv=True)
        dep = [key for key in groups if key.startswith("dep|orjson@3.13.0|")]
        self.assertEqual(len(dep), 4)
        self.assertIn("dep|orjson@3.13.0|CVE-2026-120506", groups)
        self.assertEqual(groups["dep|orjson@3.13.0|CVE-2026-120506"]["severity"], "critical")

    def test_chmod_lines_and_tools_become_one_issue(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        key = "code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189"
        self.assertIn(key, groups)
        self.assertEqual(len(groups[key]["members"]), 10)
        self.assertEqual(groups[key]["tools"], ["bandit", "codeql"])

    def test_medium_semgrep_and_false_positives_are_not_issues(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        joined = " ".join(groups)
        self.assertNotIn("telegram", joined)
        self.assertNotIn("generic-api-key", joined)
        self.assertNotIn("use-defused-xml-parse", joined)

    def test_scorecard_checks_stay_separate(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        self.assertIn("posture|scorecard|Branch-Protection", groups)
        self.assertIn("posture|scorecard|Code-Review", groups)
        self.assertIn("posture|scorecard|Maintained", groups)
        self.assertEqual(sync.scorecard_check_name("BranchProtectionID"), "Branch-Protection")
        self.assertEqual(
            sync.normalize_fingerprint("posture|scorecard|BranchProtectionID"),
            "posture|scorecard|Branch-Protection",
        )

    def test_dockerfile_root_is_one_issue(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        keys = [key for key in groups if "Dockerfile.sink" in key]
        self.assertEqual(len(keys), 1)


class MigrationTests(unittest.TestCase):
    def test_mapping_keeps_canonical_and_closes_duplicates_and_false_positives(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=True)
        plan = sync.migration_plan(load_issues(), groups, rows)
        by_issue = {row["issue"]: row for row in plan["mapping"]}
        self.assertEqual(plan["expected_canonical_count"], 9)
        self.assertEqual(by_issue[16]["action"], "keep-canonical")
        self.assertEqual(by_issue[21]["action"], "close-duplicate")
        self.assertEqual(by_issue[21]["canonical"], 16)
        self.assertEqual(by_issue[26]["action"], "close-false-positive")
        absent = [row for row in rows if row.get("tool") != "gitleaks"]
        absent.append(
            {
                "tool": "gitleaks",
                "id": "generic-api-key",
                "path": "proofing-testbed/src/thread_proof/cli.py",
                "line": 325,
                "severity": "high",
                "justification": "False positive: a.token is a CLI argument passed to the optional CISO adapter, not a committed credential.",
            }
        )
        plan_absent = sync.migration_plan(load_issues(), sync.group_findings(absent, fetch_osv=False), absent)
        absent_row = next(item for item in plan_absent["mapping"] if item["issue"] == 26)
        self.assertEqual(absent_row["action"], "close-false-positive")
        self.assertEqual(by_issue[46]["action"], "close-false-positive")
        self.assertEqual(by_issue[50]["action"], "close-not-gate-high")
        self.assertEqual(by_issue[42]["action"], "close-duplicate")
        self.assertEqual(by_issue[33]["canonical"], by_issue[42]["canonical"])

    def test_false_positive_label_is_not_reopened(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = load_issues()
        issues.append(
            {
                "number": 99,
                "state": "closed",
                "labels": [{"name": "false-positive"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189\n",
            }
        )
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 99)
        self.assertEqual(row["action"], "keep-closed-false-positive")

    def test_rerun_keeps_canonical_issues_and_is_idempotent(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=True)
        issues = [
            {
                "number": 16,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189\n",
            },
            {
                "number": 17,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189\n",
            },
            {
                "number": 27,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: dep|orjson@3.13.0|CVE-2026-111182\n",
            },
            {
                "number": 31,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: osv-scanner|GHSA-8w9h-qcf8-jg86|orjson==3.13.0|0\n",
            },
            {
                "number": 38,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: posture|scorecard|BranchProtectionID\n",
            },
            {
                "number": 54,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: posture|scorecard|Branch-Protection\n",
            },
        ]
        first = sync.migration_plan(issues, groups, rows)
        second = sync.migration_plan(issues, groups, rows)
        self.assertEqual(first["mapping"], second["mapping"])
        by_issue = {row["issue"]: row for row in first["mapping"]}
        self.assertEqual(by_issue[16]["action"], "keep-canonical")
        self.assertEqual(by_issue[17]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[17]["canonical"], 16)
        self.assertEqual(by_issue[27]["action"], "keep-canonical")
        self.assertEqual(by_issue[31]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[31]["canonical"], 27)
        self.assertEqual(by_issue[38]["action"], "keep-canonical")
        self.assertEqual(by_issue[54]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[54]["canonical"], 38)
        mutating = {"close-duplicate", "close-not-gate-high", "close-false-positive"}
        self.assertFalse(any(row["action"] in mutating for row in first["mapping"]))
        self.assertEqual(first["canonical_for_group"]["code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189"], 16)

    def test_rewritten_fingerprint_is_not_closed_as_not_gate_high(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 16,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189\n",
            }
        ]
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 16)
        self.assertEqual(row["action"], "keep-canonical")
        self.assertNotEqual(row["action"], "close-not-gate-high")

    def test_path_migration_keeps_moved_runner_issue(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 16,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|proofing-testbed/src/proofing/skilldet/runner.py|185-189\n",
            }
        ]
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 16)
        self.assertEqual(row["action"], "keep-canonical")
        self.assertEqual(
            plan["canonical_for_group"]["code|overly-permissive-file|proofing-testbed/src/thread_proof/skilldet/runner.py|185-189"],
            16,
        )
        summary = sync.dry_run_summary(issues, groups, plan)
        self.assertEqual(summary["created"], len(groups) - 1)
        self.assertEqual(summary["updated"], 1)
        self.assertEqual(summary["closed"], 0)
        self.assertEqual(summary["reopened"], 0)

    def test_close_reason_reports_medium_finding_still_present(self):
        rows = load_findings()
        fp = "semgrep oss|python.lang.security.use-defused-xml-parse.use-defused-xml-parse|.github/scripts/write-summary.py|40"
        self.assertEqual(
            sync.close_reason(fp, rows),
            "the repository gate does not rate this finding high or critical",
        )

    def test_close_reason_reports_missing_path(self):
        reason = sync.close_reason(
            "bandit|B103|proofing-testbed/src/thread_proof/does-not-exist.py|10",
            [],
        )
        self.assertEqual(
            reason,
            "the path no longer exists: proofing-testbed/src/thread_proof/does-not-exist.py",
        )

    def test_close_reason_reports_finding_moved_out_of_this_repository(self):
        reason = sync.close_reason(
            "bandit|B103|proofing-testbed/src/thread_proof/thread.py|10",
            [],
        )
        self.assertIn("moved from proofing-testbed/src/thread_proof/thread.py", reason)
        self.assertIn("thread-ward/src/thread_ward/thread.py", reason)

    def test_close_reason_reports_disappeared_root_cause(self):
        reason = sync.close_reason(
            "bandit|B103|.github/scripts/write-summary.py|999",
            [],
        )
        self.assertEqual(reason, "the root cause disappeared from the main-branch scan")


if __name__ == "__main__":
    unittest.main()
