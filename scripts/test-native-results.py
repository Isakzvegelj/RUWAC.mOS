"""Exercise the mandatory Mac test gate with generated Xcode result records."""

from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


verifier = run_path(str(Path(__file__).with_name("verify-macos.py")))
required_app_tests = verifier["required_app_tests"]
matching_test_results = verifier["matching_test_results"]
require_passing_tests = verifier["require_passing_tests"]
record_app_test_results = verifier["record_app_test_results"]


class NativeResultsTests(unittest.TestCase):
    def setUp(self):
        args = SimpleNamespace(older_engine=True, previous_engine=True, fedora_secret_service=True, fedora_gnome_rdp=True)
        self.required = required_app_tests(args)

    def records(self):
        return [{"nodeType": "Test Case", "nodeIdentifier": f"RUWACMacTests/{name}()", "result": "Passed"}
                for name in self.required]

    def report(self, records):
        return {"testNodes": [{"nodeType": "Test Plan", "children": [
            {"nodeType": "Unit test bundle", "children": [{"nodeType": "Test Suite", "children": records}]}
        ]}]}

    def test_records_every_required_identifier_from_nested_results(self):
        passed = require_passing_tests(matching_test_results(self.report(self.records()), self.required))
        self.assertEqual(list(passed), self.required)
        self.assertTrue(all(row["result"] == "Passed" and row["identifier"].startswith("RUWACMacTests/")
                            for row in passed.values()))

    def test_refuses_missing_or_nonpassing_required_results(self):
        name = self.required[0]
        for outcome in ("Failed", "Skipped", "Expected Failure", None):
            records = self.records()
            records[0]["result"] = outcome
            with self.subTest(outcome=outcome), self.assertRaisesRegex(RuntimeError, name):
                require_passing_tests(matching_test_results(self.report(records), self.required))
        with self.assertRaisesRegex(RuntimeError, name):
            require_passing_tests(matching_test_results(self.report(self.records()[1:]), self.required))

    def test_failure_receipt_keeps_outcomes_and_excludes_failure_text(self):
        required = self.required[0]
        other = self.required[1]
        records = self.records()
        records[0].update(result="Failed", details="generated private diagnostic")
        del records[1]
        checkpoint = {"required_app_tests": self.required}
        summary = {"passedTests": len(records) - 1, "failedTests": 1, "skippedTests": 0,
                   "testFailures": [{"failureText": "generated private diagnostic"}]}
        with patch.dict(record_app_test_results.__globals__, {
            "test_results": lambda bundle, section="summary": summary if section == "summary" else self.report(records),
        }):
            record_app_test_results(Path("fixture.xcresult"), checkpoint)
        observations = checkpoint["required_app_test_observations"]
        self.assertEqual(observations[required], [{"identifier": records[0]["nodeIdentifier"], "result": "Failed"}])
        self.assertEqual(observations[other], [])
        self.assertEqual(checkpoint["app_tests"]["failedTests"], 1)
        self.assertNotIn("generated private diagnostic", repr(checkpoint))
        with self.assertRaisesRegex(RuntimeError, required):
            require_passing_tests(observations)

    def test_other_suite_cannot_satisfy_missing_required_case(self):
        records = self.records()
        first = records[0]
        name = self.required[0]
        first["nodeIdentifier"] = "OtherSuite/" + name.split("/")[-1] + "()"
        with self.assertRaisesRegex(RuntimeError, name):
            require_passing_tests(matching_test_results(self.report(records), self.required))

    def test_refuses_ambiguous_results_even_if_one_attempt_passed(self):
        records = self.records()
        name = self.required[0]
        for outcome in ("Passed", "Failed"):
            with self.subTest(outcome=outcome), self.assertRaisesRegex(RuntimeError, name):
                repeated = {"nodeIdentifier": f"{name}()", "nodeType": "Test Case", "result": outcome}
                require_passing_tests(matching_test_results(self.report(records + [repeated]), self.required))


if __name__ == "__main__":
    unittest.main()
