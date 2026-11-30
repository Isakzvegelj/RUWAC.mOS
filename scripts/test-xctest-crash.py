#!/usr/bin/env python3
"""Regression checks for identity matching and redaction of native test crashes."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import time
import unittest

from xctest_crash import find_reports


class CrashReports(unittest.TestCase):
    def test_only_crashes_for_the_current_native_test_binary_are_reported(self):
        now = time.time()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            executable = root / "debug/RUWAC.app/Contents/MacOS/RUWAC"
            executable_uuid = "07baf840-47bb-44bd-b589-6ea13a201946"
            frame = {"imageIndex": 0, "symbol": "-[NSOpenPanel init]"}
            images = [
                {"name": "AppKit", "path": "/System/Library/Frameworks/AppKit.framework/AppKit"},
                {"name": "RUWAC", "uuid": executable_uuid, "path": str(executable)},
                {"name": "LocalPlugin", "path": str(root / "private/LocalPlugin")},
            ]
            data = {
                "procPath": str(executable),
                "captureTime": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f %z"),
                "faultingThread": 0,
                "threads": [{"frames": [
                    frame,
                    {"imageIndex": 0, "symbol": str(root / "private")},
                    {"imageIndex": 2, "symbol": "PrivatePluginSymbol"},
                ]}],
                "lastExceptionBacktrace": [frame],
                "usedImages": images,
                "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
                "termination": {"namespace": "SIGNAL", "indicator": "unredacted user information"},
                "asi": {"libsystem_c.dylib": ["unredacted user information"]},
            }

            def put(name, **changes):
                path = root / name
                path.write_text('{"bug_type":"309"}\n' + json.dumps(data | changes))
                return path

            current = put("RUWAC-current.ips")
            redacted = put("RUWAC-redacted.ips", procPath="/private/tmp/*/RUWAC.app/Contents/MacOS/RUWAC")
            other_path = put("RUWAC-other.ips", procPath=str(root / "other/RUWAC.app/Contents/MacOS/RUWAC"))
            wrong_image = put("RUWAC-unrelated.ips", usedImages=[images[0], {**images[1], "uuid": "unrelated"}])
            stale = put("RUWAC-stale.ips", captureTime=datetime.fromtimestamp(now - 60, timezone.utc).isoformat())
            malformed = root / "RUWAC-malformed.ips"
            malformed.write_text('{"bug_type":"309"}\n')
            entry = {"image": "AppKit", "symbol": "-[NSOpenPanel init]"}

            rejected = [other_path, wrong_image, stale, malformed]
            expected = [{
                "crash": {"type": "EXC_CRASH", "signal": "SIGABRT", "namespace": "SIGNAL"},
                "last_exception": [entry],
                "crashed_thread": [entry],
            }]
            self.assertEqual(find_reports(rejected, executable, {"RUWAC": {executable_uuid}}, now), [])
            self.assertEqual(find_reports([current, *rejected], executable, {"RUWAC": {executable_uuid}}, now), expected)
            self.assertEqual(find_reports([redacted, current], executable, {"RUWAC": {executable_uuid}}, now), expected)


if __name__ == "__main__":
    unittest.main()
