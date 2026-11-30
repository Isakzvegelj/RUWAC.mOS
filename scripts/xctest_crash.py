"""Report symbol names from fresh crash reports for the exact Xcode test binary."""
from datetime import datetime
import json
from pathlib import Path
import re


def capture_time(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f %z")
    except ValueError:
        return datetime.fromisoformat(value)


def symbols(frames, images, app_image_uuids):
    stack = []
    for frame in frames[:24]:
        index = frame.get("imageIndex")
        if not isinstance(index, int) or not 0 <= index < len(images):
            continue
        image = images[index]
        system = image.get("path", "").startswith(("/System/Library/", "/usr/lib/"))
        name = image.get("name", "")
        app = image.get("uuid", "").lower() in app_image_uuids.get(name, ())
        symbol = frame.get("symbol", "")
        if (system or app) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_. +()-]{0,95}", name):
            if re.fullmatch(r"[A-Za-z0-9_.$:<>,\[\](){}+* &'?!~-]{1,200}", symbol):
                stack.append({"image": name, "symbol": symbol})
    return stack


def read_report(path, executable, app_image_uuids, started):
    try:
        if path.is_symlink():
            return None
        with path.open(encoding="utf-8") as stream:
            header = json.loads(stream.readline(16_384))
            if header.get("bug_type") != "309":
                return None
            body = json.loads(stream.read(2_097_153))
        origin = body["procPath"]
        expected_suffix = str(executable.relative_to(executable.parents[3]))
        if Path(origin).resolve() != executable and not ("/*/" in origin and origin.endswith("/" + expected_suffix)):
            return None
        when = capture_time(body["captureTime"])
        if when.tzinfo is None or when.timestamp() < started - 1:
            return None
        images = body.get("usedImages", [])
        if not any(image.get("name") == executable.name and image.get("uuid", "").lower() in app_image_uuids.get(executable.name, ()) for image in images):
            return None
        threads = body.get("threads", [])
        fault = body.get("faultingThread")
        crashed = threads[fault].get("frames", []) if isinstance(fault, int) and 0 <= fault < len(threads) else []
        exception = body.get("exception") or {}
        termination = body.get("termination") or {}
        labels = {"type": exception.get("type"), "signal": exception.get("signal"),
                  "namespace": termination.get("namespace")}
        return {
            "crash": {key: value for key, value in labels.items()
                      if isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,47}", value)},
            "last_exception": symbols(body.get("lastExceptionBacktrace", []), images, app_image_uuids),
            "crashed_thread": symbols(crashed, images, app_image_uuids),
        }
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError):
        return None


def find_reports(paths, executable, app_image_uuids, started):
    """Return only matching reports, even when macOS obscures the test path."""
    executable = executable.resolve()
    reports = []
    for path in paths:
        result = read_report(path, executable, app_image_uuids, started)
        if result and result not in reports:
            reports.append(result)
    return reports
