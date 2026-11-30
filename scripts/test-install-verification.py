#!/usr/bin/env python3
"""Exercise install integrity with generated archives and app trees."""
import hashlib
import importlib.util
from pathlib import Path
import plistlib
import stat
import tempfile
import unittest
from zipfile import ZipFile, ZipInfo


spec = importlib.util.spec_from_file_location(
    "verify_install", Path(__file__).resolve().parents[1] / "Distribution" / "verify-install.py",
)
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


class InstallVerificationTests(unittest.TestCase):
    regular = stat.S_IFREG | 0o644
    version = "1.2.3"
    executables = (install.MAIN, *install.HELPERS)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        plist = plistlib.dumps({
            "CFBundleIdentifier": install.IDENTIFIER,
            "CFBundleExecutable": "RUWAC",
            "CFBundleShortVersionString": self.version,
            "CFBundleVersion": "2",
        })
        self.entries = [(install.PLIST, plist, self.regular)]
        self.entries.extend((name, name.encode(), stat.S_IFREG | 0o755) for name in self.executables)

    def archive(self, entries):
        path = self.root / f"RUWAC-macOS-{self.version}.zip"
        with ZipFile(path, "w") as archive:
            for name, data, mode in entries:
                entry = ZipInfo(f"{install.BUNDLE}/{name}")
                entry.create_system = 3
                entry.external_attr = mode << 16
                archive.writestr(entry, data)
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_checks_checksum_and_executable_mode(self):
        path, checksum = self.archive(self.entries)
        receipt = install.inspect_archive(path, checksum, self.version, self.executables)
        self.assertEqual(receipt["build"], 2)
        self.assertEqual(receipt["archive_sha256"], checksum)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            install.inspect_archive(path, "0" * 64, self.version, self.executables)
        name, data, _ = self.entries[-1]
        path, checksum = self.archive([*self.entries[:-1], (name, data, self.regular)])
        with self.assertRaisesRegex(ValueError, "appropriate mode"):
            install.inspect_archive(path, checksum, self.version, self.executables)

    def test_rejects_ambiguous_or_unsafe_archive_paths(self):
        regular = self.regular
        cases = (
            ("Duplicate or colliding", [("Contents/info.plist", b"", regular)]),
            ("Unexpected archive entry path", [("../outside", b"", regular)]),
            ("Unexpected archive symlink", [("Link", b"elsewhere", stat.S_IFLNK | 0o777)]),
            ("collides with a parent", [("File", b"", regular), ("file/child", b"", regular)]),
            ("Colliding archive directory", [("Alias/one", b"", regular), ("alias/two", b"", regular)]),
            ("Colliding archive directory", [("Café/one", b"", regular), ("Cafe\u0301/two", b"", regular)]),
            ("Colliding archive directory", [("Alias/", b"", stat.S_IFDIR | 0o755),
                                             ("alias/child", b"", regular)]),
        )
        for error, entries in cases:
            with self.subTest(entries=entries):
                path, checksum = self.archive([*self.entries, *entries])
                with self.assertRaisesRegex(ValueError, error):
                    install.inspect_archive(path, checksum, self.version, self.executables)

    def test_projects_supplied_product_family_versions(self):
        for port, expected in (("0.4.95m2", "0.4.952"), ("0.4.96", "0.4.960"), ("0.4.96m1", "0.4.961"),
                               ("1.0.0", "1.0.0"), ("1.0.0m1", "1.0.1")):
            with self.subTest(port=port):
                self.assertEqual(install.native_version(port), expected)
        for port in ("0.4.96m0", "0.4.96m10", "0.4.096", "0.4.96m"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                install.native_version(port)

    def test_checks_all_installed_bytes_and_paths(self):
        asset = "Contents/Resources/sample.txt"
        entries = [*self.entries, (asset, b"original", self.regular)]
        path, checksum = self.archive(entries)
        receipt = install.inspect_archive(path, checksum, self.version, self.executables)
        app = self.root / install.BUNDLE
        for name, data, _ in entries:
            file = app / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        expected = receipt["bundle_files"]
        install.check_installed_files(app, expected)

        file = app / asset
        file.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "Installed bytes differ"):
            install.check_installed_files(app, expected)
        file.unlink()
        with self.assertRaisesRegex(ValueError, "Installed bundle file list differs"):
            install.check_installed_files(app, expected)
        file.write_bytes(b"original")
        extra = app / "extra"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "Installed bundle file list differs"):
            install.check_installed_files(app, expected)
        extra.unlink()
        extra.symlink_to(file)
        with self.assertRaisesRegex(ValueError, "Unexpected installed symlink"):
            install.check_installed_files(app, expected)


if __name__ == "__main__":
    unittest.main()
