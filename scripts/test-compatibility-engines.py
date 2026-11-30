"""Check snapshot boundaries for standalone and previous-port routing fixtures."""
import hashlib
from pathlib import Path
from runpy import run_path
import subprocess
from tempfile import TemporaryDirectory
import unittest


prepare = run_path(str(Path(__file__).with_name("build-compatibility-engines.py")))["prepare"]


class CompatibilitySourceTests(unittest.TestCase):
    def test_selects_exact_committed_engine_and_only_the_requested_project_metadata(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "NativeEngine").mkdir()
            (repo / "NativeEngine/Cargo.lock").write_text("historical dependency lock")
            (repo / "project.yml").write_text("historical revision")
            (repo / "unrelated.txt").write_text("unrelated content")

            def git(*args):
                return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

            git("init", "--quiet")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "Generated historical release")
            commit = git("rev-parse", "HEAD")
            (repo / "NativeEngine/Cargo.lock").write_text("newer dependency lock")
            (repo / "project.yml").write_text("newer revision")

            archives = []
            for name, paths in (("standalone", ("NativeEngine",)), ("port", ("NativeEngine", "project.yml"))):
                folder = root / name
                record = prepare(repo, folder, commit, paths)
                self.assertEqual(record["source_commit"], commit)
                self.assertEqual(record["engine_tree"], git("rev-parse", commit + ":NativeEngine"))
                self.assertEqual(record["lock_sha256"], hashlib.sha256(b"historical dependency lock").hexdigest())
                digest = hashlib.sha256((folder / "source.tar").read_bytes()).hexdigest()
                self.assertEqual(record["source_archive_sha256"], digest)
                self.assertFalse((folder / "unrelated.txt").exists())
                self.assertEqual((folder / "NativeEngine/Cargo.lock").read_text(), "historical dependency lock")
                if name == "standalone":
                    self.assertFalse((folder / "project.yml").exists())
                else:
                    self.assertEqual((folder / "project.yml").read_text(), "historical revision")
                archives.append(digest)
            self.assertNotEqual(*archives)


if __name__ == "__main__":
    unittest.main()
