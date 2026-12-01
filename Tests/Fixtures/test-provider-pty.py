"""A provider attachment must keep reading its PTY while the child exits."""
import os
import pty
import subprocess
import sys
import tty
import unittest

from provider_pty import drain_until_exit


class ProviderDetachTests(unittest.TestCase):
    def test_consumes_shutdown_output_larger_than_the_pty_queue(self):
        master, slave = pty.openpty()
        try:
            tty.setraw(slave)
            child = subprocess.Popen([sys.executable, "-c", """
import os
assert os.read(0, 1) == b"\x01"
assert os.read(0, 1) == b"d"
pending = b"x" * (1024 * 1024)
while pending:
    pending = pending[os.write(1, pending):]
"""], stdin=slave, stdout=slave)
            try:
                os.write(master, b"\x01d")
                with self.assertRaises(subprocess.TimeoutExpired):
                    child.wait(timeout=0.1)
                self.assertEqual(drain_until_exit(child, master, timeout=5), 0)
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
        finally:
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    unittest.main()
