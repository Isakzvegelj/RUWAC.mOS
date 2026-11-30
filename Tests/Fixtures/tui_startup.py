"""Exercise primary C02 against real TUI attachments on Darwin."""
import fcntl
import hashlib
import os
import pty
import select
import struct
import subprocess
import termios
import threading
import time


FIRST_GRID = b"\x1b[H\x1b[2J"
MOUSE_RESET = b"\x1b[?1006l"
TERMINAL_REPLIES = b"\x1b[?1;2c\x1b]11;rgb:0000/0000/0000\x07"


def terminal_restored(slave, original):
    observed = termios.tcgetattr(slave)
    if observed[3] != original[3] and observed[3] == (original[3] | termios.PENDIN):
        # Darwin reprocesses queued input on an availability query without consuming it.
        pending = fcntl.ioctl(slave, termios.FIONREAD, struct.pack("i", 0))
        assert struct.unpack("i", pending)[0] == 0, "TUI exit left unread terminal input"
        observed = termios.tcgetattr(slave)
    return observed == original


def exercise(cli, env, session, received, expected, early, late, delay, stop_with_signal, eventually):
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        original = termios.tcgetattr(slave)
        output = bytearray()
        stop = threading.Event()

        def drain():
            while not stop.is_set():
                if select.select([master], [], [], 0.05)[0]:
                    data = os.read(master, 65_536)
                    if not data:
                        return
                    output.extend(data)

        with subprocess.Popen(cli + ["attach", "--session", session], stdin=slave, stdout=slave, stderr=slave,
                              start_new_session=True, env=env) as attachment:
            reader = threading.Thread(target=drain)
            reader.start()
            try:
                time.sleep(delay)
                before_grid = FIRST_GRID not in output
                os.write(master, early)
                time.sleep(0.012)
                os.write(master, TERMINAL_REPLIES + late)
                eventually(lambda: received.read_bytes() == expected)
                if stop_with_signal:
                    attachment.terminate()
                else:
                    os.write(master, b"\x01d")
                assert attachment.wait(timeout=8) == 0, "TUI did not exit normally"
                eventually(lambda: MOUSE_RESET in output)
                assert terminal_restored(slave, original), "TUI left different terminal settings"
                return before_grid
            finally:
                if attachment.poll() is None:
                    attachment.kill()
                    attachment.wait(timeout=8)
                stop.set()
                reader.join()
    finally:
        os.close(master)
        os.close(slave)


def verify(cli, env, request, created, received, expected, eventually):
    session, pane = created["session"], created["pane"]
    tracked = request("pane.list", {"session": session})[0]["pid"]
    before_grid = 0
    for index in range(100):
        early = f"EARLY_{index:03}_".encode()
        late = f"LATE_{index:03}_".encode()
        expected += early + late
        delay = (0, 0.001, 0.002, 0.005)[index % 4]
        try:
            before_grid += exercise(cli, env, session, received, expected, early, late, delay, index % 10 == 0, eventually)
            live = request("pane.list", {"session": session})[0]
            assert not live["ended"] and live["pid"] == tracked, "Receiver process changed"
            os.kill(tracked, 0)
        except (AssertionError, OSError, subprocess.SubprocessError) as error:
            raise AssertionError(f"C02 startup iteration {index} failed: {error}") from error
    assert before_grid > 0, "No startup input was attempted before the first grid"
    assert received.read_bytes() == expected
    print(f"C02: 100 starts; {before_grid} before the first grid; exact input SHA-256 {hashlib.sha256(expected).hexdigest()}")
