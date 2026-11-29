"""Read an explicitly selected Remmina service credential in the owner's Linux session."""
import ipaddress
import json
import os
import selectors
import stat
import subprocess
import sys
import time

FILE_LIMIT = 256 * 1024
PASSWORD_LIMIT = 4096


class Refused(Exception):
    pass


def refuse(code):
    raise Refused(code)


def read_profile(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > FILE_LIMIT:
            refuse("profile-unavailable")
        data = stream.read(FILE_LIMIT + 1)
        if len(data) > FILE_LIMIT:
            refuse("profile-unavailable")
    fields = {}
    inside = False
    for raw in data.decode("utf-8").splitlines():
        line = raw.strip()
        if line.startswith("["):
            inside = line.casefold() == "[remmina]"
        elif inside and "=" in line:
            name, value = line.split("=", 1)
            fields[name.strip().casefold()] = value.strip()
    if fields.get("password") != ".":
        refuse("not-in-keyring")
    return info, fields


def host_identity(host):
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.lower()


def endpoint(fields):
    protocol = fields.get("protocol", "").upper()
    if protocol not in ("SSH", "RDP"):
        refuse("endpoint-changed")
    host = fields.get("server", "")
    port = 22 if protocol == "SSH" else 3389
    if host.startswith("["):
        host, tail = host[1:].split("]", 1)
        if tail:
            if not tail.startswith(":"):
                refuse("endpoint-changed")
            port = int(tail[1:])
    elif host.count(":") == 1:
        host, raw_port = host.rsplit(":", 1)
        port = int(raw_port)
    return {
        "protocol": protocol,
        "host": host_identity(host),
        "port": port,
        "account": fields.get("username", ""),
        "domain": fields.get("domain", "") if protocol == "RDP" else "",
    }


def lookup(path):
    environment = os.environ.copy()
    if not environment.get("DBUS_SESSION_BUS_ADDRESS"):
        # An SSH shell often has no desktop session environment.
        bus = f"/run/user/{os.geteuid()}/bus"
        try:
            info = os.stat(bus)
            if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid():
                environment["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + bus
        except OSError:
            pass
    arguments = ["secret-tool", "lookup", "xdg:schema", "org.remmina.Password",
                 "filename", path, "key", "password"]
    try:
        process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, env=environment)
    except FileNotFoundError:
        refuse("secret-service-unavailable")
    password = bytearray()
    deadline = time.monotonic() + 8
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(process.stdout, selectors.EVENT_READ)
            while True:
                if not ready.select(max(0, deadline - time.monotonic())):
                    refuse("lookup-timed-out")
                chunk = os.read(process.stdout.fileno(), PASSWORD_LIMIT + 2 - len(password))
                if not chunk:
                    break
                password.extend(chunk)
                if len(password) > PASSWORD_LIMIT + 1:
                    refuse("invalid-password")
        if process.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
            refuse("keyring-locked-or-missing")
    except subprocess.TimeoutExpired:
        refuse("lookup-timed-out")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()
    if password.endswith(b"\n"):
        del password[-1:]
    if not password or len(password) > PASSWORD_LIMIT or any(b in password for b in (0, 10, 13)):
        refuse("invalid-password")
    return password.decode("utf-8")


def migrate(request):
    if request.get("version") != 1:
        refuse("invalid-request")
    chosen = os.path.expanduser(request["path"])
    if not os.path.isabs(chosen) or not chosen.lower().endswith(".remmina") or len(chosen.encode()) > 1024:
        refuse("invalid-path")
    target = request["target"]
    target["host"] = host_identity(target["host"])
    if not target["account"] or not target["host"]:
        refuse("endpoint-changed")
    before, fields = read_profile(chosen)
    if endpoint(fields) != target:
        refuse("endpoint-changed")
    canonical = os.path.realpath(chosen)
    password = lookup(canonical)
    after, fields = read_profile(chosen)
    if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_size) != (
            after.st_dev, after.st_ino, after.st_mtime_ns, after.st_size
    ) or canonical != os.path.realpath(chosen) or endpoint(fields) != target:
        refuse("endpoint-changed")
    return password


def main():
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            refuse("invalid-request")
        reply = {"version": 1, "password": migrate(json.loads(raw))}
    except Refused as error:
        reply = {"version": 1, "error": str(error)}
    except (OSError, ValueError, TypeError, KeyError, UnicodeError):
        reply = {"version": 1, "error": "profile-unavailable"}
    sys.stdout.buffer.write(json.dumps(reply, ensure_ascii=False).encode("utf-8"))


if __name__ == "__main__":
    main()
