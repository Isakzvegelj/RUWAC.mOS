"""Bounded atomic writes for the authenticated RUWAC SSH file panel."""
import ctypes
import errno
import hashlib
import json
import os
import stat
import sys

MAX_BYTES = 32 * 1024 * 1024
MAX_EDIT = 1024 * 1024


def fail(message):
    raise SystemExit(message)


def version(details):
    return details.st_dev, details.st_ino, details.st_size, details.st_mtime_ns


def digest_file(name, directory):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        details = os.fstat(source.fileno())
        if not stat.S_ISREG(details.st_mode) or details.st_size > MAX_EDIT:
            fail("Editing requires a regular file no larger than 1 MiB.")
        data = source.read(MAX_EDIT + 1)
        if len(data) > MAX_EDIT or version(details) != version(os.fstat(source.fileno())):
            fail("The remote file changed. Reopen it before saving.")
        return hashlib.sha256(data).hexdigest(), details


def rename_exclusively(directory, source, destination):
    library = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux"):
        rename, no_replace = getattr(library, "renameat2", None), 1
    elif sys.platform == "darwin":
        rename, no_replace = getattr(library, "renameatx_np", None), 4
    else:
        rename = None
    if rename is None:
        fail("This server does not support safe, non-overwriting rename.")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(directory, os.fsencode(source), directory, os.fsencode(destination), no_replace) != 0:
        error = ctypes.get_errno()
        if error in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP):
            fail("This server does not support safe, non-overwriting rename.")
        raise OSError(error, os.strerror(error))


def main():
    header = sys.stdin.buffer.readline(16_385)
    if not header.endswith(b"\n") or len(header) > 16_384:
        fail("Invalid file request.")
    request = json.loads(header)
    path = os.path.abspath(os.path.expanduser(request["path"]))
    parent, name = os.path.split(path)
    if not name or name in (".", ".."):
        fail("Invalid remote file name.")
    action = request["action"]
    if action not in ("upload", "edit", "mkdir", "rename", "remove"):
        fail("Invalid file request.")
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    temporary = None
    try:
        if action == "mkdir":
            os.mkdir(name, mode=0o700, dir_fd=directory)
            return
        if action == "rename":
            target = request["name"]
            if not target or target in (".", "..") or "/" in target or "\x00" in target:
                fail("Enter a single new file name.")
            rename_exclusively(directory, name, target)
            return
        if action == "remove":
            details = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISDIR(details.st_mode):
                os.rmdir(name, dir_fd=directory)
            elif stat.S_ISREG(details.st_mode) or stat.S_ISLNK(details.st_mode):
                os.unlink(name, dir_fd=directory)
            else:
                fail("Only files, symbolic links and empty folders can be removed.")
            return
        size = request.get("size")
        maximum = MAX_EDIT if action == "edit" else MAX_BYTES
        if not isinstance(size, int) or not 0 <= size <= maximum:
            fail("Invalid or oversized file write.")
        original = None
        if action == "edit":
            fingerprint, original = digest_file(name, directory)
            if fingerprint != request.get("expected"):
                fail("The remote file changed. Reopen it before saving.")
        # Keep staging in the same directory as the target. Its random basename
        # is independent of user input and the file always starts private.
        temporary = ".ruwac-" + os.urandom(16).hex()
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as target:
            remaining = size
            while remaining:
                data = sys.stdin.buffer.read(min(remaining, 65536))
                if not data:
                    fail("Incomplete upload.")
                target.write(data)
                remaining -= len(data)
            if sys.stdin.buffer.read(1):
                fail("Unexpected trailing file data.")
            if original is not None:
                os.fchmod(target.fileno(), stat.S_IMODE(original.st_mode) & 0o777)
            target.flush()
            os.fsync(target.fileno())
        if original is not None:
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if version(current) != version(original):
                fail("The remote file changed. Reopen it before saving.")
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        else:
            os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            os.unlink(temporary, dir_fd=directory)
        temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
        os.close(directory)


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        fail("A remote item already has that name.")
    except (OSError, ValueError, KeyError, TypeError):
        fail("Remote file operation failed. Check the path and account permissions.")
