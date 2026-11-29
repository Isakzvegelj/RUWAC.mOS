"""Authorize one reviewed key for the current SSH account."""
import base64
import fcntl
import itertools
import os
import pwd
import shlex
import stat
import sys


def contains_key(existing, algorithm, blob):
    for line in existing.decode("utf-8", errors="surrogateescape").splitlines():
        fields = shlex.shlex(line, posix=True)
        fields.whitespace_split = True
        try:
            prefix = list(itertools.islice(fields, 2))
            if len(prefix) != 2:
                continue
            if prefix == [algorithm, blob]:
                return True
            # OpenSSH accepts options before a key. Preserve those restrictions.
            if prefix[1] == algorithm and next(fields, None) == blob:
                return True
        except ValueError:
            continue
    return False


def checked_file(descriptor, owner, kind):
    info = os.fstat(descriptor)
    if info.st_uid != owner or info.st_mode & 0o022 or not kind(info.st_mode):
        raise ValueError("The SSH authorization path has unsafe ownership, permissions, or type.")
    return info


def authorize(home, owner, algorithm, blob):
    directory_flags = os.O_RDONLY | os.O_DIRECTORY
    home_fd = os.open(home, directory_flags)
    try:
        checked_file(home_fd, owner, stat.S_ISDIR)
        try:
            os.mkdir(".ssh", 0o700, dir_fd=home_fd)
        except FileExistsError:
            pass
        ssh_fd = os.open(".ssh", directory_flags | os.O_NOFOLLOW, dir_fd=home_fd)
        try:
            checked_file(ssh_fd, owner, stat.S_ISDIR)
            flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
            keys_fd = os.open("authorized_keys", flags, 0o600, dir_fd=ssh_fd)
            with os.fdopen(keys_fd, "rb") as keys:
                fcntl.flock(keys, fcntl.LOCK_EX)
                info = checked_file(keys_fd, owner, stat.S_ISREG)
                if info.st_nlink != 1:
                    raise ValueError("The SSH authorization file has more than one link.")
                maximum = 4 * 1024 * 1024
                existing = keys.read(maximum + 1)
                if len(existing) > maximum:
                    raise ValueError("The SSH authorization file exceeds the supported size.")
                if contains_key(existing, algorithm, blob):
                    return False
                separator = b"\n" if existing and not existing.endswith(b"\n") else b""
                addition = separator + f"{algorithm} {blob}\n".encode("ascii")
                written = os.write(keys_fd, addition)
                if written != len(addition):
                    # Roll back a short append if this is still the entire tail.
                    if os.fstat(keys_fd).st_size == len(existing) + written:
                        os.ftruncate(keys_fd, len(existing))
                    raise ValueError("The SSH authorization file could not be fully written.")
                os.fsync(keys_fd)
                return True
        finally:
            os.close(ssh_fd)
    finally:
        os.close(home_fd)


def main(arguments):
    account, algorithm, blob = arguments
    user = pwd.getpwuid(os.geteuid())
    if user.pw_name != account:
        raise ValueError("The SSH login account differs from the reviewed account.")
    decoded = base64.b64decode(blob, validate=True)
    encoded_type = algorithm.encode("ascii")
    if any(c.isspace() for c in algorithm) or not decoded.startswith(
        len(encoded_type).to_bytes(4, "big") + encoded_type
    ):
        raise ValueError("The reviewed public key is invalid.")
    if authorize(user.pw_dir, user.pw_uid, algorithm, blob):
        print("Public key authorized. Use Check Key Login to verify access.")
    else:
        print("This public key is already listed. Its existing access rules were kept.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, KeyError, ValueError) as error:
        print(f"RUWAC: {error}", file=sys.stderr)
        sys.exit(1)
