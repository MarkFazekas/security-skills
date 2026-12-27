"""Starts one program with as much isolation as this machine allows, and says what it got.

Usage: python3 -I isolate.py OPTIONS_JSON      { "work", "command", "report", "network", "needs",
                                                 "memory_mb", "file_mb" }

On Linux it uses namespaces, which need no rights of an administrator but can be turned off:
no network except an own localhost, every file read-only outside `work`, and no other process in
reach. This is no sandbox against hostile code: the program can still read what the user can
read, and reach services such as Docker through their socket files. What did not work is
reported on the file descriptor `report` before the program starts, never assumed. Without
the parts that `needs` names, the program does not start.
"""
import ctypes
import fcntl
import json
import os
import resource
import signal
import socket
import struct
import sys

NEW_FILES, NEW_USER, NEW_PROCESSES, NEW_NETWORK = 0x20000, 0x10000000, 0x20000000, 0x40000000
PRIVATE, RECURSIVE, BIND = 0x40000, 0x4000, 0x1000
MOUNT_SETATTR, AT_RECURSIVE, READ_ONLY = 442, 0x8000, 0x1  # the number is the same on all common processors
SET_FLAGS, UP, RUNNING = 0x8914, 0x1, 0x40
PARENT_DEATH_SIGNAL = 1


def isolate(work, network):
    """Returns { network, files, processes, problem }; each of the first three is true when it is cut off."""
    got = {"network": False, "files": False, "processes": False, "problem": None}
    if sys.platform != "linux":
        return {**got, "problem": f"not possible on {sys.platform}"}
    libc = ctypes.CDLL(None, use_errno=True)

    def check(result, step):
        if result != 0:
            raise OSError(f"{step}: {os.strerror(ctypes.get_errno())}")

    try:
        user, group = os.getuid(), os.getgid()
        check(libc.unshare(NEW_USER | NEW_FILES | NEW_PROCESSES | (0 if network else NEW_NETWORK)), "namespaces")
        for name, text in (("setgroups", "deny"), ("uid_map", f"{user} {user} 1"), ("gid_map", f"{group} {group} 1")):
            with open(f"/proc/self/{name}", "w") as file:
                file.write(text)
        got["network"], got["processes"] = not network, True
        if not network:
            with socket.socket() as any_socket:
                fcntl.ioctl(any_socket, SET_FLAGS, struct.pack("16sh22x", b"lo", UP | RUNNING))

        def set_attribute(path, flags, on, off):
            attributes = struct.pack("QQQQ", on, off, 0, 0)
            check(libc.syscall(MOUNT_SETATTR, -100, path, flags, attributes, len(attributes)), "read-only files")

        libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
        folder = os.fsencode(work)
        check(libc.mount(b"none", b"/", None, RECURSIVE | PRIVATE, None), "own view of files")
        check(libc.mount(folder, folder, None, BIND, None), "writable copy")
        set_attribute(b"/", AT_RECURSIVE, READ_ONLY, 0)
        set_attribute(folder, 0, 0, READ_ONLY)
        got["files"] = True
    except (OSError, AttributeError) as error:
        got["problem"] = str(error)
    return got


def limit(kind, amount):
    try:
        resource.setrlimit(kind, (amount, amount))
        return True
    except (OSError, ValueError):
        return False


def main():
    options = json.loads(sys.argv[1])
    got = isolate(options["work"], options["network"])
    limit(resource.RLIMIT_CORE, 0)
    # The kernel of Linux enforces this limit; other systems accept it and do nothing.
    got["memory"] = limit(resource.RLIMIT_DATA, options["memory_mb"] << 20) and sys.platform == "linux"
    got["file_size"] = limit(resource.RLIMIT_FSIZE, options["file_mb"] << 20)
    os.write(options["report"], json.dumps(got).encode())
    os.close(options["report"])
    if options["needs"] and not all(got[name] for name in options["needs"]):
        sys.exit(1)
    os.chdir(options["work"])
    child = os.fork()  # a new process namespace begins with the next process
    if not child:
        if sys.platform == "linux":
            ctypes.CDLL(None).prctl(PARENT_DEATH_SIGNAL, signal.SIGKILL)
        try:
            os.execv(options["command"][0], options["command"])
        finally:
            os._exit(127)
    status = os.waitpid(child, 0)[1]
    sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status))


if __name__ == "__main__":
    main()
