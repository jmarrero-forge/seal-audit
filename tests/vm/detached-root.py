"""Run a program in a root that is no mount table's, so that it reads as "/".

detached-root.py KIND FOREIGN PATH: KIND is `tmpfs`, with nothing but the
FOREIGN program at PATH and what it needs, or `clone`, a copy of the host's
root. In that, FOREIGN is mounted over PATH, unless it is empty.
"""
import ctypes
import os
import shutil
import sys

SYS_OPEN_TREE, SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 428, 430, 431, 432
AT_FDCWD, AT_RECURSIVE, OPEN_TREE_CLONE = -100, 0x8000, 1
FSCONFIG_CMD_CREATE = 6
MS_BIND, MS_REC, MS_PRIVATE = 0x1000, 0x4000, 1 << 18
NEEDS = ["/lib64/ld-linux-x86-64.so.2", "/lib64/libc.so.6"]

libc = ctypes.CDLL(None, use_errno=True)


def check(result):
    if result < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return result


def tmpfs(foreign, path):
    context = check(libc.syscall(SYS_FSOPEN, b"tmpfs", 0))
    check(libc.syscall(SYS_FSCONFIG, context, FSCONFIG_CMD_CREATE, None, None, 0))
    root = check(libc.syscall(SYS_FSMOUNT, context, 0, 0))
    for source, target in [(foreign, path), *((need, need) for need in NEEDS)]:
        target = f"/proc/self/fd/{root}{target}"
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copy(source, target)
    return root


def clone(foreign, path):
    # In a namespace of its own, so that the host's never has the mount
    host = os.open("/proc/self/ns/mnt", os.O_RDONLY)
    os.unshare(os.CLONE_NEWNS)
    check(libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None))
    if foreign:
        check(libc.mount(foreign.encode(), path.encode(), None, MS_BIND, None))
    flags = OPEN_TREE_CLONE | AT_RECURSIVE
    root = check(libc.syscall(SYS_OPEN_TREE, AT_FDCWD, b"/", flags))
    os.setns(host, os.CLONE_NEWNS)
    return root


kind, foreign, path = sys.argv[1:]
os.fchdir({"tmpfs": tmpfs, "clone": clone}[kind](foreign, path))
os.chroot(".")
os.closerange(3, 100)
os.execv(path, [path, "1000"])
