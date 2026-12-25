#!/usr/bin/python3
"""Mount a FUSE filesystem where every name is the same file, which claims to
have any fs-verity digest. For the VM test.

Usage: fake-verity.py MOUNT_POINT FILE DIGEST"""

import ctypes
import os
import struct
import sys

LOOKUP, GETATTR, OPEN, READ, INIT, IOCTL = 1, 3, 14, 15, 26, 39
FLUSH, FORGET, BATCH_FORGET, INTERRUPT, RELEASE = 25, 2, 42, 36, 18
ENOSYS = 38
HEADER = struct.Struct("<IIQQ")
HEADER_SIZE = 40
HASH_ALG_SHA512 = 2
CACHE_SECONDS = 3600
MAX_WRITE = 1 << 17

mount_point, path, digest = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
with open(path, "rb") as file:
    data = file.read()
fuse = os.open("/dev/fuse", os.O_RDWR)
libc = ctypes.CDLL(None, use_errno=True)
options = f"fd={fuse},rootmode=40000,user_id=0,group_id=0,allow_other"
if libc.mount(b"fake", mount_point.encode(), b"fuse", 0, options.encode()):
    sys.exit(os.strerror(ctypes.get_errno()))


def attributes(node):
    mode, size = (0o40755, 4096) if node == 1 else (0o100755, len(data))
    return struct.pack("<6Q10I", node, size, size // 512, *[0] * 6, mode, 1, *[0] * 3, 4096, 0)


def answer(operation, node, body):
    if operation == INIT:
        return struct.pack("<4I2H2I2HI7I", 7, 31, MAX_WRITE, 0, 16, 12, MAX_WRITE, 1, 32, *[0] * 9)
    if operation == LOOKUP:
        return struct.pack("<4Q2I", 2, 0, CACHE_SECONDS, CACHE_SECONDS, 0, 0) + attributes(2)
    if operation == GETATTR:
        return struct.pack("<Q2I", CACHE_SECONDS, 0, 0) + attributes(node)
    if operation == OPEN:
        return struct.pack("<Q2I", 1, 0, 0)
    if operation == READ:
        _, offset, size = struct.unpack_from("<QQI", body)
        return data[offset : offset + size]
    if operation == IOCTL:
        claim = struct.pack("<HH", HASH_ALG_SHA512, len(digest)) + digest
        return struct.pack("<i3I", 0, 0, 0, 0) + claim
    return b"" if operation in (FLUSH, RELEASE) else None


while True:
    try:
        request = os.read(fuse, 1 << 21)
    except OSError:
        # Unmounted, and nothing uses it any more
        break
    _, operation, unique, node = HEADER.unpack_from(request)
    if operation in (FORGET, BATCH_FORGET, INTERRUPT):
        continue
    reply = answer(operation, node, request[HEADER_SIZE:])
    error = -ENOSYS if reply is None else 0
    reply = reply or b""
    os.write(fuse, struct.pack("<IiQ", 16 + len(reply), error, unique) + reply)
