#!/usr/bin/env python3
"""Minimal AF_UNIX SOCK_DGRAM sink mimicking lexcipher-auditd for integration tests."""
import errno
import os
import signal
import socket
import sys

sock_path = sys.argv[1]
out_path = sys.argv[2]

os.makedirs(os.path.dirname(sock_path), exist_ok=True)
if os.path.exists(sock_path):
    os.unlink(sock_path)

s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(sock_path)
os.chmod(sock_path, 0o666)
s.settimeout(0.2)

running = True


def stop(*_):
    global running
    running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)


def write_pkt(f, data):
    if not data:
        return
    line = data.decode("utf-8", errors="replace").strip()
    if line:
        f.write(line + "\n")
        f.flush()


with open(out_path, "a", buffering=1, encoding="utf-8") as f:
    while running:
        try:
            write_pkt(f, s.recv(65536))
        except socket.timeout:
            continue
        except OSError:
            break
    # Drain any datagrams already queued in the kernel buffer before exiting.
    s.setblocking(False)
    while True:
        try:
            write_pkt(f, s.recv(65536))
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                break
            break

try:
    s.close()
except OSError:
    pass
