#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
#
# baseline_server.py - Traditional userspace UDP memory cache server.

import socket
import struct

HOST = "10.10.1.2"
PORT = 9999
PAGE_SIZE = 1024
MAX_PAGES = 10000

# Pre-populate mock KV store matching memx_kern.c (10000 pages of 1024 bytes)
pages = {i: b"A" * PAGE_SIZE for i in range(MAX_PAGES)}

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Match large socket buffers used in the benchmark setup
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16777216)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16777216)
    sock.bind((HOST, PORT))
    print(f"[baseline] Userspace UDP server listening on {HOST}:{PORT}")

    while True:
        try:
            data, addr = sock.recvfrom(2048)
            if len(data) < 8:
                continue
            
            # Unpack request header: cmd (4 bytes), page_id (4 bytes)
            cmd, page_id = struct.unpack("!II", data[:8])
            
            # Fetch page data (fallback to zeros if out of range)
            page_data = pages.get(page_id, b"\x00" * PAGE_SIZE)
            
            # Build response header (page_id, status=0) + 1024B page data
            resp_header = struct.pack("!II", page_id, 0)
            resp = resp_header + page_data
            
            sock.sendto(resp, addr)
        except Exception:
            pass

if __name__ == "__main__":
    main()