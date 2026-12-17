"""Parse TLS ClientHello records (SNI, ALPN, TLS version, cipher suites) from captured .bin files."""

from __future__ import annotations

import argparse
import glob
import io
import os
import struct
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


def parse_ch(b: bytes) -> dict | None:
    if len(b) < 5 or b[0] != 0x16:
        return None
    if b[1] != 0x03:
        return None
    p = 5
    if len(b) <= p or b[p] != 0x01:  # ClientHello
        return None
    p += 4
    if p + 2 + 32 + 1 > len(b):
        return None
    ver = b[p : p + 2]
    p += 2 + 32
    sid_len = b[p]
    p += 1 + sid_len
    if p + 2 > len(b):
        return None
    cs_len = struct.unpack(">H", b[p : p + 2])[0]
    p += 2
    ciphers = [b[p + i : p + i + 2].hex() for i in range(0, cs_len, 2)]
    p += cs_len
    if p >= len(b):
        return None
    cm_len = b[p]
    p += 1 + cm_len
    if p + 2 > len(b):
        return None
    ext_total = struct.unpack(">H", b[p : p + 2])[0]
    p += 2
    end = min(len(b), p + ext_total)
    sni = None
    alpn = None
    exts = []
    while p + 4 <= end:
        et = struct.unpack(">H", b[p : p + 2])[0]
        el = struct.unpack(">H", b[p + 2 : p + 4])[0]
        p += 4
        data = b[p : p + el]
        exts.append(hex(et))
        if et == 0 and len(data) >= 5:
            nl = struct.unpack(">H", data[3:5])[0]
            sni = data[5 : 5 + nl].decode("ascii", "replace")
        if et == 16 and len(data) >= 3:
            alpn = data[3:].decode("ascii", "replace").replace("\x00", ",")
        p += el
    return dict(ver=ver.hex(), sni=sni, alpn=alpn, ciphers=ciphers[:8], exts=exts)


def main() -> None:
    ap = argparse.ArgumentParser(description="Parse TLS ClientHello .bin captures in a directory.")
    ap.add_argument("capture_dir", nargs="?", default=".", help="Directory containing *.bin captures (default: .)")
    args = ap.parse_args()

    rows = []
    for f in sorted(glob.glob(os.path.join(args.capture_dir, "*.bin"))):
        with open(f, "rb") as fh:
            b = fh.read()
        r = parse_ch(b)
        name = os.path.basename(f)
        if not r:
            rows.append((name, len(b), None, None, None, b[:8].hex()))
        else:
            rows.append((name, len(b), r["sni"], r["alpn"], r["ver"], ",".join(r["ciphers"][:3])))

    print("%-42s %7s %-24s %-10s %-6s %s" % ("file", "bytes", "SNI", "ALPN", "ver", "ciphers"))
    for r in rows:
        print("%-42s %7d %-24s %-10s %-6s %s" % (r[0], r[1], str(r[2]), str(r[3]), str(r[4]), str(r[5])))


if __name__ == "__main__":
    main()
