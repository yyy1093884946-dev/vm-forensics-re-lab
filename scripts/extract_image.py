"""Reconstruct a mapped PE image (raw == virtual) from a Windows full-memory minidump."""

from __future__ import annotations

import argparse
import io
import os
import struct
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


def main() -> None:
    ap = argparse.ArgumentParser(description="Extract and rebuild a mapped PE image from a minidump.")
    ap.add_argument("--dump", required=True, help="Path to full-memory minidump (.dmp)")
    ap.add_argument("--out-dir", default="./unpacked", help="Output directory (default: ./unpacked)")
    ap.add_argument("--base", default="0x140000000", help="Target ImageBase in hex or decimal (default: 0x140000000)")
    ap.add_argument("--prefix", default="target", help="Output filename prefix (default: target)")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    base_va = int(args.base, 0)

    with open(args.dump, "rb") as f:
        data = f.read()

    _, _ver, nstreams, dirrva = struct.unpack_from("<IIII", data, 0)
    ranges: list[tuple[int, int, int]] = []
    for i in range(nstreams):
        st, _dsz, rva = struct.unpack_from("<III", data, dirrva + i * 12)
        if st == 9:  # Memory64ListStream
            n, cur = struct.unpack_from("<QQ", data, rva)
            for j in range(n):
                va, size = struct.unpack_from("<QQ", data, rva + 16 + j * 16)
                ranges.append((va, size, cur))
                cur += size
    ranges.sort()

    def read_va(va: int, n: int) -> bytes:
        out = bytearray()
        need = n
        cur = va
        while need > 0:
            hit = None
            for s, sz, off in ranges:
                if s <= cur < s + sz:
                    hit = (s, sz, off)
                    break
            if hit is None:
                nxt = [s for s, _sz, _off in ranges if s > cur]
                if not nxt:
                    break
                step = min(need, nxt[0] - cur)
                out += b"\x00" * step
                cur += step
                need -= step
                continue
            s, sz, off = hit
            take = min(need, s + sz - cur)
            o = off + (cur - s)
            out += data[o : o + take]
            cur += take
            need -= take
        return bytes(out)

    hdrs = read_va(base_va, 0x1000)
    assert hdrs[:2] == b"MZ", hdrs[:2].hex()
    e_lfanew = struct.unpack_from("<I", hdrs, 0x3C)[0]
    assert hdrs[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
    nsec = struct.unpack_from("<H", hdrs, e_lfanew + 6)[0]
    opt = e_lfanew + 24
    size_of_image = struct.unpack_from("<I", hdrs, opt + 56)[0]
    entry = struct.unpack_from("<I", hdrs, opt + 16)[0]
    print(f"nsec={nsec} size_of_image={size_of_image:#x} entry={entry:#x}")

    img = bytearray(read_va(base_va, size_of_image))
    print("image bytes read", len(img))

    nsec_off = opt + struct.unpack_from("<H", hdrs, e_lfanew + 20)[0]
    newhdr = bytearray(img[:0x1000])
    for i in range(nsec):
        o = nsec_off + i * 40
        nm = img[o : o + 8].rstrip(b"\x00").decode(errors="replace")
        vsz, va_, _rawsz, _ptr = struct.unpack_from("<IIII", img, o + 8)
        ptr_new = va_
        struct.pack_into("<I", newhdr, o + 16, vsz)      # SizeOfRawData = VirtualSize
        struct.pack_into("<I", newhdr, o + 20, ptr_new)  # PointerToRawData = VirtualAddress
        print(f"  fix {nm:10s} va={va_:#x} vsz={vsz:#x} -> raw={vsz:#x} ptr={ptr_new:#x}")

    out = bytearray(max(size_of_image, 0x1000))
    out[0 : len(newhdr)] = newhdr
    for i in range(nsec):
        o = nsec_off + i * 40
        vsz, va_, _rawsz, _ptr = struct.unpack_from("<IIII", img, o + 8)
        sz = min(vsz, size_of_image - va_) if va_ < size_of_image else 0
        if sz > 0:
            out[va_ : va_ + sz] = img[va_ : va_ + sz]

    p1 = os.path.join(args.out_dir, f"{args.prefix}_unpacked.exe")
    with open(p1, "wb") as f:
        f.write(bytes(out))
    print("WROTE", p1, len(out))

    p2 = os.path.join(args.out_dir, f"{args.prefix}_image_raw.bin")
    with open(p2, "wb") as f:
        f.write(bytes(img))
    print("WROTE", p2, len(img))


if __name__ == "__main__":
    main()
