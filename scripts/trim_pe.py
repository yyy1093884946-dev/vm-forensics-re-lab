"""Trim a large unpacked PE image down to core code/data sections for stable IDA loading."""

from __future__ import annotations

import argparse
import io
import os
import struct
import sys

import pefile

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


def main() -> None:
    ap = argparse.ArgumentParser(description="Keep only specified PE sections (raw == VA) for disassemblers.")
    ap.add_argument("--src", required=True, help="Source unpacked PE file path")
    ap.add_argument("--dst", required=True, help="Output trimmed PE file path")
    ap.add_argument(
        "--keep",
        default=".text,.rdata,.data,.pdata,.fptable",
        help="Comma-separated section names to keep (default: %(default)s)",
    )
    args = ap.parse_args()

    keep_names = {s.strip() for s in args.keep.split(",") if s.strip()}
    with open(args.src, "rb") as f:
        d = f.read()

    pe = pefile.PE(args.src, fast_load=True)
    e_lfanew = pe.DOS_HEADER.e_lfanew
    opt_off = e_lfanew + 24
    nsec_off = opt_off + struct.unpack_from("<H", d, e_lfanew + 20)[0]

    keep: list[tuple[str, int, int]] = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode(errors="replace")
        if nm in keep_names:
            keep.append((nm, s.VirtualAddress, s.Misc_VirtualSize))
    print("keeping:", keep)
    if not keep:
        raise RuntimeError(f"None of {sorted(keep_names)} matched any section in {args.src}")

    size_of_headers = struct.unpack_from("<I", d, opt_off + 60)[0]
    last_end = max(va + vsz for _nm, va, vsz in keep)
    size_of_image = (last_end + 0xFFF) & ~0xFFF
    print(f"size_of_headers={size_of_headers:#x} size_of_image={size_of_image:#x}")

    out = bytearray(size_of_image)
    out[0:size_of_headers] = d[0:size_of_headers]

    for i, (nm, va, vsz) in enumerate(keep):
        o = nsec_off + i * 40
        out[o : o + 8] = nm.encode()[:8].ljust(8, b"\x00")
        struct.pack_into("<I", out, o + 8, vsz)   # VirtualSize
        struct.pack_into("<I", out, o + 12, va)   # VirtualAddress
        struct.pack_into("<I", out, o + 16, vsz)  # SizeOfRawData = VirtualSize
        struct.pack_into("<I", out, o + 20, va)   # PointerToRawData = VirtualAddress
        struct.pack_into("<I", out, o + 24, 0)    # PointerToRelocations
        struct.pack_into("<I", out, o + 28, 0)    # PointerToLinenumbers
        struct.pack_into("<H", out, o + 32, 0)    # NumberOfRelocations
        struct.pack_into("<H", out, o + 34, 0)    # NumberOfLinenumbers
        flags = 0x60000020 if nm == ".text" else 0xC0000040
        if nm == ".pdata":
            flags = 0x40000040
        struct.pack_into("<I", out, o + 36, flags)
        out[va : va + vsz] = d[va : va + vsz]

    struct.pack_into("<H", out, e_lfanew + 6, len(keep))       # NumberOfSections
    struct.pack_into("<I", out, opt_off + 56, size_of_image)   # SizeOfImage
    struct.pack_into("<I", out, opt_off + 60, size_of_headers) # SizeOfHeaders
    for k in range(1, 15):
        struct.pack_into("<II", out, opt_off + 96 + k * 8, 0, 0)

    dst_dir = os.path.dirname(os.path.abspath(args.dst))
    if dst_dir:
        os.makedirs(dst_dir, exist_ok=True)
    with open(args.dst, "wb") as f:
        f.write(bytes(out))
    print("WROTE", args.dst, len(out))

    pe2 = pefile.PE(args.dst, fast_load=True)
    for s in pe2.sections:
        print(s.Name.rstrip(b"\x00").decode(), hex(s.VirtualAddress), hex(s.Misc_VirtualSize), "raw", hex(s.SizeOfRawData))
    print("entry", hex(pe2.OPTIONAL_HEADER.AddressOfEntryPoint))


if __name__ == "__main__":
    main()
