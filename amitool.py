#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""amitool.py - pure-Python AMIBIOS8 module reader/writer (MMTool replacement prototype).

Format knowledge (cross-checked against MMTool GUI listings and two public references):
  * AMIBIOSC0800 header at offset H with H+22 == 0 (mod 0x1000).
  * link at H+18: 32-bit linear pointer when len(rom) > 1 MiB, otherwise the
    little-endian far pointer lo:hi interpreted as hi*16+lo-(1MiB-len(rom)).
  * chain nodes point at record_start+8 (where the 12-byte linked header lives).
  * record: <IIHHHBBI> = size32( payload length), dword checksum, link lo/hi,
    size16, kind, flags, ident.  Record length = 20 + size32.  Full record
    little-endian DWORD sum must be 0 mod 2^32 (AMIBIOS8).
  * flags & 0x80 (or kind 0x40/0x60): payload stored raw.  Otherwise payload =
    <II> packed_end(incl 8), expanded_size, LH5 stream, FF pad to 4 bytes.
  * EBB: "AMIEBBLK" block; first record starts at ebb+0x18 (node ptr ebb+0x20).
    EBB pointers are relative to the EBB base for >1MiB images, far for 1MiB.
  * ident for PCI option ROM (0x20) = VID | (DID << 16)  (low word VID).

MMTool lists EBB modules first, then the main chain in chain order.  Our `list`
does the same, so rows can be compared one-to-one with MMTool's GUI.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

__version__ = "1.17.0"

HERE = Path(__file__).resolve().parent
if (HERE / "amibios8-analyzer").is_dir():          # flattened release layout
    ROOT = HERE
    _AMI8_DIR = HERE / "amibios8-analyzer"
    UNIBIOS_DIR = HERE / "UniBIOS" / "src" / "unibios"
else:                                              # source tree layout
    ROOT = HERE.parent
    REF = ROOT / "analysis" / "reference"
    _AMI8_DIR = REF / "amibios8-analyzer-main"
    UNIBIOS_DIR = REF / "UniBIOS-master" / "src" / "unibios"
_LH5_DIR = _AMI8_DIR / "tools" if (_AMI8_DIR / "tools").is_dir() else _AMI8_DIR
sys.path.insert(0, str(_AMI8_DIR))
sys.path.insert(0, str(_LH5_DIR))
try:
    import ami8                                   # lh5_decode (pure Python)
    import lh5_encode                             # lh5_encode (pure Python)
except Exception as e:                            # pragma: no cover
    raise SystemExit("need amibios8-analyzer (ami8.py, tools/lh5_encode.py): %r" % (e,))

NAMES = {
    0x00: "POST", 0x04: "Setup Client", 0x06: "SMBIOS", 0x08: "Interface",
    0x0C: "ROMID", 0x0E: "OEM Logo", 0x10: "ACPI AML", 0x11: "P6 Micro Code",
    0x15: "Memory Sizing", 0x18: "Display Manager", 0x19: "Font Module",
    0x1A: "Small Logo(s)", 0x1B: "Single Link Arch BIOS", 0x20: "PCI Option ROM",
    0x21: "Multi Language", 0x2B: "PXE Code", 0x30: "Font Database",
    0x80: "Image Information",
}


def name(kind: int) -> str:
    return NAMES.get(kind, "User Defined or Reserved")


@dataclass
class Mod:
    seq: int
    area: str          # "EBB" or "MAIN"
    start: int         # record start
    ptr: int           # node pointer == start + 8
    size: int          # size32 (payload length)
    size16: int
    kind: int
    flags: int
    ident: int
    link_raw: int

    @property
    def end(self) -> int:
        return self.start + 20 + self.size

    @property
    def stored(self) -> bool:
        return bool(self.flags & 0x80) or self.kind in (0x40, 0x60)

    @property
    def pci(self):
        if self.kind != 0x20:
            return None
        return self.ident & 0xFFFF, self.ident >> 16


def sum32(b: bytes) -> int:
    assert len(b) % 4 == 0
    return sum(struct.unpack("<%dI" % (len(b) // 4), b)) & 0xFFFFFFFF


def checksum_area(d: bytes, h: int):
    """Return (start, end, rule) of the AMI header's 32-bit checksum area.

    Unified rule from AMIBCP 0x406d8b / MMTool 0x406ECE:
        uVar9 = (h - base) + 0x16; uVar7 = uVar9 >> 3
        h+12 = low 16 bits of uVar7
        h-8  = next bits (uVar9 >> 19) when "$512" is present;
               otherwise 0 (uVar9 < 0x80000) or span=0xffff (no "$512")
        sum covers uVar7 * 8 bytes ending at h+22, i.e.
            start = h + 22 - 8 * ((h-8) << 16 | span)

    This works for every tested family without board-specific rules:
    P7H55/H55MBA/PA80303A: h-8=0xF/0xF/1, span=0x4000/0x4000/0x6000 ->
    [0, h+22); CP45TV1K [0x41640, 0xd0000); 1CF849 [0x20b08, 0xd0000);
    DG41AR11 [0x4f9a8, 0xd0000); A7636IMS [0x600000, 0x7b0000);
    P5G41 (no "$512"): h-8=0, span=0xffff -> [0x50008, 0xd0000).
    """
    span = struct.unpack_from("<H", d, h + 12)[0]
    top = struct.unpack_from("<H", d, h - 8)[0]
    u7 = ((top << 16) | span) & 0xFFFFFFFF
    start = h + 22 - 8 * u7
    if u7 == 0 or start < 0:
        if span and span * 8 <= h + 22:
            return h + 22 - span * 8, h + 22, "span"
        return None, None, "invalid"
    return start, h + 22, "main"


def header_offset(d: bytes) -> int:
    import re
    hits = [m.start() for m in re.finditer(rb"AMIBIOSC0800", d)
            if (m.start() + 22) % 0x1000 == 0]
    if len(hits) != 1:
        raise SystemExit("AMIBIOSC0800 header not found/ambiguous: %r" % hits[:5])
    return hits[0]


def decode_ptr(raw: int, n: int, base: int = 0):
    if raw == 0xFFFFFFFF:
        return None
    if n > 0x100000:
        return raw + base
    lo, hi = raw & 0xFFFF, raw >> 16
    if lo == 0xFFFF or hi == 0xFFFF:
        return None
    return hi * 16 + lo - (0x100000 - n)


def encode_ptr(target: int, n: int, base: int = 0) -> int:
    if n > 0x100000:
        return target - base
    # Inverse of decode_ptr's far-pointer branch: decode subtracts
    # (0x100000 - n), so add it back before splitting hi:lo.
    s = target + (0x100000 - n)
    origin = s - 8
    return ((origin >> 4) << 16) | (s - (origin & ~0xF))


def _read_mod(d: bytes, seq: int, area: str, ptr: int) -> Mod:
    start = ptr - 8
    if start < 0 or start + 20 > len(d):
        raise SystemExit("bad node ptr %#x" % ptr)
    size, _csum = struct.unpack_from("<II", d, start)
    link_raw, size16, kind, flags, ident = struct.unpack_from("<IHBBI", d, start + 8)
    m = Mod(seq, area, start, ptr, size, size16, kind, flags, ident, link_raw)
    if m.end > len(d) or size < 0:
        raise SystemExit("bad record size at %#x" % start)
    return m


def _record_ok(d: bytes, ptr: int) -> bool:
    start = ptr - 8
    if start < 0 or start + 20 > len(d):
        return False
    size = struct.unpack_from("<I", d, start)[0]
    end = start + 20 + size
    if size < 4 or (size & 3) or end > len(d):
        return False
    try:
        return sum32(d[start:end]) == 0
    except Exception:
        return False


def _main_base(d: bytes, h: int) -> int:
    """>1MB main-chain links may be relative to a 1MB-aligned BIOS block base
    (e.g. MSI A7636IMS: base 0x600000, ASUS P7H55: base 0).  Try both absolute
    (base 0) and aligned bases."""
    n = len(d)
    if n <= 0x100000:
        return 0
    raw = struct.unpack_from("<I", d, h + 18)[0]
    for base in range(0, n, 0x100000):
        if _record_ok(d, raw + base):
            return base
    return 0


def walk_main(d: bytes):
    h = header_offset(d)
    n = len(d)
    raw = struct.unpack_from("<I", d, h + 18)[0]
    base = _main_base(d, h)
    ptr = decode_ptr(raw, n, base)
    mods, seen = [], set()
    while ptr is not None:
        if ptr in seen or len(seen) > 512:
            raise SystemExit("main chain loop")
        seen.add(ptr)
        m = _read_mod(d, len(mods), "MAIN", ptr)
        mods.append(m)
        ptr = decode_ptr(m.link_raw, n, base)
    return h, mods


def walk_ebb(d: bytes):
    import re
    n = len(d)
    out = []
    for e in (m.start() for m in re.finditer(b"AMIEBBLK", d)):
        ptr = e + 0x20
        seen = set()
        while ptr is not None and ptr not in seen:
            seen.add(ptr)
            if ptr < 0 or ptr + 20 > n:
                break
            m = _read_mod(d, -1, "EBB", ptr)
            m.ident_e = e
            out.append(m)
            raw = m.link_raw
            if raw == 0xFFFFFFFF:
                break
            # EBB links are usually relative to the EBB base (18h header,
            # first record node = e+20h), but older 1 MiB images may use an
            # absolute far pointer.  Validate the candidate record instead of
            # choosing solely by image size: PA80303A (1 MiB) uses a relative
            # link 0x1AF54 -> active node 0xDAF54, while P5G41/CP45 use the
            # absolute/far form (or the FFFFFFFF terminator).
            candidates = ([e + raw, decode_ptr(raw, n)] if n > 0x100000
                          else [decode_ptr(raw, n), e + raw])
            chosen = next((c for c in candidates
                           if c is not None and 0 <= c - 8 and c + 20 <= n
                           and _ebb_record_valid(d, c)), None)
            if chosen is None:
                raise SystemExit(
                    "bad EBB link at %#x: raw=%#x (tried %s)" %
                    (ptr, raw, ", ".join("none" if c is None else hex(c)
                                         for c in candidates)))
            ptr = chosen
    return out


def _ebb_record_valid(d: bytes, node: int) -> bool:
    """True if the 20-byte AMI record addressed by an EBB node is coherent."""
    start = node - 8
    if start < 0 or start + 20 > len(d):
        return False
    size = struct.unpack_from("<I", d, start)[0]
    end = start + 20 + size
    if size < 0 or end > len(d):
        return False
    return sum32(d[start:end]) == 0


def load(path: str):
    d = Path(path).read_bytes()
    h, main = walk_main(d)
    ebb = walk_ebb(d)
    return d, h, main, ebb


def payload(d: bytes, m: Mod) -> bytes:
    raw = d[m.start + 20:m.end]
    return raw


def expanded(d: bytes, m: Mod, verify_checksum: bool = True) -> bytes:
    raw = d[m.start + 20:m.end]
    if m.stored:
        return raw
    if len(raw) < 8:
        raise ValueError("short compressed payload")
    packed_end, exp = struct.unpack_from("<II", raw, 0)
    if not (8 < packed_end <= len(raw)) or len(raw) - packed_end > 3 or exp <= 0:
        raise ValueError("bad compressed lengths packed_end=%d size=%d exp=%d"
                         % (packed_end, len(raw), exp))
    stream = raw[8:packed_end]
    out = ami8.lh5_decode(stream, exp)
    return out


def rec_valid(d: bytes, m: Mod) -> bool:
    return sum32(d[m.start:m.end]) == 0


def all_sorted(ebb, main):
    return list(ebb) + list(main)


def print_list(d, h, main, ebb, as_json=False):
    rows = []
    for seq, m in enumerate(all_sorted(ebb, main)):
        rows.append({
            "seq": seq, "area": m.area, "kind": "%02X" % m.kind, "name": name(m.kind),
            "flags": "%02X" % m.flags, "ident": "%08X" % m.ident,
            "vid_did": ("%04X:%04X" % m.pci) if m.pci else "",
            "start": "%06X" % m.start, "ptr": "%06X" % m.ptr, "end": "%06X" % m.end,
            "size": "%X" % m.size, "size16": "%04X" % m.size16,
            "checksum_ok": rec_valid(d, m),
        })
    if as_json:
        print(json.dumps(rows, indent=1))
        return
    print("%-3s %-4s %-2s %-2s %-8s %-9s %-8s %-9s %-8s %s" %
          ("#", "area", "id", "fl", "ident", "vid:did", "start", "end", "size", "name/csum"))
    for r in rows:
        print("%-3d %-4s %-2s %-2s %-8s %-9s %-8s %-9s %-8s %s%s" %
              (r["seq"], r["area"], r["kind"], r["flags"], r["ident"], r["vid_did"],
               r["start"], r["end"], r["size"], r["name"], "" if r["checksum_ok"] else "  [!BADSUM]"))
    print("total", len(rows), "(EBB %d + MAIN %d)" % (len(ebb), len(main)))


def cmd_list(a):
    d, h, main, ebb = load(a.rom)
    print_list(d, h, main, ebb, a.json)


def cmd_verify(a):
    d, h, main, ebb = load(a.rom)
    as_json = getattr(a, "json", False)
    bad = 0
    issues = []

    def note(msg):
        issues.append(msg)
        if not as_json:
            print(msg)

    for m in all_sorted(ebb, main):
        ok = rec_valid(d, m)
        if not ok:
            bad += 1
            note("BAD record checksum: %s kind %02X ptr %06X" % (m.area, m.kind, m.ptr))
        if not a.no_decode:
            try:
                out = expanded(d, m)
                if not m.stored:
                    pass
            except Exception as e:
                bad += 1
                note("decode fail kind %02X ptr %06X: %s" % (m.kind, m.ptr, e))
    n = len(d)
    span = struct.unpack_from("<H", d, h + 12)[0]
    hsum = struct.unpack_from("<I", d, h + 14)[0]
    main_start, main_end, area_rule = checksum_area(d, h)
    boundary = main_start
    main_sum = sum32(d[main_start:main_end]) if main_start is not None else None
    boot = sum32(d[-0x10000:])
    if not as_json:
        print("records:", len(ebb) + len(main), "bad:", bad)
        print("header %06X  span=%d(%#x) csum32=%08X main_area_sum=%s (%s)" %
              (h, span, span, hsum,
               hex(main_sum) if main_sum is not None else "n/a", area_rule))
    base = None
    if getattr(a, "baseline", None):
        bd, bh, bmain, bebb = load(a.baseline)
        bspan = struct.unpack_from("<H", bd, bh + 12)[0]
        bstart, bend, brule = checksum_area(bd, bh)
        bsum = sum32(bd[bstart:bend]) if bstart is not None else None
        base = {"path": a.baseline, "span": bspan, "main_area_sum": bsum,
                "area_rule": brule}
        if bspan != span:
            bad += 1
            base["span_match"] = False
            note("BAD main-area span: %04X != baseline %04X" % (span, bspan))
        elif d[h:h + 12] != bd[bh:bh + 12]:
            bad += 1
            base["span_match"] = True
            base["header_match"] = False
            note("BAD AMI header signature/model differs from baseline")
        elif main_sum is None or bsum is None:
            bad += 1
            base["span_match"] = True
            base["header_match"] = True
            base["checksum_match"] = False
            note("BAD main-area checksum span is out of range")
        else:
            base["span_match"] = True
            base["header_match"] = True
            if main_sum != bsum:
                bad += 1
                base["checksum_match"] = False
                note("BAD main-area checksum: %08X != baseline target %08X" %
                     (main_sum, bsum))
            else:
                base["checksum_match"] = True
                if not as_json:
                    print("main-area checksum matches baseline target %08X" % bsum)
    if as_json:
        print(json.dumps({
            "rom": a.rom, "records": len(ebb) + len(main), "bad": bad,
            "issues": issues, "header": h, "span": span,
            "span_boundary": boundary, "csum32": hsum,
            "main_area_sum": main_sum, "area_rule": area_rule,
            "whole_sum32": sum32(d), "boot64k_sum32": boot,
            "baseline": base, "ok": bad == 0,
        }))
    else:
        print("boot64k sum32=%08X" % boot)
    raise SystemExit(1 if bad else 0)


def _romhole_entries(d: bytes, main):
    """Locate the RomHole/NCB source table inside the 0x80 ImageInfo payload.

    In the observed family the table has a two-byte prefix, marker 50 0A,
    a one-byte count, then 10-byte entries:
      flags(1), fill(1), source_offset(4), source_size(4).
    A missing table means zero entries (CP45TV1K).
    """
    infos = [m for m in main if m.kind == 0x80]
    if len(infos) != 1:
        raise SystemExit("expected one 0x80 ImageInfo module")
    payload = expanded(d, infos[0])
    candidates = []
    pos = 0
    while True:
        pos = payload.find(b"\x50\x0a", pos)
        if pos < 0:
            break
        hdr = pos - 2
        if hdr < 0 or hdr + 5 > len(payload):
            pos += 2
            continue
        count = payload[hdr + 4]
        if count > 0x40 or hdr + 5 + count * 10 > len(payload):
            pos += 2
            continue
        entries = []
        ok = True
        for i in range(count):
            e = payload[hdr + 5 + i * 10:hdr + 15 + i * 10]
            flags, fill = e[0], e[1]
            off, size = struct.unpack_from("<II", e, 2)
            if off + size > len(d) or size == 0:
                ok = False
                break
            entries.append({"index": i, "flags": flags, "fill": fill,
                            "offset": off, "size": size,
                            "capacity": (size + 0xF) & ~0xF,
                            "kind": "ncb" if flags & 2 else "romhole"})
        if ok:
            candidates.append((hdr, infos[0], entries))
        pos += 2
    if not candidates:
        return infos[0], None, []
    if len(candidates) != 1:
        raise SystemExit("ambiguous ImageInfo RomHole tables: %d" % len(candidates))
    hdr, m, entries = candidates[0]
    return m, hdr, entries


def cmd_romhole_list(a):
    d, h, main, ebb = load(a.rom)
    m, hdr, entries = _romhole_entries(d, main)
    holes = [e for e in entries if e["kind"] == "romhole"]
    ncb = [e for e in entries if e["kind"] == "ncb"]
    if getattr(a, "json", False):
        rh = []
        for i, e in enumerate(holes):
            data = d[e["offset"]:e["offset"] + e["size"]]
            rh.append({"index": i, "location": e["offset"], "size": e["size"],
                       "capacity": e["capacity"], "fill": e["fill"],
                       "flags": e["flags"],
                       "image": any(x != e["fill"] for x in data)})
        nc = [{"index": i, "location": e["offset"], "size": e["size"],
               "fill": e["fill"], "flags": e["flags"]}
              for i, e in enumerate(ncb)]
        print(json.dumps({
            "imageinfo_start": m.start, "imageinfo_end": m.end,
            "table_header": hdr, "romholes": rh, "ncb": nc,
        }))
        return
    print("ImageInfo module %06X..%06X; table header=%s; entries=%d (RomHole=%d NCB=%d)" %
          (m.start, m.end, "none" if hdr is None else "%04X" % hdr, len(entries),
           len(holes), len(ncb)))
    for i, e in enumerate(holes):
        # The GUI "Image" column follows the data: after Insert Image it shows
        # YES, and after Delete Image (all bytes become the fill byte) it shows
        # NO again, even though flags bit0 stays 1.  So detect it by content.
        data = d[e["offset"]:e["offset"] + e["size"]]
        has_image = any(x != e["fill"] for x in data)
        print("  hole %d: location=%06X size=%X capacity=%X fill=%02X image=%s" %
              (i, e["offset"], e["size"], e["capacity"], e["fill"],
               "YES" if has_image else "NO"))
    for i, e in enumerate(ncb):
        print("  ncb  %d: location=%06X size=%X fill=%02X" %
              (i, e["offset"], e["size"], e["fill"]))


def cmd_romhole_extract(a):
    d, h, main, ebb = load(a.rom)
    _m, _hdr, entries = _romhole_entries(d, main)
    holes = [e for e in entries if e["kind"] == "romhole"]
    if a.index < 0 or a.index >= len(holes):
        raise SystemExit("RomHole index out of range (0..%d)" % (len(holes) - 1))
    e = holes[a.index]
    blob = d[e["offset"]:e["offset"] + e["size"]]
    Path(a.out).write_bytes(blob)
    print("extracted RomHole %d: location=%06X size=%X -> %s" %
          (a.index, e["offset"], e["size"], a.out))
    if getattr(a, "json", False):
        print(json.dumps({"cmd": "romhole_extract", "index": a.index,
                          "location": e["offset"], "size": e["size"],
                          "out": a.out}))


def cmd_romhole_set(a):
    """Write an image into an existing RomHole (MMTool 'Insert Image').

    Observed MMTool 3.26 behaviour on PA80303A and P5G41:
      * the file is written at the RomHole location;
      * a file smaller than the RomHole size is padded with the entry fill byte;
      * a file larger than the RomHole size fails with
        "Target ROM Hole size is not enough.";
      * an empty RomHole (flags bit0 clear) gets bit0 set and the ImageInfo
        record checksum recomputed;
      * the header main-area checksum (h+14) is NOT adjusted, even when the
        hole lies inside the checksummed main area;
      * MMTool also re-stamps bootblock date/checksum on Save; amitool keeps
        the bootblock unchanged.
    """
    d, h, main, ebb = load(a.rom)
    info, hdr, entries = _romhole_entries(d, main)
    if hdr is None:
        raise SystemExit("this image has no RomHole table")
    holes = [e for e in entries if e["kind"] == "romhole"]
    if a.index < 0 or a.index >= len(holes):
        raise SystemExit("RomHole index out of range (0..%d)" % (len(holes) - 1))
    e = holes[a.index]
    img = Path(a.file).read_bytes()
    if len(img) > e["size"]:
        raise SystemExit("Target ROM Hole size is not enough: image %d > hole %d" %
                         (len(img), e["size"]))
    out = bytearray(d)
    out[e["offset"]:e["offset"] + e["size"]] = (
        img + bytes([e["fill"]]) * (e["size"] - len(img)))
    payload = bytearray(expanded(d, info))
    entry_at = hdr + 5 + e["index"] * 10
    info_changed = False
    if not (payload[entry_at] & 0x01):
        payload[entry_at] |= 0x01
        rec = build_record(bytes(payload), info.kind, info.flags,
                           info.ident, info.link_raw)
        if len(rec) != info.end - info.start:
            raise SystemExit("ImageInfo record rebuild changed its size "
                             "(%d -> %d)" % (info.end - info.start, len(rec)))
        out[info.start:info.end] = rec
        info_changed = True
    print("wrote RomHole %d: location=%06X size=%X image=%d fill=%02X%s" %
          (a.index, e["offset"], e["size"], len(img), e["fill"],
           "; ImageInfo flags set" if info_changed else ""))
    out = _maybe_normalize(a, out)
    _finish_write(a, out, {"cmd": "romhole_set", "index": a.index,
                           "location": e["offset"], "size": e["size"],
                           "fill": e["fill"], "image_bytes": len(img),
                           "imageinfo_flags_set": info_changed})


def cmd_romhole_clear(a):
    """Delete Image: fill the RomHole with its fill byte (MMTool observed).

    The GUI clears the data to the entry's fill byte and shows Image=NO; the
    entry flags are NOT modified (bit0 stays 1 after a previous insert), the
    ImageInfo record is unchanged and h+14 is not adjusted.
    """
    d, h, main, ebb = load(a.rom)
    info, hdr, entries = _romhole_entries(d, main)
    if hdr is None:
        raise SystemExit("this image has no RomHole table")
    holes = [e for e in entries if e["kind"] == "romhole"]
    if a.index < 0 or a.index >= len(holes):
        raise SystemExit("RomHole index out of range (0..%d)" % (len(holes) - 1))
    e = holes[a.index]
    out = bytearray(d)
    out[e["offset"]:e["offset"] + e["size"]] = bytes([e["fill"]]) * e["size"]
    print("cleared RomHole %d: location=%06X size=%X fill=%02X" %
          (a.index, e["offset"], e["size"], e["fill"]))
    out = _maybe_normalize(a, out)
    _finish_write(a, out, {"cmd": "romhole_clear", "index": a.index,
                           "location": e["offset"], "size": e["size"],
                           "fill": e["fill"]})


def _sort_imageinfo_40_06(payload: bytes):
    """Sort the 6-byte entries of the ImageInfo 40 06 sub-table.

    Observed MMTool save-time normalisation (P5G41, P7H55):
      [u16 next_offset][40 06][u8 count][count * 6-byte entries]
    The 6-byte entries are reordered ascending.  Returns (payload, changed).
    """
    pos = payload.find(b"\x40\x06")
    while pos >= 0:
        if pos >= 2 and pos + 3 <= len(payload):
            count = payload[pos + 2]
            end = pos + 3 + count * 6
            if 0 < count <= 0x40 and end <= len(payload):
                nxt = struct.unpack_from("<H", payload, pos - 2)[0]
                if nxt in (end, 0xFFFF):
                    region = payload[pos + 3:end]
                    entries = [region[i:i + 6] for i in range(0, len(region), 6)]
                    sorted_region = b"".join(sorted(entries))
                    if sorted_region != region:
                        return (payload[:pos + 3] + sorted_region +
                                payload[end:], True)
                    return payload, False
        pos = payload.find(b"\x40\x06", pos + 1)
    return payload, False


def _mmtool_normalize_imageinfo(img):
    """Apply the MMTool save normalisation to the ImageInfo record."""
    b = bytes(img)
    _h, main = walk_main(b)
    infos = [m for m in main if m.kind == 0x80]
    if len(infos) != 1:
        raise SystemExit("expected one 0x80 ImageInfo module")
    info = infos[0]
    pl = expanded(b, info)
    new_pl, changed = _sort_imageinfo_40_06(pl)
    if not changed:
        return img, False
    rec = build_record(new_pl, info.kind, info.flags, info.ident, info.link_raw)
    if len(rec) != info.end - info.start:
        raise SystemExit("ImageInfo record rebuild changed its size (%d -> %d)" %
                         (info.end - info.start, len(rec)))
    out = bytearray(img)
    out[info.start:info.end] = rec
    return out, True


def _maybe_normalize(a, img):
    if not getattr(a, "mmtool_normalize", False):
        return img
    img, changed = _mmtool_normalize_imageinfo(img)
    print("MMTool ImageInfo 40 06 normalization: %s" %
          ("applied" if changed else "already sorted"))
    return img


def _pick(a):
    d, h, main, ebb = load(a.rom)
    mods = all_sorted(ebb, main)
    if a.index is not None:
        return d, mods[a.index]
    if a.kind is not None:
        hits = [m for m in mods if m.kind == a.kind and
                (a.ident is None or m.ident == a.ident)]
        if len(hits) != 1:
            raise SystemExit("%d matches for kind %02X ident %s" %
                             (len(hits), a.kind, a.ident))
        return d, hits[0]
    raise SystemExit("pick --index or --kind [--ident]")


def cmd_extract(a):
    d, m = _pick(a)
    out = expanded(d, m) if not a.raw else payload(d, m)
    Path(a.out).write_bytes(out)
    print("wrote %s (%d bytes) from %s kind %02X ptr %06X" %
          (a.out, len(out), m.area, m.kind, m.ptr))
    if getattr(a, "json", False):
        print(json.dumps({"cmd": "extract", "out": a.out, "bytes": len(out),
                          "area": m.area, "kind": m.kind, "ptr": m.ptr,
                          "raw": bool(a.raw)}))


def build_record(payload_bytes: bytes, kind: int, flags: int, ident: int,
                 link_raw: int) -> bytes:
    if flags & 0x80 or kind in (0x40, 0x60):
        body = payload_bytes
        if len(body) % 4:
            body += b"\xff" * (-len(body) % 4)
    else:
        packed = lh5_encode.lh5_encode(payload_bytes)
        if ami8.lh5_decode(packed, len(payload_bytes)) != payload_bytes:
            raise SystemExit("LH5 self-check failed")
        body = struct.pack("<II", len(packed) + 8, len(payload_bytes)) + packed
        if len(body) % 4:
            body += b"\xff" * (-len(body) % 4)
    size = len(body)
    hdr = struct.pack("<IIHHHBBI", size, 0, link_raw & 0xFFFF, link_raw >> 16,
                      min(size, 0xFFFF), kind, flags, ident)
    rec = bytearray(hdr + body)
    s = sum32(bytes(rec))
    struct.pack_into("<I", rec, 4, (-s) & 0xFFFFFFFF)
    assert sum32(bytes(rec)) == 0
    return bytes(rec)


def build_record_from_stream(payload_bytes: bytes, stream: bytes, kind: int, flags: int,
                             ident: int, link_raw: int) -> bytes:
    """Build a compressed record from an already-produced LH5 stream (e.g. DP optimal).

    The stream is independently decoded and compared with payload_bytes.
    """
    if flags & 0x80 or kind in (0x40, 0x60):
        raise SystemExit("stream mode only supports compressed records")
    if ami8.lh5_decode(stream, len(payload_bytes)) != payload_bytes:
        raise SystemExit("stream does not decode to the expected payload")
    body = struct.pack("<II", len(stream) + 8, len(payload_bytes)) + stream
    if len(body) % 4:
        body += b"\xff" * (-len(body) % 4)
    size = len(body)
    hdr = struct.pack("<IIHHHBBI", size, 0, link_raw & 0xFFFF, link_raw >> 16,
                      min(size, 0xFFFF), kind, flags, ident)
    rec = bytearray(hdr + body)
    struct.pack_into("<I", rec, 4, (-sum32(bytes(rec))) & 0xFFFFFFFF)
    assert sum32(bytes(rec)) == 0
    return bytes(rec)


def fix_record_checksum(rec: bytearray) -> None:
    struct.pack_into("<I", rec, 4, 0)
    struct.pack_into("<I", rec, 4, (-sum32(bytes(rec))) & 0xFFFFFFFF)
    assert sum32(bytes(rec)) == 0


def ff_runs(d: bytes):
    runs, i, n = [], 0, len(d)
    while i < n:
        if d[i] == 0xFF:
            j = i
            while j < n and d[j] == 0xFF:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    return runs


def choose_hole(d: bytes, rec_len: int, mods, min_addr: int = 0, max_addr: int = None):
    spans = []
    for m in mods:
        spans.append((m.start, m.end))
    best = None
    for a, b in ff_runs(d):
        st = (a + 15) & ~15
        he = b if max_addr is None else min(b, max_addr)
        if st < min_addr or he - st < rec_len:
            continue
        if any(st < e and s < st + rec_len for s, e in spans):
            continue
        # ignore runs overlapping the AMIBIOSC header / EBB header blocks
        cand = (he - st, st, he)
        if best is None or cand > best:
            best = cand
    return best


def _quick_report(img) -> str:
    try:
        h2, main2 = walk_main(bytes(img))
        ebb2 = walk_ebb(bytes(img))
        mods = all_sorted(ebb2, main2)
        bad = sum(1 for m in mods if not rec_valid(bytes(img), m))
        boot = sum32(bytes(img)[-0x10000:]) & 0xFFFFFFFF
        return "records=%d bad_checksum=%d boot64k_sum32=%08X" % (len(mods), bad, boot)
    except BaseException as e:
        return "FAILED: %r" % (e,)


def _finish_write(a, img, json_info=None):
    """Write only when not dry-run; always print a quick post-write verification line."""
    if getattr(a, "dry_run", False):
        print("DRY-RUN: nothing written")
        if getattr(a, "json", False) and json_info is not None:
            obj = dict(json_info)
            obj["out"] = a.out
            obj["dry_run"] = True
            print(json.dumps(obj))
        return False
    Path(a.out).write_bytes(img)
    print("wrote", a.out)
    report = _quick_report(img)
    print("post-verify:", report)
    if getattr(a, "json", False) and json_info is not None:
        obj = dict(json_info)
        obj["out"] = a.out
        obj["post_verify"] = report
        print(json.dumps(obj))
    return True


def cmd_insert(a):
    d, h, main, ebb = load(a.rom)
    base = _main_base(d, h)
    pl = Path(a.file).read_bytes()
    kind = int(a.kind, 16) if isinstance(a.kind, str) else a.kind
    flags = int(a.flags, 16) if isinstance(a.flags, str) else a.flags
    if a.ident is not None:
        ident = int(a.ident, 16) if isinstance(a.ident, str) else a.ident
    elif a.vid is not None and a.did is not None:
        ident = int(a.vid, 16) | (int(a.did, 16) << 16)
    else:
        raise SystemExit("need --ident or --vid/--did")
    n = len(d)

    # default: insert just before the terminal ImageInfo (0x80) module.
    if main[-1].kind != 0x80:
        raise SystemExit("unexpected main chain tail (not 0x80)")
    ai = len(main) - 2          # predecessor = the node before the 0x80 terminal
    if a.after_main is not None:
        ai = a.after_main
    pred = main[ai]
    succ_ptr = decode_ptr(pred.link_raw, n, base)
    if succ_ptr is None:
        raise SystemExit("pred link terminator")
    # temp record to know its size
    tmp = build_record(pl, kind, flags, ident, pred.link_raw)
    if getattr(a, "at_pred_end", False):
        if a.hole:
            raise SystemExit("--at-pred-end cannot be combined with --hole")
        img, start, moved_count = _insert_main_at_pred_end(
            d, h, main, ebb, ai, pl, kind, flags, ident, base, len(tmp))
        img = _maybe_normalize(a, img)
        img, fixed, _sp = _finish_checksum(a, d, img, h, main)
        print("main-area checksum updated" if fixed else "main-area checksum unchanged")
        print("inserted kind %02X ident %08X payload %d bytes -> record at %06X "
              "(at end of main[%d], moved %d physical records up by %d bytes)" %
              (kind, ident, len(pl), start, ai, moved_count, len(tmp)))
        _finish_write(a, img, {"cmd": "insert", "kind": kind, "ident": ident,
                               "payload": len(pl), "record_start": start,
                               "record_len": len(tmp), "mode": "at_pred_end"})
        return
    # Leave the low BIOS/boot-block region alone: a hole must be at or above
    # the lowest existing main-chain record, not merely above the image base.
    safe_min = max(base, min(m.start for m in main))
    hole = choose_hole(d, len(tmp), main + ebb, safe_min, h)
    if a.hole is not None:
        hs = int(a.hole, 16)
        he = hs + 0x1000000
        hole = (0, hs, hs + len(tmp))
        if not all(x == 0xFF for x in d[hs:hs + len(tmp)]):
            raise SystemExit("specified hole not all-FF")
    if hole is None:
        img, start = _insert_main_by_shifting(
            d, h, main, ai, pl, kind, flags, ident, base, len(tmp))
        img = _maybe_normalize(a, img)
        img, fixed, _sp = _finish_checksum(a, d, img, h, main)
        print("main-area checksum updated" if fixed else "main-area checksum unchanged")
        print("inserted kind %02X ident %08X payload %d bytes -> record at %06X "
              "(no FF hole; shifted suffix by %d bytes)" %
              (kind, ident, len(pl), start, len(tmp)))
        _finish_write(a, img, {"cmd": "insert", "kind": kind, "ident": ident,
                               "payload": len(pl), "record_start": start,
                               "record_len": len(tmp), "mode": "shift_suffix"})
        return
    _w, start, _e = hole
    newptr = start + 8
    newlink = pred.link_raw
    rec = bytearray(build_record(pl, kind, flags, ident, newlink))
    # predecessor: change its link to newptr and recompute record checksum
    predrec = bytearray(d[pred.start:pred.end])
    struct.pack_into("<I", predrec, 8, encode_ptr(newptr, n, base))
    fix_record_checksum(predrec)
    # write
    img = bytearray(d)
    img[start:start + len(rec)] = rec
    img[pred.start:pred.end] = predrec
    # if this is a head insert, the header link must change (not our default)
    if ai < 0:
        struct.pack_into("<I", img, h + 18, encode_ptr(newptr, n, base))
    img = _maybe_normalize(a, img)
    img, fixed, _sp = _finish_checksum(a, d, img, h, main)
    if fixed:
        print("main-area checksum updated")
    print("inserted kind %02X ident %08X payload %d bytes -> record at %06X (hole %06X..%06X)"
          % (kind, ident, len(pl), start, hole[1], hole[2]))
    print("after main index %d (%s kind %02X); link %08X -> newptr %06X; pred checksum re-fixed"
          % (ai, pred.area, pred.kind, newlink, newptr))
    _finish_write(a, img, {"cmd": "insert", "kind": kind, "ident": ident,
                           "payload": len(pl), "record_start": start,
                           "record_len": len(tmp), "mode": "hole"})


def _main_index(main, m):
    for i, x in enumerate(main):
        if x is m or x.seq == m.seq:
            return i
    raise SystemExit("module not in main chain")


def _maybe_fix_main_checksum(d, img, h):
    """Preserve the original checksum-area sum after an edit.

    MMTool keeps the source main-area checksum, including nonzero targets
    such as P5G41 (target 2A7F6654).  H55 images use the whole [0, h+22)
    area (see checksum_area); P5G41/CP45 use the span-subset area.
    Adjust h+14 rather than assuming the target is zero.  Returns True when
    the field changed.
    """
    st, en, _rule = checksum_area(d, h)
    if st is None:
        return False
    target = sum32(d[st:en])
    old = struct.unpack_from("<I", img, h + 14)[0]
    struct.pack_into("<I", img, h + 14, 0)
    zero_field_sum = sum32(bytes(img[st:en]))
    new = (target - zero_field_sum) & 0xFFFFFFFF
    struct.pack_into("<I", img, h + 14, new)
    if sum32(bytes(img[st:en])) != target:
        raise SystemExit("main-area checksum adjustment failed")
    return new != old


def _insert_main_by_shifting(d, h, main, ai, payload, kind, flags, ident, base, rec_len):
    """Insert before main[ai+1] by moving a physically packed suffix down.

    This is the conservative fallback for a filled image (for example CP45):
    the predecessor and every following MAIN record must be physically
    contiguous in descending-address chain order, and the lowest record must
    have at least rec_len bytes of FF space below it.  Every moved record gets
    a new link and its own checksum recomputed.  No arbitrary hole is used.
    """
    if ai < 0 or ai + 1 >= len(main):
        raise SystemExit("no FF hole and suffix relocation is not possible at this index")
    pred = main[ai]
    suffix = main[ai + 1:]
    for left, right in zip([pred] + suffix, suffix):
        if left.start != right.end:
            raise SystemExit(
                "no FF hole; main suffix is not physically contiguous at %06X/%06X" %
                (left.start, right.end))
    lowest = suffix[-1]
    if lowest.start < rec_len:
        raise SystemExit("no FF hole; suffix relocation would underflow the image")
    if any(x != 0xFF for x in d[lowest.start - rec_len:lowest.start]):
        raise SystemExit(
            "no FF hole; only %d bytes of free space below the main suffix" % rec_len)

    n = len(d)
    new_start = pred.start - rec_len
    succ_new_ptr = suffix[0].start - rec_len + 8
    img = bytearray(d)

    # Move the suffix.  Copy from the original immutable bytes so overlapping
    # source/destination ranges are harmless.
    for idx, m in enumerate(suffix):
        nb = bytearray(d[m.start:m.end])
        if idx + 1 < len(suffix):
            expected = suffix[idx + 1].ptr
            target = decode_ptr(m.link_raw, n, base)
            if target != expected:
                raise SystemExit(
                    "no FF hole; unexpected main link %08X (expected node %06X)" %
                    (m.link_raw, expected))
            struct.pack_into("<I", nb, 8, encode_ptr(expected - rec_len, n, base))
            fix_record_checksum(nb)
        img[m.start - rec_len:m.start - rec_len + len(nb)] = nb

    # New record is inserted between the predecessor and the shifted suffix.
    new_link = encode_ptr(succ_new_ptr, n, base)
    img[new_start:new_start + rec_len] = build_record(payload, kind, flags, ident, new_link)
    newptr = new_start + 8

    # Predecessor now points to the new record.
    predrec = bytearray(d[pred.start:pred.end])
    struct.pack_into("<I", predrec, 8, encode_ptr(newptr, n, base))
    fix_record_checksum(predrec)
    img[pred.start:pred.end] = predrec
    return img, new_start


def _insert_main_at_pred_end(d, h, main, ebb, ai, payload, kind, flags, ident, base, rec_len):
    """Insert after main[ai] at its physical end (observed MMTool placement).

    MMTool 3.26 placed a P5G41 PCI Option ROM at the end of the predecessor's
    record (Display Manager) inside the chain, ignoring the large FF hole, and
    moved the physically following block of records up by the new record
    length.  This helper implements exactly that observable behaviour:
      * the new node goes into the MAIN chain right after main[ai];
      * its record starts at main[ai].end;
      * every record (MAIN or EBB) physically at/after that address must form
        one contiguous block, which is shifted up by rec_len;
      * the space above the block must be FF and stay below the AMI header;
      * every link in MAIN/EBB records (and the header MAIN head pointer)
        that targets a moved node is rewritten;
      * all record checksums that change are recomputed.
    """
    n = len(d)
    if ai < 0 or ai >= len(main):
        raise SystemExit("--at-pred-end: invalid predecessor index")
    pred = main[ai]
    succ_ptr = decode_ptr(pred.link_raw, n, base)
    if succ_ptr is None:
        raise SystemExit("--at-pred-end: predecessor is the chain terminator")
    allmods = list(ebb) + list(main)
    ins = pred.end
    # Only MAIN records participate in the physical block; EBB records live in
    # their own area and are never relocated by this operation.
    moved = sorted((m for m in main if m.start >= ins), key=lambda m: m.start)
    if not moved or moved[0].start != ins:
        raise SystemExit("--at-pred-end: no record block starts exactly at %06X" % ins)
    for left, right in zip(moved, moved[1:]):
        if left.end != right.start:
            raise SystemExit("--at-pred-end: physical block has a gap %06X..%06X" %
                             (left.end, right.start))
    block_end = moved[-1].end
    if block_end + rec_len > h:
        raise SystemExit("--at-pred-end: space above block crosses AMI header "
                         "(%06X + %X > %06X)" % (block_end, rec_len, h))
    if any(x != 0xFF for x in d[block_end:block_end + rec_len]):
        raise SystemExit("--at-pred-end: %d bytes above the physical block are not FF" %
                         rec_len)

    shift = {m.ptr: m.ptr + rec_len for m in moved}
    img = bytearray(d)
    # Move the physical block from high to low, copying from the original d.
    for m in sorted(moved, key=lambda x: -x.start):
        rec = bytearray(d[m.start:m.end])
        tgt = decode_ptr(m.link_raw, n, base)
        if tgt is not None:
            new_tgt = shift.get(tgt, tgt)
            if new_tgt != tgt:
                struct.pack_into("<I", rec, 8, encode_ptr(new_tgt, n, base))
                fix_record_checksum(rec)
        img[m.start + rec_len:m.end + rec_len] = rec
    # Rewrite links of records that stay in place but point into the moved block.
    for m in allmods:
        if m.start >= ins:
            continue
        tgt = decode_ptr(m.link_raw, n, base)
        if tgt is None:
            continue
        new_tgt = shift.get(tgt, tgt)
        if new_tgt == tgt:
            continue
        rec = bytearray(img[m.start:m.end])
        struct.pack_into("<I", rec, 8, encode_ptr(new_tgt, n, base))
        fix_record_checksum(rec)
        img[m.start:m.end] = rec
    # Header MAIN head pointer, if it targets a moved node.
    head_raw = struct.unpack_from("<I", d, h + 18)[0]
    head = decode_ptr(head_raw, n, base)
    if head is not None and head in shift:
        struct.pack_into("<I", img, h + 18, encode_ptr(shift[head], n, base))

    # New record in the chain after pred, pointing at the former successor.
    new_link = encode_ptr(shift.get(succ_ptr, succ_ptr), n, base)
    img[ins:ins + rec_len] = build_record(payload, kind, flags, ident, new_link)
    predrec = bytearray(img[pred.start:pred.end])
    struct.pack_into("<I", predrec, 8, encode_ptr(ins + 8, n, base))
    fix_record_checksum(predrec)
    img[pred.start:pred.end] = predrec
    return img, ins, len(moved)


def _ff_len_forward(d, pos):
    j = pos
    while j < len(d) and d[j] == 0xFF:
        j += 1
    return j - pos


def _ff_len_backward(d, pos):
    j = pos
    while j > 0 and d[j - 1] == 0xFF:
        j -= 1
    return pos - j


def _delete_main_compacting(d, h, main, ebb, idx, base):
    """Delete main[idx] and close the gap like MMTool.

    MMTool slides whichever physically adjacent MAIN block lets the freed hole
    merge into the larger FF run.  Observed:
      * P5G41 kind FC: following block 0C/18/19/1A/2B/80 slides down 0x24;
      * CP45TV1K kind 10: preceding block 06/F0/80 slides up 0x2588.
    """
    n = len(d)
    m = main[idx]
    L = m.end - m.start
    others = [x for x in main if x is not m]
    by_start = {x.start: x for x in others}
    by_end = {x.end: x for x in others}
    above = []
    pos = m.end
    while pos in by_start:
        x = by_start[pos]
        above.append(x)
        pos = x.end
    end_hi = pos
    below = []
    pos = m.start
    while pos in by_end:
        x = by_end[pos]
        below.append(x)
        pos = x.start
    start_lo = pos
    r_after = _ff_len_forward(d, end_hi)
    r_before = _ff_len_backward(d, start_lo)
    if above and (r_after >= r_before or not below):
        moved, delta = above, -L
    elif below:
        moved, delta = below, L
    else:
        moved, delta = [], -L
    moved_ptr = {x.ptr for x in moved}
    newptr = {}
    for x in others:
        newptr[x.ptr] = x.ptr + delta if x.ptr in moved_ptr else x.ptr
    img = bytearray(d)
    for x in moved:
        img[x.start + delta:x.end + delta] = d[x.start:x.end]
    if delta < 0:
        img[end_hi + delta:end_hi] = b"\xff" * L
    else:
        img[start_lo:start_lo + L] = b"\xff" * L
    # Rebuild MAIN links from the new chain adjacency.
    rest = others
    for j, x in enumerate(rest):
        want = (encode_ptr(newptr[rest[j + 1].ptr], n, base)
                if j + 1 < len(rest) else 0xFFFFFFFF)
        if want != x.link_raw:
            start = newptr[x.ptr] - 8
            rec = bytearray(img[start:start + (x.end - x.start)])
            struct.pack_into("<I", rec, 8, want)
            fix_record_checksum(rec)
            img[start:start + len(rec)] = rec
    # Header MAIN head pointer.
    head_raw = struct.unpack_from("<I", d, h + 18)[0]
    head = decode_ptr(head_raw, n, base)
    if head == m.ptr:
        new_head = newptr[rest[0].ptr]
        struct.pack_into("<I", img, h + 18, encode_ptr(new_head, n, base))
    elif head in newptr and newptr[head] != head:
        struct.pack_into("<I", img, h + 18, encode_ptr(newptr[head], n, base))
    # EBB links that point into the moved MAIN block.
    for x in ebb:
        tgt = decode_ptr(x.link_raw, n, base)
        if tgt is not None and tgt in moved_ptr:
            rec = bytearray(img[x.start:x.end])
            struct.pack_into("<I", rec, 8, encode_ptr(tgt + delta, n, base))
            fix_record_checksum(rec)
            img[x.start:x.end] = rec
    return img, len(moved), delta


def _span_h14_correction(delta_span):
    """Empirical h+14 correction observed in GUI saves when the span changes.

    CP45 insert (delta +0x1BD, odd) -> +1; 1CF849 / DG41AR11 insert
    (delta +0x1BC, even) -> -1; CP45 delete (delta -0x4B1) -> 0.
    """
    if delta_span > 0:
        return 1 if (delta_span & 1) else -1
    return 0


def _mmtool_span_follow(d, img, h, old_main):
    """Move the header span boundary with the lowest MAIN module (observed).

    Only applies when the original layout has  boundary == min(MAIN)+0x80000
    (CP45TV1K, 1CF849, DG41AR11) and the lowest MAIN module moved by a
    multiple of 8 bytes.  The h+14 checksum is adjusted so that the sum over
    the OLD boundary keeps the original target, plus the empirically observed
    +-1 correction when the span grows (see _span_h14_correction).
    Returns (new_img, changed).
    """
    old_span = struct.unpack_from("<H", d, h + 12)[0]
    if old_span * 8 > h + 22:
        return img, False
    old_boundary = h + 22 - old_span * 8
    old_min = min(m.start for m in old_main)
    if old_boundary != old_min + 0x80000:
        return img, False
    _h, new_main = walk_main(bytes(img))
    new_min = min(m.start for m in new_main)
    delta = new_min - old_min
    if delta == 0:
        return img, False
    if delta % 8:
        raise SystemExit("--mmtool-span: lowest MAIN moved by %d (not /8)" % delta)
    new_span = old_span - delta // 8
    if new_span <= 0 or new_span > 0xFFFF:
        raise SystemExit("--mmtool-span: new span out of range: %X" % new_span)
    corr = _span_h14_correction(new_span - old_span)
    if corr:
        print("MMTool span correction (empirical, delta_span=%+d): h+14 %+d" %
              (new_span - old_span, corr))
    out = bytearray(img)
    struct.pack_into("<H", out, h + 12, new_span)
    target = sum32(d[old_boundary:h + 22])
    struct.pack_into("<I", out, h + 14, 0)
    base = sum32(bytes(out[old_boundary:h + 22]))
    struct.pack_into("<I", out, h + 14, (target - base + corr) & 0xFFFFFFFF)
    if sum32(bytes(out[old_boundary:h + 22])) != (target + corr) & 0xFFFFFFFF:
        raise SystemExit("--mmtool-span: checksum adjustment failed")
    return out, True


def _finish_checksum(a, d, img, h, old_main):
    """Apply --mmtool-span if requested and applicable, else the normal fix."""
    if getattr(a, "mmtool_span", False):
        out, changed = _mmtool_span_follow(d, img, h, old_main)
        if changed:
            return out, False, True
    return img, _maybe_fix_main_checksum(d, img, h), False


def cmd_delete(a):
    d, h, main, ebb = load(a.rom)
    mods = all_sorted(ebb, main)
    m = mods[a.index]
    if m.area != "MAIN":
        raise SystemExit("delete only supports MAIN chain modules for now")
    i = _main_index(main, m)
    if i == len(main) - 1:
        raise SystemExit("refusing to delete the terminal ImageInfo (0x80)")
    if getattr(a, "mmtool_compact", False):
        base = _main_base(d, h)
        img, moved, delta = _delete_main_compacting(d, h, main, ebb, i, base)
        img = _maybe_normalize(a, img)
        span_msg = ""
        if getattr(a, "mmtool_span", False):
            img2, sp = _mmtool_span_follow(d, img, h, main)
            if sp:
                img = img2
                fixed = False
                span_msg = "; span followed lowest MAIN module"
            else:
                fixed = _maybe_fix_main_checksum(d, img, h)
        else:
            fixed = _maybe_fix_main_checksum(d, img, h)
        print("deleted %s kind %02X at %06X (seq %d); freed %d bytes; "
              "shifted %d adjacent MAIN records by %+d bytes%s%s" %
              (m.area, m.kind, m.start, a.index, m.end - m.start, moved, delta,
               span_msg, "; main-area checksum updated" if fixed else ""))
        _finish_write(a, img, {"cmd": "delete", "compact": True,
                               "kind": m.kind, "start": m.start,
                               "freed": m.end - m.start,
                               "shifted_records": moved, "delta": delta})
        return
    img = bytearray(d)
    if i == 0:
        # chain head: header link must point to the deleted node's successor
        struct.pack_into("<I", img, h + 18, m.link_raw)
    else:
        p = main[i - 1]
        pr = bytearray(d[p.start:p.end])
        struct.pack_into("<I", pr, 8, m.link_raw)
        fix_record_checksum(pr)
        img[p.start:p.end] = pr
    img[m.start:m.end] = b"\xff" * (m.end - m.start)
    img = _maybe_normalize(a, img)
    fixed = _maybe_fix_main_checksum(d, img, h)
    print("deleted %s kind %02X at %06X (seq %d); freed %d bytes%s" %
          (m.area, m.kind, m.start, a.index, m.end - m.start,
           "; main-area checksum updated" if fixed else ""))
    _finish_write(a, img, {"cmd": "delete", "compact": False, "kind": m.kind,
                           "start": m.start, "freed": m.end - m.start})


def _replace_main_resizing(d, h, main, ebb, idx, payload, base):
    """Replace main[idx] and shift physically following records by size delta.

    Observed MMTool Replace (P5G41, kind FC):
      * same size -> in-place payload update;
      * grow 0x24 -> 0x54 -> 0C/18/19/1A/2B/80 shift up by 0x30;
      * shrink 0x24 -> 0x1C -> the same block shifts down by 8, tail FF.
    The following MAIN records must be physically contiguous from m.end.
    """
    n = len(d)
    m = main[idx]
    rec = build_record(payload, m.kind, m.flags, m.ident, m.link_raw)
    delta = len(rec) - (m.end - m.start)
    by_start = {x.start: x for x in main if x is not m}
    moved = []
    pos = m.end
    while pos in by_start:
        x = by_start[pos]
        moved.append(x)
        pos = x.end
    if delta > 0:
        if any(x != 0xFF for x in d[pos:pos + delta]):
            raise SystemExit("--mmtool-resize: no FF space above the physical block")
        if pos + delta > h:
            raise SystemExit("--mmtool-resize: shift would cross the AMI header")
    shift = {x.ptr: x.ptr + delta for x in moved}
    newptr = {}
    for x in main:
        newptr[x.ptr] = x.ptr if x is m else shift.get(x.ptr, x.ptr)
    img = bytearray(d)
    for x in moved:
        img[x.start + delta:x.end + delta] = d[x.start:x.end]
    if delta < 0:
        img[pos + delta:pos] = b"\xff" * (-delta)
    img[m.start:m.start + len(rec)] = rec
    # Rebuild MAIN links from the new chain adjacency.
    for j, x in enumerate(main):
        want = (encode_ptr(newptr[main[j + 1].ptr], n, base)
                if j + 1 < len(main) else 0xFFFFFFFF)
        start = newptr[x.ptr] - 8
        size = struct.unpack_from("<I", img, start)[0]
        r = bytearray(img[start:start + 20 + size])
        if struct.unpack_from("<I", r, 8)[0] != want:
            struct.pack_into("<I", r, 8, want)
            fix_record_checksum(r)
            img[start:start + len(r)] = r
    head_raw = struct.unpack_from("<I", d, h + 18)[0]
    head = decode_ptr(head_raw, n, base)
    if head in newptr and newptr[head] != head:
        struct.pack_into("<I", img, h + 18, encode_ptr(newptr[head], n, base))
    for x in ebb:
        tgt = decode_ptr(x.link_raw, n, base)
        if tgt is not None and tgt in shift:
            r = bytearray(img[x.start:x.end])
            struct.pack_into("<I", r, 8, encode_ptr(shift[tgt], n, base))
            fix_record_checksum(r)
            img[x.start:x.end] = r
    return img, len(rec), delta


def cmd_replace(a):
    d, h, main, ebb = load(a.rom)
    base = _main_base(d, h)
    mods = all_sorted(ebb, main)
    m = mods[a.index]
    if m.area != "MAIN":
        raise SystemExit("replace only supports MAIN chain modules for now")
    pl = Path(a.file).read_bytes()
    rec = build_record(pl, m.kind, m.flags, m.ident, m.link_raw)
    img = bytearray(d)
    i = _main_index(main, m)
    if getattr(a, "mmtool_resize", False):
        img, newlen, delta = _replace_main_resizing(d, h, main, ebb, i, pl, base)
        img = _maybe_normalize(a, img)
        img, fixed, _sp = _finish_checksum(a, d, img, h, main)
        print("replaced with resize: kind %02X at %06X old %d -> new %d; "
              "following MAIN records shifted by %+d bytes%s" %
              (m.kind, m.start, m.end - m.start, newlen, delta,
               "; main-area checksum updated" if fixed else ""))
        _finish_write(a, img, {"cmd": "replace", "resize": True, "kind": m.kind,
                               "start": m.start, "old_len": m.end - m.start,
                               "new_len": newlen, "delta": delta})
        return
    if len(rec) <= m.end - m.start:
        img[m.start:m.end] = b"\xff" * (m.end - m.start)
        img[m.start:m.start + len(rec)] = rec
        print("replaced in place: kind %02X at %06X old %d -> new %d (left %d bytes FF)" %
              (m.kind, m.start, m.end - m.start, len(rec), (m.end - m.start) - len(rec)))
    else:
        replace_min = max(base, min(x.start for x in main))
        hole = choose_hole(d, len(rec), main + ebb, replace_min, h)
        if hole is None:
            raise SystemExit("no FF hole fits replacement (%d bytes)" % len(rec))
        _w, start, _e = hole
        newptr = start + 8
        if i == 0:
            struct.pack_into("<I", img, h + 18, encode_ptr(newptr, len(d), base))
        else:
            p = main[i - 1]
            pr = bytearray(d[p.start:p.end])
            struct.pack_into("<I", pr, 8, encode_ptr(newptr, len(d), base))
            fix_record_checksum(pr)
            img[p.start:p.end] = pr
        img[start:start + len(rec)] = rec
        img[m.start:m.end] = b"\xff" * (m.end - m.start)
        print("replaced by relocation: new record %06X (old %06X), %d bytes" %
              (start, m.start, len(rec)))
    img = _maybe_normalize(a, img)
    img, fixed, _sp = _finish_checksum(a, d, img, h, main)
    if fixed:
        print("main-area checksum updated")
    _finish_write(a, img, {"cmd": "replace", "resize": False, "kind": m.kind,
                           "start": m.start, "old_len": m.end - m.start,
                           "new_len": len(rec)})


def _ucode():
    """Import only UniBIOS' microcode module (avoids importing the package __init__)."""
    import types
    if "unibios" not in sys.modules:
        pkg = types.ModuleType("unibios")
        pkg.__path__ = [str(UNIBIOS_DIR)]
        sys.modules["unibios"] = pkg
    from unibios import microcode
    return microcode


def _mc_hits(d, main, ebb):
    return [(i, m) for i, m in enumerate(all_sorted(ebb, main)) if m.kind == 0x11]


def cmd_mc_list(a):
    d, h, main, ebb = load(a.rom)
    ucode = _ucode()
    hits = _mc_hits(d, main, ebb)
    if not hits:
        raise SystemExit("no 0x11 P6 Micro Code module found")
    for seq, m in hits:
        payload = expanded(d, m)
        bank = ucode.Bank.parse(payload)
        n = sum(1 for s in bank.slots if s)
        print("seq=%d area=%s start=%06X payload=%d format=%s patches=%d empty=%d"
              % (seq, m.area, m.start, len(payload), bank.format, n,
                 sum(1 for s in bank.slots if s is None)))
        for i, p in enumerate(bank.slots):
            if p is None:
                print("  %2d EMPTY" % i)
            else:
                print("  %2d rev=%08X date=%08X sig=%s bytes=%d"
                      % (i, p.revision, p.date,
                         ",".join("%08X/%02X" % (c, f & 0xFF) for c, f in p.signatures),
                         len(p.blob)))


def cmd_mc_add(a):
    d, h, main, ebb = load(a.rom)
    ucode = _ucode()
    hits = _mc_hits(d, main, ebb)
    if not hits:
        raise SystemExit("no 0x11 P6 Micro Code module found")
    if a.seq is None:
        if len(hits) != 1:
            raise SystemExit("several 0x11 modules: use --seq")
        seq, m = hits[0]
    else:
        seq, m = next((s, mm) for s, mm in hits if s == a.seq)
    payload = expanded(d, m)
    bank = ucode.Bank.parse(payload)
    blob = Path(a.file).read_bytes()
    ucode.parse_patch(blob)               # validate before touching the image
    bank.edit("add", None, blob)
    newpayload = bank.pack()
    print("microcode bank: %d -> %d bytes (capacity change %+d)"
          % (len(payload), len(newpayload), len(newpayload) - len(payload)))
    fd, tmp = tempfile.mkstemp(suffix=".mc.bin")
    try:
        with open(fd, "wb") as f:
            f.write(newpayload)
        ns = argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                dry_run=getattr(a, "dry_run", False))
        cmd_replace(ns)
    finally:
        Path(tmp).unlink(missing_ok=True)


_DMI_FIELDS = {
    0: {4: "vendor", 5: "bios_version", 8: "release_date"},
    1: {4: "manufacturer", 5: "product", 6: "version", 7: "serial", 0x19: "sku", 0x1A: "family"},
    2: {4: "manufacturer", 5: "product", 6: "version", 7: "serial", 8: "asset_tag", 9: "location"},
    3: {4: "manufacturer", 5: "version", 6: "serial", 7: "asset_tag"},
    4: {4: "socket", 7: "manufacturer", 8: "version", 0x10: "serial", 0x11: "asset_tag", 0x12: "part"},
}

_DMI_TYPES = {
    0: "BIOS Information", 1: "System Information", 2: "Baseboard Information",
    3: "Chassis Information", 4: "Processor Information", 7: "Cache Information",
    8: "Port Connector Information", 9: "System Slots", 16: "Physical Memory Array",
    17: "Memory Device", 19: "Memory Array Mapped Address", 20: "Memory Device Mapped Address",
    32: "System Boot Information", 127: "End Of Table",
}


def _dmi_parse(payload: bytes):
    """Parse the _AMIDMI_ container: 16-byte header, used@13, then SMBIOS structs."""
    if not payload.startswith(b"_AMIDMI_") or len(payload) < 16:
        raise SystemExit("not an _AMIDMI_ module")
    used = struct.unpack_from("<H", payload, 13)[0]
    if not 16 <= used <= len(payload):
        raise SystemExit("bad DMI used length %d" % used)
    p = 16
    out = []
    while p + 2 <= used:
        t, l = payload[p], payload[p + 1]
        if l < 2 or p + l > used:
            raise SystemExit("bad DMI structure at %#x" % p)
        q = p + l
        e = payload.find(b"\0\0", q, used)
        if e < 0:
            raise SystemExit("unterminated DMI strings at %#x" % p)
        strings = payload[q:e].split(b"\0") if e > q else []
        out.append(dict(pos=p, type=t, length=l, handle=struct.unpack_from("<H", payload, p + 2)[0],
                        strings=strings, str_start=q, str_end=e + 2))
        p = e + 2
    if p != used:
        raise SystemExit("DMI end mismatch: %#x != used %#x" % (p, used))
    return used, out


def _dmi_hits(d, main, ebb):
    return [(i, m) for i, m in enumerate(all_sorted(ebb, main)) if m.kind == 0x06]


def _dmi_pick(a, d, main, ebb):
    hits = _dmi_hits(d, main, ebb)
    if a.seq is not None:
        for i, m in hits:
            if i == a.seq:
                return i, m
        raise SystemExit("no DMI module at seq %d" % a.seq)
    if len(hits) != 1:
        raise SystemExit("multiple 0x06 modules: use --seq")
    return hits[0]


def cmd_dmi_list(a):
    d, h, main, ebb = load(a.rom)
    seq, m = _dmi_pick(a, d, main, ebb)
    payload = expanded(d, m)
    used, structs = _dmi_parse(payload)
    print("DMI module seq=%d area=%s start=%06X payload=%d used=%#x structs=%d"
          % (seq, m.area, m.start, len(payload), used, len(structs)))
    for st in structs:
        show = (st["type"] in (0, 1, 2, 3)) or a.all
        if not show:
            continue
        name = _DMI_TYPES.get(st["type"], "type %d" % st["type"])
        print("pos=%04X type=%02X %s handle=%04X len=%d strings=%d"
              % (st["pos"], st["type"], name, st["handle"], st["length"], len(st["strings"])))
        labels = _DMI_FIELDS.get(st["type"], {})
        for i, s in enumerate(st["strings"], 1):
            label = next((v for k, v in labels.items() if k < st["length"] and payload[st["pos"] + k] == i), "")
            print("   [%d] %r%s" % (i, s.decode("ascii", "replace"), ("  <- " + label) if label else ""))


def cmd_dmi_set(a):
    d, h, main, ebb = load(a.rom)
    seq, m = _dmi_pick(a, d, main, ebb)
    payload = bytearray(expanded(d, m))
    used, structs = _dmi_parse(bytes(payload))
    st = next((s for s in structs if s["pos"] == a.at), None)
    if st is None:
        raise SystemExit("no DMI structure at pos %#x (use `dmi list`)" % a.at)
    idx = a.index
    if not 1 <= idx <= len(st["strings"]):
        raise SystemExit("string index out of range 1..%d" % len(st["strings"]))
    try:
        new = a.text.encode("ascii")
    except UnicodeEncodeError:
        raise SystemExit("text must be ASCII (SMBIOS strings are byte strings)")
    if not new or any(b < 0x20 or b > 0x7E for b in new):
        raise SystemExit("text must be non-empty printable ASCII (0x20..0x7e)")
    if b"\0" in new:
        raise SystemExit("NUL is not allowed")
    if len(new) > 4096:
        raise SystemExit("text too long")
    strings = list(st["strings"])
    old = strings[idx - 1]
    if new == old:
        raise SystemExit("text is unchanged")
    strings[idx - 1] = new
    newsec = b"\0".join(strings) + b"\0\0"
    oldsec = bytes(payload[st["str_start"]:st["str_end"]])
    delta = len(newsec) - len(oldsec)
    newused = used + delta
    if not 16 <= newused <= 0xFFFF:
        raise SystemExit("new used length out of range: %d" % newused)
    np = bytearray(payload[:st["str_start"]] + newsec + payload[st["str_end"]:])
    struct.pack_into("<H", np, 13, newused)
    if len(np) < len(payload):
        np += b"\0" * (len(payload) - len(np))
    while len(np) % 4:
        np.append(0)
    # self-check: parse from scratch, same structure count, only the target string changed
    nused, nstructs = _dmi_parse(bytes(np))
    if nused != newused or len(nstructs) != len(structs):
        raise SystemExit("self-check failed: DMI structure count/used changed unexpectedly")
    t2 = next(s for s in nstructs if s["pos"] == a.at)
    if t2["strings"][idx - 1] != new:
        raise SystemExit("self-check failed: new string not read back")
    print("DMI struct @%04X type %02X idx %d: %r -> %r (len %d -> %d, used %#x -> %#x)"
          % (a.at, st["type"], idx, old.decode("ascii", "replace"), a.text,
             len(old), len(new), used, newused))
    fd, tmp = tempfile.mkstemp(suffix=".dmi.bin")
    try:
        with open(fd, "wb") as f:
            f.write(np)
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(tmp).unlink(missing_ok=True)


def _bmp_info(data: bytes):
    if len(data) < 54 or data[:2] != b"BM":
        return None
    size = struct.unpack_from("<I", data, 2)[0]
    off = struct.unpack_from("<I", data, 10)[0]
    w, h = struct.unpack_from("<ii", data, 18)
    bpp = struct.unpack_from("<H", data, 28)[0]
    comp = struct.unpack_from("<I", data, 30)[0]
    return dict(size=size, off=off, width=w, height=h, bpp=bpp, comp=comp)


def cmd_logo_list(a):
    d, h, main, ebb = load(a.rom)
    for seq, m in enumerate(all_sorted(ebb, main)):
        if m.kind in (0x0E, 0x1A):
            try:
                pl = expanded(d, m)
            except Exception as e:
                print("seq %d kind %02X: decode error %s" % (seq, m.kind, e)); continue
            bi = _bmp_info(pl)
            if bi:
                print("seq=%d kind=%02X %s %dx%d bpp=%d comp=%d bytes=%d"
                      % (seq, m.kind, "BMP", bi["width"], bi["height"], bi["bpp"], bi["comp"], len(pl)))
            else:
                print("seq=%d kind=%02X magic=%s bytes=%d"
                      % (seq, m.kind, pl[:4].decode("ascii", "replace"), len(pl)))


def cmd_logo_set(a):
    d, h, main, ebb = load(a.rom)
    if a.seq is not None:
        seq = a.seq; m = all_sorted(ebb, main)[seq]
        if m.kind not in (0x0E, 0x1A):
            raise SystemExit("seq %d is not a logo module" % seq)
    else:
        hits = [(i, mm) for i, mm in enumerate(all_sorted(ebb, main)) if mm.kind == 0x0E]
        if len(hits) != 1:
            raise SystemExit("expected exactly one OEM logo (0x0E); use --seq")
        seq, m = hits[0]
    old = expanded(d, m)
    ob = _bmp_info(old)
    new = Path(a.file).read_bytes()
    nb = _bmp_info(new)
    if ob is None:
        raise SystemExit("existing logo is not a plain BMP - refusing (kind %02X magic %r)" % (m.kind, old[:4]))
    if nb is None:
        # Not a BMP: try PNG/JPG -> 8bpp BMP via Pillow in a separate interpreter.
        py = _pillow_python()
        if py is None:
            raise SystemExit("new file is not a BMP, and no Pillow-capable Python was found "
                             "(set AMITOOL_PIL_PYTHON to one that can `import PIL`)")
        fd2, tmpbmp = tempfile.mkstemp(suffix=".bmp")
        os.close(fd2)
        try:
            r = subprocess.run([py, str(HERE / "convert_logo.py"), a.file, tmpbmp,
                                str(ob["width"]), str(ob["height"])],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit("image conversion failed: %s %s" % (r.stdout.strip(), r.stderr.strip()))
            print(r.stdout.strip())
            new = Path(tmpbmp).read_bytes()
            nb = _bmp_info(new)
        finally:
            Path(tmpbmp).unlink(missing_ok=True)
    if nb is None:
        raise SystemExit("new file is not a BMP")
    if (nb["width"], nb["height"], nb["bpp"]) != (ob["width"], ob["height"], ob["bpp"]):
        raise SystemExit("dimensions/bpp must match existing logo: new %dx%d/%dbpp vs old %dx%d/%dbpp"
                         % (nb["width"], nb["height"], nb["bpp"], ob["width"], ob["height"], ob["bpp"]))
    if nb["comp"] != 0:
        raise SystemExit("new BMP must be BI_RGB (compression 0), got %d" % nb["comp"])
    if nb["off"] > len(new) or nb["size"] > len(new) or nb["size"] < nb["off"]:
        raise SystemExit("BMP header size/offset out of range")
    fd, tmp = tempfile.mkstemp(suffix=".bmp")
    try:
        with open(fd, "wb") as f:
            f.write(new)
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(tmp).unlink(missing_ok=True)
    print("logo set: seq %d kind %02X %dx%d %dbpp, %d -> %d BMP bytes"
          % (seq, m.kind, ob["width"], ob["height"], ob["bpp"], len(old), len(new)))


def _pillow_python():
    cands = []
    e = os.environ.get("AMITOOL_PIL_PYTHON")
    if e:
        cands.append(e)
    cands.append(sys.executable)
    cands.append(r"C:\Users\lxt\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe")
    for c in cands:
        if not c or not Path(c).is_file():
            continue
        try:
            r = subprocess.run([c, "-c", "from PIL import Image"], capture_output=True, timeout=15)
            if r.returncode == 0:
                return c
        except Exception:
            pass
    return None


def cmd_logo_extract(a):
    d, h, main, ebb = load(a.rom)
    if a.seq is not None:
        seq = a.seq; m = all_sorted(ebb, main)[seq]
        if m.kind not in (0x0E, 0x1A):
            raise SystemExit("seq %d is not a logo module" % seq)
    else:
        hits = [(i, mm) for i, mm in enumerate(all_sorted(ebb, main)) if mm.kind == 0x0E]
        if len(hits) != 1:
            raise SystemExit("expected exactly one OEM logo (0x0E); use --seq")
        seq, m = hits[0]
    out = Path(a.out)
    if out.exists() and not a.force:
        raise SystemExit("%s exists (use --force to overwrite)" % out)
    pl = expanded(d, m)
    out.write_bytes(pl)
    print("wrote %s (%d bytes) from seq %d kind %02X" % (out, len(pl), seq, m.kind))


def _mc_pick(a, d, main, ebb):
    hits = _mc_hits(d, main, ebb)
    if a.seq is not None:
        for seq, m in hits:
            if seq == a.seq:
                return seq, m
        raise SystemExit("no 0x11 module at seq %d" % a.seq)
    if len(hits) != 1:
        raise SystemExit("multiple 0x11 modules: use --seq")
    return hits[0]


def cmd_mc_coverage(a):
    d, h, main, ebb = load(a.rom)
    ucode = _ucode()
    hits = _mc_hits(d, main, ebb)
    for seq, m in hits:
        bank = ucode.Bank.parse(expanded(d, m))
        desc = bank.describe()
        print("seq=%d patches=%d format=%s" %
              (seq, sum(1 for s in bank.slots if s), bank.format))
        cov = desc.get("coverage", {})
        def sortkey(k):
            cpu, _p = k.split("/")
            return (int(cpu, 16), k)
        for key in sorted(cov, key=sortkey):
            cpu, plat = key.split("/")
            print("  CPUID=%s platform=%s max_rev=%08X" % (cpu.upper(), plat, cov[key]))


def cmd_mc_remove(a):
    d, h, main, ebb = load(a.rom)
    ucode = _ucode()
    seq, m = _mc_pick(a, d, main, ebb)
    bank = ucode.Bank.parse(expanded(d, m))
    slots = bank.slots
    if not 0 <= a.slot < len(slots) or slots[a.slot] is None:
        raise SystemExit("bad microcode slot %d (see `mc list`)" % a.slot)
    p = slots[a.slot]
    bank.edit("remove", p.sha256, None)
    newpayload = bank.pack()
    print("microcode slot %d rev %08X removed: %d -> %d bytes"
          % (a.slot, p.revision, len(expanded(d, m)), len(newpayload)))
    fd, tmp = tempfile.mkstemp(suffix=".mc.bin")
    try:
        with open(fd, "wb") as f:
            f.write(newpayload)
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(tmp).unlink(missing_ok=True)


def cmd_mc_replace(a):
    d, h, main, ebb = load(a.rom)
    ucode = _ucode()
    seq, m = _mc_pick(a, d, main, ebb)
    bank = ucode.Bank.parse(expanded(d, m))
    slots = bank.slots
    if not 0 <= a.slot < len(slots) or slots[a.slot] is None:
        raise SystemExit("bad microcode slot %d (see `mc list`)" % a.slot)
    p = slots[a.slot]
    blob = Path(a.file).read_bytes()
    q = ucode.parse_patch(blob)
    bank.edit("replace", p.sha256, blob)
    newpayload = bank.pack()
    print("microcode slot %d: rev %08X -> rev %08X, size %d -> %d, module %d -> %d bytes"
          % (a.slot, p.revision, q.revision, len(p.blob), len(q.blob),
             len(expanded(d, m)), len(newpayload)))
    fd, tmp = tempfile.mkstemp(suffix=".mc.bin")
    try:
        with open(fd, "wb") as f:
            f.write(newpayload)
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(tmp).unlink(missing_ok=True)


def _printable_bytes(s: bytes) -> bool:
    return bool(s) and all(0x20 <= b <= 0x7E for b in s)


def _pick_kind(seq, d, main, ebb, kind: int):
    mods = all_sorted(ebb, main)
    if seq is not None:
        if not 0 <= seq < len(mods) or mods[seq].kind != kind:
            raise SystemExit("seq %s is not a kind %02X module" % (seq, kind))
        return seq, mods[seq]
    hits = [(i, m) for i, m in enumerate(mods) if m.kind == kind]
    if len(hits) != 1:
        raise SystemExit("%d modules of kind %02X: use --seq" % (len(hits), kind))
    return hits[0]


def cmd_text_find(a):
    d, h, main, ebb = load(a.rom)
    kind = int(a.kind, 16)
    seq, m = _pick_kind(a.seq, d, main, ebb, kind)
    pl = expanded(d, m)
    pat = a.text.encode("ascii")
    if not pat:
        raise SystemExit("empty pattern")
    hits = []
    start = 0
    while True:
        i = pl.find(pat, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    print("seq=%d kind=%02X payload=%d bytes: %d occurrence(s) of %r"
          % (seq, kind, len(pl), len(hits), a.text))
    for i in hits[:a.limit]:
        c = pl[max(0, i - 32): i + len(pat) + 32]
        print("  @%06X  %s" % (i, repr(c)[:240]))


def cmd_text_set(a):
    d, h, main, ebb = load(a.rom)
    kind = int(a.kind, 16)
    seq, m = _pick_kind(a.seq, d, main, ebb, kind)
    pl = expanded(d, m)
    try:
        old = a.old.encode("ascii")
        new = a.new.encode("ascii")
    except UnicodeEncodeError:
        raise SystemExit("old/new must be ASCII")
    if not _printable_bytes(old) or not _printable_bytes(new):
        raise SystemExit("old/new must be non-empty printable ASCII 0x20..0x7e")
    if len(old) != len(new):
        raise SystemExit("same-length only: old %d bytes, new %d bytes" % (len(old), len(new)))
    cnt = pl.count(old)
    if cnt != 1:
        raise SystemExit("old text occurs %d times in the module; need exactly 1" % cnt)
    i = pl.find(old)
    npl = pl[:i] + new + pl[i + len(old):]
    if len(npl) != len(pl) or npl.count(new) < 1:
        raise SystemExit("self-check failed")
    print("text replace in seq=%d kind=%02X @%06X: %r -> %r (same %d bytes)"
          % (seq, kind, i, a.old, a.new, len(old)))
    fd, tmp = tempfile.mkstemp(suffix=".text.bin")
    try:
        with open(fd, "wb") as f:
            f.write(npl)
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(tmp).unlink(missing_ok=True)


def _lang_parse(payload: bytes):
    if not payload.startswith(b"GNAL") or len(payload) < 28:
        raise SystemExit("not a GNAL language module")
    base = struct.unpack_from("<I", payload, 8)[0]
    if base < 24 or base + 2 > len(payload):
        raise SystemExit("bad GNALSU base %#x" % base)
    tsize = struct.unpack_from("<H", payload, base)[0]
    if tsize < 2 or tsize & 1 or base + tsize >= len(payload):
        raise SystemExit("bad GNALSU table size %#x" % tsize)
    n = tsize // 2
    offs = [struct.unpack_from("<H", payload, base + 2 * i)[0] for i in range(n)]
    spans = []
    for o in offs:
        p = base + o
        if p < base + tsize or p >= len(payload):
            raise SystemExit("language offset out of range: %#x" % o)
        e = payload.find(b"\0", p)
        if e < 0:
            raise SystemExit("unterminated language string at %#x" % p)
        spans.append((p, e))
    return base, tsize, offs, spans


def cmd_lang_list(a):
    d, h, main, ebb = load(a.rom)
    seq, m = _pick_kind(a.seq, d, main, ebb, 0x21)
    pl = expanded(d, m)
    base, tsize, offs, spans = _lang_parse(pl)
    print("seq=%d kind=21 payload=%d base=%#x table=%d strings=%d"
          % (seq, len(pl), base, tsize, len(spans)))
    shown = 0
    for i, (s, e) in enumerate(spans):
        t = pl[s:e]
        if a.filter is not None and a.filter.encode("ascii") not in t:
            continue
        printable = _printable_bytes(t)
        if not a.all and not printable:
            continue
        if a.limit and shown >= a.limit:
            break
        shown += 1
        print("  [%4d] @%04X len=%d %s" % (i, s, e - s, repr(t[:160])))
    print("shown", shown)


def cmd_lang_set(a):
    d, h, main, ebb = load(a.rom)
    seq, m = _pick_kind(a.seq, d, main, ebb, 0x21)
    payload = bytearray(expanded(d, m))
    base, tsize, offs, spans = _lang_parse(bytes(payload))
    if not 0 <= a.index < len(spans):
        raise SystemExit("language index %d out of range 0..%d" % (a.index, len(spans) - 1))
    s, e = spans[a.index]
    old = bytes(payload[s:e])
    try:
        new = a.text.encode("ascii")
    except UnicodeEncodeError:
        raise SystemExit("text must be ASCII")
    if not _printable_bytes(new):
        raise SystemExit("text must be non-empty printable ASCII 0x20..0x7e")
    if new == old:
        raise SystemExit("text is unchanged")
    delta = len(new) - len(old)
    if delta:
        if len(payload) - base + delta > 0x10000:
            raise SystemExit("language table would exceed its 16-bit address space")
        for j in range(len(offs)):
            pos = base + offs[j]
            if pos > e:
                no = offs[j] + delta
                if not 0 <= no <= 0xFFFF:
                    raise SystemExit("language offset overflow at entry %d" % j)
                struct.pack_into("<H", payload, base + 2 * j, no)
        payload = payload[:s] + new + payload[e:]
    else:
        payload[s:e] = new
    nbase, ntsize, noffs, nspans = _lang_parse(bytes(payload))
    if len(spans) != len(nspans):
        raise SystemExit("self-check failed: string count changed")
    for i, ((s1, e1), (s2, e2)) in enumerate(zip(spans, nspans)):
        val = bytes(payload[s2:e2])
        if i == a.index:
            if val != new:
                raise SystemExit("self-check failed: new string not read back")
        elif val != bytes(expanded(d, m)[s1:e1]):
            raise SystemExit("self-check failed: string %d changed unexpectedly" % i)
    print("lang seq=%d index=%d: %r -> %r (len %d -> %d, payload %d -> %d)"
          % (seq, a.index, old.decode("ascii", "replace"), a.text, len(old), len(new),
             len(expanded(d, m)), len(payload)))
    fd, tmp = tempfile.mkstemp(suffix=".lang.bin")
    try:
        with open(fd, "wb") as f:
            f.write(payload)
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=tmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(tmp).unlink(missing_ok=True)


def _small_hits(d, main, ebb):
    return [(i, m) for i, m in enumerate(all_sorted(ebb, main)) if m.kind == 0x1A]


def cmd_logo_small_extract(a):
    d, h, main, ebb = load(a.rom)
    hits = _small_hits(d, main, ebb)
    if a.seq is not None:
        seq, m = next((s, mm) for s, mm in hits if s == a.seq)
    else:
        if len(hits) != 1:
            raise SystemExit("expected one 0x1A small logo; use --seq")
        seq, m = hits[0]
    pl = expanded(d, m)
    out = Path(a.out)
    if out.exists() and not a.force:
        raise SystemExit("%s exists (use --force)" % out)
    if a.png:
        py = _pillow_python()
        if py is None:
            raise SystemExit("no Pillow-capable Python found")
        fd, tmp = tempfile.mkstemp(suffix=".grfx")
        os.close(fd)
        try:
            Path(tmp).write_bytes(pl)
            r = subprocess.run([py, str(HERE / "grfx_logo.py"), "decode", tmp, str(out)],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit("GRFX decode failed: %s %s" % (r.stdout.strip(), r.stderr.strip()))
            print(r.stdout.strip())
        finally:
            Path(tmp).unlink(missing_ok=True)
    else:
        out.write_bytes(pl)
        print("wrote %s (%d GRFX bytes) seq %d" % (out, len(pl), seq))


def cmd_logo_small_set(a):
    d, h, main, ebb = load(a.rom)
    hits = _small_hits(d, main, ebb)
    if a.seq is not None:
        seq, m = next((s, mm) for s, mm in hits if s == a.seq)
    else:
        if len(hits) != 1:
            raise SystemExit("expected one 0x1A small logo; use --seq")
        seq, m = hits[0]
    old = expanded(d, m)
    if not old.startswith(b"GRFX"):
        raise SystemExit("0x1A module is not GRFX (%r) - refusing" % old[:4])
    py = _pillow_python()
    if py is None:
        raise SystemExit("no Pillow-capable Python found")
    fd, oldtmp = tempfile.mkstemp(suffix=".grfx")
    os.close(fd)
    fd, newtmp = tempfile.mkstemp(suffix=".grfx")
    os.close(fd)
    try:
        Path(oldtmp).write_bytes(old)
        r = subprocess.run([py, str(HERE / "grfx_logo.py"), "encode", oldtmp, a.file, newtmp],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("GRFX encode failed: %s %s" % (r.stdout.strip(), r.stderr.strip()))
        print(r.stdout.strip())
        new = Path(newtmp).read_bytes()
        if len(new) != len(old):
            raise SystemExit("self-check failed: GRFX size changed")
        cmd_replace(argparse.Namespace(rom=a.rom, index=seq, file=newtmp, out=a.out,
                                       dry_run=getattr(a, "dry_run", False)))
    finally:
        Path(oldtmp).unlink(missing_ok=True)
        Path(newtmp).unlink(missing_ok=True)


def cmd_rominfo(a):
    import hashlib
    d, h, main, ebb = load(a.rom)
    n = len(d)
    base = _main_base(d, h)
    print("ROM: %s  %d bytes  sha256=%s" % (a.rom, n, hashlib.sha256(d).hexdigest()[:16]))
    raw = struct.unpack_from("<I", d, h + 18)[0]
    fmt = "linear32" if n > 0x100000 else "segment:offset"
    print("AMIBIOSC0800 header @%06X: pointer=%s raw=%08X base=%#x" % (h, fmt, raw, base))
    print("modules: total=%d  EBB=%d  MAIN=%d" % (len(ebb) + len(main), len(ebb), len(main)))
    main_bytes = sum(m.end - m.start for m in main)
    ebb_bytes = sum(m.end - m.start for m in ebb)
    bad = sum(1 for m in all_sorted(ebb, main) if not rec_valid(d, m))
    print("record bytes: MAIN=%d  EBB=%d  total=%d (%.1f%% of ROM)  bad_checksum=%d"
          % (main_bytes, ebb_bytes, main_bytes + ebb_bytes,
             100.0 * (main_bytes + ebb_bytes) / n, bad))
    from collections import Counter
    cnt = Counter(m.kind for m in main)
    print("main by id:", " ".join("%02X:%d" % (k, v) for k, v in sorted(cnt.items())))
    runs = [(b - x, x, b) for x, b in ff_runs(d)]
    total_ff = sum(x[0] for x in runs)
    print("FF free (raw runs): %d bytes (%.1f%%) in %d runs"
          % (total_ff, 100.0 * total_ff / n, len(runs)))
    big = sorted((r for r in runs if r[0] >= a.min_hole), reverse=True)
    for size, s, e in big[:a.top]:
        print("  hole %06X..%06X  %8d bytes" % (s, e, size))
    span = struct.unpack_from("<H", d, h + 12)[0]
    boundary = None
    area_rule = None
    low = min(main, key=lambda m: m.start) if main else None
    boundary, cend, area_rule = checksum_area(d, h)
    if boundary is not None:
        ms = sum32(d[boundary:cend])
        print("header span=%d*8=%d boundary=%06X main_area_sum=%08X (%s) %s" %
              (span, span * 8, boundary, ms, area_rule,
               "OK" if ms == 0 else "(not zero)"))
        if low is not None:
            delta = boundary - (low.start + 0x80000)
            print("lowest MAIN module kind=%02X start=%06X; "
                  "boundary-(start+0x80000)=%+d" % (low.kind, low.start, delta))
    print("boot 64K sum32=%08X" % (sum32(d[-0x10000:]) & 0xFFFFFFFF))
    if a.json:
        obj = {"size": n, "header": h, "base": base, "main": len(main),
               "ebb": len(ebb), "bad_checksum": bad, "ff_free": total_ff,
               "holes": [[s, e, sz] for sz, s, e in big[:a.top]]}
        if boundary is not None:
            obj["span"] = span
            obj["span_boundary"] = boundary
            obj["area_rule"] = area_rule
            obj["whole_sum32"] = sum32(d)
            if low is not None:
                obj["lowest_main"] = low.start
                obj["span_delta"] = boundary - (low.start + 0x80000)
        print(json.dumps(obj))


def main(argv=None):
    p = argparse.ArgumentParser(description="AMIBIOS8 module tool (pure Python, no MMTool)")
    p.add_argument("--dry-run", action="store_true", help="plan only; do not write the output file")
    p.add_argument("--version", action="version", version="amitool " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    l = sub.add_parser("list"); l.add_argument("rom"); l.add_argument("--json", action="store_true")
    l.set_defaults(fn=cmd_list)

    v = sub.add_parser("verify"); v.add_argument("rom"); v.add_argument("--no-decode", action="store_true")
    v.add_argument("--baseline", help="also compare AMI main-area checksum with this original ROM")
    v.add_argument("--json", action="store_true", help="machine-readable JSON output")
    v.set_defaults(fn=cmd_verify)

    for nm in ("extract",):
        e = sub.add_parser(nm); e.add_argument("rom"); e.add_argument("out")
        e.add_argument("--index", type=int); e.add_argument("--kind", type=lambda s: int(s, 16))
        e.add_argument("--ident", type=lambda s: int(s, 16)); e.add_argument("--raw", action="store_true")
        e.add_argument("--json", action="store_true", help="machine-readable JSON output")
        e.set_defaults(fn=cmd_extract)

    i = sub.add_parser("insert"); i.add_argument("rom"); i.add_argument("file")
    i.add_argument("--kind", default="20"); i.add_argument("--flags", default="00")
    i.add_argument("--ident"); i.add_argument("--vid"); i.add_argument("--did")
    i.add_argument("--after-main", type=int)
    i.add_argument("--hole", help="force record start (hex)")
    i.add_argument("--at-pred-end", action="store_true",
                   help="place the record at the end of --after-main and move the "
                        "physically following records up (observed MMTool layout)")
    i.add_argument("--mmtool-normalize", action="store_true",
                   help="sort ImageInfo 40 06 entries like MMTool's save")
    i.add_argument("--mmtool-span", action="store_true",
                   help="follow the lowest MAIN module with the header span "
                        "(prototype; requires the boundary=min+0x80000 relation)")
    i.add_argument("--json", action="store_true", help="machine-readable JSON output")
    i.add_argument("--out", required=True)
    i.set_defaults(fn=cmd_insert)

    for nm in ("delete", "replace"):
        x = sub.add_parser(nm); x.add_argument("rom"); x.add_argument("index", type=int)
        if nm == "replace":
            x.add_argument("file")
            x.add_argument("--mmtool-resize", action="store_true",
                           help="replace even when the size changes: shift the "
                                "physically following MAIN records by the size delta")
            x.add_argument("--mmtool-span", action="store_true",
                           help="follow the lowest MAIN module with the header span "
                                "(prototype; requires the boundary=min+0x80000 relation)")
        if nm == "delete":
            x.add_argument("--mmtool-compact", action="store_true",
                           help="slide physically following MAIN records down "
                                "by the deleted record size (observed MMTool delete)")
            x.add_argument("--mmtool-span", action="store_true",
                           help="follow the lowest MAIN module with the header span "
                                "and keep the old-boundary checksum target (prototype)")
        x.add_argument("--mmtool-normalize", action="store_true",
                       help="sort ImageInfo 40 06 entries like MMTool's save")
        x.add_argument("--json", action="store_true", help="machine-readable JSON output")
        x.add_argument("--out", required=True)
        x.set_defaults(fn=cmd_delete if nm == "delete" else cmd_replace)

    mc = sub.add_parser("mc", help="Intel microcode bank tools (0x11 module)")
    mcs = mc.add_subparsers(dest="mc_cmd", required=True)
    x = mcs.add_parser("list"); x.add_argument("rom")
    x.set_defaults(fn=cmd_mc_list)
    x = mcs.add_parser("add"); x.add_argument("rom"); x.add_argument("file")
    x.add_argument("--seq", type=int); x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_mc_add)
    x = mcs.add_parser("coverage"); x.add_argument("rom")
    x.set_defaults(fn=cmd_mc_coverage)
    x = mcs.add_parser("remove"); x.add_argument("rom"); x.add_argument("slot", type=int)
    x.add_argument("--seq", type=int); x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_mc_remove)
    x = mcs.add_parser("replace"); x.add_argument("rom"); x.add_argument("slot", type=int)
    x.add_argument("file"); x.add_argument("--seq", type=int); x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_mc_replace)

    dmi = sub.add_parser("dmi", help="edit _AMIDMI_ / SMBIOS display strings (0x06 module)")
    dmis = dmi.add_subparsers(dest="dmi_cmd", required=True)
    x = dmis.add_parser("list"); x.add_argument("rom"); x.add_argument("--seq", type=int)
    x.add_argument("--all", action="store_true")
    x.set_defaults(fn=cmd_dmi_list)
    x = dmis.add_parser("set"); x.add_argument("rom"); x.add_argument("--seq", type=int)
    x.add_argument("--at", type=lambda s: int(s, 0), required=True, help="structure pos from dmi list")
    x.add_argument("--index", type=int, required=True, help="1-based string index within the structure")
    x.add_argument("--text", required=True)
    x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_dmi_set)

    logo = sub.add_parser("logo", help="OEM logo (0x0E BMP) tools")
    logos = logo.add_subparsers(dest="logo_cmd", required=True)
    x = logos.add_parser("list"); x.add_argument("rom")
    x.set_defaults(fn=cmd_logo_list)
    x = logos.add_parser("set"); x.add_argument("rom"); x.add_argument("file")
    x.add_argument("--seq", type=int); x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_logo_set)
    x = logos.add_parser("extract"); x.add_argument("rom"); x.add_argument("out")
    x.add_argument("--seq", type=int); x.add_argument("--force", action="store_true")
    x.set_defaults(fn=cmd_logo_extract)
    x = logos.add_parser("small-extract"); x.add_argument("rom"); x.add_argument("out")
    x.add_argument("--seq", type=int); x.add_argument("--force", action="store_true")
    x.add_argument("--png", action="store_true", help="decode GRFX to PNG via bundled Pillow")
    x.set_defaults(fn=cmd_logo_small_extract)
    x = logos.add_parser("small-set"); x.add_argument("rom"); x.add_argument("file")
    x.add_argument("--seq", type=int); x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_logo_small_set)

    tt = sub.add_parser("text", help="same-length string patch inside a module payload")
    tts = tt.add_subparsers(dest="text_cmd", required=True)
    x = tts.add_parser("find"); x.add_argument("rom"); x.add_argument("--kind", default="1B")
    x.add_argument("--seq", type=int); x.add_argument("--text", required=True)
    x.add_argument("--limit", type=int, default=20)
    x.set_defaults(fn=cmd_text_find)
    x = tts.add_parser("set"); x.add_argument("rom"); x.add_argument("--kind", default="1B")
    x.add_argument("--seq", type=int); x.add_argument("--old", required=True)
    x.add_argument("--new", required=True); x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_text_set)

    lg = sub.add_parser("lang", help="edit AMI 0x21 GNALSU language string tables")
    lgs = lg.add_subparsers(dest="lang_cmd", required=True)
    x = lgs.add_parser("list"); x.add_argument("rom"); x.add_argument("--seq", type=int)
    x.add_argument("--filter"); x.add_argument("--all", action="store_true")
    x.add_argument("--limit", type=int, default=100)
    x.set_defaults(fn=cmd_lang_list)
    x = lgs.add_parser("set"); x.add_argument("rom"); x.add_argument("--seq", type=int)
    x.add_argument("--index", type=int, required=True); x.add_argument("--text", required=True)
    x.add_argument("--out", required=True)
    x.set_defaults(fn=cmd_lang_set)

    rh = sub.add_parser("romhole", help="read AMI ImageInfo RomHole entries")
    rhs = rh.add_subparsers(dest="romhole_cmd", required=True)
    x = rhs.add_parser("list"); x.add_argument("rom")
    x.add_argument("--json", action="store_true", help="machine-readable JSON output")
    x.set_defaults(fn=cmd_romhole_list)
    x = rhs.add_parser("extract"); x.add_argument("rom"); x.add_argument("index", type=int)
    x.add_argument("out"); x.set_defaults(fn=cmd_romhole_extract)
    x.add_argument("--json", action="store_true", help="machine-readable JSON output")
    x = rhs.add_parser("set", help="write an image into an existing RomHole")
    x.add_argument("rom"); x.add_argument("index", type=int); x.add_argument("file")
    x.add_argument("--mmtool-normalize", action="store_true",
                   help="sort ImageInfo 40 06 entries like MMTool's save")
    x.add_argument("--json", action="store_true", help="machine-readable JSON output")
    x.add_argument("--out", required=True); x.set_defaults(fn=cmd_romhole_set)
    x = rhs.add_parser("clear", help="Delete Image: fill a RomHole with its fill byte")
    x.add_argument("rom"); x.add_argument("index", type=int)
    x.add_argument("--mmtool-normalize", action="store_true",
                   help="sort ImageInfo 40 06 entries like MMTool's save")
    x.add_argument("--json", action="store_true", help="machine-readable JSON output")
    x.add_argument("--out", required=True); x.set_defaults(fn=cmd_romhole_clear)

    x = sub.add_parser("rominfo", help="ROM summary: pointers, module stats, free FF holes, checksums")
    x.add_argument("rom")
    x.add_argument("--min-hole", type=lambda s: int(s, 0), default=4096)
    x.add_argument("--top", type=int, default=12)
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_rominfo)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    main()
