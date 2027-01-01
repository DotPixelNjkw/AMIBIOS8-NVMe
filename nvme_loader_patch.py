#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generic AMIBIOS8 1B NVMe class-match loader patch (OpROM lookup by class code).

Detects the DIM_CSEG loader sites by byte patterns (no hard-coded board
addresses), adds an NVME_CLS Slab segment (class stubs, BDF save, save+forward)
and redirects the 5 module-lookup sites so that a real NVMe controller is
resolved as the placeholder ID (default F00D:BEEF).  The lookup routine's
far-pointer segment is taken from the original call rather than assuming
4000, because some AMIBIOS8 builds load that code at another segment.

Also patches the DIM type-prefix dispatch when the exact 27-byte pattern is
present exactly once and its SCSI/RAID/IDE string IDs are consecutive.  NVMe
(PCI class 01:08) then skips the BIOS type prefix (e.g. "IDE:").  Older 1B
layouts without that pattern are intentionally left unchanged.

Validated against P5G41C (0702), P7H55-M-LE (0801) and P5Q3 (1102) 1B modules.
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_CANDIDATES = [HERE / "UniBIOS" / "src" / "unibios",
               HERE.parent / "analysis" / "reference" / "UniBIOS-master" / "src" / "unibios"]
REF = next((p for p in _CANDIDATES if p.is_dir()), _CANDIDATES[-1])

if "unibios" not in sys.modules:
    import types
    pkg = types.ModuleType("unibios")
    pkg.__path__ = [str(REF)]
    sys.modules["unibios"] = pkg
from unibios.slab import Slab  # noqa: E402

STUB_LOAD = 0xE8000
STUB_SEG = STUB_LOAD >> 4
STUB_SAVE_BDF_OFF = 0x40
STUB_C9_OFF = 0x60
STUB_SAVE_FWD_OFF = 0xA0
IDENT_DEFAULT = 0xBEEFF00D

# The far-pointer segment of the module-lookup routine is not always 4000:
# e.g. ECS P35T-A uses 477F and ASRock X58 Extreme uses 4102.  Capture the
# complete far pointer (offset + segment) instead of hardcoding 4000; the
# surrounding instruction sequence is otherwise unchanged.
_EXIST = re.compile(rb"\x66\x60\xbf\x00\x00\x9a(..)\x00\xf0\xb3\x20\x9a(..)(..)", re.S)
_CAPTURE = re.compile(rb"\x1e\x06\x53\xb3\x20\x9a(..)(..)", re.S)
_CS_MOV_BX = re.compile(rb"\x2e\x89\x1e", re.S)

# DIM storage-class label dispatch in newer AMIBIOS8 1B layouts:
#   mov bx,0; cmp ch,1; jne use; mov bx,SCSI; cmp cl,0; je use;
#   mov bx,RAID; cmp cl,4; je use; mov bx,IDE; use: or bx,bx; je end
# The three label IDs are consecutive in every supported sample.
PREFIX_PATCH_SIZE = 27
_PREFIX_BLOCK = re.compile(
    rb"\xbb\x00\x00\x80\xfd\x01\x75\x13\xbb(?P<scsi>..)\x80\xf9\x00\x74\x0b"
    rb"\xbb(?P<raid>..)\x80\xf9\x04\x74\x03\xbb(?P<ide>..)\x0b\xdb\x74(?P<je>.)",
    re.S,
)


def detect_sites(payload: bytes):
    s = Slab.parse(payload)
    dim = next((g for g in s.segments if g.name == "DIM_CSEG"), None)
    if dim is None or dim.offset is None:
        # Old AMIBIOS8 1B slabs have no segment names; pick the unique segment
        # whose code carries the DIM-loader signature.
        cands = []
        for g in s.segments:
            if g.offset is None:
                continue
            data = payload[g.offset:g.offset + g.size]
            if (len(list(_EXIST.finditer(data))) == 1 and
                    len(list(_CAPTURE.finditer(data))) == 2 and
                    len(list(_CS_MOV_BX.finditer(data))) >= 1):
                cands.append(g)
        if len(cands) != 1:
            raise SystemExit("DIM segment not found/ambiguous: %r" % [c.load_address for c in cands])
        dim = cands[0]
    if dim.offset is None:
        raise SystemExit("DIM segment not found")
    data = payload[dim.offset:dim.offset + dim.size]
    base = dim.load_address

    exists = list(_EXIST.finditer(data))
    if len(exists) != 1:
        raise SystemExit("unexpected existence-check pattern count: %d" % len(exists))
    ex = exists[0]
    exist_cfg = base + ex.start() + 5          # lcall F000:CFG
    exist_query = base + ex.start() + 12       # lcall 4000:LOOKUP_C
    cfg_off = int.from_bytes(ex.group(1), "little")
    cfg_seg = 0xF000
    lookup_c = (int.from_bytes(ex.group(2), "little"),
                int.from_bytes(ex.group(3), "little"))

    caps = list(_CAPTURE.finditer(data))
    if len(caps) != 2:
        raise SystemExit("unexpected capture pattern count: %d" % len(caps))
    capture1 = base + caps[0].start()
    query1 = capture1 + 5
    capture2 = base + caps[1].start()
    query2 = capture2 + 5
    lookup_a = (int.from_bytes(caps[0].group(1), "little"),
                int.from_bytes(caps[0].group(2), "little"))
    lookup_a2 = (int.from_bytes(caps[1].group(1), "little"),
                 int.from_bytes(caps[1].group(2), "little"))
    if lookup_a2 != lookup_a:
        raise SystemExit("capture lookup targets differ")

    # A lookup target must be real code inside one of the loaded 1B slab
    # segments.  This guards against accidentally treating unrelated bytes as
    # an anchor when the pattern is generalized to unknown lookup segments.
    def _inside_loaded_segment(far):
        off, seg = far
        lin = (seg << 4) + off
        return any(g.load_address is not None and
                   g.load_address <= lin < g.load_address + g.size
                   for g in s.segments)

    for what, far in (("exist lookup", lookup_c), ("capture lookup", lookup_a)):
        if far[1] == 0 or not _inside_loaded_segment(far):
            raise SystemExit("%s target %04X:%04X is outside loaded 1B segments"
                             % (what, far[1], far[0]))

    slots = [(base + m.start(), data[m.start() + 3] | (data[m.start() + 4] << 8))
             for m in _CS_MOV_BX.finditer(data)]
    near = [s for s in slots if capture2 - 0x200 <= s[0] < capture2]
    if len(near) != 1:
        raise SystemExit("BDF save slot (cs:mov [disp16],bx) not unique near finalize: %r" % (slots,))
    bdf_off = near[0][1]

    return {
        "dim_index": dim.index,
        "dim_load": base, "dim_seg": base >> 4,
        "exist_cfg": exist_cfg, "exist_query": exist_query,
        "capture1": capture1, "query1": query1,
        "capture2": capture2, "query2": query2,
        "lookup_a": lookup_a, "lookup_c": lookup_c,
        "cfg_off": cfg_off, "cfg_seg": cfg_seg,
        "bdf_off": bdf_off, "dim_offset": dim.offset,
    }


def detect_nvme_prefix(payload: bytes) -> dict:
    """Locate the optional DIM type-prefix dispatch patch site."""
    matches = list(_PREFIX_BLOCK.finditer(payload))
    if not matches:
        return {"applicable": False, "reason": "pattern-not-found", "offset": None}
    if len(matches) != 1:
        return {"applicable": False, "reason": "pattern-ambiguous",
                "offset": None, "matches": len(matches)}
    m = matches[0]
    scsi, raid, ide = (struct.unpack("<H", m.group(k))[0]
                       for k in ("scsi", "raid", "ide"))
    info = {"offset": m.start(), "size": PREFIX_PATCH_SIZE,
            "scsi_id": scsi, "raid_id": raid, "ide_id": ide}
    if raid != scsi + 1 or ide != scsi + 2:
        info.update({"applicable": False, "reason": "label-ids-not-consecutive"})
        return info
    info.update({"applicable": True, "reason": "matched"})
    return info


def patch_nvme_prefix(payload: bytes):
    """Apply the NVMe-only type-prefix skip patch when the pattern matches.

    Returns (new_payload, info).  If the pattern is missing/ambiguous or the
    label IDs are not consecutive, the payload is returned unchanged and
    info["applicable"] is False.  This is deliberately a skip, not an error:
    older 512KB AMIBIOS8 DIM layouts such as P5GD1 have no such prefix logic.
    """
    info = detect_nvme_prefix(payload)
    if not info.get("applicable"):
        info["applied"] = False
        return payload, info
    off = info["offset"]
    new = bytearray(payload)
    new[off:off + PREFIX_PATCH_SIZE] = (
        bytes.fromhex("33 DB FE CD 75 15 BB") +
        struct.pack("<H", info["scsi_id"]) +
        bytes.fromhex("84 C9 74 0E 43 80 F9 04 74 08 43 80 F9 08 75 02 33 DB")
    )
    info["applied"] = True
    return bytes(new), info


def _make_class_stub(p, lookup):
    lookup_off, lookup_seg = lookup
    code = bytearray()
    fixups = []
    labels = {}

    def emit(h):
        code.extend(bytes.fromhex(h) if isinstance(h, str) else h)

    emit("9c")                                   # pushf
    emit("66 60")                                # pushad
    emit("1e")                                   # push ds
    emit("06")                                   # push es
    emit("b8"); emit(struct.pack("<H", p["dim_seg"]))
    emit("8e d8")                                # mov ds, ax
    emit("8b 1e"); emit(struct.pack("<H", p["bdf_off"]))
    emit("bf 08 00")                             # mov di, 8
    emit("9a"); emit(struct.pack("<HH", p["cfg_off"], p["cfg_seg"]))
    fixups.append((len(code), "skip")); code.append(0x72); code.append(0)
    emit("66 c1 e9 08")                          # shr ecx, 8
    emit("66 81 f9 02 08 01 00")                 # cmp ecx, 00010802h
    fixups.append((len(code), "skip")); code.append(0x75); code.append(0)
    emit("8b ec")                                # mov bp, sp
    emit("66 c7 46 1c")                          # mov dword [bp+1Ch], imm32
    emit(struct.pack("<I", p["ident"]))
    labels["skip"] = len(code)
    emit("07"); emit("1f"); emit("66 61"); emit("9d")   # pop es/ds/ad, popf
    emit("ea"); emit(struct.pack("<HH", lookup_off, lookup_seg))
    for pos, lbl in fixups:
        code[pos + 1] = (labels[lbl] - (pos + 2)) & 0xFF
    assert len(code) == 57, len(code)
    return bytes(code)


def _make_save_bdf_stub(p):
    return (bytes.fromhex("9c 66 60 1e b8") + struct.pack("<H", p["dim_seg"]) +
            bytes.fromhex("8e d8 89 1e") + struct.pack("<H", p["bdf_off"]) +
            bytes.fromhex("1f 66 61 9d 1e 06 53 b3 20 ea") +
            struct.pack("<HH", p["query1"] - p["dim_load"], p["dim_seg"]))


def _make_save_fwd_stub(p):
    return (bytes.fromhex("9c 66 60 1e b8") + struct.pack("<H", p["dim_seg"]) +
            bytes.fromhex("8e d8 89 1e") + struct.pack("<H", p["bdf_off"]) +
            bytes.fromhex("1f 66 61 9d ea") +
            struct.pack("<HH", p["cfg_off"], p["cfg_seg"]))


def build_stub_blob(p):
    blob = bytearray(b"\x90" * (STUB_SAVE_FWD_OFF + 22))
    stub_a = _make_class_stub(p, p["lookup_a"])
    stub_c = _make_class_stub(p, p["lookup_c"])
    save_bdf = _make_save_bdf_stub(p)
    save_fwd = _make_save_fwd_stub(p)
    blob[:len(stub_a)] = stub_a
    blob[STUB_SAVE_BDF_OFF:STUB_SAVE_BDF_OFF + len(save_bdf)] = save_bdf
    blob[STUB_C9_OFF:STUB_C9_OFF + len(stub_c)] = stub_c
    blob[STUB_SAVE_FWD_OFF:STUB_SAVE_FWD_OFF + len(save_fwd)] = save_fwd
    return bytes(blob)


def _choose_stub_load(segments, size):
    """Pick a free 16-byte-aligned load address for the NVME_CLS segment."""
    occ = sorted((g.load_address, g.load_address + g.size) for g in segments if g.size > 0)

    def ok(a):
        return (a % 16 == 0 and (a & 0xFFFF) + size <= 0x10000 and
                all(not (a < b and s < a + size) for s, b in occ))

    if ok(STUB_LOAD):
        return STUB_LOAD
    a = (0xF0000 - size) & ~0xF
    while a >= 0x10000:
        if ok(a):
            return a
        a -= 0x10
    raise SystemExit("no free 1B load address for NVME_CLS")


def _add_slab_segment(payload, blob, stub_load):
    s = Slab.parse(payload)
    n = len(s.segments)
    hdr = struct.unpack_from("<H", payload, 2)[0]
    newdesc = struct.pack("<II", stub_load, 0x80000000 | len(blob))
    named = hdr != 4 + 8 * n
    if named:
        namerec = struct.pack("<BH", 2, 4 + 8 * n) + b"NVME_CLS" + b"\0"
        newhdr = hdr + 8 + len(namerec)
        new = bytearray(payload[:4 + 8 * n] + newdesc + payload[4 + 8 * n:hdr] +
                        namerec + payload[hdr:])
    else:
        newhdr = hdr + 8
        new = bytearray(payload[:4 + 8 * n] + newdesc + payload[4 + 8 * n:hdr] +
                        payload[hdr:])
    struct.pack_into("<H", new, 0, n + 1)
    struct.pack_into("<H", new, 2, newhdr)
    new += blob
    s2 = Slab.parse(bytes(new))
    ng = s2.segments[n]
    assert ng.load_address == stub_load and ng.size == len(blob)
    if named:
        assert ng.name == "NVME_CLS"
    spans = sorted((g.load_address, g.load_address + g.size, g.name) for g in s2.segments)
    for a, b in zip(spans, spans[1:]):
        if a[1] > b[0]:
            raise SystemExit("1B segment overlap after adding NVME_CLS: %r %r" % (a, b))
    return bytes(new)


def patch_loader_payload(payload: bytes, ident: int = IDENT_DEFAULT) -> bytes:
    # Optional DIM display-name patch: only for newer layouts matching exactly.
    payload, _prefix_info = patch_nvme_prefix(payload)
    p = detect_sites(payload)
    p["ident"] = ident
    blob = build_stub_blob(p)
    stub_load = _choose_stub_load(Slab.parse(payload).segments, len(blob))
    p["stub_load"] = stub_load
    p["stub_seg"] = stub_load >> 4
    out = bytearray(_add_slab_segment(payload, blob, stub_load))
    s = Slab.parse(bytes(out))
    dim = s.segments[p["dim_index"]]

    def off(lin):
        return dim.offset + (lin - dim.load_address)

    def patch(lin, old, new, what):
        o = off(lin)
        got = bytes(out[o:o + len(old)])
        if got != old:
            raise SystemExit("1B anchor mismatch at %#x (%s): %s != %s" %
                             (lin, what, got.hex(), old.hex()))
        out[o:o + len(old)] = new

    lookup_a = p["lookup_a"]
    lookup_c = p["lookup_c"]
    patch(p["exist_cfg"], b"\x9a" + struct.pack("<HH", p["cfg_off"], p["cfg_seg"]),
          b"\x9a" + struct.pack("<HH", STUB_SAVE_FWD_OFF, p["stub_seg"]), "exist cfg")
    patch(p["exist_query"], b"\x9a" + struct.pack("<HH", *lookup_c),
          b"\x9a" + struct.pack("<HH", STUB_C9_OFF, p["stub_seg"]), "exist query")
    patch(p["capture1"], bytes.fromhex("1e 06 53 b3 20"),
          b"\xea" + struct.pack("<HH", STUB_SAVE_BDF_OFF, p["stub_seg"]), "second capture")
    patch(p["query1"], b"\x9a" + struct.pack("<HH", *lookup_a),
          b"\x9a" + struct.pack("<HH", 0, p["stub_seg"]), "second query")
    patch(p["query2"], b"\x9a" + struct.pack("<HH", *lookup_a),
          b"\x9a" + struct.pack("<HH", 0, p["stub_seg"]), "finalize query")
    return bytes(out)
