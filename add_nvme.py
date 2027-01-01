#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""One-shot AMIBIOS8 NVMe build: class-match 1B loader patch + generic OpROM.

Usage:
    python NVMe-BIOS-Core\\tools\\add_nvme.py P5Q31102.ROM \
        --out NVMe-BIOS-Core\\output\\P5Q3NV_full.ROM

Steps (all scripted, no GUI):
  1. nvme_loader_patch.patch_loader_payload() on the 1B module:
     - detects the DIM_CSEG loader sites by byte patterns (exist cfg / exist
       query / 2nd-loader capture / 2nd query / finalize query + BDF slot);
     - adds an NVME_CLS Slab segment at E800:0000 with the class-match stubs;
     - redirects the 5 OpROM lookup sites to the F00D:BEEF placeholder.
     - if the 27-byte DIM type-prefix dispatch pattern matches exactly once
       and its SCSI/RAID/IDE string IDs are consecutive, replaces it so NVMe
       (PCI class 01:08) skips the BIOS type prefix; otherwise skips this
       optional patch without failing (older 512KB layouts such as P5GD1).
  2. amitool replace <1B index> --mmtool-resize: writes the grown 1B record back
     (re-links chain, shifts following MAIN records, fixes checksums).
  3. use the bundled generic OpROM NvmeOpRom/NvmeOpRom_generic.bin (PCIR
     F00D:BEEF; class-code discovery + model-name/N-prefix product name,
     no build step).
  4. amitool insert kind-20 ident BEEFF00D after the onboard NIC (10EC:8168).
  5. amitool verify --baseline <input>.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

__version__ = "0.2.1alpha"

HERE = Path(__file__).resolve().parent
CORE = HERE if (HERE / "NvmeOpRom").is_dir() else HERE.parent
TOOL = HERE / "amitool.py"
DEFAULT_PAYLOAD = CORE / "NvmeOpRom" / "NvmeOpRom_generic.bin"

sys.path.insert(0, str(HERE))
import amitool as A  # noqa: E402
import nvme_loader_patch  # noqa: E402


def choose_anchor(main):
    roms = [(i, m) for i, m in enumerate(main) if m.kind == 0x20]
    for i, m in roms:
        if m.ident == 0x816810EC:          # onboard Realtek NIC (default placement)
            return i
    if roms:
        return roms[-1][0]
    return len(main) - 2


def run(cmd):
    r = subprocess.run([str(x) for x in cmd], capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write("FAILED: %s\n%s%s\n" % (" ".join(map(str, cmd)), r.stdout, r.stderr))
        raise SystemExit(r.returncode)
    return r


def _shift_fallback(d, h, main, ebb, m1b, newpl, payload, ident, out_path):
    """Fallback when the grown 1B record has no FF space above it.

    Shift the whole physically-below-1B MAIN block down by delta+need, grow 1B
    into the gap (its end moves down by 'need'), leaving a new FF hole of
    'need' bytes right after the 1B record for the OpROM record.  All chain
    links and record checksums are recomputed.  EBB records stay in place;
    EBB links that target a moved MAIN node are rewritten (base-relative or
    AMIEBBLK-relative encoding).  EBB records inside the shifted block are
    rejected because the raw block copy would duplicate them.
    """
    import struct
    n = len(d)
    base = A._main_base(d, h)
    i1b = main.index(m1b)
    rec0 = A.build_record(newpl, m1b.kind, m1b.flags, m1b.ident, m1b.link_raw)
    delta = len(rec0) - (m1b.end - m1b.start)
    need = len(A.build_record(payload, 0x20, 0, ident, 0))
    shift = delta + need
    below = sorted([x for x in main if x.start < m1b.start], key=lambda x: x.start)
    if not below:
        raise SystemExit("shift fallback: nothing below 1B")
    block_start, block_end = below[0].start, m1b.start
    if any(not (e.end <= block_start or e.start >= block_end) for e in ebb):
        raise SystemExit("shift fallback: EBB inside the shifted block is not supported")
    if block_start - shift < 0 or any(x != 0xFF for x in d[block_start - shift:block_start]):
        raise SystemExit("shift fallback: no FF space below the shifted block")
    img = bytearray(d)
    img[block_start - shift:block_end - shift] = d[block_start:block_end]
    newpos = {id(x): (x.start - shift if (x.start < m1b.start or x is m1b) else x.start)
              for x in main}
    newstart = m1b.start - shift
    if i1b + 1 < len(main):
        link = A.encode_ptr(newpos[id(main[i1b + 1])] + 8, n, base)
    else:
        link = 0xFFFFFFFF
    rec = A.build_record(newpl, m1b.kind, m1b.flags, m1b.ident, link)
    newend = newstart + len(rec)
    img[newstart:newend] = rec
    if newend < m1b.end:
        img[newend:m1b.end] = b"\xFF" * (m1b.end - newend)
    for j, x in enumerate(main):
        s = newpos[id(x)]
        want = (0xFFFFFFFF if j == len(main) - 1
                else A.encode_ptr(newpos[id(main[j + 1])] + 8, n, base))
        size = struct.unpack_from("<I", img, s)[0]
        r = bytearray(img[s:s + 20 + size])
        if struct.unpack_from("<I", r, 8)[0] != want:
            struct.pack_into("<I", r, 8, want)
            A.fix_record_checksum(r)
            img[s:s + len(r)] = r
    # EBB records are not moved, but their links may point at moved MAIN nodes.
    # P7H55-M LE and similar boards encode those links relative to AMIEBBLK.
    moved = {x.ptr: newpos[id(x)] + 8 for x in main if newpos[id(x)] != x.start}
    old_main_nodes = {x.ptr for x in main}
    for e in ebb:
        raw = e.link_raw
        if raw == 0xFFFFFFFF:
            continue
        rel_base = getattr(e, "ident_e", None)
        rel_node = (rel_base + raw) if rel_base is not None else None
        abs_node = A.decode_ptr(raw, n, base)
        # Same candidate order as walk_ebb: >1MB images prefer the
        # AMIEBBLK-relative form, smaller images the absolute far pointer.
        order = ([("rel", rel_node), ("abs", abs_node)] if n > 0x100000
                 else [("abs", abs_node), ("rel", rel_node)])
        hit = next(((kind, node) for kind, node in order
                    if node is not None and node in old_main_nodes), None)
        if hit is None:
            continue
        kind, node = hit
        new_node = moved.get(node, node)
        if new_node == node:
            continue
        if kind == "rel":
            new_raw = new_node - rel_base
            if not (0 <= new_raw <= 0xFFFFFFFF):
                raise SystemExit("shift fallback: cannot encode EBB link at %06X" % e.start)
        else:
            new_raw = A.encode_ptr(new_node, n, base)
        r = bytearray(img[e.start:e.end])
        struct.pack_into("<I", r, 8, new_raw)
        A.fix_record_checksum(r)
        img[e.start:e.end] = r
    hnew = A.encode_ptr(newpos[id(main[0])] + 8, n, base)
    if struct.unpack_from("<I", img, h + 18)[0] != hnew:
        struct.pack_into("<I", img, h + 18, hnew)
    A._maybe_fix_main_checksum(d, img, h)
    Path(out_path).write_bytes(img)
    return newend


def _contiguous_ff_before(d, pos):
    """Length of the run of 0xFF bytes immediately below pos."""
    i = pos
    while i > 0 and d[i - 1] == 0xFF:
        i -= 1
    return pos - i


def _space_failure_message(d, h, main, ebb, m1b, newpl, payload, ident, reason):
    """Explain a 1B-layout failure and suggest user-visible options."""
    rec0 = A.build_record(newpl, m1b.kind, m1b.flags, m1b.ident, m1b.link_raw)
    delta = len(rec0) - (m1b.end - m1b.start)
    need = len(A.build_record(payload.read_bytes(), 0x20, 0, ident, 0))
    needed = delta + need
    below = sorted((x for x in main if x.start < m1b.start), key=lambda x: x.start)
    available = _contiguous_ff_before(d, below[0].start) if below else 0
    shortfall = max(0, needed - available)
    base = A._main_base(d, h)
    safe_min = max(base, min(x.start for x in main))
    hole = A.choose_hole(d, len(rec0), main + ebb, safe_min, h)

    lines = [
        "ERROR: not enough free space in the AMI main module area.",
        "  (%s)" % reason,
        "  Need about %d more bytes (1B patch +%d; OpROM record %d)." %
        (needed, delta, need),
        "  Contiguous FF before the lowest main module: %d bytes; shortfall about %d bytes." %
        (available, shortfall),
    ]
    if hole is not None:
        lines += [
            "  Diagnosis: a main-area FF hole at 0x%06X can hold the whole new 1B record," % hole[1],
            "  but this version does not support relocating it there. This is not a simple",
            "  space shortage; do not remove the logo just for this case. Please keep the",
            "  image and report it.",
        ]
    else:
        lines.append("  Suggested fix: delete or replace the boot logo with a smaller one, then retry.")
        for seq, m in enumerate(A.all_sorted(ebb, main)):
            if m.kind in (0x0E, 0x1A):
                size = m.end - m.start
                extra = "  [alone covers the shortfall]" if shortfall and size >= shortfall else ""
                lines.append("    seq %d: %s (kind %02X), ROM footprint %d bytes%s" %
                             (seq, "OEM Logo" if m.kind == 0x0E else "Small Logo",
                              m.kind, size, extra))
        lines += [
            "  Inspect modules: amitool.py list <input>",
            "  Delete a logo: amitool.py delete <input> <seq> --out <without_logo.rom>",
            "  Then run add_nvme.py on that output. Back up the original BIOS; changing the",
            "  logo changes the boot splash screen.",
        ]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Add NVMe support to an AMIBIOS8 image (1B loader patch + generic OpROM)")
    ap.add_argument("--version", action="version", version="AMIBIOS8-NVMe " + __version__)
    ap.add_argument("rom")
    ap.add_argument("--out", help="output ROM (default: <input>_NVMe.ROM)")
    ap.add_argument("--after-main", type=int, default=None,
                    help="MAIN index to insert after (default: auto)")
    ap.add_argument("--vendor", default="F00D")
    ap.add_argument("--device", default="BEEF")
    ap.add_argument("--payload", help="use an existing OpROM file instead of building generic")
    ap.add_argument("--no-loader-patch", action="store_true",
                    help="skip the 1B loader patch; only insert the OpROM module")
    ap.add_argument("--force", action="store_true", help="overwrite an existing output")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    rom = Path(a.rom).resolve()
    if not rom.is_file():
        raise SystemExit("input not found: %s" % rom)
    out = Path(a.out).resolve() if a.out else rom.with_name(rom.stem + "_NVMe.ROM")
    if out.exists() and not a.force:
        raise SystemExit("output exists (use --force): %s" % out)

    prefix_info = None
    try:
        vid = int(a.vendor, 16)
        did = int(a.device, 16)
    except ValueError:
        raise SystemExit("vendor/device must be hex")
    ident = vid | (did << 16)

    d, h, main, ebb = A.load(str(rom))
    if any(m.kind == 0x20 and m.ident == ident for m in main):
        raise SystemExit("input already contains a kind-20 module ident %08X" % ident)

    if a.payload:
        payload = Path(a.payload).resolve()
    else:
        payload = DEFAULT_PAYLOAD
    if not payload.is_file():
        raise SystemExit("OpROM payload not found: %s" % payload)

    import struct as _struct
    h14_before = "%08X" % _struct.unpack_from("<I", d, h + 14)[0]
    td = out.parent
    pfile = td / (out.stem + ".1b_payload.bin")
    tmp_rom = td / (out.stem + ".loader_patched.rom")
    try:
        work_rom = rom
        loader_patched = False
        hole = None
        if not a.no_loader_patch:
            m1b = next((m for m in main if m.kind == 0x1B), None)
            if m1b is None:
                raise SystemExit("1B module not found; cannot patch loader")
            pl = A.expanded(d, m1b)
            prefix_info = nvme_loader_patch.detect_nvme_prefix(pl)
            newpl = nvme_loader_patch.patch_loader_payload(pl, ident)
            pfile.write_bytes(newpl)
            idx = [i for i, m in enumerate(A.all_sorted(ebb, main)) if m is m1b][0]
            rp = subprocess.run([str(x) for x in
                                 [sys.executable, TOOL, "replace", rom, idx, pfile,
                                  "--mmtool-resize", "--out", tmp_rom]],
                                capture_output=True, text=True)
            if rp.returncode != 0:
                if "no FF space above the physical block" in (rp.stdout + rp.stderr):
                    try:
                        hole = _shift_fallback(d, h, main, ebb, m1b, newpl,
                                               payload.read_bytes(), ident, tmp_rom)
                    except SystemExit as exc:
                        raise SystemExit(_space_failure_message(
                            d, h, main, ebb, m1b, newpl, payload, ident, str(exc)))
                else:
                    sys.stderr.write(rp.stdout + rp.stderr)
                    raise SystemExit(rp.returncode)
            work_rom = tmp_rom
            loader_patched = True
            d, h, main, ebb = A.load(str(work_rom))

        ai = a.after_main if a.after_main is not None else choose_anchor(main)
        if not (0 <= ai < len(main) - 1):
            raise SystemExit("--after-main out of range: %d" % ai)
        ins = [sys.executable, TOOL, "insert", work_rom, payload,
               "--kind", "20", "--vid", a.vendor, "--did", a.device,
               "--after-main", ai, "--out", out]
        if hole is not None:
            ins += ["--hole", "%X" % hole]
        r = run(ins)
        v = run([sys.executable, TOOL, "verify", out, "--baseline", rom, "--no-decode"])
        d2, h2, main2, ebb2 = A.load(str(out))
        import struct
        if a.no_loader_patch:
            prefix_status, prefix_reason = "not-attempted", "no-loader-patch"
        elif prefix_info and prefix_info.get("applicable"):
            prefix_status = "applied"
            prefix_reason = prefix_info.get("reason", "matched")
        else:
            prefix_status = "skipped"
            prefix_reason = (prefix_info or {}).get("reason", "not-detected")
        info = {
            "input": str(rom), "output": str(out),
            "loader_patched": loader_patched, "anchor_main": ai,
            "prefix_patch": prefix_status,
            "prefix_patch_reason": prefix_reason,
            "prefix_patch_offset": (prefix_info or {}).get("offset"),
            "prefix_patch_scsi_id": ("%04X" % prefix_info["scsi_id"])
                if prefix_info and prefix_info.get("scsi_id") is not None else None,
            "new_ident": "%08X" % ident, "payload": str(payload),
            "payload_bytes": payload.stat().st_size,
            "records": len(main2) + len(ebb2),
            "bad_checksum": sum(1 for m in A.all_sorted(ebb2, main2) if not A.rec_valid(d2, m)),
            "h14_before": h14_before,
            "h14_after": "%08X" % struct.unpack_from("<I", d2, h2 + 14)[0],
            "sha256": hashlib.sha256(out.read_bytes()).hexdigest().upper(),
            "insert_stdout": r.stdout.strip(),
            "verify_stdout": v.stdout.strip(),
        }
        if a.json:
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            print("input :", rom)
            print("output:", out)
            print("loader 1B patched:", loader_patched)
            print("prefix patch:", prefix_status, "(%s)" % prefix_reason)
            print("OpROM :", payload, "(%d bytes, ident %08X)" % (payload.stat().st_size, ident))
            print("anchor: after MAIN[%d]" % ai)
            print("header h+14:", info["h14_before"], "->", info["h14_after"])
            print("records=%d bad=%d" % (info["records"], info["bad_checksum"]))
            print("sha256:", info["sha256"])
            print(v.stdout.strip())
        return 0
    finally:
        for f in (pfile, tmp_rom):
            try:
                f.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
