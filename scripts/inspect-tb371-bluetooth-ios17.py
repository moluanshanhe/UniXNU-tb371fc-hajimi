#!/usr/bin/env python3
"""Pass 3 targeted static analyzer for iPadOS 17.7.11 (21H461) /usr/sbin/bluetoothd.
Extracts the final remaining addresses for patch-tb371-bluetoothd-ios17.py & QcaBTType0.dylib.
Outputs metadata + disassembly only (zero Apple binary files).
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

BASE = 0x100000000


def parse_macho(data: bytes):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IiiIIIII", data, 0)
    assert magic == 0xFEEDFACF
    segments = []
    sections = {}
    uuid = None
    func_starts = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off + 8 : off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                "<QQQQIIII", data, off + 24
            )
            segments.append((segname, vmaddr, vmsize, fileoff, filesize))
            soff = off + 72
            for _ in range(nsects):
                sectname = data[soff : soff + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                sseg = data[soff + 16 : soff + 32].split(b"\0", 1)[0].decode("ascii", "replace")
                addr, size, foff = struct.unpack_from("<QQI", data, soff + 32)
                sections[f"{sseg},{sectname}"] = (addr, size, foff)
                soff += 80
        elif cmd == 0x1B:
            raw = data[off + 8 : off + 24]
            uuid = (
                f"{raw[0:4].hex()}-{raw[4:6].hex()}-{raw[6:8].hex()}-"
                f"{raw[8:10].hex()}-{raw[10:16].hex()}"
            ).upper()
        elif cmd == 0x26:  # LC_FUNCTION_STARTS
            doff, dsize = struct.unpack_from("<II", data, off + 8)
            p = doff
            end = doff + dsize
            cur = BASE
            while p < end:
                val = 0
                shift = 0
                while p < end:
                    b = data[p]
                    p += 1
                    val |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                if val == 0 and func_starts:
                    break
                cur += val
                func_starts.append(cur)
        off += cmdsize
    return segments, sections, uuid, func_starts


def va_to_off(segments, va):
    for _, vmaddr, vmsize, fileoff, filesize in segments:
        if vmaddr <= va < vmaddr + filesize:
            return fileoff + (va - vmaddr)
    return None


def find_fn(func_starts, va):
    lo, hi = 0, len(func_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if func_starts[mid] <= va:
            lo = mid + 1
        else:
            hi = mid - 1
    if hi < 0:
        return (va, va + 0x40)
    start = func_starts[hi]
    end = func_starts[hi + 1] if hi + 1 < len(func_starts) else start + 0x200
    return (start, min(end, start + 0x2000))


def scan_text(data, segments, sections, func_starts, call_targets, data_targets):
    t_addr, t_size, t_off = sections["__TEXT,__text"]
    call_hits = {t: [] for t in call_targets}
    data_hits = {t: [] for t in data_targets}
    data_pages = {t & ~0xFFF for t in data_targets}
    text_bytes = data[t_off : t_off + t_size]
    adrp_reg = [None] * 32

    for i in range(0, t_size, 4):
        w = struct.unpack_from("<I", text_bytes, i)[0]
        pc = t_addr + i
        op6 = w >> 26
        if op6 in (0x05, 0x25):  # B / BL
            imm26 = w & 0x3FFFFFF
            if imm26 & 0x2000000:
                imm26 -= 0x4000000
            tgt = pc + (imm26 << 2)
            if tgt in call_hits:
                fn = find_fn(func_starts, pc)
                call_hits[tgt].append(
                    {"at": hex(pc), "kind": "bl" if op6 == 0x25 else "b", "fn": [hex(fn[0]), hex(fn[1])]}
                )
            continue

        # ADRP
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (pc & ~0xFFF) + (imm << 12)
            adrp_reg[rd] = page if page in data_pages else None
            continue

        # ADD imm
        if (w & 0xFF800000) == 0x91000000:
            rn = (w >> 5) & 0x1F
            rd = w & 0x1F
            page = adrp_reg[rn]
            if page is not None:
                imm12 = (w >> 10) & 0xFFF
                if w & (1 << 22):
                    imm12 <<= 12
                tgt = page + imm12
                if tgt in data_hits:
                    fn = find_fn(func_starts, pc)
                    data_hits[tgt].append({"at": hex(pc), "op": "add", "fn": [hex(fn[0]), hex(fn[1])]})
            if rd != rn:
                adrp_reg[rd] = None
            continue

        # LDR/STR/LDRB/LDRH unsigned imm
        if (w & 0x3B000000) == 0x39000000:
            rn = (w >> 5) & 0x1F
            rt = w & 0x1F
            page = adrp_reg[rn]
            if page is not None:
                size = (w >> 30) & 3
                imm12 = ((w >> 10) & 0xFFF) << size
                tgt = page + imm12
                if tgt in data_hits:
                    fn = find_fn(func_starts, pc)
                    data_hits[tgt].append({"at": hex(pc), "op": "mem", "fn": [hex(fn[0]), hex(fn[1])]})
            if (w & (1 << 22)) and rt != rn:
                adrp_reg[rt] = None
            continue

        # Clear overwritten reg conservatively on common moves/loads
        if (w & 0x1F) < 31 and (w & 0xFC000000) not in (0x14000000, 0x94000000, 0x54000000):
            adrp_reg[w & 0x1F] = None

    return call_hits, data_hits


def decode_chain_ptr(raw):
    # non-PAC arm64 dyld chained fixup rebase: low 36 bits = target offset from BASE (when bit 63 == 0)
    if raw == 0:
        return 0
    if raw >> 63:
        return raw
    return BASE + (raw & 0xFFFFFFFFF)


def disasm(bin_path, start, end):
    cmd = ["objdump", "-d", "--no-show-raw-insn", f"--start-address={hex(start)}", f"--stop-address={hex(end)}", str(bin_path)]
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if p.returncode != 0 or not p.stdout.strip():
        cmd = ["otool", "-tv", str(bin_path)]
        return f"[objdump failed rc={p.returncode}: {p.stderr[:200]}]\n"
    return p.stdout


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--os-root", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os_dmg = Path(args.os_root)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    btd_path = os_dmg / "usr/sbin/bluetoothd"
    data = btd_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    segments, sections, uuid, func_starts = parse_macho(data)

    # 1. Dump all 265 HCI command descriptors at 0x100925dc0
    descriptors = []
    desc_off = va_to_off(segments, 0x100925DC0)
    for idx in range(0x109):
        o = desc_off + idx * 24
        unk0, opcode, bit, unk6 = struct.unpack_from("<HHHH", data, o)
        descriptors.append(
            {
                "idx": idx,
                "idx_hex": hex(idx),
                "opcode": hex(opcode),
                "byte": bit >> 8,
                "mask": hex(bit & 0xFF),
                "bit_raw": hex(bit),
            }
        )

    # 2. Find Configuration object (0x10003e524) and its vtable!
    # Also scan callers and data refs for everything remaining.
    call_targets = [
        0x1002D50E4,  # BTControllerModel ctor thunk
        0x1002D4680,  # BTControllerModel ctor
        0x1002D505C,  # BTControllerModel base ctor
        0x10004681C,  # MODEL_GETTER
        0x10003E524,  # Configuration getter
        0x1006FA440,  # LE_GAP_InitAdvertising failed cold helper
        0x1006FA3EC,  # LE_GAP_InitPeriodicAdvertising failed cold helper
        0x1001F368C,  # SET_SPEC_ADV
        0x1001F3698,  # SET_EXT_ADV
        0x1001F36B4,  # SET_ADV_HANDLES
        0x100216EE0,  # SET_EXT_SCAN
        0x100216F34,  # SET_EXT_SCAN_HCI
        0x100216F40,
        0x100216F4C,
        0x100216F60,
        0x100216F6C,
        0x100216F78,
        0x100217018,
        0x100204898,  # SET_ENH_CONNECTION
        0x1001F4C18,  # SET_PERIODIC_ADV
        0x100105C34,  # SET_PERIODIC_SYNC
        0x1001E1DC8,  # Chip registration
    ]
    data_targets = [
        0x100925D30,  # Active transport pointer (for H4 pre-stop!)
        0x1007DC108,  # "BCM_4357"
        0x1007DC05D,  # "THIRD_PARTY_DONGLE"
        0x100927754,  # Registered chip global
        0x10093E8D0,  # Periodic adv cache (to see nearby caches!)
    ]
    call_hits, data_hits = scan_text(data, segments, sections, func_starts, call_targets, data_targets)

    # Also search for key strings (vmm, random address, 4074, etc.)
    extra_queries = [
        b"vmm-present",
        b"SetRandomAddress",
        b"SetAdvertisingSetRandomAddress",
        b"LE_InitMultipleAdvertising",
        b"LE_GAP_InitAdvertising",
        b"LE_GAP_Init",
        b"ExtendedScan",
        b"CodedPHY",
        b"CodedScan",
        b"DisableExtendedAdvertising",
        b"DisableExtendedScanning",
        b"Disable2MPHY",
        b"DisableCodedPHY",
        b"DisablePAST",
        b"BTSpecAdvertisingSets",
        b"BTControllerModel",
        b"Unknown product",
        b"Unsupported product",
        b"HostBufferSize",
        b"ControllerToHostFlowControl",
        b"ErroneousDataReporting",
        b"ReadAllLocalSupportedFeatures",
    ]
    found_strings = {}
    for sname in ("__TEXT,__cstring", "__TEXT,__oslogstring"):
        if sname not in sections:
            continue
        sa, ss, so = sections[sname]
        blob = data[so : so + ss]
        for q in extra_queries:
            pos = 0
            hits = found_strings.setdefault(q.decode(), [])
            while True:
                idx = blob.find(q, pos)
                if idx < 0:
                    break
                start = blob.rfind(b"\0", 0, idx) + 1
                end = blob.find(b"\0", idx)
                if end < 0:
                    end = min(len(blob), idx + 120)
                s = blob[start:end].decode("utf-8", "replace")
                hits.append({"va": hex(sa + start), "sec": sname, "text": s[:160]})
                pos = end + 1
                if len(hits) >= 20:
                    break

    # Scan string refs for our newly found Disable* / vmm / HostBuffer / LE_InitMultiple strings
    str_ref_targets = []
    for key in (
        "vmm-present",
        "LE_InitMultipleAdvertising",
        "DisableExtendedAdvertising",
        "DisableExtendedScanning",
        "Disable2MPHY",
        "DisableCodedPHY",
        "DisablePAST",
        "BTSpecAdvertisingSets",
        "HostBufferSize",
        "ControllerToHostFlowControl",
        "ErroneousDataReporting",
        "SetAdvertisingSetRandomAddress",
    ):
        for item in found_strings.get(key, [])[:8]:
            str_ref_targets.append(int(item["va"], 16))
    _, str_data_hits = scan_text(data, segments, sections, func_starts, [], str_ref_targets)

    # Disassemble targeted blocks
    blocks = []

    def add_block(name, start, end):
        blocks.append((name, start, end))

    # A. Platform factory & MODEL_GETTER & Configuration getter
    add_block("MODEL_GETTER_0x10004681c", *find_fn(func_starts, 0x10004681C))
    add_block("CONFIG_GETTER_0x10003e524", *find_fn(func_starts, 0x10003E524))
    for hit in call_hits[0x1002D50E4]:
        s, e = int(hit["fn"][0], 16), int(hit["fn"][1], 16)
        add_block(f"CALLER_MODEL_THUNK_{hex(s)}", s, e)
    for hit in call_hits[0x1002D505C]:
        s, e = int(hit["fn"][0], 16), int(hit["fn"][1], 16)
        if s != 0x1002D4680:
            add_block(f"CALLER_BASE_CTOR_{hex(s)}", s, min(e, s + 0x200))
    for hit in call_hits[0x1001E1DC8]:
        s, e = int(hit["fn"][0], 16), int(hit["fn"][1], 16)
        add_block(f"CALLER_CHIP_REG_{hex(s)}", s, e)
    # Also disassemble LE_InitMultipleAdvertising region around 0x1001f2e44..0x1001f3678 to see ADV_SET_ARRAY_CAPACITY
    add_block("LE_ADV_INIT_1f2e44_1f3678", 0x1001F2E44, 0x1001F3678)

    # B. Vendor init hook registration functions
    add_block("VENDOR_HOOK_18d3bc", *find_fn(func_starts, 0x10018D3BC))
    add_block("VENDOR_HOOK_18e870", *find_fn(func_starts, 0x10018E870))
    add_block("ACI_CB_REG_113d00", *find_fn(func_starts, 0x100113D00))
    add_block("BCM_CB_REG_1a5ebc", *find_fn(func_starts, 0x1001A5EBC))

    # C. H4 pre-stop candidates (all refs to 0x100925d30)
    seen_fns = set()
    for hit in data_hits[0x100925D30]:
        s, e = int(hit["fn"][0], 16), int(hit["fn"][1], 16)
        if s not in seen_fns:
            seen_fns.add(s)
            add_block(f"REF_TRANSPORT_PTR_{hex(s)}", s, min(e, s + 0x200))

    # D. Lower-layer setters & their bodies
    add_block("SETTERS_ADV_1f3680", 0x1001F3678, 0x1001F3720)
    add_block("SETTER_PER_ADV_1f4c18", 0x1001F4C08, 0x1001F4C50)
    add_block("SETTER_PER_SYNC_105c34", 0x100105C20, 0x100105C70)
    add_block("SETTERS_CONN_204898", 0x100204888, 0x1002048D0)
    add_block("SETTERS_SCAN_216ee0", 0x100216ED0, 0x100217040)

    # E. LeBroadcaster stackDidStart (callers of 0x1006fa440 & 0x1006fa3ec)
    for tgt in (0x1006FA440, 0x1006FA3EC):
        for hit in call_hits[tgt]:
            s, e = int(hit["fn"][0], 16), int(hit["fn"][1], 16)
            if s not in seen_fns:
                seen_fns.add(s)
                add_block(f"LE_BROADCASTER_START_{hex(s)}", s, e)

    # F. Init callbacks 0x1001845f4..0x100184da0 (LE features, HostBufferSize, FlowControl, ErroneousDataReporting)
    add_block("INIT_CBS_1845f4_184da0", 0x1001845F4, 0x100184DA0)

    # G. Also find Configuration class vtable by checking what 0x10003e524 constructs, AND scan all functions
    #    in 0x100368000..0x100375000 (the Configuration getter region!) that call 0x10004681c!
    cfg_model_callers = []
    for hit in call_hits[0x10004681C]:
        s, e = int(hit["fn"][0], 16), int(hit["fn"][1], 16)
        if 0x100360000 <= s <= 0x100380000:
            cfg_model_callers.append((s, e, hit["at"]))
    # Find unique functions in that Configuration block and check which vtable slot & cache they touch!
    cfg_summary = []
    for s, e, at_s in cfg_model_callers:
        at = int(at_s, 16)
        # Inspect next 8 instructions after bl 0x10004681c
        off = va_to_off(segments, at)
        insns = [struct.unpack_from("<I", data, off + 4 * k)[0] for k in range(1, 10)]
        slot = None
        cache_page = None
        cache_va = None
        for k, w in enumerate(insns):
            if (w & 0xFFC003E0) == 0xF9400100:  # ldr x?, [x8, #imm]
                imm = ((w >> 10) & 0xFFF) * 8
                if imm >= 0x100:
                    slot = imm
            if (w & 0x9F000000) == 0x90000000:  # adrp
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                cache_page = ((at + 4 * (k + 1)) & ~0xFFF) + (imm << 12)
            if (w & 0xFFC00000) == 0x39000000 and cache_page is not None:  # strb
                imm12 = (w >> 10) & 0xFFF
                cache_va = cache_page + imm12
        cfg_summary.append(
            {
                "fn": [hex(s), hex(e)],
                "at": at_s,
                "vtable_slot": hex(slot) if slot is not None else None,
                "cache_va": hex(cache_va) if cache_va is not None else None,
            }
        )

    # Also locate Configuration vtable directly from 0x10003e524 (or search __DATA_CONST for vtable containing 0x10036c928!)
    # Find every pointer in __DATA_CONST to a function in 0x100368000..0x100375000 or matching Disable*
    config_vtable = None
    dc_addr, dc_size, dc_off = sections["__DATA_CONST,__const"]
    # First check what callers of 0x10036c928 exist or find pointers to 0x10036c928 / callers of 0x10036c928
    # Actually 0x10036c928 might be the dispatch_once helper called by the vtable method! Let's check callers of 0x10036c928 & 0x100370098!
    cfg_helper_targets = [0x10036C928, 0x10036CBB8, 0x100370098]
    # Scan for callers of those 3 to find the Configuration vtable!
    cfg_helper_callers, _ = scan_text(data, segments, sections, func_starts, cfg_helper_targets, [])

    # Search __DATA_CONST,__const for pointers to 0x10036c928 or its caller
    vtable_search_targets = set(cfg_helper_targets)
    for hits in cfg_helper_callers.values():
        for h in hits:
            vtable_search_targets.add(int(h["fn"][0], 16))
    vtable_hits = []
    for o in range(0, dc_size, 8):
        raw = struct.unpack_from("<Q", data, dc_off + o)[0]
        tgt = decode_chain_ptr(raw)
        if tgt in vtable_search_targets:
            vtable_hits.append({"at": hex(dc_addr + o), "target": hex(tgt)})

    # If we found the Configuration vtable, dump slots 0x0..0x320 and disassemble the ones initCoreStack calls!
    config_vtable_slots = {}
    if vtable_hits:
        # 0x10036c928 or its wrapper is at slot 0x198 (enablePeriodicAdvertisingAdv)!
        for vh in vtable_hits:
            at = int(vh["at"], 16)
            t = int(vh["target"], 16)
            # check if 0x198 or 0x1a0 or 0x1f0
            for guess_off in (0x198, 0x1A0, 0x1F0):
                base_cand = at - guess_off
                if base_cand >= dc_addr:
                    # check if base_cand + 0x198 and base_cand + 0x1a0 look like code pointers
                    p190 = decode_chain_ptr(struct.unpack_from("<Q", data, va_to_off(segments, base_cand + 0x190))[0])
                    p198 = decode_chain_ptr(struct.unpack_from("<Q", data, va_to_off(segments, base_cand + 0x198))[0])
                    p1a0 = decode_chain_ptr(struct.unpack_from("<Q", data, va_to_off(segments, base_cand + 0x1A0))[0])
                    p1f0 = decode_chain_ptr(struct.unpack_from("<Q", data, va_to_off(segments, base_cand + 0x1F0))[0])
                    if all(0x100005550 <= p < 0x100710000 for p in (p190, p198, p1a0, p1f0)):
                        config_vtable = base_cand
                        break
            if config_vtable:
                break

    if config_vtable:
        wanted_slots = [
            0x160, 0x190, 0x198, 0x1A0, 0x1A8, 0x1B0, 0x1E0, 0x1E8, 0x1F0,
            0x1F8, 0x208, 0x210, 0x228, 0x230, 0x250, 0x290, 0x298, 0x2D8,
        ]
        for off_slot in wanted_slots:
            p = decode_chain_ptr(struct.unpack_from("<Q", data, va_to_off(segments, config_vtable + off_slot))[0])
            fn = find_fn(func_starts, p)
            config_vtable_slots[hex(off_slot)] = {"target": hex(p), "fn": [hex(fn[0]), hex(fn[1])]}
            if fn[0] not in seen_fns:
                seen_fns.add(fn[0])
                add_block(f"CFG_SLOT_{hex(off_slot)}_{hex(fn[0])}", fn[0], min(fn[1], fn[0] + 0x180))
            # Also follow any ADR/ADRP+ADD helper callback (e.g., dispatch_once_f callback) inside this getter!
            foff = va_to_off(segments, fn[0])
            fsize = min(fn[1] - fn[0], 0x100)
            for k in range(0, fsize, 4):
                w = struct.unpack_from("<I", data, foff + k)[0]
                pc = fn[0] + k
                if (w & 0x9F000000) == 0x10000000:  # ADR
                    imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    tgt = pc + imm
                    if 0x100350000 <= tgt < 0x100390000:
                        hfn = find_fn(func_starts, tgt)
                        config_vtable_slots[hex(off_slot)]["once_fn"] = [hex(hfn[0]), hex(hfn[1])]
                        if hfn[0] not in seen_fns:
                            seen_fns.add(hfn[0])
                            add_block(f"CFG_ONCE_{hex(off_slot)}_{hex(hfn[0])}", hfn[0], min(hfn[1], hfn[0] + 0x180))
    # Also disassemble ALL functions in 0x100360000..0x100380000 that call MODEL_GETTER (first 0x90 bytes)
    for item in cfg_summary:
        s, e = int(item["fn"][0], 16), int(item["fn"][1], 16)
        if s not in seen_fns:
            seen_fns.add(s)
            add_block(f"CFG_MODEL_CALLER_{hex(s)}", s, min(e, s + 0x90))

    # Also disassemble any string-ref functions for Disable* / LE_InitMultiple / vmm / HostBufferSize
    for va_int, hits in str_data_hits.items():
        for h in hits[:3]:
            s, e = int(h["fn"][0], 16), int(h["fn"][1], 16)
            if s not in seen_fns:
                seen_fns.add(s)
                add_block(f"STRREF_{hex(va_int)}_{hex(s)}", s, min(e, s + 0x260))

    # Also check globals written by SET_ADV_HANDLES (0x1001f36b4), SET_EXT_SCAN (0x100216ee0), SET_EXT_SCAN_HCI (0x100216f34)
    # Extract the global address each small setter writes!
    setter_globals = {}
    for s_va in (0x1001F368C, 0x1001F3698, 0x1001F36B4, 0x1001F36CC, 0x1001F4C18, 0x100105C34, 0x100204898, 0x1002048A4, 0x100216EE0, 0x100216F34, 0x100216F40, 0x100216F4C, 0x100216F60, 0x100216F6C, 0x100216F78, 0x100217018):
        off = va_to_off(segments, s_va)
        page = None
        g = None
        for k in range(6):
            w = struct.unpack_from("<I", data, off + 4 * k)[0]
            pc = s_va + 4 * k
            if (w & 0x9F000000) == 0x90000000:
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (pc & ~0xFFF) + (imm << 12)
            elif (w & 0x3B000000) == 0x39000000 and page is not None:
                size = (w >> 30) & 3
                g = page + (((w >> 10) & 0xFFF) << size)
                break
        setter_globals[hex(s_va)] = hex(g) if g else None

    # Find readers of SET_ADV_HANDLES, SET_EXT_SCAN, SET_EXT_SCAN_HCI, SET_CODED_SCAN candidates!
    g_targets = [int(v, 16) for v in setter_globals.values() if v is not None]
    _, g_refs = scan_text(data, segments, sections, func_starts, [], g_targets)

    # Disassemble readers of SET_EXT_SCAN (0x100216ee0) and SET_EXT_SCAN_HCI (0x100216f34) and SET_ADV_HANDLES (0x1001f36b4)
    for label, s_va in [("EXT_SCAN_G", 0x100216EE0), ("EXT_SCAN_HCI_G", 0x100216F34), ("ADV_HANDLES_G", 0x1001F36B4), ("SCAN_216F78_G", 0x100216F78), ("SCAN_217018_G", 0x100217018)]:
        g_hex = setter_globals.get(hex(s_va))
        if g_hex:
            g_int = int(g_hex, 16)
            for h in g_refs.get(g_int, [])[:6]:
                s, e = int(h["fn"][0], 16), int(h["fn"][1], 16)
                if s not in seen_fns:
                    seen_fns.add(s)
                    add_block(f"READER_{label}_{hex(s)}", s, min(e, s + 0x220))

    # Write disasm_pass3.txt
    disasm_path = out_dir / "disasm_pass3.txt"
    with disasm_path.open("w", encoding="utf-8") as f:
        for name, s, e in blocks:
            f.write(f"==================== {name} {hex(s)}..{hex(e)} ====================\n")
            f.write(disasm(btd_path, s, e))
            f.write("\n")

    report = {
        "sha256": sha,
        "uuid": uuid,
        "descriptor_count": len(descriptors),
        "descriptors": descriptors,
        "callers": {hex(k): v for k, v in call_hits.items()},
        "data_refs": {hex(k): v for k, v in data_hits.items()},
        "found_strings": found_strings,
        "str_data_hits": {hex(k): v for k, v in str_data_hits.items()},
        "cfg_model_callers": cfg_summary,
        "cfg_helper_callers": {hex(k): v for k, v in cfg_helper_callers.items()},
        "vtable_hits": vtable_hits,
        "config_vtable": hex(config_vtable) if config_vtable else None,
        "config_vtable_slots": config_vtable_slots,
        "setter_globals": setter_globals,
        "setter_global_refs": {hex(k): v for k, v in g_refs.items()},
        "disassembled_blocks": [b[0] for b in blocks],
    }
    (out_dir / "pass3.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"Pass 3 complete: descriptors={len(descriptors)} config_vtable={report['config_vtable']} "
        f"blocks={len(blocks)} disasm_bytes={disasm_path.stat().st_size}"
    )


if __name__ == "__main__":
    main()
