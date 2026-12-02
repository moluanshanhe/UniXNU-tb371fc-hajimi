#!/usr/bin/env python3
"""Deep static inspector for iPadOS 17.7.11 (21H461, arm64) bluetoothd & BlueTool.

Pass 2 targets exact version-locked addresses for the non-PAC arm64 type-0 adapter
(platform factory, vendor init/callbacks, HCI support table & chain next, H4
transport table & pre-stop, BTControllerModel vtable & initCoreStack setters,
LeBroadcaster stack-start, and RootKeys). Exports ZERO Apple binaries.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import subprocess
import uuid
from pathlib import Path

EXPECTED_21H461_SHA256 = "3f1e4493ea6a76976625f7af58a8f330c0c90d82d9020b11110b4f3f5b758df4"


class MachO64:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        d = self.data
        if d[:4] != b"\xcf\xfa\xed\xfe":
            raise ValueError(f"{path}: expected thin 64-bit Mach-O")
        _, self.cpu, self.subtype, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", d, 0)
        self.segments: list[dict] = []
        self.sections: list[dict] = []
        self.functions: list[int] = []
        self.uuid: str | None = None
        starts = None
        at = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, at)
            if cmd == 0x19:
                name, va, vs, off, fs, maxp, initp, nsects, _ = struct.unpack_from("<16sQQQQIIII", d, at + 8)
                self.segments.append(dict(name=name.rstrip(b"\0").decode(), vmaddr=va, vmsize=vs, fileoff=off, filesize=fs))
                for i in range(nsects):
                    sname, sseg, addr, nbytes, offset, _, _, _, sflags, r1, r2, _ = struct.unpack_from(
                        "<16s16sQQIIIIIIII", d, at + 72 + i * 80
                    )
                    self.sections.append(
                        dict(name=sname.rstrip(b"\0").decode(), segment=sseg.rstrip(b"\0").decode(),
                             address=addr, size=nbytes, offset=offset, flags=sflags, reserved1=r1, reserved2=r2)
                    )
            elif cmd == 0x1B:
                self.uuid = str(uuid.UUID(bytes=d[at + 8 : at + 24])).upper()
            elif cmd == 0x26:
                starts = struct.unpack_from("<II", d, at + 8)
            at += size
        self.base = next(s["vmaddr"] for s in self.segments if s["name"] == "__TEXT")
        if starts:
            at, end = starts[0], starts[0] + starts[1]
            addr = self.base
            while at < end:
                delta = shift = 0
                while at < end:
                    b = d[at]
                    at += 1
                    delta |= (b & 127) << shift
                    shift += 7
                    if not (b & 128):
                        break
                if not delta:
                    break
                addr += delta
                self.functions.append(addr)

    def off_of_va(self, va: int) -> int | None:
        for s in self.segments:
            if s["vmaddr"] <= va < s["vmaddr"] + s["filesize"]:
                return s["fileoff"] + (va - s["vmaddr"])
        return None

    def va_of_off(self, off: int) -> int | None:
        for s in self.segments:
            if s["fileoff"] <= off < s["fileoff"] + s["filesize"]:
                return s["vmaddr"] + (off - s["fileoff"])
        return None

    def u32(self, va: int) -> int:
        o = self.off_of_va(va)
        return struct.unpack_from("<I", self.data, o)[0] if o is not None else 0

    def u64(self, va: int) -> int:
        o = self.off_of_va(va)
        return struct.unpack_from("<Q", self.data, o)[0] if o is not None else 0

    def cstr(self, va: int, maxlen: int = 128) -> str:
        o = self.off_of_va(va)
        if o is None:
            return ""
        end = self.data.find(b"\0", o, min(len(self.data), o + maxlen))
        raw = self.data[o : end if end >= 0 else o + maxlen]
        return raw.decode("utf-8", "replace")

    def fn_bounds(self, va: int) -> tuple[int, int]:
        i = bisect.bisect_right(self.functions, va) - 1
        if i < 0:
            return (va, va + 0x100)
        s = self.functions[i]
        e = self.functions[i + 1] if i + 1 < len(self.functions) else s + 0x1000
        return (s, e)

    def find_branch_callers(self, targets: set[int]) -> dict[int, list[dict]]:
        res: dict[int, list[dict]] = {t: [] for t in targets}
        text = next(s for s in self.sections if s["name"] == "__text")
        code = memoryview(self.data)[text["offset"] : text["offset"] + text["size"]]
        base = text["address"]
        for off in range(0, len(code), 4):
            ins = struct.unpack_from("<I", code, off)[0]
            op = ins & 0xFC000000
            if op not in (0x14000000, 0x94000000):
                continue
            imm = ins & 0x3FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            pc = base + off
            tgt = pc + imm * 4
            if tgt in targets:
                f0, f1 = self.fn_bounds(pc)
                res[tgt].append(dict(at=hex(pc), kind="bl" if op == 0x94000000 else "b", fn=[hex(f0), hex(f1)]))
        return res

    def find_adrp_refs(self, targets: set[int]) -> dict[int, list[dict]]:
        res: dict[int, list[dict]] = {t: [] for t in targets}
        pages = {t & ~4095 for t in targets}
        text = next(s for s in self.sections if s["name"] == "__text")
        code = memoryview(self.data)[text["offset"] : text["offset"] + text["size"]]
        base = text["address"]
        n = len(code)
        for off in range(0, n - 4, 4):
            ins = struct.unpack_from("<I", code, off)[0]
            if (ins & 0x9F000000) != 0x90000000:
                continue
            imm = ((ins >> 29) & 3) | (((ins >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = base + off
            page = (pc & ~4095) + (imm << 12)
            if page not in pages:
                continue
            reg = ins & 31
            for delta in range(4, min(28, n - off), 4):
                nxt = struct.unpack_from("<I", code, off + delta)[0]
                t = None
                if (nxt & 0xFF000000) == 0x91000000 and ((nxt >> 5) & 31) == reg:
                    t = page + (((nxt >> 10) & 0xFFF) << (12 if (nxt & (1 << 22)) else 0))
                elif (nxt & 0xFFC00000) == 0xF9400000 and ((nxt >> 5) & 31) == reg:
                    t = page + (((nxt >> 10) & 0xFFF) * 8)
                elif (nxt & 0xFFC00000) == 0xB9400000 and ((nxt >> 5) & 31) == reg:
                    t = page + (((nxt >> 10) & 0xFFF) * 4)
                elif (nxt & 0xFFC00000) == 0x39400000 and ((nxt >> 5) & 31) == reg:
                    t = page + ((nxt >> 10) & 0xFFF)
                if t in targets:
                    f0, f1 = self.fn_bounds(pc)
                    res[t].append(dict(at=hex(pc + delta), fn=[hex(f0), hex(f1)]))
        return res

    def find_strings_exact_or_sub(self, needles: list[str]) -> dict[str, list[dict]]:
        d = self.data
        out: dict[str, list[dict]] = {}
        for nd in needles:
            raw = nd.encode("utf-8")
            at = 0
            hits = []
            while (at := d.find(raw, at)) >= 0 and len(hits) < 30:
                s0 = d.rfind(b"\0", max(0, at - 128), at) + 1
                s1 = d.find(b"\0", at, min(len(d), at + 160))
                if s1 > s0:
                    txt = d[s0:s1].decode("utf-8", "replace")
                    va = self.va_of_off(s0)
                    if va is not None:
                        hits.append(dict(va=hex(va), text=txt))
                at += len(raw)
            out[nd] = hits
        return out


def disasm(binary: Path, start: int, end: int, cap: int = 0x2400) -> str:
    stop = min(end, start + cap)
    p = subprocess.run(
        ["xcrun", "objdump", "-d", "--arch=arm64", f"--start-address={hex(start)}", f"--stop-address={hex(stop)}", str(binary)],
        capture_output=True, text=True,
    )
    return p.stdout or p.stderr


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--os-root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    btd = args.os_root / "usr/sbin/bluetoothd"
    im = MachO64(btd)
    sha = hashlib.sha256(im.data).hexdigest()
    if sha != EXPECTED_21H461_SHA256:
        raise SystemExit(f"Unexpected bluetoothd sha256: {sha}")

    # 1. Inspect transport table at 0x1008d5e40 (from FN #08 1001d10ec)
    transports = []
    for i in range(16):
        ptr = im.u64(0x1008D5E40 + i * 8)
        if not ptr:
            break
        # Unstrip chained fixup / high tag bits if any (arm64 non-PAC has low 40 bits or raw VA)
        va = ptr if (0x100000000 <= ptr < 0x101000000) else (0x100000000 + (ptr & 0xFFFFFFFF))
        t_type = im.u32(va)
        name_p = im.u64(va + 8)
        name_va = name_p if (0x100000000 <= name_p < 0x101000000) else (0x100000000 + (name_p & 0xFFFFFFFF))
        ext60 = im.u64(va + 0x60)
        fields = [hex(im.u64(va + k * 8)) for k in range(16)]
        transports.append(dict(index=i, ptr=hex(ptr), va=hex(va), type=t_type, name=im.cstr(name_va), ext60=hex(ext60), fields=fields))

    # 2. Inspect BTControllerModel vtable at 0x1008db430 (and base at 0x1008db... nearby)
    vtable = []
    for slot in range(0, 500):
        raw_p = im.u64(0x1008DB430 + slot * 8)
        if raw_p == 0:
            break
        fn_va = raw_p if (0x100000000 <= raw_p < 0x101000000) else (0x100000000 + (raw_p & 0xFFFFFFFF))
        if not (0x100005550 <= fn_va < 0x1008CC000):
            break
        words = [hex(im.u32(fn_va + k * 4)) for k in range(6)]
        vtable.append(dict(slot=slot, off=hex(slot * 8), va=hex(fn_va), raw=hex(raw_p), words=words))

    # 3. Search key strings for initCoreStack, LE_GAP_Init, Extended Advertising/Scanning, pre-stop, H4, Broadcaster
    extra_str = im.find_strings_exact_or_sub([
        "initCoreStack", "LE_GAP_Init", "ExtendedAdvertising", "ExtendedScanning",
        "PeriodicAdvertising", "EnhancedConnection", "CodedPHY", "2MPHY",
        "AdvertisingHandles", "MaxAdvertisingSets", "SetExtendedScan",
        "PreStop", "HCI_Terminate", "HCI_Reset", "ReadLocalSupportedCommands",
        "HCI Transport", "OI_HCITRANS", "stackWillStart", "stackDidStart",
        "LeBroadcaster::", "SupportedCommands", "initCmdReadLocalVersion",
        "BCM_4357", "THIRD_PARTY_DONGLE", "Invalid chipset", "registerChipset",
        "Chipset", "ControllerModel", "SupportsExtended",
    ])
    str_vas = set()
    str_labels: dict[int, str] = {}
    for k, lst in extra_str.items():
        for h in lst:
            v = int(h["va"], 16)
            str_vas.add(v)
            str_labels[v] = h["text"]

    # 4. Find callers of key functions & adrp refs to key data
    branch_targets = {
        0x1002D4680,  # BTControllerModel ctor
        0x1002D505C,  # BTControllerModel base ctor
        0x1001E1CDC,  # vendor init
        0x1001E1F9C,  # vendor callback 1
        0x1001E205C,  # vendor callback 2
        0x1001840A0,  # step 0x0C5B
        0x100181A48,  # ADVANCE
        0x10023E254,  # CHAIN_FAIL
        0x100050934,  # SUBMIT
        0x100301CB4,  # chipset name switch
        0x1001D104C,  # transport selector
        0x10015FC40,  # transport-speed
        0x10015FD98,  # transport-encoding
    }
    callers = im.find_branch_callers(branch_targets)

    data_targets = {
        0x100925DC0,  # HCI descriptor table start
        0x100927158,  # 0x203b descriptor
        0x100931830,  # vendor chip id
        0x100931940,  # vendor ops table
        0x1008D5E40,  # transport list
        0x1008DB430,  # BTControllerModel vtable
        0x1009457B4,  # LE features
        0x100945804,  # INIT_SUBMIT_FLAG
        0x100930DE8,  # CHAIN_CONTEXT
    } | str_vas
    adrp_refs = im.find_adrp_refs(data_targets)

    # 5. Also scan __text for all ldr x?, [x?, #0x60] near blr / transport close
    prestop_cands = []
    text = next(s for s in im.sections if s["name"] == "__text")
    code = memoryview(im.data)[text["offset"] : text["offset"] + text["size"]]
    tbase = text["address"]
    # Also find all functions referencing transport pointer global written by FN #08 (0x1001d104c..0x1001d12fc)
    # First inspect FN #08 tail!

    # Collect functions to disassemble cleanly
    to_disasm: list[tuple[str, int, int, int]] = []
    # Core ranges
    to_disasm.extend([
        ("VENDOR_CLUSTER_1e1900_1e2100", 0x1001E1900, 0x1001E2100, 0x1000),
        ("BCM_VENDOR_INIT_1a5e60", 0x1001A5E60, 0x1001A6120, 0x400),
        ("ACI_VENDOR_INIT_113c20", 0x100113C20, 0x100113F00, 0x400),
        ("ADVANCE_1819c0_181be0", 0x1001819C0, 0x100181BE0, 0x400),
        ("INIT_CHAIN_183e00_184600", 0x100183E00, 0x100184600, 0x1000),
        ("CHAIN_HELPERS_23e0c0_23e320", 0x10023E0C0, 0x10023E320, 0x400),
        ("SUBMIT_50800_50b00", 0x100050800, 0x100050B00, 0x400),
        ("TRANSPORT_FN08_FULL", 0x1001D104C, 0x1001D1400, 0x600),
        ("MODEL_CTOR_FULL", 0x1002D4680, 0x1002D505C, 0x1200),
        ("ROOTKEYS_READ_FULL", 0x10062DFD4, 0x10062E91C, 0x1200),
    ])

    # Add callers of BTControllerModel ctor (0x1002d4680) and base ctor (0x1002d505c) and vendor init (0x1001e1cdc)
    seen_fns = set()
    for tgt, tag in (
        (0x1002D4680, "CALLER_MODEL_CTOR"),
        (0x1002D505C, "CALLER_BASE_MODEL_CTOR"),
        (0x1001E1CDC, "CALLER_VENDOR_INIT"),
        (0x1001E1F9C, "CALLER_VENDOR_CB1"),
        (0x1001840A0, "CALLER_STEP_0C5B"),
        (0x1001D104C, "CALLER_TRANSPORT_SEL"),
    ):
        for c in callers.get(tgt, [])[:12]:
            f0, f1 = int(c["fn"][0], 16), int(c["fn"][1], 16)
            if f0 not in seen_fns:
                seen_fns.add(f0)
                to_disasm.append((f"{tag}_{hex(f0)}", f0, f1, 0x1800))

    # Add functions referencing HCI descriptor table (0x100925dc0)
    for r in adrp_refs.get(0x100925DC0, [])[:10]:
        f0, f1 = int(r["fn"][0], 16), int(r["fn"][1], 16)
        if f0 not in seen_fns:
            seen_fns.add(f0)
            to_disasm.append((f"REF_HCI_DESC_{hex(f0)}", f0, f1, 0x1000))

    # Add functions referencing key capability / initCoreStack / LeBroadcaster / HCI transport strings
    cap_keywords = (
        "initCoreStack", "LE_GAP_Init", "ExtendedAdvertising", "ExtendedScanning",
        "PeriodicAdvertising", "EnhancedConnection", "CodedPHY", "2MPHY",
        "AdvertisingHandles", "MaxAdvertisingSets", "SetExtendedScan",
        "stackWillStart", "stackDidStart", "LeBroadcaster::", "SupportedCommands",
        "HCI_Terminate", "PreStop", "SupportsExtended",
    )
    for sv, txt in str_labels.items():
        if any(k in txt for k in cap_keywords):
            for r in adrp_refs.get(sv, [])[:4]:
                f0, f1 = int(r["fn"][0], 16), int(r["fn"][1], 16)
                if f0 not in seen_fns:
                    seen_fns.add(f0)
                    to_disasm.append((f"STR_{txt[:40]}_{hex(f0)}", f0, f1, 0x1800))

    disasm_out = []
    for label, s, e, cap in to_disasm[:110]:
        disasm_out.append(f"\n==================== {label} {hex(s)}..{hex(e)} ====================\n")
        disasm_out.append(disasm(btd, s, e, cap))
    (args.out / "disasm_pass2.txt").write_text("".join(disasm_out), encoding="utf-8")

    # Save structured summary
    summary = dict(
        sha256=sha,
        uuid=im.uuid,
        transports=transports,
        vtable_count=len(vtable),
        vtable=vtable,
        callers={hex(k): v for k, v in callers.items()},
        data_refs={hex(k): v for k, v in adrp_refs.items() if k < 0x100950000 and k not in str_vas},
        extra_strings=extra_str,
        string_refs={f"{hex(k)}:{str_labels[k]}": adrp_refs[k] for k in sorted(str_vas) if adrp_refs.get(k)},
        disassembled_blocks=min(len(to_disasm), 110),
    )
    (args.out / "pass2.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Pass 2 done: transports={len(transports)} vtable={len(vtable)} disasm_blocks={min(len(to_disasm), 110)}")


if __name__ == "__main__":
    main()
