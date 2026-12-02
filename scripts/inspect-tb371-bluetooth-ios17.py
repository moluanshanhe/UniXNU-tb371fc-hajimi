#!/usr/bin/env python3
"""Deep static inspector for iPadOS 17.7.11 (21H461, arm64) bluetoothd & BlueTool.

Outputs strictly metadata, plist entries, codesign entitlements, symbol/string
references, HCI descriptor table findings, and targeted disassemblies of the
type-0 adaptation sites — never copies or exports any Apple binary.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import plistlib
import struct
import subprocess
import uuid
from pathlib import Path


class MachO64:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        d = self.data
        if d[:4] != b"\xcf\xfa\xed\xfe":
            raise ValueError(f"{path}: expected thin 64-bit Mach-O")
        _, self.cpu, self.subtype, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", d, 0)
        self.load_commands_end = 32 + sizeofcmds
        self.segments: list[dict] = []
        self.sections: list[dict] = []
        self.functions: list[int] = []
        self.dylibs: list[str] = []
        self.uuid: str | None = None
        starts = None
        symtab = None
        indirect = None
        at = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, at)
            if size < 8 or at + size > len(d):
                raise ValueError("invalid load command")
            if cmd == 0x19:  # LC_SEGMENT_64
                name, va, vs, off, fs, maxp, initp, nsects, flags = struct.unpack_from("<16sQQQQIIII", d, at + 8)
                seg_name = name.rstrip(b"\0").decode("ascii", "replace")
                self.segments.append(
                    dict(name=seg_name, vmaddr=va, vmsize=vs, fileoff=off, filesize=fs,
                         maxprot=maxp, initprot=initp, nsects=nsects)
                )
                for i in range(nsects):
                    sname, sseg, addr, nbytes, offset, align, reloff, nreloc, sflags, r1, r2, _ = struct.unpack_from(
                        "<16s16sQQIIIIIIII", d, at + 72 + i * 80
                    )
                    self.sections.append(
                        dict(name=sname.rstrip(b"\0").decode("ascii", "replace"),
                             segment=sseg.rstrip(b"\0").decode("ascii", "replace"),
                             address=addr, size=nbytes, offset=offset, flags=sflags,
                             reserved1=r1, reserved2=r2)
                    )
            elif cmd == 0x1B:  # LC_UUID
                self.uuid = str(uuid.UUID(bytes=d[at + 8 : at + 24])).upper()
            elif cmd in (0xC, 0x18, 0x80000018, 0x80000022):
                name_off = struct.unpack_from("<I", d, at + 8)[0]
                if at + name_off < at + size:
                    raw_s = d[at + name_off : at + size].split(b"\0", 1)[0]
                    self.dylibs.append(raw_s.decode("utf-8", "replace"))
            elif cmd == 0x26:  # LC_FUNCTION_STARTS
                starts = struct.unpack_from("<II", d, at + 8)
            elif cmd == 2:  # LC_SYMTAB
                symtab = struct.unpack_from("<4I", d, at + 8)
            elif cmd == 0xB:  # LC_DYSYMTAB
                indirect = struct.unpack_from("<II", d, at + 56)
            at += size

        self.base = next(s["vmaddr"] for s in self.segments if s["name"] == "__TEXT")
        self.stubs: dict[str, int] = {}
        if symtab and indirect:
            symoff, count, stroff, strsize = symtab
            inoff, incount = indirect
            for s in self.sections:
                if (s["flags"] & 255) != 8 or not s["reserved2"]:
                    continue
                for i in range(s["size"] // s["reserved2"]):
                    idx = s["reserved1"] + i
                    if idx >= incount:
                        continue
                    n = struct.unpack_from("<I", d, inoff + idx * 4)[0]
                    if n & 0xC0000000 or n >= count:
                        continue
                    name_idx = struct.unpack_from("<I", d, symoff + n * 16)[0]
                    if name_idx >= strsize:
                        continue
                    end = d.index(0, stroff + name_idx, stroff + strsize)
                    self.stubs[d[stroff + name_idx : end].decode("utf-8", "replace")] = (
                        s["address"] + i * s["reserved2"]
                    )
        if starts:
            at, end = starts[0], starts[0] + starts[1]
            addr = self.base
            while at < end:
                delta = 0
                shift = 0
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

    def va_of_off(self, off: int) -> int | None:
        for s in self.segments:
            if s["fileoff"] <= off < s["fileoff"] + s["filesize"]:
                return s["vmaddr"] + (off - s["fileoff"])
        return None

    def off_of_va(self, va: int) -> int | None:
        for s in self.segments:
            if s["vmaddr"] <= va < s["vmaddr"] + s["filesize"]:
                return s["fileoff"] + (va - s["vmaddr"])
        return None

    def function_bounds(self, va: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.functions, va) - 1
        if i < 0:
            return None
        start = self.functions[i]
        end = self.functions[i + 1] if i + 1 < len(self.functions) else start + 0x1000
        return (start, end)

    def find_caves(self) -> dict:
        text_sects = [s for s in self.sections if s["segment"] == "__TEXT" and s["offset"] > 0]
        first_text_off = min(s["offset"] for s in text_sects)
        hdr_pad = self.data[self.load_commands_end : first_text_off]
        hdr_zero = all(b == 0 for b in hdr_pad)

        text_seg = next(s for s in self.segments if s["name"] == "__TEXT")
        last_text_end = max(s["offset"] + s["size"] for s in text_sects)
        text_tail_off = last_text_end
        text_tail_len = (text_seg["fileoff"] + text_seg["filesize"]) - last_text_end
        text_tail_zero = all(b == 0 for b in self.data[text_tail_off : text_tail_off + text_tail_len])

        data_seg = next((s for s in self.segments if s["name"] == "__DATA"), None)
        data_tail = {}
        if data_seg:
            data_sects = [s for s in self.sections if s["segment"] == "__DATA"]
            last_data_va = max(s["address"] + s["size"] for s in data_sects)
            end_data_va = data_seg["vmaddr"] + data_seg["vmsize"]
            data_tail = dict(
                last_section_end=hex(last_data_va),
                segment_end=hex(end_data_va),
                free_bytes=end_data_va - last_data_va,
            )

        return dict(
            load_commands_end=hex(self.load_commands_end),
            first_text_section_off=hex(first_text_off),
            header_padding_bytes=first_text_off - self.load_commands_end,
            header_padding_all_zero=hdr_zero,
            text_tail_va=hex(self.base + text_tail_off),
            text_tail_bytes=text_tail_len,
            text_tail_all_zero=text_tail_zero,
            data_tail=data_tail,
        )

    def find_hci_descriptors(self) -> list[dict]:
        """Locate the 24-byte HCI command descriptor table (contains 0x0c5b, 0x203b, 0x2041, 0x2042, 0x2043)."""
        d = self.data
        hits = []
        # Search for 0x203b (LE Read Number of Supported Advertising Sets) followed within ~240 bytes by 0x2041
        needle = struct.pack("<H", 0x203B)
        at = 0
        while (at := d.find(needle, at)) >= 0:
            # In bluetoothd, descriptor is 24 bytes with opcode at +2, bitmask|byte<<8 at +4
            if at >= 2 and (at - 2) % 4 == 0:
                base = at - 2
                # Check neighbors at +/- 24-byte stride for 0x203x / 0x204x opcodes
                nearby_ops = {}
                for k in range(-15, 25):
                    p = base + k * 24
                    if 0 <= p and p + 24 <= len(d):
                        op, bit = struct.unpack_from("<HH", d, p + 2)
                        if op in (0x0C5B, 0x2035, 0x2036, 0x2037, 0x2038, 0x2039, 0x203A,
                                  0x203B, 0x203C, 0x203D, 0x2041, 0x2042, 0x2043, 0x2030, 0x2032):
                            nearby_ops[hex(op)] = dict(delta=k, va=hex(self.va_of_off(p) or 0), bit=hex(bit))
                if len(nearby_ops) >= 6:
                    # Walk backward to find start of table (count consecutive entries with plausible opcodes)
                    start = base
                    while start >= 24:
                        prev_op = struct.unpack_from("<H", d, start - 24 + 2)[0]
                        ogf = prev_op >> 10
                        if ogf in (1, 2, 3, 4, 5, 6, 8, 0x3F) or prev_op == 0:
                            start -= 24
                        else:
                            break
                    # Walk forward to count entries
                    end = base + 24
                    while end + 24 <= len(d):
                        nxt_op = struct.unpack_from("<H", d, end + 2)[0]
                        ogf = nxt_op >> 10
                        if ogf in (1, 2, 3, 4, 5, 6, 8, 0x3F):
                            end += 24
                        else:
                            break
                    hits.append(dict(
                        hit_0x203b_va=hex(self.va_of_off(base) or 0),
                        approx_start_va=hex(self.va_of_off(start) or 0),
                        approx_count=(end - start) // 24,
                        index_0x203b=(base - start) // 24,
                        nearby=nearby_ops,
                    ))
            at += 2
        return hits

    def inspect_strings_and_refs(self, terms: list[str]) -> tuple[dict, list[dict]]:
        d = self.data
        targets: dict[int, list[str]] = {}
        strings: dict[str, list[str]] = {}
        for term in terms:
            raw = term.encode("utf-8") + b"\0"
            at = 0
            strings[term] = []
            while (at := d.find(raw, at)) >= 0:
                va = self.va_of_off(at)
                if va is not None:
                    strings[term].append(hex(va))
                    targets.setdefault(va, []).append(term)
                at += len(raw)
        # Also catch substring matches for key diagnostic patterns
        sub_terms = [
            "initCmdReadLe", "initCmdReadSupported", "initCmdReadLocal",
            "WriteDefaultErroneous", "WriteHostBufferSize", "SetControllerToHostFlowControl",
            "SupportsMultipleAdvertising", "LeBroadcaster", "RootKey", "THIRD_PARTY",
            "Invalid chipset", "BCM_4357", "Unknown product", "VirtualMachine",
            "preStop", "H4BC", "com.apple.uart.sk", "com.apple.BlueTool",
        ]
        extra_strings: dict[str, list[dict]] = {}
        for sub in sub_terms:
            raw = sub.encode("utf-8")
            at = 0
            found = []
            while (at := d.find(raw, at)) >= 0 and len(found) < 40:
                s0 = d.rfind(b"\0", max(0, at - 128), at) + 1
                s1 = d.find(b"\0", at, min(len(d), at + 160))
                if s1 > s0:
                    text = d[s0:s1].decode("utf-8", "replace")
                    va = self.va_of_off(s0)
                    if va is not None and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
                        found.append(dict(va=hex(va), text=text))
                        targets.setdefault(va, []).append(f"SUB:{sub}")
                at += len(raw)
            extra_strings[sub] = found

        # Follow __cfstring pointers
        for s in self.sections:
            if s["name"] != "__cfstring":
                continue
            for at in range(s["offset"], s["offset"] + s["size"] - 31, 32):
                ptr = struct.unpack_from("<Q", d, at + 16)[0]
                for cand in (ptr, ptr & 0xFFFFFFFFFF, self.base + (ptr & 0xFFFFFFFF)):
                    if cand in targets:
                        va = self.va_of_off(at)
                        if va is not None:
                            targets.setdefault(va, []).extend(targets[cand])
                        break

        refs: list[dict] = []
        for s in self.sections:
            if s["name"] != "__text":
                continue
            code = memoryview(d)[s["offset"] : s["offset"] + s["size"]]
            for off in range(0, len(code) - 20, 4):
                ins = struct.unpack_from("<I", code, off)[0]
                if (ins & 0x9F000000) != 0x90000000:
                    continue
                imm = ((ins >> 29) & 3) | (((ins >> 5) & 0x7FFFF) << 2)
                if imm & (1 << 20):
                    imm -= 1 << 21
                pc = s["address"] + off
                page = (pc & ~4095) + (imm << 12)
                reg = ins & 31
                for delta in range(4, 20, 4):
                    nxt = struct.unpack_from("<I", code, off + delta)[0]
                    if (nxt & 0xFF000000) != 0x91000000 or ((nxt >> 5) & 31) != reg:
                        continue
                    target = page + (((nxt >> 10) & 0xFFF) << (12 if (nxt & (1 << 22)) else 0))
                    if target in targets:
                        fb = self.function_bounds(pc)
                        refs.append(
                            dict(
                                at=hex(pc + delta),
                                target=hex(target),
                                terms=sorted(set(targets[target])),
                                function=[hex(fb[0]), hex(fb[1])] if fb else None,
                            )
                        )
        return dict(exact=strings, substrings=extra_strings), refs


def run_cmd(cmd: list[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True)
    return (p.stdout or "") + (p.stderr or "")


def disasm_range(binary: Path, start: int, end: int) -> str:
    # Cap per-function dump at 0x2000 bytes (2048 insns) so output stays compact and readable
    stop = min(end, start + 0x2000)
    return run_cmd([
        "xcrun", "objdump", "-d", "--arch=arm64",
        f"--start-address={hex(start)}", f"--stop-address={hex(stop)}", str(binary),
    ])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--os-root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    btd = args.os_root / "usr/sbin/bluetoothd"
    btl = args.os_root / "usr/sbin/BlueTool"
    if not btd.is_file():
        raise SystemExit(f"Missing {btd}")

    im = MachO64(btd)
    terms = [
        "com.apple.uart.sk.bluetooth",
        "transport-encoding",
        "transport-speed",
        "THIRD_PARTY_DONGLE",
        "Invalid chipset %d",
        "RunBuiltinScript",
        "com.apple.BlueTool",
        "BCM_4357",
        "SupportsMultipleAdvertising",
        "initCoreStack",
        "initCmdReadSupportedCommandsCB",
        "initCmdReadLeLocalSupportedFeaturesCB",
        "initCmdReadLeAllLocalSupportedFeaturesCB",
        "initCmdReadLocalFeaturesCB",
        "OI_HCICMD_WriteDefaultErroneousDataReporting",
        "OI_HCICMD_WriteHostBufferSize",
        "OI_HCICMD_SetControllerToHostFlowControl",
        "local-mac-address",
        "mac-address-bluetooth0",
        "BluetoothRootKeys",
    ]
    strings_info, refs = im.inspect_strings_and_refs(terms)
    caves = im.find_caves()
    hci_tables = im.find_hci_descriptors()

    # Inspect LaunchDaemons & launchd.plist entries
    plists: dict[str, object] = {}
    for rel in (
        "System/Library/LaunchDaemons/com.apple.bluetoothd.plist",
        "System/Library/LaunchDaemons/com.apple.BlueTool.plist",
    ):
        p = args.os_root / rel
        if p.is_file():
            try:
                plists[rel] = plistlib.loads(p.read_bytes())
            except Exception as exc:
                plists[rel] = f"parse error: {exc}"
    lp = args.os_root / "System/Library/xpc/launchd.plist"
    if lp.is_file():
        try:
            ld = plistlib.loads(lp.read_bytes())
            ld_hits = {}
            for section in ("LaunchDaemons", "LaunchAgents"):
                sub = ld.get(section, {})
                if isinstance(sub, dict):
                    for k, v in sub.items():
                        if "bluetooth" in k.lower() or "bluetool" in k.lower():
                            ld_hits[f"{section}/{k}"] = v
            plists["launchd.plist_matches"] = ld_hits
        except Exception as exc:
            plists["launchd.plist_error"] = str(exc)

    def sanitize_plist(obj):
        if isinstance(obj, bytes):
            return f"<bytes:{len(obj)}:{obj[:32].hex()}>"
        if isinstance(obj, dict):
            return {str(k): sanitize_plist(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [sanitize_plist(x) for x in obj]
        return obj

    codesign_info = {
        "bluetoothd_dvvv": run_cmd(["codesign", "-d", "-vvv", str(btd)]),
        "bluetoothd_entitlements": run_cmd(["codesign", "-d", "--entitlements", ":-", str(btd)]),
        "BlueTool_exists": btl.is_file(),
        "BlueTool_dvvv": run_cmd(["codesign", "-d", "-vvv", str(btl)]) if btl.is_file() else "",
        "BlueTool_entitlements": run_cmd(["codesign", "-d", "--entitlements", ":-", str(btl)]) if btl.is_file() else "",
    }
    (args.out / "codesign.json").write_text(json.dumps(codesign_info, indent=2) + "\n", encoding="utf-8")
    (args.out / "plists.json").write_text(json.dumps(sanitize_plist(plists), indent=2) + "\n", encoding="utf-8")

    # Select interesting functions to disassemble
    priority_keys = (
        "THIRD_PARTY_DONGLE", "Invalid chipset", "BCM_4357",
        "initCmdReadLeLocalSupportedFeaturesCB", "initCmdReadLeAllLocalSupportedFeaturesCB",
        "initCmdReadSupportedCommandsCB", "initCmdReadLocalFeaturesCB",
        "WriteDefaultErroneous", "WriteHostBufferSize", "SetControllerToHostFlowControl",
        "SupportsMultipleAdvertising", "initCoreStack", "com.apple.uart.sk",
        "transport-encoding", "transport-speed", "RunBuiltinScript", "com.apple.BlueTool",
        "LeBroadcaster", "RootKey", "VirtualMachine", "Unknown product", "H4BC", "preStop",
    )
    fn_map: dict[tuple[int, int], set[str]] = {}
    for r in refs:
        fb = r.get("function")
        if not fb:
            continue
        if any(pk in t for t in r["terms"] for pk in priority_keys):
            key = (int(fb[0], 16), int(fb[1], 16))
            fn_map.setdefault(key, set()).update(r["terms"])

    disasm_chunks: list[str] = []
    # Sort and cap at 90 unique functions so artifact is thorough yet fast
    for idx, ((f0, f1), tags) in enumerate(sorted(fn_map.items())[:90]):
        disasm_chunks.append(
            f"\n==================== FN #{idx:02d} {hex(f0)}..{hex(f1)} (size={hex(f1 - f0)}) tags={sorted(tags)} ====================\n"
        )
        disasm_chunks.append(disasm_range(btd, f0, f1))

    (args.out / "disasm_key_functions.txt").write_text("".join(disasm_chunks), encoding="utf-8")

    # Also dump BlueTool inspection if present
    bluetool_summary = {}
    if btl.is_file():
        bim = MachO64(btl)
        bluetool_summary = dict(
            sha256=hashlib.sha256(bim.data).hexdigest(),
            uuid=bim.uuid,
            cpu=bim.cpu,
            subtype=hex(bim.subtype),
            size=len(bim.data),
        )

    report = dict(
        bluetoothd=dict(
            sha256=hashlib.sha256(im.data).hexdigest(),
            uuid=im.uuid,
            cpu=im.cpu,
            subtype=hex(im.subtype),
            size=len(im.data),
            function_count=len(im.functions),
            segments=im.segments,
            caves=caves,
            dylibs=im.dylibs,
            hci_descriptor_tables=hci_tables,
            strings=strings_info,
            reference_count=len(refs),
            references=refs,
            key_stubs={k: hex(v) for k, v in sorted(im.stubs.items())
                       if any(w in k.lower() for w in ("bzero", "memset", "memcpy", "xpc", "sysctl", "ctl", "socket"))},
        ),
        bluetool=bluetool_summary,
        disassembled_functions=len(fn_map),
    )
    (args.out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Inspected 21H461 bluetoothd: sha256={report['bluetoothd']['sha256']} uuid={im.uuid} "
          f"cpu={im.cpu} subtype={hex(im.subtype)} funcs={len(im.functions)} refs={len(refs)} "
          f"disassembled={min(len(fn_map), 90)} hci_tables={len(hci_tables)}")
    print("Caves:", json.dumps(caves, indent=2))


if __name__ == "__main__":
    main()
