#!/usr/bin/env python3
"""Check coverage of a store guarded by an ARM64 call's x21 result."""

import argparse
import base64
import hashlib
import json
import pathlib
import re
import struct
import subprocess
import tempfile


TEXT_BASE = 0x100000000
CALLER = TEXT_BASE + 0x400
CALLEE = TEXT_BASE + 0x42C
CALL = CALLER + 0x14
BRANCH = CALLER + 0x18
STORE = CALLER + 0x1C
JOIN = CALLER + 0x20


def segment(name, vmaddr, size, file_offset, file_size, protection, section=b""):
    return struct.pack(
        "<II16sQQQQiiII",
        0x19,  # LC_SEGMENT_64
        72 + len(section),
        name,
        vmaddr,
        size,
        file_offset,
        file_size,
        protection,
        protection,
        int(bool(section)),
        0,
    ) + section


def mach_o(*, preserves_x21=False):
    code = bytes.fromhex(
        "f357bea9"  # stp x19, x21, [sp, #-32]!
        "fe0b00f9"  # str x30, [sp, #16]
        "f30300aa"  # mov x19, x0         (output pointer)
        "e00301aa"  # mov x0, x1          (callee input)
        "150080d2"  # mov x21, #0
        "06000094"  # bl CALLEE
        "550000b4"  # cbz x21, JOIN
        "750200f9"  # str x21, [x19]
        "fe0b40f9"  # JOIN: ldr x30, [sp, #16]
        "f357c2a8"  # ldp x19, x21, [sp], #32
        "c0035fd6"  # ret
        "600000b4"  # CALLEE: cbz x0, return_zero
        "f50080d2"  # mov x21, #7
        "c0035fd6"  # ret
        "150080d2"  # return_zero: mov x21, #0
        "c0035fd6"  # ret
    )
    text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text", b"__TEXT", CALLER, len(code), 0x400, 2, 0, 0, 0x80000400, 0, 0, 0,
    )
    symbols = b"\0_main\0_leaf\0"
    starts = bytes([0x80, 0x08, CALLEE - CALLER, 0])  # ULEB128 deltas
    commands = [
        segment(b"__PAGEZERO", 0, TEXT_BASE, 0, 0, 0),
        segment(b"__TEXT", TEXT_BASE, 0x4000, 0, 0x800, 5, text),
        segment(b"__LINKEDIT", TEXT_BASE + 0x4000, 0x4000, 0x800, 0x800, 1),
        struct.pack("<6I", 2, 24, 0x800, 2, 0x840, len(symbols)),  # LC_SYMTAB
        struct.pack("<IIQQ", 0x80000028, 24, 0x400, 0),  # LC_MAIN
        struct.pack("<4I", 0x26, 16, 0x880, len(starts)),  # LC_FUNCTION_STARTS
    ]
    header = struct.pack(
        "<8I",
        0xFEEDFACF, 0x0100000C, 2, 2, len(commands), sum(map(len, commands)), 0x00200085, 0,
    )
    image = bytearray(0x1000)
    prefix = header + b"".join(commands)
    image[:len(prefix)] = prefix
    image[0x400:0x400 + len(code)] = code
    struct.pack_into("<IBBHQ", image, 0x800, 1, 0x0F, 1, 0, CALLER)
    struct.pack_into("<IBBHQ", image, 0x810, 7, 0x0F, 1, 0, CALLEE)
    image[0x840:0x840 + len(symbols)] = symbols
    image[0x880:0x880 + len(starts)] = starts
    if preserves_x21:
        # Same call, control flow and ABI context, but the callee leaves x21 alone.
        for address in (CALLEE + 4, CALLEE + 12):
            struct.pack_into("<I", image, address - TEXT_BASE, 0xD503201F)  # nop
    return image


def invoke(binary, *args):
    result = subprocess.run(
        [str(binary), *map(str, args)], check=True, capture_output=True, text=True, timeout=20,
    )
    return json.loads(result.stdout)


def read_graph(binary, result, store):
    return invoke(
        binary, "read", result["binary_id"], result["address"],
        "--artifact-id", result["graph"]["artifact_id"], "--store", store,
    )


def check_graphs(caller_graph, callee_graph, image):
    def check(graph, expected, calls):
        blocks = {
            block["start"]: (
                [(insn["address"], insn["bytes"]) for insn in block["instructions"]],
                sorted(block["successors"]),
            )
            for block in graph["blocks"]
        }
        witness = {
            start: (
                [
                    (address, image[address - TEXT_BASE:address - TEXT_BASE + 4].hex())
                    for address in range(start, last + 1, 4)
                ],
                sorted(successors),
            )
            for start, last, successors in expected
        }
        if graph["status"] != "complete" or graph["call_targets"] != calls or blocks != witness:
            raise SystemExit("The decoded graph does not match the fixture's bytes and edges.")

    check(
        caller_graph,
        [(CALLER, BRANCH, (STORE, JOIN)), (STORE, STORE, (JOIN,)), (JOIN, JOIN + 8, ())],
        [CALLEE],
    )
    check(
        callee_graph,
        [(CALLEE, CALLEE, (CALLEE + 4, CALLEE + 12)),
         (CALLEE + 4, CALLEE + 8, ()), (CALLEE + 12, CALLEE + 16, ())],
        [],
    )


def read_ssa(binary, caller, store):
    page = invoke(
        binary, "read-semantic-document", caller["binary_id"], caller["address"],
        caller["decompilation"]["artifact_id"], "ssa", "--store", store, "--limit", 65536,
    )
    if page["next_offset"] is not None:
        raise SystemExit("The fixture's SSA evidence did not fit in one page.")
    return json.loads(base64.b64decode(page["data_base64"], validate=True))


def token_spans(line, ssa, address):
    # A line's primary source is its lowest instruction address. A fused
    # `if (result != 0) *out = result;` can cite the call there. Individual
    # token origins still pin the guard and store to their own instructions.
    for start, length, _, origin, *_ in line.get("tokens", []):
        if any(ssa["instructions"][index][0] == address for index in ssa["origins"][origin]):
            yield start, start + length


def cites(line, ssa, address, start, end):
    return (start, end) in token_spans(line, ssa, address)


def guarded_result_store(lines, ssa, register="x21"):
    calls = [
        index
        for index, line in enumerate(lines)
        for site in line.get("call_sites", [])
        if int(site["address"], 16) == CALL and site["bytes"] == "06000094"
        and not site["tail"] and not site["indirect"]
    ]
    if len(calls) != 1 or len(lines) <= calls[0] + 2:
        return False
    result_line = lines[calls[0] + 1]
    result = re.fullmatch(
        rf"\s*(?:uint64_t\s+)?(?P<binding>[A-Za-z_]\w*)\s*=\s*"
        rf"(?P<result>__result_{re.escape(register)}\(\))\s*;\s*",
        result_line["text"],
    )
    if result is None or not cites(result_line, ssa, CALL, *result.span("result")):
        return False

    binding = re.escape(result["binding"])
    zero = r"0(?:x0+)?"
    condition = rf"(?:{binding}(?:\s*!=\s*{zero})?|{zero}\s*!=\s*{binding})"
    guard_index = calls[0] + 2
    guard_line = lines[guard_index]
    guard = re.match(rf"\s*(?P<keyword>if)\s*\(\s*{condition}\s*\)\s*", guard_line["text"])
    if guard is None or not cites(guard_line, ssa, BRANCH, *guard.span("keyword")):
        return False

    store_line = guard_line
    start = guard.end()
    if guard_line["text"][start:].strip() == "{":
        if len(lines) <= guard_index + 2 or lines[guard_index + 2]["text"].strip() != "}":
            return False
        store_line = lines[guard_index + 1]
        start = 0
    # The output pointer prints as a cast (`*(uint64_t*)x0`) or, once the
    # parameter is typed `uint64_t *x0`, as a plain dereference (`*x0`).
    store = re.compile(
        rf"\s*(?P<target>(?P<deref>\*(?:\(uint64_t\*\))?)x0)\s*=\s*{binding}\s*;\s*")
    write = store.fullmatch(store_line["text"], pos=start)
    return write is not None and any(
        cites(store_line, ssa, STORE, *write.span(group)) for group in ("deref", "target"))


def reports_call_effect(binary, caller, store):
    if caller["decompilation"]["status"] != "partial":
        return False
    diagnostics = invoke(
        binary, "read-decompilation-diagnostics", caller["binary_id"], caller["address"],
        caller["decompilation"]["artifact_id"], "--store", store,
    )
    return any(
        item.get("address") in (CALL, BRANCH)
        and ("x21" in item["reason"].casefold() or "call effect" in item["reason"].casefold())
        for item in diagnostics["unknowns"]
    )


def observe(binary, work, image):
    work.mkdir()
    fixture = work / "arm64e-call-result.macho"
    fixture.write_bytes(image)
    store = work / "store"
    caller = invoke(
        binary, "decompile", fixture, hex(CALLER),
        "--detail", "full", "--evidence", "--store", store,
    )
    callee = invoke(
        binary, "decompile", fixture, hex(CALLEE), "--detail", "full", "--store", store,
    )
    caller_graph = read_graph(binary, caller, store)
    check_graphs(caller_graph, read_graph(binary, callee, store), image)
    if not caller.get("complete_text"):
        raise SystemExit("The caller response did not include the complete pseudocode page.")
    ssa = read_ssa(binary, caller, store)
    lines = caller["lines"]

    def visible(address):
        return any(next(token_spans(line, ssa, address), None) is not None for line in lines)

    return {
        "fixture_sha256": hashlib.sha256(image).hexdigest(),
        "graph_instructions": caller_graph["instruction_count"],
        "pseudocode_status": caller["decompilation"]["status"],
        "source_mapped_store_visible": visible(STORE),
        "conditional_visible": visible(BRANCH),
        "call_effect_diagnostic": reports_call_effect(binary, caller, store),
        "guarded_x21_result_store": guarded_result_store(lines, ssa),
        "x21_result_visible": any("__result_x21()" in line["text"] for line in lines),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zword", type=pathlib.Path, help="Path to the zword CLI executable")
    parser.add_argument(
        "--expect", choices=("reproduced", "partial", "restored", "fixed"), default="reproduced",
        help="Require the omission, a call-effect diagnostic, or a verified restored store. "
             "Fixed is an alias for restored.",
    )
    args = parser.parse_args()
    binary = args.zword.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zword-call-coverage-") as work:
        work = pathlib.Path(work)
        result = observe(binary, work / "result", mach_o())
        control = observe(binary, work / "control", mach_o(preserves_x21=True))

    if (control["pseudocode_status"] != "complete" or control["source_mapped_store_visible"]
            or control["conditional_visible"] or control["x21_result_visible"]):
        outcome = "control_failed"
    elif result["pseudocode_status"] == "complete" and result["guarded_x21_result_store"]:
        outcome = "restored"
    elif result["call_effect_diagnostic"]:
        outcome = "partial"
    elif (result["pseudocode_status"] == "complete" and not result["source_mapped_store_visible"]
            and not result["conditional_visible"] and not result["x21_result_visible"]):
        outcome = "reproduced"
    else:
        outcome = "inconclusive"
    print(json.dumps({**result, "preserves_x21_control": control, "outcome": outcome}, indent=2))
    expected = "restored" if args.expect == "fixed" else args.expect
    if outcome != expected:
        raise SystemExit(f"Expected {expected}, got {outcome}.")


if __name__ == "__main__":
    main()
