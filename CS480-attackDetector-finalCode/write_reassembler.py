"""Reconstruct observed PLC write bytes at their destination addresses.

IMPORTANT: standard Modbus holding-register bytes are a *logical register image*,
NOT automatically Renesas RX executable bytes. Supports documented M221 UMAS
0x5A / 0x29 physical-address write layout (Awad et al., DFRWS 2023, Fig. 4).
Validate this layout on professor captures before using as forensic evidence.
Other UMAS command formats require separate research; use --events for verified
normalized writes that aren't supported directly.

Examples:
  python write_reassembler.py --self-test
  python write_reassembler.py --messages results/messages.jsonl --outdir results
  python write_reassembler.py --events results/verified_umas_writes.jsonl --outdir results
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


def decode_standard_write(message: dict) -> dict | None:
    """Decode a validated Modbus *request* (FC06 or FC16) from a full ADU.

    Returns a normalized write event; other functions return None.
    Raises ValueError on invalid FC06/FC16 fields (do NOT reconstruct these).
    """
    data = bytes.fromhex(message["adu_hex"])
    if len(data) < 8:
        raise ValueError("ADU too short")
    declared_length = int.from_bytes(data[4:6], "big")
    if int.from_bytes(data[2:4], "big") != 0 or declared_length != len(data) - 6:
        raise ValueError("Invalid Modbus MBAP header")
    fc = data[7]
    if fc not in (0x06, 0x10):
        return None  # 0x5A UMAS must be decoded by a separately verified parser.
    if int(message.get("destination_port", -1)) != 502:
        return None  # Exclude responses/traffic not addressed to the server.
    unit = data[6]
    if fc == 0x06:  # Write Single Register: FC + address 2 + value 2
        if len(data) != 12:
            raise ValueError("FC06 request must be 12 bytes")
        register_address = int.from_bytes(data[8:10], "big")
        values = data[10:12]
    else:  # FC16 write multiple registers
        if len(data) < 13:
            raise ValueError("FC16 request too short")
        register_address = int.from_bytes(data[8:10], "big")
        quantity = int.from_bytes(data[10:12], "big")
        byte_count = data[12]
        if not 1 <= quantity <= 123:
            raise ValueError("FC16 invalid register quantity")
        if byte_count != quantity * 2 or len(data) != 13 + byte_count:
            raise ValueError("FC16 byte count/quantity/message length mismatch")
        if register_address + quantity > 65536:
            raise ValueError("FC16 register range exceeds protocol address space")
        values = data[13:]

    return {
        "device_id": f"{message['destination']}:unit={unit}",
        "address_space": "modbus_holding_registers",
        "byte_address": register_address * 2,
        "data_hex": values.hex(),
        "source_ip": message["source"],
        "destination_ip": message["destination"],
        "timestamp": message.get("timestamp"),
        "packet_numbers": [p for p in message.get("packet_numbers", [message.get("packet_completed_at")]) if isinstance(p,int)],
        "protocol": f"Modbus-FC{fc:02X}",
        "note": "Logical holding-register offsets, NOT physical RX memory addresses",
    }


def decode_umas_write(message: dict) -> dict | None:
    """Decode documented Modicon M221 UMAS 0x5A / subcommand 0x29 requests.

    Tested *format* is the M221 0x29 physical-address write described by
    Awad et al. (DFRWS 2023), Fig. 4. Validate against your target PCAPs.
    Other UMAS subcommands and responses are ignored, never guessed.
    """
    data = bytes.fromhex(message["adu_hex"])
    if len(data) < 8:
        raise ValueError("ADU too short")
    protocol_id = int.from_bytes(data[2:4], "big")
    mbap_length = int.from_bytes(data[4:6], "big")
    if protocol_id != 0 or not 2 <= mbap_length <= 254 or mbap_length != len(data) - 6:
        raise ValueError("Invalid Modbus MBAP header")
    if int(message.get("destination_port", -1)) != 502:
        return None  # Incoming requests to PLC only, never response bytes.
    if data[7] != 0x5A:
        return None
    if len(data) < 10:
        raise ValueError("Truncated UMAS session/function fields")
    if data[9] != 0x29:
        return None  # Includes UMAS 0x21 and non-write subcommands.
    if len(data) < 16:
        raise ValueError("Truncated M221 UMAS 0x29 write header")

    # IMPORTANT: M221-specific 0x29 address / size are LITTLE-endian.
    address = int.from_bytes(data[10:14], "little")
    declared_size = int.from_bytes(data[14:16], "little")
    if declared_size == 0:
        raise ValueError("UMAS 0x29 declared zero-length write")
    expected_end = 16 + declared_size
    if expected_end > len(data):
        raise ValueError(
            f"UMAS 0x29 truncated: declared {declared_size} written bytes, "
            f"only {len(data) - 16} available"
        )
    written = data[16:expected_end]
    trailing = data[expected_end:]

    # Never merge extra trailing bytes into PLC memory: their meaning has not
    # been verified. Retain them for DEFRAN/padding investigation.
    return {
        "device_id": f"{message['destination']}:unit={data[6]}",
        "address_space": "umas_m221_physical_memory",
        "byte_address": address,
        "data_hex": written.hex(),
        "source_ip": message["source"],
        "destination_ip": message["destination"],
        "timestamp": message.get("timestamp"),
        "packet_numbers": [p for p in message.get("packet_numbers", [message.get("packet_completed_at")]) if isinstance(p,int)],
        "protocol": "UMAS-0x29-M221",
        "session_id": data[8],
        "declared_write_size": declared_size,
        "trailing_bytes_hex": trailing.hex(),
        "trailing_bytes_count": len(trailing),
        "note": "Observed M221 physical-address write; no RAP masking or code-location assertion",
    }


class WriteReassembler:
    """Sparse, address-based record of bytes observed in network write requests."""

    def __init__(self):
        self.memory = defaultdict(dict)
        self.provenance = defaultdict(dict)
        self.writes = []
        self.overwrites = []

    def add_write(self, event: dict) -> dict:
        required = ("device_id", "address_space", "byte_address", "data_hex")
        if any(k not in event for k in required):
            raise ValueError(f"Write event needs {required}")
        address = event["byte_address"]
        if type(address) is not int or address < 0:
            raise ValueError("byte_address must be a nonnegative integer byte offset")
        try:
            data = bytes.fromhex(event["data_hex"])
        except (TypeError, ValueError) as exc:
            raise ValueError("data_hex must contain complete hexadecimal bytes") from exc
        if not data or len(data) > 1_000_000:
            raise ValueError("write must contain 1..1000000 bytes")
        key = (str(event["device_id"]), str(event["address_space"]))
        # Keep source event, not just a partially rebuilt string.
        event = dict(event, device_id=key[0], address_space=key[1], data_hex=data.hex())
        self.writes.append(event)
        changed = 0
        for offset, value in enumerate(data):
            pos = address + offset
            if pos in self.memory[key]:
                old = self.memory[key][pos]
                self.overwrites.append({
                    "device_id": key[0], "address_space": key[1],
                    "byte_address": pos, "old_hex": f"{old:02x}",
                    "new_hex": f"{value:02x}", "value_changed": old != value,
                    "timestamp": event.get("timestamp"),
                    "packet_numbers": event.get("packet_numbers", []),
                })
                changed += old != value
            self.memory[key][pos] = value
            self.provenance[key][pos] = event.get("packet_numbers", [])
        return {"bytes_written": len(data), "changed_previously_observed_bytes": changed}

    def contiguous_regions(self) -> list[dict]:
        result = []
        for (device_id, space), memory in sorted(self.memory.items()):
            if not memory:
                continue
            addresses = sorted(memory)
            start = last = addresses[0]
            buf = bytearray([memory[start]])
            packet_ids = set(x for x in self.provenance[(device_id, space)].get(start, []) if x is not None)
            def emit():
                return {"device_id": device_id, "address_space": space,
                        "start_address": start, "data_hex": buf.hex(),
                        "length_bytes": len(buf), "packet_numbers": sorted(packet_ids),
                        "complete_plc_memory_image": False}
            for pos in addresses[1:]:
                if pos != last + 1:
                    result.append(emit())
                    start = pos
                    buf = bytearray()
                    packet_ids = set()
                buf.append(memory[pos])
                packet_ids.update(x for x in self.provenance[(device_id, space)].get(pos, []) if x is not None)
                last = pos
            result.append(emit())
        return result

    def export(self, outdir: str | Path):
        dest = Path(outdir)
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "memory_regions.json").write_text(json.dumps({"regions": self.contiguous_regions()}, indent=2))
        (dest / "write_history.json").write_text(json.dumps({"writes": self.writes, "overwrites": self.overwrites}, indent=2))
        return dest


def load_jsonl(path: str | Path):
    with open(path, encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON line {line_number}: {exc}") from exc


def self_test():
    import struct
    pdu = bytes.fromhex("10 00 10 00 02 04 aa bb cc dd")
    adu = struct.pack(">HHHB", 1, 0, len(pdu)+1, 1) + pdu
    msg = {"adu_hex": adu.hex(), "destination_port": 502, "source": "client",
           "destination": "plc", "timestamp": 1.0, "packet_completed_at": 3}
    event = decode_standard_write(msg)
    assert event["byte_address"] == 0x10 * 2 and event["data_hex"] == "aabbccdd"
    r = WriteReassembler()
    first = dict(event, byte_address=0x24, data_hex="eeff")
    second = dict(event, byte_address=0x20, data_hex="aabb")
    third = dict(event, byte_address=0x22, data_hex="ccdd")
    for e in (first, second, third):
        r.add_write(e)
    assert len(r.contiguous_regions()) == 1
    assert r.contiguous_regions()[0]["data_hex"] == "aabbccddeeff"
    change = r.add_write(dict(event, byte_address=0x22, data_hex="11dd"))
    assert change["changed_previously_observed_bytes"] == 1
    assert r.contiguous_regions()[0]["data_hex"] == "aabb11ddeeff"
    bad = dict(msg, adu_hex=(adu[:-1]).hex())
    try:
        decode_standard_write(bad)
        raise AssertionError("Truncated message was accepted")
    except ValueError:
        pass

    # M221-specific UMAS 0x5A / 0x29 synthetic examples.
    umas_addr = 0x0701E17C
    payload = bytes.fromhex("aa bb cc dd")
    umas_pdu = (bytes.fromhex("5a 0b 29") + umas_addr.to_bytes(4, "little")
                + len(payload).to_bytes(2, "little") + payload)
    umas_adu = struct.pack(">HHHB", 2, 0, len(umas_pdu) + 1, 1) + umas_pdu
    umsg = dict(msg, adu_hex=umas_adu.hex())
    uwrite = decode_umas_write(umsg)
    assert uwrite["byte_address"] == umas_addr
    assert uwrite["data_hex"] == "aabbccdd"
    assert uwrite["address_space"] == "umas_m221_physical_memory"
    assert uwrite["session_id"] == 0x0B
    assert uwrite["trailing_bytes_count"] == 0
    assert decode_standard_write(umsg) is None
    # Unknown UMAS subcommand is not mistakenly treated as memory write.
    other_pdu = bytes.fromhex("5a 0b 40")
    other_adu = struct.pack(">HHHB", 3, 0, len(other_pdu) + 1, 1) + other_pdu
    assert decode_umas_write(dict(msg, adu_hex=other_adu.hex())) is None
    assert decode_umas_write(dict(umsg, destination_port=12345)) is None
    # A declared length beyond available bytes must not be silently accepted.
    corrupt = bytearray(umas_adu)
    corrupt[14:16] = (50).to_bytes(2, "little")
    try:
        decode_umas_write(dict(msg, adu_hex=bytes(corrupt).hex()))
        raise AssertionError("Truncated UMAS declared payload was accepted")
    except ValueError:
        pass
    # Extra bytes beyond declared write data are retained, NOT written.
    padding_pdu = umas_pdu + bytes.fromhex("00 00 00")
    padding_adu = struct.pack(">HHHB", 4, 0, len(padding_pdu) + 1, 1) + padding_pdu
    padded = decode_umas_write(dict(msg, adu_hex=padding_adu.hex()))
    assert padded["data_hex"] == "aabbccdd"
    assert padded["trailing_bytes_hex"] == "000000"
    print("PASS write_reassembler.py: FC16, M221 UMAS 0x29, address reconstruction, overwrites, invalid lengths, trailing bytes")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--messages", help="Modbus messages JSONL from tcp_reassembler.py")
    ap.add_argument("--events", help="Verified normalized write events JSONL (e.g., UMAS)")
    ap.add_argument("--outdir", default="results")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    if not args.messages and not args.events:
        ap.error("Provide --messages or --events, or run --self-test")
    recon = WriteReassembler()
    errors = []
    skipped_umas_commands = 0
    decoded_umas_writes = 0
    with_unparsed_trailing_bytes = 0
    if args.messages:
        for msg in load_jsonl(args.messages):
            try:
                adu = bytes.fromhex(msg["adu_hex"])
                if len(adu) > 7 and adu[7] == 0x5A:
                    write = decode_umas_write(msg)
                    if write:
                        decoded_umas_writes += 1
                        with_unparsed_trailing_bytes += bool(write["trailing_bytes_count"])
                    else:
                        skipped_umas_commands += 1
                else:
                    write = decode_standard_write(msg)
                if write:
                    recon.add_write(write)
            except (ValueError, IndexError, KeyError, TypeError) as exc:
                errors.append({"packet": msg.get("packet_completed_at"), "error": str(exc)})
    if args.events:
        for event in load_jsonl(args.events):
            try:
                recon.add_write(event)
            except (ValueError, KeyError) as exc:
                errors.append({"event": event, "error": str(exc)})
    output = recon.export(args.outdir)
    (output / "parse_issues.json").write_text(json.dumps({
        "errors": errors,
        "decoded_umas_0x29_writes": decoded_umas_writes,
        "skipped_other_umas_commands": skipped_umas_commands,
        "umas_writes_with_unparsed_trailing_bytes": with_unparsed_trailing_bytes,
    }, indent=2))
    print(f"Observed writes: {len(recon.writes)}; memory regions: {len(recon.contiguous_regions())}")
    print(f"Invalid writes: {len(errors)}; UMAS 0x29 decoded: {decoded_umas_writes}; "
          f"other UMAS commands skipped: {skipped_umas_commands}; "
          f"0x29 messages with unparsed trailing bytes: {with_unparsed_trailing_bytes}")
    print(f"Saved to {output}/")

if __name__ == "__main__":
    main()
