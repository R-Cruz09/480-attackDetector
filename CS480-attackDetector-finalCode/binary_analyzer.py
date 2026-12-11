"""ModbusGuard: offline forensic analysis of *observed PLC writes*.

Reads memory_regions.json and write_history.json from write_reassembler.py.
Does not connect to any PLC, execute received data, or declare malware.

With a matching trusted baseline, detects changed bytes. Without a baseline,
reports evidence-based behavioral *leads*: changed observed overwrites,
repeated overwrites, short write bursts, and unexplained trailing bytes.

These rules are INVESTIGATIVE HEURISTICS, not verified attack signatures.
RAP aliases and executable-code identity require a validated PLC memory map.

Commands:
  python binary_analyzer.py --self-test
  python binary_analyzer.py --regions results/memory_regions.json \\
    --history results/write_history.json --out results/findings.json
  python binary_analyzer.py --regions results/memory_regions.json \\
    --history results/write_history.json --baseline trusted_baseline.json \\
    --out results/findings.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path


def indexed_bytes(regions: list) -> dict:
    """Index bytes by (device_id, address_space, byte_address)."""
    memory = {}
    for region in regions:
        key = (region["device_id"], region["address_space"])
        address = region["start_address"]
        if type(address) is not int or address < 0:
            raise ValueError("start_address must be a nonnegative integer")
        data = bytes.fromhex(region["data_hex"])
        if len(data) > 16_000_000:
            raise ValueError("Observed region exceeds 16 MB safety limit")
        for offset, value in enumerate(data):
            address_key = (key[0], key[1], address + offset)
            if address_key in memory and memory[address_key] != value:
                raise ValueError("Conflicting bytes for the same memory location")
            memory[address_key] = value
    return memory


def _packet_numbers(records) -> list:
    """Deduplicate all known packet indices; ignore absent values."""
    return sorted({p for record in records
                   for p in record.get("packet_numbers", [])
                   if isinstance(p, int)})


def _maybe_time(value):
    try:
        return float(value) if value is not None else None
    except (ValueError, TypeError):
        return None


def _baseline_findings(observed: dict, trusted: dict) -> tuple[list, int, int]:
    """Merge contiguous differences into a single finding per changed span."""
    different = []
    compared = 0
    for (device, space, address), value in sorted(observed.items()):
        old = trusted.get((device, space, address))
        if old is None:
            continue
        compared += 1
        if value != old:
            different.append((device, space, address, old, value))

    findings = []
    for device, space, addr, original, new in different:
        if (findings and findings[-1]["type"] == "TRUSTED_BASELINE_DIFFERENCE"
                and findings[-1]["device_id"] == device
                and findings[-1]["address_space"] == space
                and findings[-1]["start_address"] + findings[-1]["length_bytes"] == addr):
            f = findings[-1]
            f["length_bytes"] += 1
            f["baseline_hex"] += f"{original:02x}"
            f["observed_hex"] += f"{new:02x}"
        else:
            findings.append({
                "type": "TRUSTED_BASELINE_DIFFERENCE",
                "severity": "warning",
                "device_id": device,
                "address_space": space,
                "start_address": addr,
                "length_bytes": 1,
                "baseline_hex": f"{original:02x}",
                "observed_hex": f"{new:02x}",
                "reason": "Observed bytes differ from matching trusted baseline; verify authorization and code region",
                "maliciousness_confirmed": False,
            })
    return findings, compared, len(different)


def _overlap_findings(history: dict, min_overwrites: int) -> list:
    """Group observed change events by the write that caused them."""
    findings = []
    changes_by_event = defaultdict(list)
    overwrite_counts = defaultdict(lambda: {"count": 0, "changed": 0, "packets": set()})

    for e in history.get("overwrites", []):
        key = (e["device_id"], e["address_space"], e["byte_address"])
        counts = overwrite_counts[key]
        counts["count"] += 1
        counts["changed"] += bool(e.get("value_changed", False))
        counts["packets"].update(p for p in e.get("packet_numbers", []) if isinstance(p, int))
        if e.get("value_changed"):
            event_key = (e["device_id"], e["address_space"],
                         str(e.get("timestamp")), tuple(e.get("packet_numbers", [])))
            changes_by_event[event_key].append(e)

    for (device, space, ts, packets), changes in sorted(changes_by_event.items()):
        addresses = sorted(e["byte_address"] for e in changes)
        findings.append({
            "type": "OBSERVED_VALUE_OVERWRITE",
            "severity": "warning",
            "device_id": device,
            "address_space": space,
            "changed_byte_count": len(changes),
            "first_changed_address": addresses[0],
            "last_changed_address": addresses[-1],
            "packet_numbers": sorted(p for p in packets if isinstance(p, int)),
            "timestamp": _maybe_time(ts),
            "examples": [
                {"address": e["byte_address"],
                 "old_hex": e.get("old_hex"), "new_hex": e.get("new_hex")}
                for e in sorted(changes, key=lambda x: x["byte_address"])[:8]
            ],
            "reason": "A later observed write changed bytes already seen in this capture; prior value is not necessarily a trusted baseline",
            "maliciousness_confirmed": False,
        })

    for (device, space, addr), counts in sorted(overwrite_counts.items()):
        if counts["count"] >= min_overwrites:
            findings.append({
                "type": "REPEATED_OVERWRITE",
                "severity": "info",
                "device_id": device,
                "address_space": space,
                "byte_address": addr,
                "overwrite_count": counts["count"],
                "changed_value_count": counts["changed"],
                "packet_numbers": sorted(counts["packets"]),
                "reason": "Same byte was overwritten repeatedly; may be legitimate PLC updates",
                "maliciousness_confirmed": False,
            })
    return findings


def _interval_gap(a: dict, b: dict) -> int:
    """Distance between half-open [start, end) byte ranges, 0 if touching."""
    return max(0, a["start"] - b["end"], b["start"] - a["end"])


def _burst_findings(history: dict, window_seconds: float,
                    min_writes: int, max_write_bytes: int,
                    max_address_gap: int) -> list:
    """Cluster small writes from the SAME writer/PLC/address space in time.

    An isolated short memory write (including possible ROP modification) will
    not trigger this rule. Without code/authorization context we cannot label
    a small write malicious.
    """
    groups = defaultdict(list)
    for write in history.get("writes", []):
        when = _maybe_time(write.get("timestamp"))
        if when is None:
            continue
        data_len = len(bytes.fromhex(write["data_hex"]))
        if not 0 < data_len <= max_write_bytes:
            continue
        start = write["byte_address"]
        key = (write["device_id"], write["address_space"],
               write.get("source_ip") or "unknown",
               write.get("session_id"))
        groups[key].append({
            "time": when, "start": start, "end": start + data_len,
            "packet_numbers": write.get("packet_numbers", []),
        })

    findings = []
    for (dev, space, source, session), events in sorted(groups.items(), key=lambda kv: str(kv[0])):
        events.sort(key=lambda e: (e["time"], e["start"]))
        i = 0
        while i < len(events):
            cluster = [events[i]]
            last_selected_index = i
            j = i + 1
            while j < len(events) and events[j]["time"] - cluster[0]["time"] <= window_seconds:
                if any(_interval_gap(events[j], chosen) <= max_address_gap for chosen in cluster):
                    cluster.append(events[j])
                    last_selected_index = j
                j += 1
            if len(cluster) >= min_writes:
                findings.append({
                    "type": "RELATED_SMALL_WRITE_BURST",
                    "severity": "info",
                    "device_id": dev,
                    "address_space": space,
                    "source_ip": source,
                    "session_id": session,
                    "write_count": len(cluster),
                    "start_address": min(e["start"] for e in cluster),
                    "end_address_exclusive": max(e["end"] for e in cluster),
                    "start_time": cluster[0]["time"],
                    "end_time": cluster[-1]["time"],
                    "packet_numbers": _packet_numbers(cluster),
                    "reason": "Several small nearby writes from one source occurred close together; inspect reconstructed bytes and authorization",
                    "maliciousness_confirmed": False,
                })
                # Avoid reporting the same events in many overlapping alerts.
                i = last_selected_index + 1
            else:
                i += 1
    return findings


def _trailing_findings(history: dict) -> list:
    findings = []
    for write in history.get("writes", []):
        count = write.get("trailing_bytes_count", 0)
        if type(count) is not int or count <= 0:
            continue
        findings.append({
            "type": "UNPARSED_TRAILING_BYTES",
            "severity": "info",
            "device_id": write["device_id"],
            "address_space": write["address_space"],
            "write_address": write["byte_address"],
            "trailing_bytes_count": count,
            "trailing_bytes_hex": write.get("trailing_bytes_hex", "")[:128],
            "packet_numbers": write.get("packet_numbers", []),
            "reason": "Bytes remain after the declared M221 UMAS write payload; purpose is unverified, so they were not inserted into memory",
            "maliciousness_confirmed": False,
        })
    return findings


def analyze(current: dict, baseline: dict | None = None,
            history: dict | None = None, min_overwrites: int = 2,
            burst_window: float = 2.0, burst_count: int = 3,
            max_small_write_bytes: int = 16,
            max_address_gap: int = 16) -> dict:
    """Analyze offline reconstructed data; never claim a malware verdict."""
    if min_overwrites < 1 or burst_window <= 0 or burst_count < 2 or max_small_write_bytes < 1 or max_address_gap < 0:
        raise ValueError("Invalid detector thresholds")
    observed = indexed_bytes(current.get("regions", []))
    trusted = indexed_bytes(baseline.get("regions", [])) if baseline is not None else {}
    findings, compared, changed = _baseline_findings(observed, trusted)
    if history is not None:
        findings.extend(_overlap_findings(history, min_overwrites))
        findings.extend(_burst_findings(history, burst_window, burst_count,
                                        max_small_write_bytes, max_address_gap))
        findings.extend(_trailing_findings(history))

    findings.sort(key=lambda f: (f.get("device_id", ""), f.get("address_space", ""),
                                 f.get("start_address", f.get("first_changed_address",
                                         f.get("byte_address", f.get("write_address", 0)))),
                                 f["type"]))
    by_type = dict(sorted(Counter(f["type"] for f in findings).items()))
    return {
        "summary": {
            "observed_bytes": len(observed),
            "baseline_available": baseline is not None,
            "baseline_comparison_status": ("not_provided" if baseline is None else
                                           "matched_observed_bytes" if compared else "no_matching_addresses"),
            "bytes_compared": compared,
            "bytes_without_baseline": len(observed) - compared,
            "bytes_different_from_baseline": changed,
            "findings": len(findings),
            "findings_by_type": by_type,
            "maliciousness_confirmed": False,
        },
        "findings": findings,
        "limitations": [
            "These are forensic leads, not proven malicious code or confirmed attacks.",
            "Writes and overwrites can occur during normal engineering and PLC operations.",
            "Without a trusted baseline, previous bytes observed in a PCAP are not necessarily the original PLC memory.",
            "Reconstructed regions cover observed write bytes only, not an entire PLC memory dump.",
            "Standard Modbus registers are not automatically Renesas RX executable instructions.",
            "RAP normalization and executable-area identification require a verified device memory map.",
            "TCP segment packet provenance may be incomplete when only the completing packet index is retained.",
            "Short-write, proximity, and time thresholds are experimental and must be tuned on benign/attack PCAPs.",
        ],
    }



def export_regions(current: dict, output_directory: str | Path) -> list[dict]:
    """Export each *observed* region unchanged for optional manual examination.

    These .bin files are NOT guaranteed to be executable or complete.
    Filenames are generated, never derived from untrusted traffic metadata.
    """
    dest = Path(output_directory)
    dest.mkdir(parents=True, exist_ok=True)
    manifest = []
    for index, region in enumerate(current.get("regions", []), 1):
        data = bytes.fromhex(region["data_hex"])
        filename = f"observed_region_{index:03d}.bin"
        (dest / filename).write_bytes(data)
        manifest.append({
            "filename": filename,
            "device_id": region["device_id"],
            "address_space": region["address_space"],
            "start_address": region["start_address"],
            "length_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "packet_numbers": region.get("packet_numbers", []),
            "executable_region_verified": False,
            "complete_plc_memory_image": False,
        })
    (dest / "manifest.json").write_text(json.dumps({"regions": manifest}, indent=2))
    return manifest

def self_test() -> None:
    baseline = {"regions": [{"device_id": "plc", "address_space": "physical",
                             "start_address": 100, "data_hex": "aabbccdd"}]}
    current = {"regions": [{"device_id": "plc", "address_space": "physical",
                            "start_address": 102, "data_hex": "11dd"}]}
    writes = [
        {"device_id": "plc", "address_space": "physical", "source_ip": "client",
         "byte_address": 100, "data_hex": "aabb", "timestamp": "10.0", "packet_numbers": [1]},
        {"device_id": "plc", "address_space": "physical", "source_ip": "client",
         "byte_address": 102, "data_hex": "ccdd", "timestamp": "10.2", "packet_numbers": [2]},
        {"device_id": "plc", "address_space": "physical", "source_ip": "client",
         "byte_address": 102, "data_hex": "11dd", "timestamp": "10.4", "packet_numbers": [3],
         "trailing_bytes_count": 2, "trailing_bytes_hex": "0000"},
    ]
    overwrites = [
        {"device_id": "plc", "address_space": "physical", "byte_address": 102,
         "value_changed": True, "old_hex": "cc", "new_hex": "11",
         "timestamp": "10.4", "packet_numbers": [3]},
        {"device_id": "plc", "address_space": "physical", "byte_address": 102,
         "value_changed": False, "old_hex": "11", "new_hex": "11",
         "timestamp": "10.5", "packet_numbers": [4]},
    ]
    h = {"writes": writes, "overwrites": overwrites}
    res = analyze(current, baseline, h)
    types = set(res["summary"]["findings_by_type"])
    assert {"TRUSTED_BASELINE_DIFFERENCE", "OBSERVED_VALUE_OVERWRITE",
            "REPEATED_OVERWRITE", "RELATED_SMALL_WRITE_BURST",
            "UNPARSED_TRAILING_BYTES"} <= types
    assert res["summary"]["bytes_compared"] == 2
    assert res["summary"]["bytes_different_from_baseline"] == 1
    no_baseline = analyze(current, history=h)
    assert no_baseline["summary"]["bytes_compared"] == 0
    assert "TRUSTED_BASELINE_DIFFERENCE" not in no_baseline["summary"]["findings_by_type"]
    assert "OBSERVED_VALUE_OVERWRITE" in no_baseline["summary"]["findings_by_type"]
    assert not analyze(current)["findings"]
    no_burst = analyze(current, history={"writes": [
        dict(writes[0]), dict(writes[1], timestamp="100.0"), dict(writes[2], timestamp="200.0")
    ], "overwrites": []})
    assert "RELATED_SMALL_WRITE_BURST" not in no_burst["summary"]["findings_by_type"]
    import tempfile
    with tempfile.TemporaryDirectory() as temporary:
        manifest = export_regions(current, temporary)
        assert len(manifest) == 1
        assert (Path(temporary) / manifest[0]["filename"]).read_bytes() == bytes.fromhex("11dd")
    print("PASS binary_analyzer.py v2: baseline, changed overwrites, repeat writes, short bursts, trailing bytes, missing baseline")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--regions", help="memory_regions.json from write_reassembler.py")
    ap.add_argument("--history", help="write_history.json from write_reassembler.py")
    ap.add_argument("--baseline", help="Optional verified baseline with matching device/space/addresses")
    ap.add_argument("--out", default="results/findings.json")
    ap.add_argument("--export-regions", help="Optional directory for raw observed .bin regions and provenance manifest")
    ap.add_argument("--min-overwrites", type=int, default=2)
    ap.add_argument("--burst-window", type=float, default=2.0)
    ap.add_argument("--burst-count", type=int, default=3)
    ap.add_argument("--max-small-write-bytes", type=int, default=16)
    ap.add_argument("--max-address-gap", type=int, default=16)
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    if not args.regions:
        ap.error("Provide --regions or --self-test")
    current = json.loads(Path(args.regions).read_text())
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline else None
    history = json.loads(Path(args.history).read_text()) if args.history else None
    result = analyze(current, baseline, history, args.min_overwrites,
                     args.burst_window, args.burst_count,
                     args.max_small_write_bytes, args.max_address_gap)
    dest = Path(args.out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, indent=2))
    if args.export_regions:
        regions = export_regions(current, args.export_regions)
        print(f"Exported {len(regions)} observed binary regions to {args.export_regions} (NOT verified executable code)")
    print("Binary analysis (forensic findings, NOT an automatic malware verdict)")
    for key, value in result["summary"].items():
        print(f"  {key}: {value}")
    print(f"Saved: {dest}")


if __name__ == "__main__":
    main()
