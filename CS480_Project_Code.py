#!/usr/bin/env python3
"""Combine teammate's ics_write_detector.py with memory reconstruction and
binary_analyzer.py without altering either original detector's rules.

Offline passive analysis only: no PLC commands sent, no live blocking, no malware
verdict. Requires three sibling modules: ics_write_detector.py,
write_reassembler.py and binary_analyzer.py.

Examples:
  python run_ics_with_binary.py --self-test
  python run_ics_with_binary.py --messages sample_umas_messages.jsonl --outdir results
  python run_ics_with_binary.py --pcap xor_attack1.pcap --outdir xor_results
  python run_ics_with_binary.py --pcap demo.pcap --baseline verified.json --outdir results

The --messages path uses already reconstructed complete ADUs and cannot test
TCP-level anomaly rules. The --pcap path uses teammate's TCP reassembly.
"""
from __future__ import annotations

import argparse
import json
import struct
from collections import Counter
from pathlib import Path

from ics_write_detector import (
    DEFAULT_SETTINGS, DeviceProfile, Detector, load_config, tcp_payload,
)
from write_reassembler import (
    WriteReassembler, decode_standard_write, decode_umas_write, load_jsonl,
)
from binary_analyzer import analyze, export_regions


class CombinedDetector(Detector):
    """Keep teammate's behavioral rules; also save every validated write."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.memory_reassembler = WriteReassembler()
        self.parse_issues = []
        self.skipped = Counter()
        self.current_packet_number = None
        self.observed_adus = 0

    def analyze_adu(self, ts, src, dst, adu, segments):
        # Original RAP/BUFFWARP/OVERLAP/PADDING rules remain unchanged.
        super().analyze_adu(ts, src, dst, adu, segments)
        self.observed_adus += 1

        # Feed the same complete ADU to the validated byte-address parser.
        # The detector's WriteOp is geared toward rules; the decoder returns
        # consistent address_space and byte_address fields for the analyzer.
        record = {
            "adu_hex": adu.hex(),
            "source": src,
            "destination": dst,
            "destination_port": self.s["modbus_port"],
            "timestamp": ts,
            "packet_completed_at": self.current_packet_number,
        }
        try:
            if len(adu) < 8:
                raise ValueError("Complete Modbus ADU shorter than 8 bytes")
            if adu[7] == 0x5A:
                event = decode_umas_write(record)
                if event is None:
                    self.skipped["other_umas_commands"] += 1
            else:
                event = decode_standard_write(record)
                if event is None:
                    self.skipped["other_modbus_commands"] += 1
            if event is not None:
                self.memory_reassembler.add_write(event)
                self.skipped["decoded_writes"] += 1
                if event.get("trailing_bytes_count", 0) > 0:
                    self.skipped["umas_trailing_bytes_events"] += 1
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            self.parse_issues.append({
                "source": src, "destination": dst,
                "timestamp": ts,
                "packet_completed_at": self.current_packet_number,
                "problem": str(exc),
            })


def save_json(path: str | Path, obj) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def process_pcap(detector: CombinedDetector, pcap: str | Path) -> int:
    """Use teammate's Scapy payload extractor (excludes Ethernet padding)."""
    try:
        from scapy.all import IP, TCP, PcapReader
    except ImportError as exc:
        raise SystemExit("Scapy is required for --pcap: python -m pip install scapy") from exc

    packets = 0
    with PcapReader(str(pcap)) as capture:
        for packets, pkt in enumerate(capture, 1):
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            ip, tcp = pkt[IP], pkt[TCP]
            # Match teammate's IDS semantics: only client-to-PLC requests.
            if int(tcp.dport) != int(detector.s["modbus_port"]):
                continue
            detector.current_packet_number = packets
            detector.on_segment(
                float(pkt.time), ip.src, int(tcp.sport), ip.dst,
                int(tcp.dport), int(tcp.seq), str(tcp.flags), tcp_payload(ip, tcp),
            )
    return packets


def process_messages(detector: CombinedDetector, path: str | Path) -> int:
    """Use existing TCP reassembler's JSONL output for dependency-free tests."""
    count = 0
    for message in load_jsonl(path):
        count += 1
        if int(message.get("destination_port", -1)) != int(detector.s["modbus_port"]):
            detector.skipped["response_or_non_request"] += 1
            continue
        try:
            adu = bytes.fromhex(message["adu_hex"])
            if (len(adu) < 8 or int.from_bytes(adu[2:4], "big") != 0
                    or int.from_bytes(adu[4:6], "big") != len(adu) - 6):
                raise ValueError("Invalid or incomplete Modbus ADU in JSONL")
            detector.current_packet_number = message.get("packet_completed_at")
            detector.analyze_adu(
                float(message.get("timestamp") or 0),
                str(message["source"]), str(message["destination"]), adu, 1,
            )
        except (ValueError, KeyError, TypeError) as exc:
            detector.parse_issues.append({
                "record": count, "packet_completed_at": message.get("packet_completed_at"),
                "problem": str(exc),
            })
    return count


def produce_reports(detector: CombinedDetector, outdir: str | Path,
                    baseline: dict | None = None, export_binary: bool = True) -> dict:
    dest = Path(outdir)
    dest.mkdir(parents=True, exist_ok=True)
    detector.memory_reassembler.export(dest)
    current = {"regions": detector.memory_reassembler.contiguous_regions()}
    history = {"writes": detector.memory_reassembler.writes,
               "overwrites": detector.memory_reassembler.overwrites}
    binary = analyze(current, baseline=baseline, history=history)
    save_json(dest / "binary_findings.json", binary)
    save_json(dest / "parse_issues.json", {"errors": detector.parse_issues})

    if export_binary:
        export_regions(current, dest / "observed_bin")

    # Teammate writes grouped rule events as JSONL. Convert the events to
    # individual findings, preserving detailed reasons and request evidence.
    behavioral_events = []
    event_path = dest / "behavior_events.jsonl"
    if event_path.exists():
        behavioral_events = list(load_jsonl(event_path))
    findings = []
    for event in behavioral_events:
        for check, reason in zip(event.get("checks", []), event.get("messages", [])):
            findings.append({
                "detector": "ics_write_detector",
                "type": check,
                "severity": "review",
                "source_ip": event.get("src"),
                "destination_ip": event.get("dst"),
                "timestamp": event.get("ts"),
                "address_hex": event.get("raw_addr"),
                "data_hex": event.get("data_hex"),
                "reason": reason,
                "maliciousness_confirmed": False,
            })
    for finding in binary["findings"]:
        findings.append({**finding, "detector": "binary_analyzer"})

    open_streams = []
    for flow, stream in detector.streams.items():
        if stream.pending or stream.out_of_order:
            open_streams.append({
                "flow": list(flow),
                "pending_bytes": len(stream.pending),
                "out_of_order_segments": len(stream.out_of_order),
            })

    report = {
        "summary": {
            "complete_request_adus": detector.observed_adus,
            "validated_write_requests": len(history["writes"]),
            "observed_memory_regions": len(current["regions"]),
            "behavioral_findings": len(findings) - len(binary["findings"]),
            "binary_findings": len(binary["findings"]),
            "total_findings": len(findings),
            "findings_by_type": dict(sorted(Counter(x["type"] for x in findings).items())),
            "confirmed_malicious_code": False,
            "parse_errors": len(detector.parse_issues),
            "open_incomplete_tcp_streams_at_eof": len(open_streams),
        },
        "findings": findings,
        "limitations": [
            "All findings are investigative; no malicious behavior is automatically confirmed.",
            "Only observed writes are reconstructed; memory image is incomplete unless separately verified.",
            "UMAS 0x29 decoding is specific to the documented M221 format.",
            "RAP canonicalization is used for behavioral rules only when a verified profile is provided;"
            " memory reconstruction retains the actual on-wire addresses.",
            "Teammate's FRAG warning may occur with normal TCP segmentation.",
            "Source packet provenance is the ADU-completing packet, not necessarily all TCP segments.",
            "Only client-to-PLC messages are processed; PLC response success is not verified.",
        ],
    }
    save_json(dest / "alerts.json", report)
    save_json(dest / "detector_summary.json", detector.summary())
    save_json(dest / "tcp_open_streams.json", {"open_streams": open_streams})
    return report


def build_detector(settings, profiles, targets, default_profile, outdir):
    path = Path(outdir) / "behavior_events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    # Caller closes the log before reading it into produce_reports().
    log_file = path.open("w", encoding="utf-8")
    detector = CombinedDetector(settings, profiles, targets, default_profile,
                                on_breach="report", log_file=log_file, quiet=True)
    return detector, log_file


def self_test():
    """Three synthetic M221 writes: related, one changed overwrite."""
    settings = dict(DEFAULT_SETTINGS)
    # load_config() normally converts hexadecimal strings to integer UMAS IDs.
    settings["umas_write_subfunctions"] = {0x29}
    generic = DeviceProfile("generic", "test profile", 32, 0, ("UMAS",), False, [])
    import tempfile
    with tempfile.TemporaryDirectory() as directory:
        detector, handle = build_detector(settings, {"generic": generic}, {}, "generic", directory)
        try:
            for packet, (addr, content) in enumerate([
                (0x1000, b"\xaa\xbb\xcc\xdd"),
                (0x1004, b"\x11\x22\x33\x44"),
                (0x1004, b"\x99\x22\x33\x44"),
            ], 1):
                pdu = b"\x5a\x0b\x29" + struct.pack("<I", addr) + struct.pack("<H", len(content)) + content
                adu = struct.pack(">HHHB", packet, 0, len(pdu)+1, 1) + pdu
                detector.current_packet_number = packet
                detector.analyze_adu(1.0 + packet/10, "192.0.2.10", "192.0.2.20", adu, 1)
        finally:
            handle.close()
        report = produce_reports(detector, directory)
        types = report["summary"]["findings_by_type"]
        assert report["summary"]["validated_write_requests"] == 3
        assert "OBSERVED_VALUE_OVERWRITE" in types, types
        assert "RELATED_SMALL_WRITE_BURST" in types, types
        assert "BUFFWARP" in types, types
        assert (Path(directory) / "observed_bin/manifest.json").exists()
        print("PASS combined integration: teammate's behavioral rules + reconstructed memory + binary findings")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--pcap", help="Read PCAP and run teammate's TCP reassembler + both detectors")
    group.add_argument("--messages", help="Read complete Modbus ADUs (JSONL) from your tcp_reassembler.py")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--config", default="profiles.json", help="Teammate's profiles.json")
    ap.add_argument("--profile", help="Profile to force for all PLCs")
    ap.add_argument("--baseline", help="Optional trusted baseline JSON")
    ap.add_argument("--outdir", default="combined_results")
    ap.add_argument("--threshold", type=int, help="Override teammate anomaly threshold")
    ap.add_argument("--window", type=float, help="Override teammate anomaly window in seconds")
    ap.add_argument("--no-export-regions", action="store_true", help="Skip observed .bin export")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    if not (args.pcap or args.messages):
        ap.error("Supply --pcap, --messages or --self-test")
    settings, profiles, targets, default_profile = load_config(args.config)
    if args.profile:
        if args.profile not in profiles:
            ap.error(f"Unknown profile: {args.profile}; available: {', '.join(profiles)}")
        default_profile = args.profile
        targets = {}
    if args.threshold is not None:
        settings["anomaly_threshold"] = args.threshold
    if args.window is not None:
        settings["anomaly_window_seconds"] = args.window
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline else None
    detector, handle = build_detector(settings, profiles, targets, default_profile, args.outdir)
    try:
        if args.pcap:
            packets = process_pcap(detector, args.pcap)
            print(f"Packets processed: {packets}")
        else:
            records = process_messages(detector, args.messages)
            print(f"Complete ADU records read: {records}")
    finally:
        handle.close()
    report = produce_reports(detector, args.outdir, baseline=baseline,
                             export_binary=not args.no_export_regions)
    print(f"Complete client->PLC messages: {report['summary']['complete_request_adus']}")
    print(f"Validated writes: {report['summary']['validated_write_requests']}")
    print(f"Behavioral findings: {report['summary']['behavioral_findings']}")
    print(f"Binary findings: {report['summary']['binary_findings']}")
    print(f"Total investigative findings: {report['summary']['total_findings']}")
    print(f"Report: {Path(args.outdir) / 'alerts.json'}")


if __name__ == "__main__":
    main()
