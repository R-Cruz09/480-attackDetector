#!/usr/bin/env python3
"""ModbusGuard final offline IDS: TCP/Modbus + UMAS behavioral rules and observed memory.

Full-range overlap detection, retained raw findings, review-only isolated UMAS
writes / unsupported UMAS command bursts, grouped evidence episodes and
baseline-optional memory analysis. Never claims to classify malicious code.

Example: python CS480_Project_Code.py --pcap example.pcap --outdir results_example
"""
from __future__ import annotations

import argparse
import hashlib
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
from reporting import group_findings, group_writes, summarize_umas_commands
from payload_features import extract_features
from frontier_reconstruction import reconstruct_frontiers


class CombinedDetector(Detector):
    """Keep teammate's behavioral rules; also save every validated write."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.memory_reassembler = WriteReassembler()
        self.parse_issues = []
        self.skipped = Counter()
        self.current_packet_number = None
        self.observed_adus = 0
        self.unsupported_umas_events = []
        self.capture_limitations = Counter()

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
            "packet_numbers": list(self.current_adu_packet_numbers) or ([self.current_packet_number] if isinstance(self.current_packet_number, int) else []),
        }
        try:
            if len(adu) < 8:
                raise ValueError("Complete Modbus ADU shorter than 8 bytes")
            if adu[7] == 0x5A:
                event = decode_umas_write(record)
                if event is None:
                    self.skipped["other_umas_commands"] += 1
                    if len(adu) >= 10:
                        self.unsupported_umas_events.append({
                            "source_ip": src, "destination_ip": dst,
                            "subcommand": adu[9], "timestamp": ts,
                            "packet_number": self.current_packet_number,
                            "packet_numbers": list(self.current_adu_packet_numbers),
                        })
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


def process_pcap(detector: CombinedDetector, pcap: str | Path,
                 reader: str = "auto") -> int:
    """Process Ethernet classic-PCAP with Scapy or tested stdlib fallback.

    We do not assume every capture format is supported by the fallback.
    Both paths exclude Ethernet padding from TCP payload.
    """
    if reader not in ("auto", "scapy", "stdlib"):
        raise ValueError("Reader must be auto, scapy, or stdlib")
    use_scapy = reader != "stdlib"
    if use_scapy:
        try:
            from scapy.all import IP, TCP, PcapReader
        except ImportError:
            if reader == "scapy":
                raise SystemExit("Scapy is required: python -m pip install scapy")
            use_scapy = False
    if use_scapy:
        packets = 0
        with PcapReader(str(pcap)) as capture:
            for packets, pkt in enumerate(capture, 1):
                if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                    continue
                ip, tcp = pkt[IP], pkt[TCP]
                if int(ip.frag) or bool(int(ip.flags) & 1):
                    detector.capture_limitations["ipv4_fragments_skipped"] += 1
                    continue
                if int(tcp.dport) != int(detector.s["modbus_port"]):
                    continue
                detector.current_packet_number = packets
                detector.on_segment(
                    float(pkt.time), ip.src, int(tcp.sport), ip.dst,
                    int(tcp.dport), int(tcp.seq), str(tcp.flags), tcp_payload(ip, tcp),
                )
        return packets
    from offline_pcap import iter_tcp_packets, count_frames
    for (frame, ts, src, sport, dst, dport, seq, flags, data) in iter_tcp_packets(pcap,detector.capture_limitations):
        if dport != int(detector.s["modbus_port"]):
            continue
        detector.current_packet_number = frame
        detector.on_segment(ts, src, sport, dst, dport, seq, flags, data)
    return count_frames(pcap)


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
            detector.current_adu_packet_numbers = [p for p in message.get("packet_numbers", [detector.current_packet_number]) if isinstance(p,int)]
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
                    baseline: dict | None = None, export_binary: bool = True,
                    burst_threshold: int = 20, burst_window: float = 2.0,
                    input_source: str | Path | None = None) -> dict:
    dest = Path(outdir)
    dest.mkdir(parents=True, exist_ok=True)
    detector.memory_reassembler.export(dest)
    current = {"regions": detector.memory_reassembler.contiguous_regions()}
    history = {"writes": detector.memory_reassembler.writes,
               "overwrites": detector.memory_reassembler.overwrites}
    features = [extract_features(w) for w in history["writes"]]
    save_json(dest / "write_features.json", {"features": features, "prediction_model": None,
                                               "purpose": "descriptive statistics; no AI classification"})
    frontier = reconstruct_frontiers(history["writes"])
    save_json(dest / "frontier_fragments.json", frontier)
    binary = analyze(current, baseline=baseline, history=history)
    save_json(dest / "binary_findings.json", binary)
    save_json(dest / "parse_issues.json", {"errors": detector.parse_issues})
    if export_binary:
        export_regions(current, dest / "observed_bin")

    behavioral_events = []
    event_path = dest / "behavior_events.jsonl"
    if event_path.exists():
        behavioral_events = list(load_jsonl(event_path))
    findings = []
    for event in behavioral_events:
        for check, reason in zip(event.get("checks", []), event.get("messages", [])):
            findings.append({
                "detector": "ics_write_detector", "type": check,
                "category": "behavioral_anomaly", "severity": "review",
                "source_ip": event.get("src"), "destination_ip": event.get("dst"),
                "timestamp": event.get("ts"),
                "unit_id": event.get("unit_id"), "protocol": event.get("proto"),
                "device_id": (f"{event['dst']}:unit={event['unit_id']}"
                              if event.get("unit_id") is not None else None),
                "address_space": ("umas_m221_physical_memory" if event.get("proto") == "UMAS" else
                                  "modbus_holding_registers" if event.get("proto", "").startswith("Modbus-") else None), "address_hex": event.get("raw_addr"),
                "data_hex": event.get("data_hex"),
                "packet_numbers": event.get("packet_numbers") or ([event["packet_number"]]
                                   if isinstance(event.get("packet_number"), int) else []),
                "reason": reason,
                "maliciousness_confirmed": False,
            })
    behavioral_count = len(findings)
    for finding in binary["findings"]:
        findings.append({**finding, "detector": "binary_analyzer",
                         "category": "memory_anomaly"})
    binary_count = len(binary["findings"])

    # The two slide-1 gaps: report relevant but unclassified actions for review.
    # These are CONTEXT findings; never count them as confirmed attack detection.
    command_review = summarize_umas_commands(detector.unsupported_umas_events,
                                             burst_window_seconds=burst_window,
                                             burst_threshold=burst_threshold)
    save_json(dest / "umas_command_summary.json", command_review)
    contextual = []
    for item in command_review["review_bursts"]:
        contextual.append({**item, "detector": "protocol_coverage_monitor",
                           "category": "context_only"})
    umas_writes = [w for w in history["writes"] if w.get("protocol") == "UMAS-0x29-M221"]
    if len(umas_writes) == 1:
        w = umas_writes[0]
        contextual.append({
            "type": "ISOLATED_UMAS_WRITE_REVIEW", "detector": "protocol_coverage_monitor",
            "category": "context_only", "severity": "info",
            "source_ip": w.get("source_ip"), "destination_ip": w.get("destination_ip"),
            "device_id": w.get("device_id"), "address_space": w.get("address_space"),
            "byte_address": w["byte_address"], "length_bytes": len(bytes.fromhex(w["data_hex"])),
            "timestamp": w.get("timestamp"), "packet_numbers": w.get("packet_numbers", []),
            "reason": "Only one UMAS 0x29 write was observed; existing repeat/overlap rules cannot classify a single write. Review authorization and baseline; this is NOT a malicious-code verdict.",
            "maliciousness_confirmed": False,
        })
    findings.extend(contextual)
    write_episodes = group_writes(history["writes"])
    grouped_findings = group_findings(findings)
    save_json(dest / "write_episodes.json", {"episodes": write_episodes})
    save_json(dest / "grouped_findings.json", {"groups": grouped_findings,
                                             "raw_finding_count": len(findings),
                                             "not_confirmed_attacks": True})

    open_streams = []
    for flow, stream in detector.streams.items():
        if stream.pending or stream.out_of_order:
            open_streams.append({
                "flow": list(flow),
                "pending_bytes": len(stream.pending),
                "out_of_order_segments": len(stream.out_of_order),
            })
    detector_summary = detector.summary()
    holds = [
        {"source_ip": pair["src"], "destination_ip": pair["dst"],
         "device_profile": pair["profile"],
         "threshold_reached": True,
         "observed_anomaly_events": pair["total_anomalies"],
         "findings_by_check": pair["by_check"],
         "review_status": "operator_review_required",
         "allow_or_block": "undecided",
         "network_traffic_blocked": False,
         "note": "Offline simulated hold queue only; no PLC traffic was interrupted."}
        for pair in detector_summary.get("pairs", []) if pair.get("flagged")
    ]
    save_json(dest / "simulated_hold_queue.json", {"holds": holds,
             "purpose": "Human review of sources exceeding the configured anomaly threshold"})
    overlaps = [ep for pair in detector_summary["pairs"]
                for ep in pair.get("overlap_episodes", [])]
    by_type = dict(sorted(Counter(x["type"] for x in findings).items()))
    source_metadata = None
    if input_source is not None:
        srcfile = Path(input_source)
        sha = hashlib.sha256()
        with srcfile.open("rb") as infile:
            while chunk := infile.read(1024 * 1024):
                sha.update(chunk)
        source_metadata = {"filename": srcfile.name, "sha256": sha.hexdigest(),
                           "size_bytes": srcfile.stat().st_size,
                           "type": "pcap" if srcfile.suffix.lower() in (".pcap", ".pcapng") else "messages"}
    report = {
        "input_source": source_metadata,
        "summary": {
            "complete_request_adus": detector.observed_adus,
            "validated_write_requests": len(history["writes"]),
            "write_feature_rows": len(features),
            "frontier_fragment_records": frontier["fragment_count"],
            "observed_memory_regions": len(current["regions"]),
            "behavioral_findings": behavioral_count,
            "binary_findings": binary_count,
            "context_review_items": len(contextual),
            "total_findings": len(findings),
            "attack_rule_findings_excluding_context": behavioral_count + binary_count,
            "grouped_finding_episodes": len(grouped_findings),
            "write_activity_episodes": len(write_episodes),
            "overlap_episodes": len(overlaps),
            "unsupported_umas_messages": command_review["total_unsupported_umas_messages"],
            "unsupported_umas_subcommands": command_review["counts_by_subcommand"],
            "other_modbus_requests_skipped": detector.skipped["other_modbus_commands"],
            "findings_by_type": by_type,
            "confirmed_malicious_code": False,
            "parse_errors": len(detector.parse_issues),
            "open_incomplete_tcp_streams_at_eof": len(open_streams),
            "capture_reader_stats": dict(detector.capture_limitations),
            "capture_limitations": {k:v for k,v in detector.capture_limitations.items() if k.endswith("_skipped")},
            "simulated_hold_queue_items": len(holds),
        },
        "findings": findings,
        "overlap_episodes": overlaps,
        "grouped_findings": grouped_findings,
        "write_episodes": write_episodes,
        "limitations": [
            "All findings are investigative; no malicious behavior or password attack is automatically confirmed.",
            "An isolated UMAS write and bursts of unsupported UMAS commands are context-only review signals, not attack signatures.",
            "UMAS 0x24 and 0x04 and other undocumented subcommands are NOT decoded as memory writes.",
            "Only observed writes are reconstructed; the PLC memory image is incomplete unless separately verified.",
            "UMAS 0x29 decoding is specific to the documented M221 format.",
            "RAP aliasing depends on a separately verified device profile; default profile contains none.",
            "A TCP-fragmentation rule hit can arise from normal TCP traffic.",
            "Contributing TCP packet numbers are retained for reassembled ADUs where input provides them; legacy JSONL may only identify the completing packet.",
            "Only client-to-PLC requests are analyzed; PLC execution success is not verified.",
            "Payload entropy is a descriptive feature, not a trained ML model or attack decision.",
            "Finding/episode counts are NOT attack counts. Ground truth and benign captures are needed for accuracy metrics.",
            "IPv4-fragmented datagrams are not reconstructed; the capture_limitations counter identifies skipped fragment frames in the built-in reader.",
        ],
    }
    save_json(dest / "alerts.json", report)
    save_json(dest / "detector_summary.json", detector_summary)
    save_json(dest / "tcp_open_streams.json", {"open_streams": open_streams})
    summary = report['summary']
    lines = ["MODBUSGUARD OFFLINE DETECTION SUMMARY",
             "="*47,
             f"Source capture: {source_metadata['filename'] if source_metadata else 'synthetic / programmatic'}",
             f"Complete Modbus client requests: {summary['complete_request_adus']}",
             f"Validated write requests:       {summary['validated_write_requests']}",
             f"Range-extending write fragments: {summary['frontier_fragment_records']}",
             f"Behavioral rule findings:        {behavioral_count}",
             f"Binary/memory findings:          {binary_count}",
             f"Context-only review items:       {len(contextual)}",
             f"Raw investigative findings:     {len(findings)}",
             f"Grouped finding episodes:       {len(grouped_findings)}",
             f"Grouped write activity episodes:{len(write_episodes):>8}",
             f"Grouped overlap episodes:       {len(overlaps)}",
             f"Simulated hold review items:     {len(holds)}",
             f"Unsupported UMAS messages:      {summary['unsupported_umas_messages']}",
             "", "FINDINGS BY TYPE"]
    lines += [f"  {k}: {v}" for k,v in by_type.items()]
    lines += ["", "NO MALICIOUS-CODE VERDICT: investigate context and compare against ground truth."]
    (dest / "summary.txt").write_text("\n".join(lines)+"\n",encoding='utf-8')
    manifest = {"project": "ModbusGuard", "release_type": "research-aligned, offline, rule-based",
                "input_sha256": source_metadata["sha256"] if source_metadata else None,
                "source_code_sha256": {}, "outputs": {}}
    for source in ("CS480_Project_Code.py", "ics_write_detector.py", "write_reassembler.py",
                   "binary_analyzer.py", "reporting.py", "offline_pcap.py",
                   "payload_features.py", "frontier_reconstruction.py"):
        file = Path(__file__).resolve().parent / source
        manifest["source_code_sha256"][source] = hashlib.sha256(file.read_bytes()).hexdigest()
    for result_file in sorted(dest.iterdir()):
        if result_file.is_file() and result_file.name != "report_manifest.json":
            manifest["outputs"][result_file.name] = {
                "sha256": hashlib.sha256(result_file.read_bytes()).hexdigest(),
                "size_bytes": result_file.stat().st_size,
            }
    save_json(dest / "report_manifest.json", manifest)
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
    ap.add_argument("--reader", choices=["auto","scapy","stdlib"], default="auto",
                    help="Use Scapy if installed, else classic Ethernet PCAP fallback")
    ap.add_argument("--umas-burst-count", type=int, default=20,
                    help="Review unsupported UMAS command bursts with at least N messages")
    ap.add_argument("--umas-burst-window", type=float, default=2.0,
                    help="Sliding time window (seconds) for unsupported UMAS command review")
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
    if args.umas_burst_count < 2 or args.umas_burst_window <= 0:
        ap.error("UMAS burst count must be >= 2 and window must be > 0")
    if args.threshold is not None and args.threshold < 1:
        ap.error("--threshold must be >= 1")
    if args.window is not None and args.window < 0:
        ap.error("--window must be >= 0")
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline else None
    detector, handle = build_detector(settings, profiles, targets, default_profile, args.outdir)
    try:
        if args.pcap:
            packets = process_pcap(detector, args.pcap, reader=args.reader)
            print(f"Packets processed: {packets}")
        else:
            records = process_messages(detector, args.messages)
            print(f"Complete ADU records read: {records}")
    finally:
        handle.close()
    report = produce_reports(detector, args.outdir, baseline=baseline,
                             export_binary=not args.no_export_regions,
                             burst_threshold=args.umas_burst_count,
                             burst_window=args.umas_burst_window,
                             input_source=args.pcap or args.messages)
    print(f"Complete client->PLC messages: {report['summary']['complete_request_adus']}")
    print(f"Validated writes: {report['summary']['validated_write_requests']}")
    print(f"Behavioral findings: {report['summary']['behavioral_findings']}")
    print(f"Grouped overlapping-write episodes: {report['summary']['overlap_episodes']}")
    print(f"Unsupported UMAS messages: {report['summary']['unsupported_umas_messages']}")
    print(f"Context-only review items: {report['summary']['context_review_items']}")
    print(f"Grouped finding episodes: {report['summary']['grouped_finding_episodes']}")
    print(f"Binary findings: {report['summary']['binary_findings']}")
    print(f"Total investigative findings: {report['summary']['total_findings']}")
    print(f"Report: {Path(args.outdir) / 'alerts.json'}")
    print(f"Readable summary: {Path(args.outdir) / 'summary.txt'}")


if __name__ == "__main__":
    main()
