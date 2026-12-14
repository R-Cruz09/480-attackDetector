"""Prove a profile's RAP alias mask actually normalizes addresses and drives findings.

Usage:
    python verify_masking.py <config.json> [pcap] [--summary]

    <config.json>   profile file (e.g. profiles.json or nomask.json)
    [pcap]          capture to analyze (default: test_attack.pcap)
    --summary       print only the 3 proof points (mask, collapses, findings delta)

Reads the UMAS addresses actually present in the capture, so it is honest for
any pcap. Runs the real pipeline in a temp folder (no prior results needed).
"""
import sys, json, os, tempfile, contextlib
from pathlib import Path
from ics_write_detector import load_config
from CS480_Project_Code import build_detector, process_pcap, produce_reports

args = [a for a in sys.argv[1:] if a != "--summary"]
summary_only = "--summary" in sys.argv
cfg  = args[0] if len(args) > 0 else "profiles.json"
pcap = args[1] if len(args) > 1 else "test_attack.pcap"

settings, profiles, targets, default_profile = load_config(cfg)
pname = next((n for n, p in profiles.items() if p.alias_mask), default_profile)
prof = profiles[pname]

with tempfile.TemporaryDirectory() as tmp:
    detector, handle = build_detector(settings, profiles, targets, default_profile, tmp)
    with contextlib.redirect_stdout(open(os.devnull, "w")):
        process_pcap(detector, pcap, reader="stdlib")
    handle.close()                       # MUST close before produce_reports reads the log
    with contextlib.redirect_stdout(open(os.devnull, "w")):
        report = produce_reports(detector, tmp, input_source=pcap)
    wh = json.loads((Path(tmp) / "write_history.json").read_text())

umas_addrs = sorted({w["byte_address"] for w in wh["writes"]
                     if str(w.get("protocol", "")).startswith("UMAS")})
rows = [(a, prof.normalize("UMAS", a)) for a in umas_addrs]
collapsed = [(r, n) for r, n in rows if r != n]
counts = report["summary"]["findings_by_type"]
L = lambda label, key: f"{label}: {counts.get(key, 0)}"

print(f"config: {cfg}   pcap: {pcap}")
print(f"[1] alias_mask = 0x{prof.alias_mask:08x}   (profile '{pname}')")

if summary_only:
    print(f"[2] aliased addresses relocated by the mask: {len(collapsed)}")
    for raw, norm in collapsed:
        print(f"      0x{raw:08x} -> 0x{norm:08x}")
    if not collapsed:
        print("      (none — this capture has no aliased addresses)")
    print(f"[3] {L('ALIAS','ALIAS')}   {L('OVERLAP','OVERLAP')}   {L('PW_RESET_SWEEP','PW_RESET_SWEEP')}")
else:
    print(f"\n[2] address normalization ({len(collapsed)}/{len(rows)} relocated):")
    print(f"    {'raw address':>12}  {'normalized':>12}  aliased?")
    print("    " + "-" * 38)
    for raw, norm in rows:
        print(f"    0x{raw:08x}  0x{norm:08x}  {'YES -> collapses' if raw != norm else 'no'}")
    if not rows:
        print("    (no UMAS writes in this capture)")
    print(f"\n[3] findings_by_type: {json.dumps(counts)}")
    print("    findings that depend on normalization:")
    shown = 0
    for f in report["findings"]:
        if f["type"] in ("ALIAS", "PW_RESET_SWEEP"):
            print(f"      [{f['type']}] {f.get('reason','')[:88]}")
            shown += 1
    if not shown:
        print("      (none — no address in this capture was relocated by the mask)")
