#!/usr/bin/env python3
"""
ics_write_detector.py  (v2)
===========================

Passive network detector for stealthy PLC write techniques over Modbus/TCP
and Schneider UMAS (Modbus function code 0x5A).

What it looks for
-----------------
  FRAG              One Modbus frame (ADU) delivered in more than one TCP segment
  TCP_OVERLAP       Retransmitted TCP bytes that do not match what was sent first
  MBAP_INVALID      A Modbus header that cannot be valid (stream desync / junk)
  INCOMPLETE_ADU    Connection closed with half a Modbus frame still buffered
  MALFORMED         Header fields that disagree with each other, or bytes past the payload
  ALIAS             A write addressed through an alias (Redundant Address Pin) address
  OVERLAP           DEFRAN / RAP: full-range overlap in either address direction
                    or a +1 step that hops between verified alias addresses
  BUFFWARP          Repeated small, changing writes to the same address in a short time
  PADDING           A large write dominated by one byte value (possible noise filler)
  PW_RESET_SWEEP    A zero-filled write into a configured password-reset region
  PROTECTED_REGION  Any write into a configured protected region

How it is organised (top to bottom in this file)
------------------------------------------------
  1. Configuration   - loads profiles.json; device-specific facts (alias bits,
                       watched regions) live there, NOT in this code.
  2. Parsing         - turns one complete Modbus ADU into a WriteOp.
  3. TCP reassembly  - rebuilds each TCP byte stream so split / overlapping
                       segments cannot hide a frame from the parser.
  4. Detection       - per (source, PLC) state and the checks listed above.
  5. Packet input    - Scapy glue for pcap files and live capture.
  6. Command line    - argument parsing and the end-of-run summary.

Sections 1-4 do not import Scapy, so the detection logic can be unit-tested
with plain bytes.

Usage
-----
  python3 ics_write_detector.py --pcap test_attack.pcap
  python3 ics_write_detector.py --pcap test_attack.pcap --profile schneider-m221 \
          --log events.jsonl --summary summary.json
  sudo python3 ics_write_detector.py --live --iface eth0 --on-breach prompt
"""

import argparse
import json
import queue
import struct
import sys
import threading
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

# Protocol constants. These come from the Modbus / UMAS specifications and are
# the same on every device, so they are fine to keep in code. Anything that
# depends on a particular PLC model lives in profiles.json instead.
FC_WRITE_SINGLE_REGISTER = 0x06
FC_WRITE_MULTIPLE_REGISTERS = 0x10
FC_UMAS = 0x5A
MBAP_HEADER_LEN = 7          # transaction(2) + protocol(2) + length(2) + unit id(1)
MBAP_MIN_LENGTH = 2          # length field counts unit id + function code at minimum
MBAP_MAX_LENGTH = 254        # unit id (1) + largest Modbus PDU (253)
FC16_MAX_QUANTITY = 123      # spec limit for Write Multiple Registers


# =============================================================================
# 1. CONFIGURATION
# =============================================================================

DEFAULT_SETTINGS = {
    "modbus_port": 502,
    "anomaly_threshold": 5,          # anomalies inside the window before a breach
    "anomaly_window_seconds": 60.0,  # sliding window; 0 = count forever (v1 behaviour)
    "padding_ratio_limit": 0.90,     # fraction of zero bytes that counts as padding
    "min_padded_size": 32,           # only writes at least this big are checked for padding
    "buffwarp_max_size": 8,          # bytes; writes this small are BuffWarp candidates
    "buffwarp_history": 2,           # look back this many writes (catches interleaved flags)
    "buffwarp_time_window": 5.0,     # seconds between repeats; 0 = no time limit
    "buffwarp_require_change": True, # ignore repeats with identical data (HMI polling)
    "overlap_history": 3,            # look back this many writes for DEFRAN overlap
    "overlap_time_window_seconds": 5.0,  # do not relate writes far apart in time
    "overlap_episode_gap_seconds": 2.0,  # group nearby overlapping writes for reporting
    "max_segments_per_adu": 1,       # more segments than this for one ADU = FRAG
    "tcp_history_bytes": 4096,       # stream bytes kept to verify retransmitted data
    "max_reconstructed_bytes_per_check": 4096, # bound in-memory event excerpts; raw history is saved separately
    "max_out_of_order_segments": 64, # cap on buffered out-of-order segments per flow
    "umas_write_subfunctions": ["0x29"],
}


def parse_int(value):
    """Accept 42, "42" or "0x2a" from JSON and return an int."""
    if isinstance(value, int):
        return value
    return int(str(value), 0)


@dataclass
class Region:
    """A watched address range from profiles.json.

    An address is inside the region when (address & mask) is between start
    and end (inclusive). The mask lets a profile match on part of an address,
    e.g. mask 0xFFFF compares only the low 16 bits.
    """
    name: str
    kind: str            # "protected" or "password_reset"
    start: int
    end: int
    mask: int
    protocols: tuple

    def contains(self, proto, address):
        return proto in self.protocols and self.start <= (address & self.mask) <= self.end


@dataclass
class DeviceProfile:
    """Everything the detector needs to know about one PLC model."""
    name: str
    description: str
    address_width: int
    alias_mask: int              # bits that select an alias (RAP) and are ignored by the PLC
    alias_protocols: tuple       # protocols whose addresses are physical and can alias
    flag_alias_writes: bool      # treat any write through an alias address as suspicious
    regions: list

    def normalize(self, proto, raw_addr):
        """Return the canonical address: the raw address with alias bits cleared.

        Example (schneider-m221, alias bits 19-23):
            0x0709e000 -> 0x0701e000
            0x0711e000 -> 0x0701e000
        Two writes that look 0x80000 apart on the wire hit the same memory.
        """
        if proto in self.alias_protocols and self.alias_mask:
            return raw_addr & ~self.alias_mask
        return raw_addr

    def regions_of_kind(self, kind, proto, address, span=1):
        """Match ANY addressed unit of a write, not just its starting address.

        Span is in protocol address units (bytes for UMAS, registers for
        Modbus). The Modbus PDU caps write lengths, so this scan is bounded.
        Per-address masking also respects verified non-contiguous region masks.
        """
        return [r for r in self.regions
                if r.kind == kind and any(r.contains(proto, address+i)
                                          for i in range(max(0,span)))]


def build_alias_mask(profile_name, alias_cfg, width):
    """Build the alias mask from a list of bit numbers and/or known alias addresses.

    Two ways to describe aliasing, so no single address is baked into the code:
      "bits":     [19, 20, 21, 22, 23]                       -> mask from bit numbers
      "examples": ["0x0701e000", "0x0709e000", "0x0711e000"] -> mask from the bits
                  that differ between addresses known to reach the same memory
    If both are given and disagree, the union is used and a warning is printed.
    Examples only reveal the bits that actually vary between them, so they give
    a lower bound; list "bits" when the datasheet gives the full set.
    """
    mask_from_bits = 0
    for bit in alias_cfg.get("bits", []):
        bit = parse_int(bit)
        if not 0 <= bit < width:
            raise ValueError(f"profile {profile_name}: alias bit {bit} outside {width}-bit address")
        mask_from_bits |= 1 << bit

    mask_from_examples = 0
    examples = [parse_int(x) for x in alias_cfg.get("examples", [])]
    if examples:
        base = examples[0]
        for addr in examples[1:]:
            mask_from_examples |= addr ^ base   # bits that differ between aliases

    if mask_from_bits and mask_from_examples and (mask_from_examples & ~mask_from_bits):
        print(f"[config] WARNING profile {profile_name}: alias examples vary in bits "
              f"0x{mask_from_examples & ~mask_from_bits:08x} that are not listed in 'bits'; "
              f"using the union", file=sys.stderr)
    return mask_from_bits | mask_from_examples


def load_config(path):
    """Read profiles.json and return (settings, profiles, targets, default_profile)."""
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)

    settings = dict(DEFAULT_SETTINGS)
    settings.update(raw.get("settings", {}))
    settings["umas_write_subfunctions"] = {parse_int(x) for x in settings["umas_write_subfunctions"]}
    for key in ("anomaly_threshold", "overlap_history", "buffwarp_history", "min_padded_size",
                "max_segments_per_adu", "tcp_history_bytes", "max_out_of_order_segments",
                "max_reconstructed_bytes_per_check"):
        if not isinstance(settings[key], int) or isinstance(settings[key], bool) or settings[key] < 1:
            raise ValueError(f"settings.{key} must be a positive integer")
    for key in ("anomaly_window_seconds", "overlap_time_window_seconds", "overlap_episode_gap_seconds",
                "buffwarp_time_window"):
        if not isinstance(settings[key], (int,float)) or isinstance(settings[key],bool) or settings[key] < 0:
            raise ValueError(f"settings.{key} must be a nonnegative number")
    if not 0 < settings["padding_ratio_limit"] <= 1:
        raise ValueError("settings.padding_ratio_limit must be in (0,1]")

    profiles = {}
    for name, cfg in raw.get("profiles", {}).items():
        width = parse_int(cfg.get("address_width", 32))
        if not 1 <= width <= 64:
            raise ValueError(f"profile {name}: address_width must be 1..64")
        full = (1 << width) - 1
        alias_cfg = cfg.get("alias", {})
        regions = [
            Region(
                name=r.get("name", "unnamed region"),
                kind=r.get("kind", "protected"),
                start=parse_int(r["start"]),
                end=parse_int(r["end"]),
                mask=parse_int(r.get("mask", full)),
                protocols=tuple(r.get("protocols", ["UMAS", "Modbus-FC16", "Modbus-FC06"])),
            )
            for r in cfg.get("regions", [])
        ]
        for region in regions:
            if region.kind not in ("protected", "password_reset"):
                raise ValueError(f"profile {name}: unsupported region kind {region.kind}")
            if not 0 <= region.start <= region.end <= full:
                raise ValueError(f"profile {name}: invalid region bounds {region.name}")
            if not 0 <= region.mask <= full:
                raise ValueError(f"profile {name}: invalid region mask {region.name}")
        profiles[name] = DeviceProfile(
            name=name,
            description=cfg.get("description", ""),
            address_width=width,
            alias_mask=build_alias_mask(name, alias_cfg, width),
            alias_protocols=tuple(alias_cfg.get("protocols", ["UMAS"])),
            flag_alias_writes=bool(cfg.get("flag_alias_writes", False)),
            regions=regions,
        )

    if not profiles:
        raise ValueError("config defines no profiles")

    # Keys starting with "_" are comments / examples and are skipped.
    targets = {ip: p for ip, p in raw.get("targets", {}).items() if not ip.startswith("_")}
    default_profile = raw.get("default_profile", next(iter(profiles)))
    for prof in list(targets.values()) + [default_profile]:
        if prof not in profiles:
            raise ValueError(f"config refers to unknown profile '{prof}'")
    return settings, profiles, targets, default_profile


# =============================================================================
# 2. PARSING  (one complete Modbus ADU -> WriteOp)
# =============================================================================

@dataclass
class WriteOp:
    """One write request, protocol details removed."""
    proto: str            # "UMAS", "Modbus-FC16" or "Modbus-FC06"
    unit_id: int
    raw_addr: int         # address exactly as sent on the wire
    span: int             # number of address units written
    unit_bytes: int       # bytes per address unit: 1 for UMAS, 2 for Modbus registers
    data: bytes           # payload bytes actually present in the frame
    malformed: list = field(default_factory=list)  # reasons the frame is inconsistent


def parse_adu(adu, umas_write_subfunctions):
    """Return a WriteOp for write requests, or None for anything else.

    `adu` is exactly one frame cut out by the reassembler using the MBAP
    length field, so a byte past the declared payload is evidence of padding,
    not of the next frame.

    Byte layout (offsets into the ADU):
      MBAP     [0:2] transaction  [2:4] protocol=0  [4:6] length  [6] unit id
      FC 0x06  [7]=0x06  [8:10] register  [10:12] value
      FC 0x10  [7]=0x10  [8:10] start register  [10:12] quantity  [12] byte count  [13:] data
      UMAS     [7]=0x5A  [8] session key  [9] sub-function (0x29 = write)
               [10:12] address low (little-endian)  [12:14] address high (LE)
               [14:16] size (LE)  [16:] data
    """
    unit_id = adu[6]
    fc = adu[7]

    # --- Schneider UMAS write -------------------------------------------------
    if fc == FC_UMAS and len(adu) >= 16 and adu[9] in umas_write_subfunctions:
        addr_low = struct.unpack("<H", adu[10:12])[0]
        addr_high = struct.unpack("<H", adu[12:14])[0]
        size = struct.unpack("<H", adu[14:16])[0]
        data = adu[16:16 + size]
        op = WriteOp("UMAS", unit_id, (addr_high << 16) | addr_low, size, 1, data)
        if len(data) < size:
            op.malformed.append(f"UMAS size field says {size}B but only {len(data)}B present")
            op.span = len(data)   # the PLC can only have written what arrived
        if len(adu) > 16 + size:
            op.malformed.append(f"{len(adu) - 16 - size}B after the UMAS payload (in-frame padding)")
        return op

    # --- Modbus FC 0x10 Write Multiple Registers ------------------------------
    if fc == FC_WRITE_MULTIPLE_REGISTERS and len(adu) >= 13:
        start = struct.unpack(">H", adu[8:10])[0]
        quantity = struct.unpack(">H", adu[10:12])[0]
        byte_count = adu[12]
        data = adu[13:13 + byte_count]
        op = WriteOp("Modbus-FC16", unit_id, start, quantity, 2, data)
        if byte_count != quantity * 2:
            op.malformed.append(f"FC16 byte count {byte_count} != quantity {quantity} x 2")
        if not 1 <= quantity <= FC16_MAX_QUANTITY:
            op.malformed.append(f"FC16 quantity {quantity} outside 1..{FC16_MAX_QUANTITY}")
        if len(data) < byte_count:
            op.malformed.append(f"FC16 byte count {byte_count} but only {len(data)}B present")
        if len(adu) > 13 + byte_count:
            op.malformed.append(f"{len(adu) - 13 - byte_count}B after the FC16 data (in-frame padding)")
        op.span = min(quantity, len(data) // 2) if data else 0
        return op

    # --- Modbus FC 0x06 Write Single Register ---------------------------------
    if fc == FC_WRITE_SINGLE_REGISTER and len(adu) >= 12:
        op = WriteOp("Modbus-FC06", unit_id, struct.unpack(">H", adu[8:10])[0], 1, 2, adu[10:12])
        if len(adu) > 12:
            op.malformed.append(f"{len(adu) - 12}B after the FC06 value (in-frame padding)")
        return op

    return None


# =============================================================================
# 3. TCP REASSEMBLY  (segments -> byte stream -> complete ADUs)
# =============================================================================

def seq_diff(a, b):
    """Signed distance a - b between two 32-bit TCP sequence numbers (handles wrap-around)."""
    d = (a - b) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


class TcpStream:
    """Rebuilds one direction of one TCP connection and cuts Modbus frames from it.

    Why: v1 parsed every packet as if it held exactly one frame starting at
    byte 0. An attacker who splits a frame over several segments, or packs
    several frames into one, slipped past it. Here:
      * bytes are delivered in sequence order (out-of-order segments wait),
      * identical retransmissions are dropped (no more false BuffWarp repeats),
      * retransmissions whose bytes DIFFER from the original are reported,
      * frames are cut using the MBAP length field, and
      * the number of segments each frame arrived in is counted.
    """

    def __init__(self, settings):
        self.settings = settings
        self.next_seq = None          # sequence number of the next byte we expect
        self.pending = bytearray()    # delivered bytes not yet cut into frames
        self.chunk_ends = deque()     # end offset in `pending` of each delivered segment
        self.chunk_packets = deque()  # frame numbers of delivered segments
        self.completed_frame_packets = []
        self.history = bytearray()    # last N delivered bytes, to verify retransmissions
        self.out_of_order = {}        # seq -> data for segments that arrived early
        self.stats = Counter()

    def reset(self, isn):
        """New connection (SYN): data starts at isn + 1."""
        self.__init__(self.settings)
        self.next_seq = (isn + 1) & 0xFFFFFFFF

    def feed(self, seq, data, frame_number=None):
        """Add one segment's payload. Returns (frames, events).

        frames: list of (adu_bytes, segment_count)
        events: list of (check_id, message) for anomalies seen at the TCP / framing layer
        """
        events = []
        self.stats["segments"] += 1
        self.completed_frame_packets = []
        if self.next_seq is None:          # capture started mid-connection
            self.next_seq = seq
        self._accept(seq, data, events, frame_number)

        # Deliver any buffered out-of-order segments that are now in sequence.
        progressed = True
        while progressed and self.out_of_order:
            progressed = False
            for s in sorted(self.out_of_order, key=lambda x: seq_diff(x, self.next_seq)):
                if seq_diff(s, self.next_seq) <= 0:
                    saved_data, saved_packet = self.out_of_order.pop(s)
                    self._accept(s, saved_data, events, saved_packet)
                    progressed = True
                    break

        return self._cut_frames(events), events

    def _accept(self, seq, data, events, frame_number=None):
        rel = seq_diff(seq, self.next_seq)

        if rel > 0:
            # Arrived early: hold it until the gap is filled.
            self.stats["out_of_order"] += 1
            if seq in self.out_of_order and self.out_of_order[seq][0] != data:
                events.append(("TCP_OVERLAP", f"two out-of-order segments at seq {seq} carry different data"))
            if len(self.out_of_order) < self.settings["max_out_of_order_segments"]:
                self.out_of_order.setdefault(seq, (data, frame_number))
            else:
                events.append(("TCP_OVERLAP", "out-of-order buffer full; segment dropped"))
            return

        if rel < 0:
            # Starts before next_seq: some or all of it was already delivered.
            overlap = min(-rel, len(data))
            hist_off = len(self.history) + rel     # where those bytes sit in history
            if hist_off >= 0:
                original = bytes(self.history[hist_off:hist_off + overlap])
                if original != data[:overlap]:
                    # Classic TCP-ambiguity evasion: the PLC and the monitor may
                    # each keep a different copy of the same bytes.
                    events.append(("TCP_OVERLAP",
                                   f"retransmitted {overlap}B differ from the original stream bytes"))
            else:
                # The original bytes fell outside the retained TCP-history window.
                # Never claim the retransmission is clean or conflicting.
                self.stats["unverifiable_retransmissions"] += 1
            data = data[overlap:]
            if not data:
                self.stats["retransmissions"] += 1
                return

        # In sequence: deliver. Empty payloads do not contribute bytes or provenance.
        if not data:
            return
        self.pending.extend(data)
        self.chunk_ends.append(len(self.pending))
        self.chunk_packets.append(frame_number)
        self.history.extend(data)
        excess = len(self.history) - self.settings["tcp_history_bytes"]
        if excess > 0:
            del self.history[:excess]
        self.next_seq = (self.next_seq + len(data)) & 0xFFFFFFFF

    def _discard_prefix(self, count):
        """Advance the resynchronization window while preserving segment provenance."""
        del self.pending[:count]
        keep = [(end-count, packet) for end, packet in zip(self.chunk_ends,self.chunk_packets)
                if end > count]
        self.chunk_ends = deque(end for end, _ in keep)
        self.chunk_packets = deque(packet for _, packet in keep)

    def _cut_frames(self, events):
        frames = []
        while len(self.pending) >= MBAP_HEADER_LEN:
            proto_id, length = struct.unpack(">HH", self.pending[2:6])
            if proto_id != 0 or not MBAP_MIN_LENGTH <= length <= MBAP_MAX_LENGTH:
                # Resynchronize conservatively. Discarding the entire TCP buffer
                # would let a malformed prefix suppress valid coalesced ADUs.
                # Never invent missing bytes or treat a merely plausible header
                # as proof of integrity: report MBAP_INVALID with provenance.
                candidate = None
                for offset in range(1, len(self.pending) - 6):
                    proto, size = struct.unpack('>HH', self.pending[offset+2:offset+6])
                    if proto == 0 and MBAP_MIN_LENGTH <= size <= MBAP_MAX_LENGTH:
                        candidate = offset
                        break
                discarded = candidate if candidate is not None else len(self.pending)-6
                events.append(("MBAP_INVALID",
                               f"invalid MBAP header (protocol id {proto_id}, length {length}); "
                               f"discarded {discarded}B before plausible resync"))
                self.stats["desyncs"] += 1
                self._discard_prefix(discarded)
                if candidate is None:
                    break
                continue

            total = 6 + length              # MBAP length counts bytes after the length field
            if len(self.pending) < total:
                break                       # wait for the rest of this frame

            # Count how many delivered segments contributed to bytes [0, total).
            segments = 0
            provenance = []
            for end, packet_number in zip(self.chunk_ends, self.chunk_packets):
                segments += 1
                if isinstance(packet_number, int) and packet_number not in provenance:
                    provenance.append(packet_number)
                if end >= total:
                    break
            frames.append((bytes(self.pending[:total]), segments))
            self.completed_frame_packets.append(provenance)
            del self.pending[:total]
            still_pending = [(end-total, packet_number)
                             for end, packet_number in zip(self.chunk_ends, self.chunk_packets)
                             if end-total > 0]
            self.chunk_ends = deque(end for end, _ in still_pending)
            self.chunk_packets = deque(packet for _, packet in still_pending)
            self.stats["frames"] += 1
        return frames

    def close(self):
        """Connection ended (FIN/RST). Returns events for a half-sent frame."""
        if self.pending:
            return [("INCOMPLETE_ADU",
                     f"connection closed with {len(self.pending)}B of an unfinished Modbus frame")]
        return []


# =============================================================================
# 4. DETECTION
# =============================================================================

def address_ranges_overlap(start_a, span_a, start_b, span_b):
    """True when two non-empty [start, start + span) ranges share an address.

    Handles forward, backward, same-start and enclosing writes; adjacent
    (touching but non-overlapping) ranges are not considered overlaps.
    Addresses must be in the SAME address-unit space (bytes for UMAS,
    registers for FC06/FC16).
    """
    return (
        span_a > 0 and span_b > 0
        and max(start_a, start_b) < min(start_a + span_a, start_b + span_b)
    )


@dataclass
class WriteRecord:
    """What we remember about a past write, for comparison with later ones."""
    ts: float
    proto: str
    raw: int
    norm: int
    span: int
    data: bytes
    unit_id: int = 0


class PairState:
    """Per (source IP, PLC IP) state. v1 keyed only by source, mixing PLCs together."""

    def __init__(self, history_len):
        self.writes = deque(maxlen=history_len)   # recent WriteRecords, oldest first
        self.last_at = {}                         # (proto, norm addr) -> (ts, data)
        self.anomaly_times = deque()              # timestamps inside the sliding window
        self.total_anomalies = 0
        self.by_check = Counter()
        self.chunks = defaultdict(bytearray)      # technique -> reconstructed bytes
        self.overlap_episodes = []                 # grouped review events, not confirmed attacks
        self.flagged = False
        self.verdict = None                       # "allowed" / "blocked" / "reported"


class Detector:
    def __init__(self, settings, profiles, targets, default_profile,
                 forced_profile=None, on_breach="report", log_file=None, quiet=False):
        self.s = settings
        self.profiles = profiles
        self.targets = targets
        self.default_profile = default_profile
        self.forced_profile = forced_profile
        self.on_breach = on_breach
        self.log_file = log_file
        self.quiet = quiet

        self.streams = {}                           # (src, sport, dst, dport) -> TcpStream
        self.pairs = {}                             # (src, dst) -> PairState
        self.allowed_ips = set()
        self.blocked_ips = set()
        self.umas_addrs = defaultdict(set)          # dst -> raw UMAS addresses seen (alias hints)
        self.stream_stats = Counter()
        self.current_adu_packet_numbers = []

    # ------------------------------------------------------------- helpers --
    def profile_for(self, dst):
        name = self.forced_profile or self.targets.get(dst, self.default_profile)
        return self.profiles[name]

    def pair(self, src, dst):
        key = (src, dst)
        if key not in self.pairs:
            self.pairs[key] = PairState(max(self.s["overlap_history"], self.s["buffwarp_history"]))
        return self.pairs[key]

    def record_overlap_episode(self, state, ts, start, span, proto, unit_id):
        """Group successive actual overlapping writes, preserving every raw alert.

        This groups write activity into review episodes; it does NOT decide
        how many attacks occurred. The grouping is per source->PLC PairState.
        """
        gap = float(self.s.get("overlap_episode_gap_seconds", 2.0))
        last = state.overlap_episodes[-1] if state.overlap_episodes else None
        can_join = (
            last is not None
            and 0 <= ts - last["end_timestamp"] <= gap
            and last["_proto"] == proto and last["_unit_id"] == unit_id
            and address_ranges_overlap(
                last["_last_start"], last["_last_span"], start, span
            )
        )
        if can_join:
            last["end_timestamp"] = ts
            last["overlap_events"] += 1
            last["lowest_address"] = min(last["lowest_address"], start)
            last["highest_address_exclusive"] = max(
                last["highest_address_exclusive"], start + span
            )
            last["_last_start"] = start
            last["_last_span"] = span
        else:
            state.overlap_episodes.append({
                "start_timestamp": ts,
                "end_timestamp": ts,
                "overlap_events": 1,
                "lowest_address": start,
                "highest_address_exclusive": start + span,
                "_last_start": start,
                "_last_span": span,
                "_unit_id": unit_id, "_proto": proto,
                "unit_id": unit_id, "protocol": proto,
            })

    # ------------------------------------------------- entry from packet layer --
    def on_segment(self, ts, src, sport, dst, dport, seq, flags, payload):
        """Called for every TCP segment to the Modbus port.

        flags: string of TCP flag letters as Scapy prints them, e.g. "S", "PA", "FA", "R".
        """
        if src in self.allowed_ips:
            return
        flow = (src, sport, dst, dport)

        if "S" in flags:                       # new connection: start a fresh stream
            stream = TcpStream(self.s)
            stream.reset(seq)
            self.streams[flow] = stream
            return

        stream = self.streams.get(flow)
        if stream is None:
            stream = self.streams[flow] = TcpStream(self.s)

        if payload:
            frames, events = stream.feed(seq, payload, getattr(self, "current_packet_number", None))
            for check, msg in events:
                self.report(ts, src, dst, None, [(check, msg, None)])
            for frame_index, (adu, segments) in enumerate(frames):
                self.current_adu_packet_numbers = stream.completed_frame_packets[frame_index]
                self.analyze_adu(ts, src, dst, adu, segments)
            self.current_adu_packet_numbers = []

        if "F" in flags or "R" in flags:       # connection over: flush and forget
            for check, msg in stream.close():
                self.report(ts, src, dst, None, [(check, msg, None)])
            self.stream_stats.update(stream.stats)
            del self.streams[flow]

    # ---------------------------------------------------------- the checks --
    def analyze_adu(self, ts, src, dst, adu, segments):
        findings = []   # list of (check_id, message, bytes_to_reconstruct_or_None)

        # FRAG: a legitimate client sends a <=260-byte Modbus frame in one segment.
        if segments > self.s["max_segments_per_adu"]:
            findings.append(("FRAG", f"Modbus frame split across {segments} TCP segments", None))

        fc = adu[7] if len(adu)>7 else None
        required = (12 if fc == FC_WRITE_SINGLE_REGISTER else
                    13 if fc == FC_WRITE_MULTIPLE_REGISTERS else
                    16 if fc == FC_UMAS and len(adu)>=10 and adu[9] in self.s["umas_write_subfunctions"]
                    else None)
        if required and len(adu) < required:
            findings.append(("MALFORMED", f"write request too short: {len(adu)}B; need {required}B", None))
            self.report(ts, src, dst, None, findings)
            return
        op = parse_adu(adu, self.s["umas_write_subfunctions"])
        if op is None:
            if findings:            # a split non-write frame is still worth reporting
                self.report(ts, src, dst, None, findings)
            return

        state = self.pair(src, dst)
        profile = self.profile_for(dst)
        norm = profile.normalize(op.proto, op.raw_addr)
        aliased = norm != op.raw_addr
        first_unit = op.data[:op.unit_bytes]     # one byte (UMAS) or one register (Modbus)
        nbytes = len(op.data)

        if op.proto == "UMAS":
            self.umas_addrs[dst].add(op.raw_addr)

        # MALFORMED: header fields that contradict each other or trailing padding.
        for reason in op.malformed:
            findings.append(("MALFORMED", f"[{op.proto}] {reason}", None))

        # A truncated/inconsistent write cannot safely be interpreted as a real
        # memory operation. Its structure is still reported as MALFORMED.
        # Extra trailing UMAS bytes are retained separately, not added to memory.
        fatal = any(not issue.endswith('after the UMAS payload (in-frame padding)')
                    for issue in op.malformed)
        if fatal:
            if findings:
                self.report(ts, src, dst, op, findings, norm=norm)
            return

        # ALIAS: engineering software uses canonical addresses; an alias address
        # on the wire is itself suspicious on devices where the profile says so.
        if aliased and profile.flag_alias_writes:
            findings.append(("ALIAS", f"[{op.proto}] write via alias address 0x{op.raw_addr:08x} "
                                      f"(canonical 0x{norm:08x}, profile {profile.name})", None))

        # OVERLAP (DEFRAN / RAP): compare the FULL write ranges, not just
        # the start address. This catches backward-moving writes, identical
        # starting addresses and writes that completely enclose earlier writes.
        # Normalize aliases only when a verified device profile supplies a mask.
        recent = list(state.writes)[-self.s["overlap_history"]:]
        for prev in reversed(recent):
            if prev.proto != op.proto or prev.unit_id != op.unit_id:
                continue  # different protocols and unit IDs have separate address spaces
            window = float(self.s.get("overlap_time_window_seconds", 5.0))
            if window > 0 and not 0 <= ts - prev.ts <= window:
                continue
            overlap = address_ranges_overlap(prev.norm, prev.span, norm, op.span)
            alias_hop = norm == prev.norm + 1 and op.raw_addr != prev.raw + 1
            if overlap or alias_hop:
                if overlap:
                    msg = (f"[{op.proto}] write range 0x{norm:08x}+{op.span} overlaps "
                           f"earlier 0x{prev.norm:08x}+{prev.span} "
                           f"(raw 0x{prev.raw:08x} -> 0x{op.raw_addr:08x})")
                    self.record_overlap_episode(state, ts, norm, op.span, op.proto, op.unit_id)
                else:
                    msg = (f"[{op.proto}] alias-step pattern at 0x{norm:08x} "
                           f"(raw 0x{prev.raw:08x} -> 0x{op.raw_addr:08x})")
                findings.append(("OVERLAP", msg, first_unit))
                break

        # BUFFWARP: a small write to an address written in the last few writes,
        # with different data, soon after the previous one. The data-change and
        # time conditions keep normal HMI setpoint polling from triggering it.
        if nbytes <= self.s["buffwarp_max_size"]:
            recent_bw = list(state.writes)[-self.s["buffwarp_history"]:]
            if any(w.proto == op.proto and w.unit_id == op.unit_id and w.norm == norm for w in recent_bw):
                prev_ts, prev_data = state.last_at[(op.proto, op.unit_id, norm)]
                changed = prev_data != op.data
                window = self.s["buffwarp_time_window"]
                quick = window <= 0 or (ts - prev_ts) <= window
                if quick and (changed or not self.s["buffwarp_require_change"]):
                    findings.append(("BUFFWARP",
                                     f"[{op.proto}] repeated small overwrite at 0x{norm:08x} "
                                     f"({nbytes}B, {ts - prev_ts:.2f}s after previous, "
                                     f"{'data changed' if changed else 'same data'})", op.data))

        # PADDING: large write dominated by one filler value; PW_RESET_SWEEP requires zeros.
        if nbytes >= self.s["min_padded_size"]:
            zero_ratio = op.data.count(0) / nbytes
            dominant_byte, dominant_count = Counter(op.data).most_common(1)[0]
            dominant_ratio = dominant_count / nbytes
            if dominant_ratio >= self.s["padding_ratio_limit"]:
                pw_regions = profile.regions_of_kind("password_reset", op.proto, norm, op.span)
                if pw_regions and zero_ratio >= self.s["padding_ratio_limit"]:
                    findings.append(("PW_RESET_SWEEP",
                                     f"[{op.proto}] zero-filled {nbytes}B write into "
                                     f"'{pw_regions[0].name}' at 0x{norm:08x}", None))
                else:
                    findings.append(("PADDING",
                                     f"[{op.proto}] repeated-byte payload ({dominant_ratio:.0%} byte 0x{dominant_byte:02x} "
                                     f"in {nbytes}B; possible padding) "
                                     f"at 0x{norm:08x}", first_unit))

        # PROTECTED_REGION: any write into a range the profile marks as protected.
        for region in profile.regions_of_kind("protected", op.proto, norm, op.span):
            findings.append(("PROTECTED_REGION",
                             f"[{op.proto}] write into protected region '{region.name}' at 0x{norm:08x}", None))

        # Remember this write for the next comparisons (flagged or not).
        state.writes.append(WriteRecord(ts, op.proto, op.raw_addr, norm, op.span, bytes(op.data), op.unit_id))
        state.last_at[(op.proto, op.unit_id, norm)] = (ts, bytes(op.data))

        if findings:
            self.report(ts, src, dst, op, findings, norm=norm)

    # --------------------------------------------------- scoring & output --
    def report(self, ts, src, dst, op, findings, norm=None):
        """Record one anomalous frame/event: log it, score it, maybe raise a breach."""
        state = self.pair(src, dst)

        # Sliding window: forget anomalies older than the window.
        state.anomaly_times.append(ts)
        window = self.s["anomaly_window_seconds"]
        if window > 0:
            while state.anomaly_times and ts - state.anomaly_times[0] > window:
                state.anomaly_times.popleft()
        state.total_anomalies += 1

        # Reconstruction: each technique gets its own buffer so DEFRAN bytes and
        # BuffWarp bytes are never mixed into one payload (a v1 problem).
        for check, _msg, chunk in findings:
            state.by_check[check] += 1
            if chunk:
                cap = int(self.s.get("max_reconstructed_bytes_per_check", 4096))
                if len(state.chunks[check]) < cap:
                    state.chunks[check].extend(chunk[:cap-len(state.chunks[check])])

        if not self.quiet:
            msgs = "; ".join(f"{c}: {m}" for c, m, _ in findings)
            print(f"[!] {ts:.6f} {src} -> {dst} anomaly #{state.total_anomalies} "
                  f"({len(state.anomaly_times)} in window): {msgs}")

        if self.log_file:
            event = {
                "ts": ts, "src": src, "dst": dst,
                "checks": [c for c, _, _ in findings],
                "messages": [m for _, m, _ in findings],
                "window_count": len(state.anomaly_times),
                # This is the packet in which the ADU completed, not necessarily
                # every constituent TCP packet in a segmented message.
                "packet_number": getattr(self, "current_packet_number", None),
                "packet_numbers": list(getattr(self, "current_adu_packet_numbers", []) or
                                       ([self.current_packet_number] if isinstance(getattr(self,"current_packet_number",None),int) else [])),
            }
            if op is not None:
                event.update({"proto": op.proto, "unit_id": op.unit_id,
                              "raw_addr": f"0x{op.raw_addr:08x}", "norm_addr": f"0x{norm:08x}",
                              "bytes": len(op.data), "data_hex": op.data.hex()})
            self.log_file.write(json.dumps(event) + "\n")

        if len(state.anomaly_times) >= self.s["anomaly_threshold"] and not state.flagged:
            self.breach(src, dst, state)

    def breach(self, src, dst, state):
        state.flagged = True
        print("\n" + "=" * 72)
        print(f" STEALTHY WRITE ACTIVITY  {src} -> {dst}  (profile {self.profile_for(dst).name})")
        print(f" {len(state.anomaly_times)} anomalies within {self.s['anomaly_window_seconds']}s; "
              f"by check: {dict(state.by_check)}")
        for technique, data in state.chunks.items():
            print(f" Reconstructed [{technique}] ({len(data)}B): {bytes(data).hex()}")
        print("=" * 72)

        if self.on_breach == "prompt":
            while True:
                choice = input(f"Action for {src} - [a]llow / [b]lock? ").strip().lower()
                if choice in ("a", "b"):
                    break
                print("    Please enter 'a' or 'b'.")
        else:
            choice = "b" if self.on_breach == "block" else None

        if choice == "a":
            self.allowed_ips.add(src)
            state.verdict = "allowed"
            print(f"[+] {src} allowed; its traffic is no longer analysed.\n")
        elif choice == "b":
            self.blocked_ips.add(src)
            state.verdict = "blocked"
            print(f"[-] {src} marked BLOCKED (simulated drop; detector is passive).\n")
        else:
            state.verdict = "reported"
            print("[i] report-only mode: continuing.\n")

    # ------------------------------------------------------------ summary --
    def alias_hints(self):
        """Suggest alias bits the profile may be missing.

        For each PLC, group the raw UMAS addresses that share the same low 16
        bits. Bits that vary inside a group but are NOT in the profile's alias
        mask are reported. This is a hint for an analyst, not proof: two
        different memory areas can share low bits by coincidence.
        """
        hints = {}
        for dst, addrs in self.umas_addrs.items():
            mask = self.profile_for(dst).alias_mask
            groups = defaultdict(list)
            for a in addrs:
                groups[a & 0xFFFF].append(a)
            bit_counts = Counter()
            for members in groups.values():
                members = sorted(members)[:50]
                for i, a in enumerate(members):
                    for b in members[i + 1:]:
                        extra = (a ^ b) & ~mask
                        for bit in range(32):
                            if extra >> bit & 1:
                                bit_counts[bit] += 1
            if bit_counts:
                hints[dst] = dict(sorted(bit_counts.items()))
        return hints

    def summary(self):
        stats = Counter(self.stream_stats)
        for st in self.streams.values():          # streams still open at the end
            stats.update(st.stats)
        result = {"tcp": dict(stats), "pairs": [], "alias_hints": self.alias_hints(),
                  "allowed_ips": sorted(self.allowed_ips), "blocked_ips": sorted(self.blocked_ips)}
        for (src, dst), st in sorted(self.pairs.items()):
            result["pairs"].append({
                "src": src, "dst": dst, "profile": self.profile_for(dst).name,
                "total_anomalies": st.total_anomalies, "by_check": dict(st.by_check),
                "flagged": st.flagged, "verdict": st.verdict,
                "reconstructed": {k: bytes(v).hex() for k, v in st.chunks.items()},
                "overlap_episodes": [
                    {k: v for k, v in episode.items() if not k.startswith("_")}
                    for episode in st.overlap_episodes
                ],
            })
        return result


# =============================================================================
# 5. PACKET INPUT  (Scapy glue - the only part that needs Scapy)
# =============================================================================

def tcp_payload(ip, tcp):
    """Return only the real TCP payload.

    bytes(tcp.payload) can include Ethernet trailer padding on short frames
    (e.g. 6 zero bytes on a bare ACK), which would corrupt the byte stream.
    The IP total length tells us exactly where the TCP data ends.
    """
    header_len = tcp.dataofs * 4
    data_len = ip.len - ip.ihl * 4 - header_len
    if data_len <= 0:
        return b""
    return bytes(tcp)[header_len:header_len + data_len]


def handle_packet(detector, pkt, port):
    from scapy.all import IP, TCP
    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
        return
    ip, tcp = pkt[IP], pkt[TCP]
    if tcp.dport != port:          # requests only; responses go the other way
        return
    detector.on_segment(float(pkt.time), ip.src, tcp.sport, ip.dst, tcp.dport,
                        tcp.seq, str(tcp.flags), tcp_payload(ip, tcp))


def run_pcap(detector, path, port):
    from scapy.all import PcapReader      # streams the file instead of loading it all
    with PcapReader(path) as reader:
        for pkt in reader:
            handle_packet(detector, pkt, port)


def run_live(detector, iface, port):
    """Capture runs in a background thread and feeds a queue.

    The main thread analyses packets from the queue, so a blocking operator
    prompt pauses analysis but NOT capture (v1 stalled capture while waiting
    for input, which drops packets).
    """
    from scapy.all import AsyncSniffer
    packets = queue.Queue()
    sniffer = AsyncSniffer(iface=iface, filter=f"tcp port {port}", prn=packets.put, store=False)
    sniffer.start()
    print(f"[*] Live capture on {iface or 'default interface'}, tcp port {port}. Ctrl+C to stop.")
    try:
        while True:
            try:
                handle_packet(detector, packets.get(timeout=0.5), port)
            except queue.Empty:
                continue
    except KeyboardInterrupt:
        print("\n[*] Stopping capture.")
    finally:
        sniffer.stop()


# =============================================================================
# 6. COMMAND LINE
# =============================================================================

def main():
    ap = argparse.ArgumentParser(description="Passive Modbus/TCP + UMAS stealthy-write detector (v2)")
    src = ap.add_mutually_exclusive_group()   # checked below so --list-profiles works alone
    src.add_argument("--pcap", help="pcap/pcapng file to analyse")
    src.add_argument("--live", action="store_true", help="capture live traffic")
    ap.add_argument("--iface", help="interface for --live")
    ap.add_argument("--config", default="profiles.json", help="device profile file (default: profiles.json)")
    ap.add_argument("--profile", help="force this profile for every PLC (overrides targets)")
    ap.add_argument("--on-breach", choices=["report", "prompt", "block"], default=None,
                    help="what to do at threshold: report (default for pcap), prompt (default live), block")
    ap.add_argument("--threshold", type=int, help="override anomaly_threshold")
    ap.add_argument("--window", type=float, help="override anomaly_window_seconds (0 = no decay)")
    ap.add_argument("--log", help="write one JSON line per anomaly to this file")
    ap.add_argument("--summary", help="write the end-of-run summary as JSON to this file")
    ap.add_argument("--quiet", action="store_true", help="only print breaches and the summary")
    ap.add_argument("--list-profiles", action="store_true", help="print the loaded profiles and exit")
    args = ap.parse_args()

    settings, profiles, targets, default_profile = load_config(args.config)
    if args.threshold is not None:
        settings["anomaly_threshold"] = args.threshold
    if args.window is not None:
        settings["anomaly_window_seconds"] = args.window
    if args.profile and args.profile not in profiles:
        sys.exit(f"unknown profile '{args.profile}'. Available: {', '.join(profiles)}")

    if args.list_profiles:
        for p in profiles.values():
            print(f"{p.name}: alias mask 0x{p.alias_mask:08x} on {list(p.alias_protocols)}, "
                  f"{len(p.regions)} region(s) - {p.description}")
        return
    if not (args.pcap or args.live):
        ap.error("one of --pcap or --live is required")

    on_breach =args.on_breach or ("prompt" if args.live else "report")
    log_file = open(args.log, "w", encoding="utf-8") if args.log else None

    detector = Detector(settings, profiles, targets, default_profile,
                        forced_profile=args.profile, on_breach=on_breach,
                        log_file=log_file, quiet=args.quiet)
    try:
        if args.pcap:
            run_pcap(detector, args.pcap, settings["modbus_port"])
        else:
            run_live(detector, args.iface, settings["modbus_port"])
    finally:
        if log_file:
            log_file.close()

    summary = detector.summary()
    print("\n" + "-" * 72)
    print(" RUN SUMMARY")
    print(f" TCP: {summary['tcp']}")
    for p in summary["pairs"]:
        print(f" {p['src']} -> {p['dst']} [{p['profile']}]: {p['total_anomalies']} anomalies "
              f"{p['by_check']} flagged={p['flagged']} verdict={p['verdict']}")
        for technique, hexdata in p["reconstructed"].items():
            print(f"     reconstructed [{technique}]: {hexdata}")
    if summary["alias_hints"]:
        print(" Alias hints (bits varying between same-low-16 UMAS addresses, not in profile mask):")
        for dst, bits in summary["alias_hints"].items():
            print(f"     {dst}: bit -> occurrences {bits}")
    print("-" * 72)
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)


if __name__ == "__main__":
    main()
