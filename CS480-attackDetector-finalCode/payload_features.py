"""Reproducible payload statistics for forensic review, NOT AI classification.

The SHADE research and entropy-based Modbus anomaly research use statistical
features as candidate model inputs. This module computes a small, transparent,
independently testable subset of such features. It does not train or apply a
classifier, infer executable content, or make attack assertions.
"""
from __future__ import annotations

import hashlib
import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte, in [0, 8], 0 for an empty input."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


def extract_features(write: dict) -> dict:
    """Compute descriptive features for a *validated* decoded memory write."""
    data = bytes.fromhex(write["data_hex"])
    if not data:
        raise ValueError("Cannot characterize an empty write")
    counts = Counter(data)
    n = len(data)
    dominant_byte, dominant_count = max(counts.items(), key=lambda kv: (kv[1], -kv[0]))
    # Longest identical-value run is useful when evaluating noise/padding claims.
    longest_run = run = 1
    for a, b in zip(data, data[1:]):
        run = run + 1 if a == b else 1
        longest_run = max(longest_run, run)
    return {
        "device_id": write["device_id"],
        "address_space": write["address_space"],
        "source_ip": write.get("source_ip"),
        "destination_ip": write.get("destination_ip"),
        "timestamp": write.get("timestamp"),
        "packet_numbers": [p for p in write.get("packet_numbers", []) if isinstance(p, int)],
        "start_address": write["byte_address"],
        "end_address_exclusive": write["byte_address"] + n,
        "length_bytes": n,
        "sha256": hashlib.sha256(data).hexdigest(),
        "shannon_entropy_bits_per_byte": round(shannon_entropy(data), 6),
        "unique_byte_values": len(counts),
        "zero_fraction": round(counts.get(0, 0) / n, 6),
        "dominant_byte_hex": f"{dominant_byte:02x}",
        "dominant_byte_fraction": round(dominant_count / n, 6),
        "longest_identical_byte_run": longest_run,
        "classification": "not_performed",
    }
