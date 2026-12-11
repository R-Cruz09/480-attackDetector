"""Evidence-based reconstruction of bytes extending prior write ranges.

This is a forensic aid for one-byte stepping/DEFRAN-style write sequences.
It does NOT prove that the frontier bytes form instructions or malicious code.
The complete observed memory image is produced by write_reassembler.py.
"""
from __future__ import annotations
from collections import Counter


def reconstruct_frontiers(writes: list, max_gap_seconds: float=5.0) -> dict:
    if max_gap_seconds < 0:
        raise ValueError("max_gap_seconds must not be negative")
    prev_by_flow = {}
    rows = []
    counts = Counter()
    for write in writes:
        key = (write['source_ip'],write['device_id'],write['address_space'],write.get('session_id'))
        start = write['byte_address']
        payload = bytes.fromhex(write['data_hex'])
        end = start + len(payload)
        ts=write.get('timestamp')
        prior = prev_by_flow.get(key)
        if prior is not None:
            prior_start, prior_end, prev_ts = prior
            time_ok=(ts is not None and prev_ts is not None and
                     0 <= float(ts)-float(prev_ts) <= max_gap_seconds)
            overlap=max(0,min(end,prior_end)-max(start,prior_start))
            if time_ok and overlap:
                intervals = []
                if start < prior_start:
                    intervals.append((start,min(end,prior_start)))
                if end > prior_end:
                    intervals.append((max(start,prior_end),end))
                newly_exposed=[]
                for a,b in intervals:
                    if a < b:
                        newly_exposed.append({'start_address':a,'end_address_exclusive':b,
                                              'data_hex':payload[a-start:b-start].hex()})
                if newly_exposed:
                    direction=('descending' if start < prior_start else
                               'ascending' if start > prior_start else 'expanding')
                    rows.append({
                        'source_ip':key[0], 'device_id':key[1], 'address_space':key[2],
                        'session_id':key[3], 'timestamp':ts,
                        'packet_numbers':write.get('packet_numbers',[]),
                        'previous_start_address':prior_start,
                        'previous_end_address_exclusive':prior_end,
                        'current_start_address':start, 'current_end_address_exclusive':end,
                        'overlapping_bytes':overlap,
                        'newly_exposed_bytes':sum(b-a for a,b in intervals if a<b),
                        'direction':direction,'frontier':newly_exposed,
                        'maliciousness_confirmed':False,
                    })
                    counts[direction]+=1
        prev_by_flow[key]=(start,end,ts)
    return {
        'description':'New address-range bytes compared with the immediately preceding nearby write from the same source/device/session; not an instruction or attack verdict.',
        'fragment_count':len(rows),
        'directions':dict(counts),
        'frontier_fragments':rows,
        'limitations':['Does not establish that these bytes form executable PLC code.',
                       'Not a substitute for a verified full PLC memory image or a trusted baseline.',
                       'Only compares successive writes in the same flow; earlier memory writes may already have covered an address.']
    }
