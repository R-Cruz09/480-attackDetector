"""Read classic Ethernet PCAP (IPv4/TCP) using only Python's standard library.

An optional fallback for classroom/offline captures where Scapy is unavailable.
Not a replacement for a full network parser: IPv6, pcapng, raw-IP link types,
IP-fragment reconstruction and TCP offload are outside this reader's scope.
"""
import ipaddress
import struct
from pathlib import Path


def iter_tcp_packets(path, stats=None):
    """Yield (frame_number, timestamp, src, sport, dst, dport, seq, flags, tcp_payload).

    Ethernet padding is excluded using IPv4 total length.
    """
    with Path(path).open('rb') as f:
        magic = f.read(4)
        versions = {
            b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
            b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9),
        }
        if magic not in versions:
            raise ValueError('Built-in PCAP reader needs classic .pcap; install Scapy for other formats')
        endian, time_divisor = versions[magic]
        rest = f.read(20)
        if len(rest) != 20:
            raise ValueError('Truncated PCAP header')
        version_major, version_minor, _tz, _sigfigs, snaplen, linktype = struct.unpack(endian+'HHiiii', rest)
        if (version_major, version_minor) != (2, 4) or linktype != 1:
            raise ValueError('Built-in reader only handles Ethernet classic PCAP v2.4')
        number = 0
        while header := f.read(16):
            number += 1
            if stats is not None:
                stats["frames_scanned"] += 1
            if len(header) != 16:
                raise ValueError(f'Truncated PCAP packet header {number}')
            sec, subsec, incl_len, wire_len = struct.unpack(endian+'IIII', header)
            if incl_len > 16_000_000:
                raise ValueError(f'Unreasonable capture packet length at frame {number}')
            frame = f.read(incl_len)
            if len(frame) != incl_len:
                raise ValueError(f'Truncated PCAP packet {number}')
            if len(frame) < 14:
                continue
            pos = 14
            ethertype = int.from_bytes(frame[12:14], 'big')
            for _ in range(2):
                if ethertype in (0x8100, 0x88a8, 0x9100) and len(frame) >= pos+4:
                    ethertype = int.from_bytes(frame[pos+2:pos+4], 'big')
                    pos += 4
            if ethertype != 0x0800 or len(frame) < pos + 20:
                continue
            ip = frame[pos:]
            if ip[0] >> 4 != 4:
                continue
            ip_hl = (ip[0] & 0x0f) * 4
            if ip_hl < 20 or len(ip) < ip_hl:
                continue
            total_len = int.from_bytes(ip[2:4], 'big')
            if total_len < ip_hl or len(ip) < total_len:
                continue
            if ip[9] != 6:
                continue
            frag = int.from_bytes(ip[6:8], 'big')
            if frag & 0x3fff:
                if stats is not None:
                    stats["ipv4_fragments_skipped"] += 1
                continue   # IPv4 fragmentation is not reconstructed; explicitly account for it.
            ip = ip[:total_len]
            tcp = ip[ip_hl:]
            if len(tcp) < 20:
                continue
            tcp_hl = (tcp[12] >> 4) * 4
            if tcp_hl < 20 or tcp_hl > len(tcp):
                continue
            sport, dport, seq, ack = struct.unpack('!HHII', tcp[:12])
            bits = tcp[13]
            flags = ''.join(letter for bit,letter in [(0x02,'S'),(0x10,'A'),(0x08,'P'),(0x01,'F'),(0x04,'R')] if bits & bit)
            src = str(ipaddress.IPv4Address(ip[12:16]))
            dst = str(ipaddress.IPv4Address(ip[16:20]))
            yield (number, sec + subsec/time_divisor, src, sport, dst, dport, seq, flags, tcp[tcp_hl:])


def count_frames(path):
    """Count all captured frames, including non TCP, in classic PCAP."""
    with Path(path).open('rb') as f:
        magic=f.read(4)
        fmt = ('<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>')
        if magic not in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
            raise ValueError('Unrecognized PCAP magic')
        f.seek(24)
        count=0
        while h := f.read(16):
            if len(h)!=16: raise ValueError('Truncated packet header')
            length=struct.unpack(fmt+'IIII', h)[2]
            if length>16_000_000: raise ValueError('Packet too large')
            if len(f.read(length))!=length: raise ValueError('Truncated packet data')
            count+=1
        return count
