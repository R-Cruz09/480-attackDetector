"""Evidence-oriented summaries: group raw findings, never fabricate attacks."""
from __future__ import annotations
from collections import defaultdict, Counter
from datetime import datetime, timezone


def _num(value):
    if value is None: return None
    try: return float(value)
    except (ValueError, TypeError): return None


def _addr_range(f):
    val = next((f[k] for k in ('first_changed_address','byte_address','start_address','write_address','address_hex')
                if f.get(k) is not None), None)
    if val is None: return (None,None)
    try: start = int(val,0) if isinstance(val,str) else int(val)
    except (TypeError,ValueError): return None,None
    end = f.get('end_address_exclusive')
    if end is None:
        if f.get('last_changed_address') is not None:
            end = int(f['last_changed_address'])+1
        else: end = start+max(1,int(f.get('length_bytes') or f.get('bytes') or 1))
    return (start, int(end))


def _source(f):
    return f.get('source_ip') or f.get('src') or 'not-recorded'


def _target(f):
    return f.get('destination_ip') or f.get('dst') or str(f.get('device_id') or 'unknown').split(':unit=')[0]


def group_findings(findings, gap_seconds=2.0, address_gap=32):
    """Collapse nearby findings of the SAME TYPE into presentation-friendly episodes.

    Raw findings are retained unchanged elsewhere. Grouping is purely an aid to
    forensic review and does not determine whether an attack occurred.
    """
    groups=defaultdict(list)
    for f in findings:
        groups[(_source(f),_target(f),f['type'],f.get('address_space') or 'unknown',f.get('device_id'))].append(f)
    result=[]
    for (src,dst,typ,space,device_id),items in sorted(groups.items(), key=lambda kv: str(kv[0])):
        points=[]
        for f in items:
            a,b=_addr_range(f)
            ts=_num(f.get('timestamp'))
            if ts is None: ts=_num(f.get('start_time'))
            points.append((ts,a,b,f))
        # If timestamps exist, order chronologically; otherwise group by address.
        points.sort(key=lambda x:(x[0] is None, x[0] if x[0] is not None else (x[1] if x[1] is not None else -1),x[1] if x[1] is not None else -1))
        for ts,start,end,f in points:
            prior = result[-1] if result and result[-1]['source_ip']==src and result[-1]['destination_ip']==dst and result[-1]['type']==typ and result[-1]['address_space']==space and result[-1].get('device_id')==device_id else None
            # There can be different grouping populations with same key, but
            # sorting a key keeps matching groups adjacent in the output.
            time_ok = (prior is not None and (ts is None and prior['end_timestamp'] is None or
                       ts is not None and prior['end_timestamp'] is not None and 0 <= ts-prior['end_timestamp'] <= gap_seconds))
            spatial_ok = (prior is not None and (
                start is None or prior['min_address'] is None or
                start <= prior['max_address_exclusive']+address_gap and end >= prior['min_address']-address_gap))
            if prior is not None and time_ok and spatial_ok:
                prior['raw_finding_count'] += 1
                if ts is not None:prior['end_timestamp']=max(prior['end_timestamp'],ts)
                if start is not None:
                    prior['min_address']=min(prior['min_address'],start) if prior['min_address'] is not None else start
                    prior['max_address_exclusive']=max(prior['max_address_exclusive'],end) if prior['max_address_exclusive'] is not None else end
                for p in f.get('packet_numbers',[])[:3]:
                    if isinstance(p,int) and p not in prior['packet_examples'] and len(prior['packet_examples'])<8:
                        prior['packet_examples'].append(p)
            else:
                result.append({'type':typ,'source_ip':src,'destination_ip':dst,'address_space':space,'device_id':device_id,
                               'raw_finding_count':1,'start_timestamp':ts,'end_timestamp':ts,
                               'min_address':start,'max_address_exclusive':end,
                               'packet_examples':[p for p in f.get('packet_numbers',[])[:8] if isinstance(p,int)],
                               'confirmed_attack':False})
    return result


def group_writes(writes, gap_seconds=2.0, address_gap=32):
    """Group reconstructed WRITE EVENTS into contiguous/nearby time-and-address activity.

    Counts reflect write operations, not attacks. No CPU/code interpretation.
    """
    buckets=defaultdict(list)
    for w in writes:
        key=(w.get('source_ip','unknown'),w['device_id'],w['address_space'])
        buckets[key].append(w)
    result=[]
    for (src,device,space),arr in sorted(buckets.items()):
        arr.sort(key=lambda w:(_num(w.get('timestamp')) if _num(w.get('timestamp')) is not None else float('inf'),w['byte_address']))
        current=None
        for w in arr:
            ts=_num(w.get('timestamp'))
            start=int(w['byte_address'])
            end=start+len(bytes.fromhex(w['data_hex']))
            same=(current is not None and ts is not None and current['end_timestamp'] is not None
                  and 0<=ts-current['end_timestamp']<=gap_seconds
                  and start <= current['max_address_exclusive']+address_gap
                  and end >= current['min_address']-address_gap)
            if not same:
                current={'source_ip':src,'device_id':device,'address_space':space,
                         'start_timestamp':ts,'end_timestamp':ts,'min_address':start,
                         'max_address_exclusive':end,'write_count':0,'bytes_sent':0,
                         'packet_examples':[],'first_write_address':start,'last_write_address':start,
                         'confirmed_attack':False}
                result.append(current)
            current['write_count']+=1
            current['bytes_sent']+=end-start
            current['end_timestamp']=ts
            current['last_write_address']=start
            current['min_address']=min(current['min_address'],start)
            current['max_address_exclusive']=max(current['max_address_exclusive'],end)
            for p in w.get('packet_numbers',[]):
                if isinstance(p,int) and p not in current['packet_examples'] and len(current['packet_examples'])<8:
                    current['packet_examples'].append(p)
    return result


def summarize_umas_commands(messages, burst_window_seconds=2.0, burst_threshold=20):
    """Summarize unsupported proprietary UMAS subcommands without interpreting them.

    A high-rate burst is for REVIEW only. It is NOT proof of password attacks.
    """
    from collections import deque
    by_command=Counter()
    by_target=Counter()
    groups=defaultdict(list)
    for x in messages:
        key=(x['source_ip'],x['destination_ip'],x['subcommand'])
        by_command[f"0x{x['subcommand']:02X}"]+=1
        by_target[f"{x['source_ip']} -> {x['destination_ip']}:0x{x['subcommand']:02X}"]+=1
        groups[key].append(x)
    review=[]
    for (src,dst,sub),arr in sorted(groups.items()):
        arr.sort(key=lambda x:x['timestamp'])
        active=[]
        prior=None
        def flush(events):
            if len(events)<burst_threshold:return
            window=deque();peak=0
            for e in events:
                window.append(e)
                while window and e['timestamp']-window[0]['timestamp']>burst_window_seconds:
                    window.popleft()
                peak=max(peak,len(window))
            if peak>=burst_threshold:
                review.append({'type':'UNSUPPORTED_UMAS_COMMAND_BURST_REVIEW','severity':'info',
                               'source_ip':src,'destination_ip':dst,'subcommand':f'0x{sub:02X}',
                               'command_count':len(events),'peak_commands_in_window':peak,
                               'window_seconds':burst_window_seconds,
                               'start_timestamp':events[0]['timestamp'],'end_timestamp':events[-1]['timestamp'],
                               'packet_numbers':[x['packet_number'] for x in events[:8] if x.get('packet_number') is not None],
                               'reason':'High rate of proprietary UMAS commands not decoded as memory writes; review protocol and authorization, no attack verdict',
                               'maliciousness_confirmed':False})
        for e in arr:
            if prior is not None and e['timestamp']-prior>burst_window_seconds:
                flush(active)
                active=[]
            active.append(e)
            prior=e['timestamp']
        if active:flush(active)
    return {'counts_by_subcommand':dict(sorted(by_command.items())),
            'counts_by_source_destination_command':dict(sorted(by_target.items())),
            'total_unsupported_umas_messages':sum(by_command.values()),
            'review_bursts':review}
