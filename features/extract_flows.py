"""
pcap -> flow-level feature CSV  (CYBER-N201 Blue Project 03)

Groups packets into bidirectional flows (same 2 IPs + 2 ports + protocol,
split after IDLE_TIMEOUT seconds of silence) and computes metadata-only
features: sizes, timing/jitter, byte ratios, TCP flags. No payload inspection,
so the same features work on encrypted traffic.

Usage:
  python extract_flows.py --benign data/pcaps/benign --malicious data/pcaps/malicious --out data/flows.csv
"""
import argparse
import glob
import os
import statistics as st

import pandas as pd
from scapy.all import IP, TCP, UDP, PcapReader

IDLE_TIMEOUT = 60.0   # seconds of silence that ends a flow
MIN_PACKETS = 2       # ignore single-packet "flows"


def flow_key(pkt):
    ip = pkt[IP]
    if TCP in pkt:
        proto, sp, dp = 6, pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        proto, sp, dp = 17, pkt[UDP].sport, pkt[UDP].dport
    else:
        return None
    a, b = (ip.src, sp), (ip.dst, dp)
    return (proto,) + (a + b if a <= b else b + a)   # same key for both directions


def safe_std(x):
    return st.pstdev(x) if len(x) > 1 else 0.0


def features(f):
    times, sizes = f["times"], f["sizes"]
    iat = [t2 - t1 for t1, t2 in zip(times, times[1:])] or [0.0]
    fwd, bwd = f["fwd_sizes"], f["bwd_sizes"]
    dur = times[-1] - times[0]
    total_bytes = sum(sizes)
    return {
        # --- metadata (NOT used as model features; kept for error analysis) ---
        "meta_src": f["src"], "meta_dst": f["dst"],
        "meta_sport": f["sport"], "meta_dport": f["dport"],
        "meta_start": times[0], "meta_pcap": f["pcap"],
        # --- features ---
        "proto": f["proto"],
        "duration": dur,
        "n_pkts": len(sizes),
        "fwd_pkts": len(fwd), "bwd_pkts": len(bwd),
        "fwd_bytes": sum(fwd), "bwd_bytes": sum(bwd),
        "bytes_ratio": sum(fwd) / (sum(bwd) + 1),
        "pkt_len_mean": st.mean(sizes), "pkt_len_std": safe_std(sizes),
        "pkt_len_min": min(sizes), "pkt_len_max": max(sizes),
        "fwd_len_mean": st.mean(fwd) if fwd else 0, "bwd_len_mean": st.mean(bwd) if bwd else 0,
        "iat_mean": st.mean(iat), "iat_std": safe_std(iat),      # timing / jitter
        "iat_min": min(iat), "iat_max": max(iat),
        "pkts_per_sec": len(sizes) / dur if dur > 0 else 0,
        "bytes_per_sec": total_bytes / dur if dur > 0 else 0,
        "syn": f["flags"]["S"], "fin": f["flags"]["F"],
        "rst": f["flags"]["R"], "psh": f["flags"]["P"],
    }


def process_pcap(path, label):
    active, done = {}, []
    with PcapReader(path) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue
            key = flow_key(pkt)
            if key is None:
                continue
            t, size = float(pkt.time), len(pkt[IP])
            f = active.get(key)
            if f and t - f["times"][-1] > IDLE_TIMEOUT:
                done.append(f)
                f = None
            if f is None:
                l4 = pkt[TCP] if TCP in pkt else pkt[UDP]
                f = active[key] = {
                    "src": pkt[IP].src, "dst": pkt[IP].dst, "sport": l4.sport, "dport": l4.dport,
                    "proto": key[0], "pcap": os.path.basename(path),
                    "times": [], "sizes": [], "fwd_sizes": [], "bwd_sizes": [],
                    "flags": {"S": 0, "F": 0, "R": 0, "P": 0},
                }
            f["times"].append(t)
            f["sizes"].append(size)
            (f["fwd_sizes"] if pkt[IP].src == f["src"] else f["bwd_sizes"]).append(size)
            if TCP in pkt:
                flags = str(pkt[TCP].flags)
                for k in f["flags"]:
                    f["flags"][k] += k in flags
    done.extend(active.values())
    rows = [features(f) for f in done if len(f["sizes"]) >= MIN_PACKETS]
    for r in rows:
        r["label"] = label
    print(f"  {os.path.basename(path)}: {len(rows)} flows (label={label})")
    return rows


def pcaps_in(folder):
    return sorted(glob.glob(os.path.join(folder, "*.pcap")) + glob.glob(os.path.join(folder, "*.pcapng")))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--benign", required=True, help="folder of benign pcaps")
    p.add_argument("--malicious", required=True, help="folder of malicious (lab) pcaps")
    p.add_argument("--out", default="data/flows.csv")
    a = p.parse_args()

    rows = []
    for path in pcaps_in(a.benign):
        rows += process_pcap(path, 0)
    for path in pcaps_in(a.malicious):
        rows += process_pcap(path, 1)
    df = pd.DataFrame(rows)
    df.to_csv(a.out, index=False)
    print(f"\nWrote {len(df)} flows to {a.out}")
    print(df["label"].value_counts().rename({0: "benign", 1: "malicious"}).to_string())
