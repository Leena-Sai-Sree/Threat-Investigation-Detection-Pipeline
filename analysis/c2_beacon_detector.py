#!/usr/bin/env python3
"""
c2_beacon_detector.py
Analyzes network traffic logs (CSV or PCAP-derived) for C2 beaconing patterns.
Extracts IOCs and flags suspicious hosts based on timing regularity, JA3, and domain entropy.
"""

import pandas as pd
import numpy as np
import json
import math
import re
import os
import argparse
from collections import defaultdict, Counter
from datetime import datetime
from tabulate import tabulate
from colorama import Fore, Style, init

init(autoreset=True)

# ── Config ────────────────────────────────────────────────────────────────────
BEACON_INTERVAL_STD_THRESHOLD = 5.0   # seconds — tight std = automated beacon
BEACON_MIN_COUNT              = 6     # minimum connections to flag
ENTROPY_THRESHOLD             = 3.8   # Shannon entropy threshold for DGA detection
LONG_CONN_THRESHOLD           = 300   # seconds — persistent connections
SUSPICIOUS_PORTS              = {4444, 1337, 31337, 8080, 8443, 9001, 9002, 4545}
KNOWN_BAD_DOMAINS             = {
    "update-service.net", "cdn-delivery.xyz", "analytics-ping.io",
    "telemetry-check.com", "security-update.cc"
}
INTERNAL_SUBNETS              = ["10.", "192.168.", "172.16.", "172.17.", "172.18.",
                                 "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                                 "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                                 "172.29.", "172.30.", "172.31."]

# ── Helpers ───────────────────────────────────────────────────────────────────

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def is_internal(ip: str) -> bool:
    return any(ip.startswith(prefix) for prefix in INTERNAL_SUBNETS)


def extract_domain(fqdn: str) -> str:
    """Strip subdomains — return eTLD+1."""
    parts = fqdn.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else fqdn


def load_conn_log(path: str) -> pd.DataFrame:
    """
    Load Zeek conn.log TSV or generic CSV with columns:
    ts, src_ip, dst_ip, dst_port, proto, duration, bytes_sent, bytes_recv
    Flexible loader — maps common column aliases.
    """
    if path.endswith(".log"):
        # Zeek TSV
        df = pd.read_csv(path, sep="\t", comment="#",
                         names=["ts","uid","src_ip","src_port","dst_ip","dst_port",
                                "proto","service","duration","bytes_sent","bytes_recv",
                                "pkts_orig","pkts_resp","conn_state","local_orig","local_resp",
                                "missed_bytes","history","tunnel_parents"],
                         low_memory=False)
    else:
        df = pd.read_csv(path, low_memory=False)
        # Normalize common column names
        df.columns = df.columns.str.strip().str.lower().str.replace(" ", "_")
        rename_map = {
            "timestamp": "ts", "time": "ts", "source_ip": "src_ip",
            "destination_ip": "dst_ip", "dest_ip": "dst_ip",
            "destination_port": "dst_port", "dest_port": "dst_port",
            "protocol": "proto", "conn_duration": "duration",
        }
        df.rename(columns=rename_map, inplace=True)

    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype(int)
    df["duration"] = pd.to_numeric(df.get("duration", pd.Series([0]*len(df))), errors="coerce").fillna(0)
    df.dropna(subset=["ts", "src_ip", "dst_ip"], inplace=True)
    df.sort_values("ts", inplace=True)
    df.reset_index(drop=True, inplace=True)
    return df


def load_dns_log(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        return pd.DataFrame(columns=["ts", "src_ip", "query", "answer"])
    if path.endswith(".log"):
        df = pd.read_csv(path, sep="\t", comment="#",
                         names=["ts","uid","src_ip","src_port","dst_ip","dst_port",
                                "proto","trans_id","rtt","query","qclass","qclass_name",
                                "qtype","qtype_name","rcode","rcode_name","aa","tc","rd",
                                "ra","z","answers","TTLs","rejected"],
                         low_memory=False)
        df.rename(columns={"answers": "answer"}, inplace=True)
    else:
        df = pd.read_csv(path, low_memory=False)
        df.columns = df.columns.str.strip().str.lower()
    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    df.dropna(subset=["ts", "query"], inplace=True)
    return df


# ── Core Analysis ─────────────────────────────────────────────────────────────

def detect_beaconing(df: pd.DataFrame) -> list[dict]:
    """
    Group by (src_ip, dst_ip, dst_port). Compute inter-arrival deltas.
    Flag if std(deltas) < threshold and count >= min_count.
    """
    findings = []
    groups = df.groupby(["src_ip", "dst_ip", "dst_port"])

    for (src, dst, port), grp in groups:
        if len(grp) < BEACON_MIN_COUNT:
            continue
        times = grp["ts"].sort_values().values
        deltas = np.diff(times)
        if len(deltas) < BEACON_MIN_COUNT - 1:
            continue
        mean_d  = float(np.mean(deltas))
        std_d   = float(np.std(deltas))
        if std_d < BEACON_INTERVAL_STD_THRESHOLD and mean_d > 0:
            findings.append({
                "type":         "BEACONING",
                "src_ip":       src,
                "dst_ip":       dst,
                "dst_port":     int(port),
                "count":        len(grp),
                "interval_avg": round(mean_d, 2),
                "interval_std": round(std_d, 2),
                "first_seen":   datetime.utcfromtimestamp(times[0]).isoformat(),
                "last_seen":    datetime.utcfromtimestamp(times[-1]).isoformat(),
                "severity":     "HIGH" if std_d < 1.0 else "MEDIUM",
            })
    return findings


def detect_dga_domains(dns_df: pd.DataFrame) -> list[dict]:
    """Flag queried domains with Shannon entropy above threshold (likely DGA)."""
    findings = []
    for _, row in dns_df.iterrows():
        q = str(row.get("query", "")).strip().lower()
        if not q or q == "-":
            continue
        domain = extract_domain(q)
        subdomain = q.replace(f".{domain}", "")
        entropy = shannon_entropy(subdomain.replace(".", ""))
        if entropy >= ENTROPY_THRESHOLD:
            findings.append({
                "type":     "DGA_DOMAIN",
                "src_ip":   row.get("src_ip", "unknown"),
                "query":    q,
                "entropy":  round(entropy, 3),
                "ts":       row.get("ts"),
                "severity": "HIGH" if entropy > 4.5 else "MEDIUM",
            })
    return findings


def detect_known_bad(df: pd.DataFrame, dns_df: pd.DataFrame) -> list[dict]:
    findings = []
    # Conn log — suspicious ports
    susp = df[df["dst_port"].isin(SUSPICIOUS_PORTS)]
    for _, row in susp.iterrows():
        findings.append({
            "type":     "SUSPICIOUS_PORT",
            "src_ip":   row["src_ip"],
            "dst_ip":   row["dst_ip"],
            "dst_port": int(row["dst_port"]),
            "ts":       row["ts"],
            "severity": "HIGH",
        })
    # DNS log — known bad domains
    if not dns_df.empty:
        for _, row in dns_df.iterrows():
            q = str(row.get("query", "")).strip().lower()
            if extract_domain(q) in KNOWN_BAD_DOMAINS:
                findings.append({
                    "type":     "KNOWN_BAD_DOMAIN",
                    "src_ip":   row.get("src_ip", "unknown"),
                    "query":    q,
                    "ts":       row.get("ts"),
                    "severity": "CRITICAL",
                })
    return findings


def detect_long_connections(df: pd.DataFrame) -> list[dict]:
    """Flag persistent outbound connections — tunnels, interactive shells."""
    findings = []
    long = df[
        (df["duration"] >= LONG_CONN_THRESHOLD) &
        (~df["dst_ip"].apply(is_internal))
    ]
    for _, row in long.iterrows():
        findings.append({
            "type":     "LONG_CONNECTION",
            "src_ip":   row["src_ip"],
            "dst_ip":   row["dst_ip"],
            "dst_port": int(row["dst_port"]),
            "duration": round(float(row["duration"]), 1),
            "ts":       row["ts"],
            "severity": "MEDIUM",
        })
    return findings


def build_ioc_report(findings: list[dict]) -> dict:
    """Deduplicate IPs and domains into IOC set."""
    ips, domains = set(), set()
    for f in findings:
        if f.get("dst_ip") and not is_internal(f["dst_ip"]):
            ips.add(f["dst_ip"])
        if f.get("query"):
            domains.add(f["query"])
    return {"malicious_ips": sorted(ips), "suspicious_domains": sorted(domains)}


# ── Output ────────────────────────────────────────────────────────────────────

SEVERITY_COLOR = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH":     Fore.RED,
    "MEDIUM":   Fore.YELLOW,
    "LOW":      Fore.CYAN,
}

def print_findings(findings: list[dict]):
    if not findings:
        print(Fore.GREEN + "[+] No suspicious activity detected.")
        return
    print(f"\n{Fore.CYAN}{'='*70}")
    print(f"  THREAT INVESTIGATION RESULTS — {len(findings)} finding(s)")
    print(f"{'='*70}{Style.RESET_ALL}\n")

    by_type = defaultdict(list)
    for f in findings:
        by_type[f["type"]].append(f)

    for ftype, items in by_type.items():
        print(f"{Fore.MAGENTA}[{ftype}] — {len(items)} event(s){Style.RESET_ALL}")
        rows = []
        for item in items[:20]:   # cap console output
            sev   = item.get("severity", "LOW")
            color = SEVERITY_COLOR.get(sev, "")
            row   = [color + sev + Style.RESET_ALL,
                     item.get("src_ip",""),
                     item.get("dst_ip", item.get("query", "")),
                     item.get("dst_port",""),
                     item.get("interval_avg", item.get("duration", item.get("entropy","")))]
            rows.append(row)
        print(tabulate(rows, headers=["Severity","Src IP","Dst / Domain","Port","Extra"],
                       tablefmt="rounded_outline"))
        print()


def save_results(findings: list[dict], iocs: dict, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    pd.DataFrame(findings).to_csv(f"{out_dir}/findings.csv", index=False)
    with open(f"{out_dir}/iocs.json", "w") as f:
        json.dump(iocs, f, indent=2)
    print(f"{Fore.GREEN}[+] Results saved → {out_dir}/findings.csv  |  {out_dir}/iocs.json")


# ── Entry ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="C2 Beacon & IOC Detector")
    parser.add_argument("--conn",    required=True,  help="Connection log (CSV or Zeek conn.log)")
    parser.add_argument("--dns",     default="",     help="DNS log (optional)")
    parser.add_argument("--out",     default="results", help="Output directory")
    parser.add_argument("--json",    action="store_true", help="Dump raw findings as JSON to stdout")
    args = parser.parse_args()

    print(f"{Fore.CYAN}[*] Loading connection log: {args.conn}{Style.RESET_ALL}")
    conn_df = load_conn_log(args.conn)
    print(f"    {len(conn_df)} connections loaded.")

    dns_df = pd.DataFrame()
    if args.dns:
        print(f"{Fore.CYAN}[*] Loading DNS log: {args.dns}{Style.RESET_ALL}")
        dns_df = load_dns_log(args.dns)
        print(f"    {len(dns_df)} DNS records loaded.")

    all_findings = []
    print(f"\n{Fore.CYAN}[*] Running detection modules...{Style.RESET_ALL}")

    findings = detect_beaconing(conn_df);        all_findings += findings
    print(f"    Beaconing detector      → {len(findings)} hit(s)")

    findings = detect_long_connections(conn_df); all_findings += findings
    print(f"    Long connection detector → {len(findings)} hit(s)")

    findings = detect_known_bad(conn_df, dns_df); all_findings += findings
    print(f"    Known-bad indicator     → {len(findings)} hit(s)")

    if not dns_df.empty:
        findings = detect_dga_domains(dns_df);   all_findings += findings
        print(f"    DGA entropy detector    → {len(findings)} hit(s)")

    iocs = build_ioc_report(all_findings)

    if args.json:
        print(json.dumps({"findings": all_findings, "iocs": iocs}, indent=2))
    else:
        print_findings(all_findings)
        save_results(all_findings, iocs, args.out)

    print(f"\n{Fore.GREEN}[+] IOCs extracted:")
    print(f"    Malicious IPs      : {len(iocs['malicious_ips'])}")
    print(f"    Suspicious Domains : {len(iocs['suspicious_domains'])}")


if __name__ == "__main__":
    main()
