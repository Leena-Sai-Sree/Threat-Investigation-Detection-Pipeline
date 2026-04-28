#!/usr/bin/env python3
"""
generate_traffic.py
Generates synthetic network traffic logs that simulate:
  - C2 beaconing (tight periodic intervals)
  - DGA domain queries
  - Normal background noise
  - Lateral movement (internal scanning)
  - Long-duration tunnel connections
Used for testing detections without real PCAP files.
"""

import csv
import os
import random
import math
import time
from datetime import datetime, timezone

random.seed(42)
BASE_TS = 1700000000  # ~Nov 2023 epoch

# ── Helpers ───────────────────────────────────────────────────────────────────

def rand_ip(internal=False):
    if internal:
        return f"10.10.{random.randint(1,5)}.{random.randint(2,254)}"
    # Plausible external IPs (non-RFC1918)
    first = random.choice([45,52,66,104,185,194,198,203,216])
    return f"{first}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"

def dga_domain(seed=None):
    """Generate a high-entropy DGA-style domain."""
    chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    rng = random.Random(seed or random.randint(0, 99999))
    length = rng.randint(10, 18)
    label = "".join(rng.choices(chars, k=length))
    tld = rng.choice(["com","net","ru","cc","xyz","info","biz"])
    return f"{label}.{tld}"

def legit_domain():
    pool = [
        "windowsupdate.com","microsoft.com","google.com","amazon.com",
        "akamaiedge.net","cloudfront.net","office365.com","azure.com",
        "googleapis.com","gstatic.com","github.com","s3.amazonaws.com",
    ]
    return random.choice(pool)

# ── Traffic Generators ────────────────────────────────────────────────────────

def gen_beacon_traffic(writer, attacker_ip, c2_ip, port, count=30, interval=60, jitter=0.4):
    """Simulate periodic C2 beaconing with tight jitter."""
    ts = BASE_TS + random.randint(0, 3600)
    for _ in range(count):
        writer.writerow({
            "ts":         round(ts, 3),
            "src_ip":     attacker_ip,
            "dst_ip":     c2_ip,
            "dst_port":   port,
            "proto":      "tcp",
            "duration":   round(random.uniform(0.5, 2.5), 3),
            "bytes_sent": random.randint(200, 800),
            "bytes_recv": random.randint(500, 3000),
        })
        ts += interval + random.gauss(0, jitter)


def gen_long_connection(writer, src, dst, port=443):
    """Simulate a persistent tunnel (e.g., DNS-over-HTTPS C2, reverse shell)."""
    ts = BASE_TS + random.randint(100, 500)
    writer.writerow({
        "ts":         round(ts, 3),
        "src_ip":     src,
        "dst_ip":     dst,
        "dst_port":   port,
        "proto":      "tcp",
        "duration":   round(random.uniform(600, 3600), 1),
        "bytes_sent": random.randint(50000, 500000),
        "bytes_recv": random.randint(50000, 500000),
    })


def gen_suspicious_port(writer, src, dst):
    for port in [4444, 1337]:
        ts = BASE_TS + random.randint(0, 7200)
        writer.writerow({
            "ts":         round(ts, 3),
            "src_ip":     src,
            "dst_ip":     dst,
            "dst_port":   port,
            "proto":      "tcp",
            "duration":   round(random.uniform(1, 120), 2),
            "bytes_sent": random.randint(1000, 50000),
            "bytes_recv": random.randint(1000, 50000),
        })


def gen_background_noise(writer, n=200):
    common_ports = [80, 443, 53, 22, 25, 587, 993, 8080]
    for _ in range(n):
        ts = BASE_TS + random.randint(0, 86400)
        src = rand_ip(internal=True)
        dst = rand_ip(internal=False)
        writer.writerow({
            "ts":         round(ts, 3),
            "src_ip":     src,
            "dst_ip":     dst,
            "dst_port":   random.choice(common_ports),
            "proto":      random.choice(["tcp","udp"]),
            "duration":   round(random.uniform(0.01, 30), 3),
            "bytes_sent": random.randint(100, 50000),
            "bytes_recv": random.randint(100, 200000),
        })


# ── DNS Log Generators ────────────────────────────────────────────────────────

def gen_dga_queries(writer, src_ip, count=15):
    ts = BASE_TS + random.randint(0, 1800)
    for i in range(count):
        writer.writerow({
            "ts":     round(ts, 3),
            "src_ip": src_ip,
            "query":  dga_domain(seed=i * 7),
            "answer": "-",
        })
        ts += random.uniform(1, 10)


def gen_known_bad_query(writer, src_ip):
    bads = ["update-service.net","cdn-delivery.xyz","analytics-ping.io"]
    ts = BASE_TS + random.randint(0, 900)
    for d in bads:
        writer.writerow({
            "ts":     round(ts, 3),
            "src_ip": src_ip,
            "query":  d,
            "answer": rand_ip(),
        })
        ts += random.uniform(60, 300)


def gen_legit_dns(writer, n=100):
    internal_hosts = [rand_ip(internal=True) for _ in range(10)]
    ts = BASE_TS
    for _ in range(n):
        writer.writerow({
            "ts":     round(ts, 3),
            "src_ip": random.choice(internal_hosts),
            "query":  legit_domain(),
            "answer": rand_ip(),
        })
        ts += random.uniform(1, 120)


# ── Main ──────────────────────────────────────────────────────────────────────

CONN_FIELDS = ["ts","src_ip","dst_ip","dst_port","proto","duration","bytes_sent","bytes_recv"]
DNS_FIELDS  = ["ts","src_ip","query","answer"]

def main():
    os.makedirs("data", exist_ok=True)

    # ── Conn log ──────────────────────────────────────────────────────────────
    with open("data/conn.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CONN_FIELDS)
        writer.writeheader()

        # C2 beacon: 10.10.1.50 → 185.220.101.42:443, every 60s ±0.4s
        gen_beacon_traffic(writer,
            attacker_ip="10.10.1.50",
            c2_ip="185.220.101.42",
            port=443, count=35, interval=60, jitter=0.4)

        # Second beacon channel: port 8080, different host
        gen_beacon_traffic(writer,
            attacker_ip="10.10.2.77",
            c2_ip="194.165.16.5",
            port=8080, count=20, interval=120, jitter=0.8)

        # Long-duration reverse tunnel
        gen_long_connection(writer, "10.10.1.50", "185.220.101.42", port=443)

        # Suspicious ports (reverse shells)
        gen_suspicious_port(writer, "10.10.3.200", "52.88.14.66")

        # Normal background
        gen_background_noise(writer, n=300)

    print("[+] data/conn.csv written")

    # ── DNS log ───────────────────────────────────────────────────────────────
    with open("data/dns.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=DNS_FIELDS)
        writer.writeheader()

        gen_dga_queries(writer, "10.10.1.50", count=20)
        gen_known_bad_query(writer, "10.10.2.77")
        gen_legit_dns(writer, n=150)

    print("[+] data/dns.csv written")
    print("[*] Run: python analysis/c2_beacon_detector.py --conn data/conn.csv --dns data/dns.csv")


if __name__ == "__main__":
    main()
