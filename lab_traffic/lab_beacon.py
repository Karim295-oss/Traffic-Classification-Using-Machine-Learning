"""
EDUCATIONAL LAB TOOL - CYBER-N201 Blue Project 03
Simulates the *network shape* of malware beaconing so we have labeled
"malicious" flows to train on. It only talks to localhost (or a lab IP you
pass explicitly), sends only randomly generated fake data, and executes nothing.

Two modes:
  http : periodic GET "check-ins" with jitter, occasional POST of fake output
  dns  : DNS-tunnel-shaped UDP queries carrying base32-encoded fake data

Run (in a second terminal, while Wireshark is capturing):
  python lab_beacon.py --mode http --interval 5 --jitter 0.3 --count 300
  python lab_beacon.py --mode dns  --interval 2 --jitter 0.5 --count 300
"""
import argparse
import base64
import ipaddress
import os
import random
import socket
import struct
import time
import urllib.request


def fake_data(n):
    """Synthetic, clearly fake 'stolen data' - random bytes, nothing real."""
    return b"FAKE-LAB-DATA:" + os.urandom(n)


def http_beacon(host, port):
    url = f"http://{host}:{port}/api/v1/update?id={random.randint(1000, 9999)}"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (LabBeacon)"})
    urllib.request.urlopen(req, timeout=3).read()
    if random.random() < 0.2:      # sometimes "return task output"
        body = fake_data(random.randint(200, 1500))
        urllib.request.urlopen(urllib.request.Request(
            f"http://{host}:{port}/api/v1/result", data=body, method="POST"), timeout=3).read()


def dns_beacon(host, port):
    chunk = base64.b32encode(fake_data(random.randint(10, 30))).decode().strip("=").lower()
    labels = [chunk[i:i + 50] for i in range(0, len(chunk), 50)] + ["exfil", "lab", "test"]
    qname = b"".join(bytes([len(l)]) + l.encode() for l in labels) + b"\x00"
    header = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    packet = header + qname + struct.pack(">HH", 16, 1)          # TXT, IN
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(packet, (host, port))
    try:
        s.recvfrom(4096)
    except socket.timeout:
        pass
    s.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["http", "dns"], default="http")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int)
    p.add_argument("--interval", type=float, default=5.0, help="seconds between beacons")
    p.add_argument("--jitter", type=float, default=0.3, help="0.3 = +/-30%% random jitter")
    p.add_argument("--count", type=int, default=200)
    a = p.parse_args()

    ip = ipaddress.ip_address(a.host)
    if not (ip.is_loopback or ip.is_private):
        raise SystemExit("Refusing: lab tool only talks to localhost / private lab IPs.")

    port = a.port or (8080 if a.mode == "http" else 5300)
    send = http_beacon if a.mode == "http" else dns_beacon
    for i in range(a.count):
        try:
            send(a.host, port)
            print(f"[{a.mode}] beacon {i + 1}/{a.count}")
        except Exception as e:
            print("beacon failed:", e)
        time.sleep(a.interval * random.uniform(1 - a.jitter, 1 + a.jitter))


if __name__ == "__main__":
    main()
