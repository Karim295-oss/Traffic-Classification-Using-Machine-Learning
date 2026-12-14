"""
EDUCATIONAL LAB TOOL - CYBER-N201 Blue Project 03
A fake "C2 server" that only listens on localhost. It hands out dummy tasks
over HTTP and answers fake DNS-style UDP queries. It never runs anything.
Its only job is to produce realistic *looking* beaconing traffic for training
and testing our classifier.

Run:  python lab_c2_server.py
"""
import json
import random
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"   # localhost only - do not change
HTTP_PORT = 8080
DNS_PORT = 5300


class BeaconHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Mostly "no task", sometimes a dummy task, like a real C2 would.
        task = random.choice(["none"] * 8 + ["sleep", "ping"])
        body = json.dumps({"task": task, "pad": "x" * random.randint(0, 64)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)          # receive the synthetic "result", discard it
        self.send_response(204)
        self.end_headers()

    def log_message(self, fmt, *args):
        print("[http]", self.address_string(), fmt % args)


def dns_like_responder():
    """Answers any UDP packet with a tiny fake reply (simulates a DNS tunnel endpoint)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, DNS_PORT))
    print(f"[dns ] fake DNS endpoint on udp://{HOST}:{DNS_PORT}")
    while True:
        data, addr = sock.recvfrom(4096)
        # echo the transaction id + a short fake answer
        sock.sendto(data[:2] + b"\x81\x80" + b"\x00" * 8 + b"ok", addr)


if __name__ == "__main__":
    threading.Thread(target=dns_like_responder, daemon=True).start()
    print(f"[http] fake C2 on http://{HOST}:{HTTP_PORT}  (Ctrl+C to stop)")
    HTTPServer((HOST, HTTP_PORT), BeaconHandler).serve_forever()
