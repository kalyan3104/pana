"""Require both testnet nodes to report connected peers and the same tip."""
import json
import subprocess
import sys
import time
from urllib.request import build_opener, ProxyHandler

def health(name, port):
    url = "http://127.0.0.1:19380/health"
    if "--native" in sys.argv:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:{port}/health", timeout=3) as r:
            return json.load(r)
    return json.loads(subprocess.check_output([
        "docker", "compose", "-f", "deployment/testnet.yml", "exec", "-T",
        name, "curl", "-fsS", "--max-time", "3", url
    ], timeout=10))

for attempt in range(30):
    try:
        nodes = [health("primary", 19380), health("replica", 19480)]
        if (all(n["network"] == "testnet" and n["status"] == "ok" and n["peers"] > 0 for n in nodes)
                and len({(n["height"], n["best_block_hash"]) for n in nodes}) == 1):
            print("Testnet peers connected at", nodes[0]["best_block_hash"])
            break
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(exc, file=sys.stderr)
    time.sleep(2)
else:
    sys.exit("Testnet peer or tip check failed")
