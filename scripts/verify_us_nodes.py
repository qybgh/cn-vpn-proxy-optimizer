#!/usr/bin/env python3
"""
Zero-dependency Real-US & Anti-Pollution Node Verifier for cn-vpn-proxy-optimizer.
Spins up a temporary isolated Mihomo instance on random high ports to verify every
US-named node against 3 strict criteria:
  1. Physical Exit Country: Cloudflare cdn-cgi/trace -> loc == "US" (rejects fake-US relays)
  2. Google/AGY GeoIP Cleanliness: Gemini API gate -> rejects "User location is not supported" ("送中" IPs)
  3. Consecutive Stability: 3x back-to-back HTTPS POSTs without TLS EOF or timeout drops
Outputs JSON with clean_us_nodes, rejected_us_nodes, and suggested exclude_regex.
"""

import argparse
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def find_mihomo_binary():
    candidates = [
        "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
        "/Applications/Clash Verge.app/Contents/MacOS/mihomo",
        "/Applications/Mihomo Party.app/Contents/Resources/sidecar/mihomo",
        "/opt/homebrew/bin/mihomo",
        "/usr/local/bin/mihomo",
    ]
    for c in candidates:
        if os.path.exists(c) and os.access(c, os.X_OK):
            return c
    return "mihomo"


def verify_subscription_us_nodes(mihomo_bin, data_dir, profile_paths, rounds=3):
    providers_yaml = []
    prov_names = []
    for idx, p in enumerate(profile_paths):
        pname = f"Sub{idx + 1}"
        prov_names.append(pname)
        abs_p = os.path.abspath(p)
        providers_yaml.append(
            f"""  {pname}:
    type: file
    path: "{abs_p}"
    override:
      additional-prefix: "[{pname}] " """
        )

    mixed_port = 17931
    ctrl_port = 19131
    use_list = ", ".join(prov_names)
    cfg_text = f"""mixed-port: {mixed_port}
mode: global
log-level: silent
ipv6: true
external-controller: 127.0.0.1:{ctrl_port}
dns:
  enable: true
  ipv6: true
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: [https://223.5.5.5/dns-query, https://1.12.12.12/dns-query]
proxy-providers:
{chr(10).join(providers_yaml)}
proxy-groups:
  - name: AUDIT_US
    type: select
    use: [{use_list}]
    filter: "(?i)美国|🇺🇸|美区|United States|\\\\bUS\\\\b"
"""
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
        tf.write(cfg_text)
        cfg_file = tf.name

    proc = subprocess.Popen(
        [mihomo_bin, "-d", data_dir, "-f", cfg_file],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    clean_nodes = []
    rejected_nodes = []

    try:
        for _ in range(30):
            time.sleep(0.3)
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{ctrl_port}/version", timeout=1)
                break
            except Exception:
                pass

        with urllib.request.urlopen(f"http://127.0.0.1:{ctrl_port}/proxies/AUDIT_US", timeout=3) as r:
            us_nodes = json.loads(r.read().decode()).get("all", [])

        urllib.request.urlopen(
            urllib.request.Request(
                f"http://127.0.0.1:{ctrl_port}/proxies/GLOBAL",
                data=b'{"name":"AUDIT_US"}',
                headers={"Content-Type": "application/json"},
                method="PUT",
            ),
            timeout=2,
        )

        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {"http": f"http://127.0.0.1:{mixed_port}", "https": f"http://127.0.0.1:{mixed_port}"}
            )
        )

        for node in us_nodes:
            raw_name = re.sub(r"^\[Sub\d+\]\s*", "", node)
            urllib.request.urlopen(
                urllib.request.Request(
                    f"http://127.0.0.1:{ctrl_port}/proxies/AUDIT_US",
                    data=json.dumps({"name": node}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="PUT",
                ),
                timeout=2,
            )

            # Gate 1: Cloudflare Exit Country == US
            cf_loc = "TIMEOUT"
            t0 = time.time()
            try:
                with opener.open("https://www.cloudflare.com/cdn-cgi/trace", timeout=4) as resp:
                    body = resp.read().decode("utf-8", errors="ignore")
                    m = re.search(r"^loc=(.+)$", body, re.M)
                    cf_loc = m.group(1).strip() if m else "UNKNOWN"
            except Exception:
                rejected_nodes.append({"node": raw_name, "reason": "unreachable_or_timeout"})
                continue
            rtt_ms = int((time.time() - t0) * 1000)

            if cf_loc != "US":
                rejected_nodes.append({"node": raw_name, "reason": f"fake_us_exit_loc_{cf_loc}"})
                continue

            # Gate 2 & 3: Google Gemini / AGY GeoIP Cleanliness + N-round consecutive stability
            passes = 0
            polluted = False
            for _ in range(rounds):
                try:
                    greq = urllib.request.Request(
                        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=AIzaSyDummyGeoAuditKey000",
                        data=b'{"contents":[{"parts":[{"text":"ping"}]}]}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    opener.open(greq, timeout=4.5)
                    passes += 1
                except urllib.error.HTTPError as he:
                    err_body = he.read().decode("utf-8", errors="ignore")
                    if "User location is not supported" in err_body:
                        polluted = True
                        break
                    if "API key not valid" in err_body or "API_KEY_INVALID" in err_body:
                        passes += 1
                except Exception:
                    pass

            if polluted:
                rejected_nodes.append({"node": raw_name, "reason": "google_geoip_polluted_unsupported_location"})
            elif passes < rounds:
                rejected_nodes.append({"node": raw_name, "reason": f"unstable_packet_loss_{passes}_of_{rounds}"})
            else:
                clean_nodes.append({"node": raw_name, "cf_loc": cf_loc, "rtt_ms": rtt_ms, "stability": f"{passes}/{rounds}"})

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        if os.path.exists(cfg_file):
            os.unlink(cfg_file)

    escaped_bad = [re.escape(x["node"]) for x in rejected_nodes]
    return {
        "clean_us_nodes": clean_nodes,
        "rejected_us_nodes": rejected_nodes,
        "exclude_regex": "|".join(escaped_bad) if escaped_bad else "",
    }


def main():
    parser = argparse.ArgumentParser(description="Audit US proxy nodes for real US exit, Google GeoIP cleanliness, and stability.")
    parser.add_argument("--data-dir", required=True, help="Mihomo data directory containing geoip.dat/geosite.dat")
    parser.add_argument("--profiles", nargs="+", required=True, help="One or more subscription YAML files to audit")
    parser.add_argument("--rounds", type=int, default=3, help="Consecutive stability test rounds per node (default: 3)")
    args = parser.parse_args()

    mihomo_bin = find_mihomo_binary()
    report = verify_subscription_us_nodes(mihomo_bin, args.data_dir, args.profiles, rounds=args.rounds)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
