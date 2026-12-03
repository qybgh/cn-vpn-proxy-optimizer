#!/usr/bin/env python3
"""
Zero-dependency Real-US & Full AI-Suite Node Verifier for cn-vpn-proxy-optimizer.
Audits EVERY candidate node destined for US groups and [🤖 AI 专线] (across all multipliers)
against 3 strict real-world gates:
  1. OpenAI Region Gate (parallel via Mihomo): ios.chat.openai.com -> HTTP 200 (blocks HK/CN/403)
  2. Physical Exit Country: Cloudflare cdn-cgi/trace -> loc == "US" (blocks fake-US relays)
  3. Google Gemini / AGY Anti-Pollution + Consecutive Stability: 3x back-to-back API POSTs
     without "User location is not supported" ("送中" IPs) or TLS EOF / packet-loss drops.
Outputs JSON with clean_us_nodes, rejected_us_nodes, and ready-to-use exclude_regex.
"""

import argparse
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

CHROME_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
OPENAI_STATUS_URL = "https://ios.chat.openai.com/public-api/mobile/server_status/v1"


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


def verify_subscription_us_nodes(mihomo_bin, data_dir, profile_paths, rounds=5):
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

        # Gate 1 (Parallel): OpenAI Region Gate (expected=200)
        q_url = urllib.parse.quote(OPENAI_STATUS_URL, safe="")
        with urllib.request.urlopen(
            f"http://127.0.0.1:{ctrl_port}/group/AUDIT_US/delay?url={q_url}&timeout=4000&expected=200",
            timeout=10,
        ) as r:
            openai_ok = json.loads(r.read().decode())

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
            if node not in openai_ok:
                rejected_nodes.append({"node": raw_name, "reason": "openai_403_or_timeout"})
                continue

            urllib.request.urlopen(
                urllib.request.Request(
                    f"http://127.0.0.1:{ctrl_port}/proxies/AUDIT_US",
                    data=json.dumps({"name": node}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="PUT",
                ),
                timeout=2,
            )

            # Gate 2: Cloudflare Exit Country == US
            cf_loc = "TIMEOUT"
            try:
                req_cf = urllib.request.Request(
                    "https://www.cloudflare.com/cdn-cgi/trace",
                    headers={"User-Agent": CHROME_UA},
                )
                with opener.open(req_cf, timeout=3.5) as resp:
                    body = resp.read().decode("utf-8", errors="ignore")
                    m = re.search(r"^loc=(.+)$", body, re.M)
                    cf_loc = m.group(1).strip() if m else "UNKNOWN"
            except Exception:
                rejected_nodes.append({"node": raw_name, "reason": "cf_trace_timeout"})
                continue

            if cf_loc != "US":
                rejected_nodes.append({"node": raw_name, "reason": f"fake_us_exit_loc_{cf_loc}"})
                continue

            # Gate 3: Google Gemini / AGY GeoIP Cleanliness + N-round consecutive stability
            passes = 0
            polluted = False
            for _ in range(rounds):
                try:
                    greq = urllib.request.Request(
                        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=AIzaSyDummyGeoAuditKey000",
                        data=b'{"contents":[{"parts":[{"text":"ping"}]}]}',
                        headers={"Content-Type": "application/json", "User-Agent": CHROME_UA},
                        method="POST",
                    )
                    opener.open(greq, timeout=4.0)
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
                clean_nodes.append({
                    "node": raw_name,
                    "cf_loc": cf_loc,
                    "openai_delay_ms": openai_ok[node],
                    "gemini_stability": f"{passes}/{rounds}",
                })

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        if os.path.exists(cfg_file):
            os.unlink(cfg_file)

    dedup_bad = list(dict.fromkeys(re.escape(x["node"]) for x in rejected_nodes))
    return {
        "clean_us_nodes": clean_nodes,
        "rejected_us_nodes": rejected_nodes,
        "exclude_regex": "|".join(dedup_bad) if dedup_bad else "",
    }


def main():
    parser = argparse.ArgumentParser(
        description="Audit ALL AI/US candidate nodes for real US exit, OpenAI 200, Google GeoIP cleanliness, and stability."
    )
    parser.add_argument("--data-dir", required=True, help="Mihomo data directory containing geoip.dat/geosite.dat")
    parser.add_argument("--profiles", nargs="+", required=True, help="One or more subscription YAML files to audit")
    parser.add_argument("--rounds", type=int, default=5, help="Consecutive stability test rounds per node (default: 5)")
    args = parser.parse_args()

    mihomo_bin = find_mihomo_binary()
    report = verify_subscription_us_nodes(mihomo_bin, args.data_dir, args.profiles, rounds=args.rounds)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
