# iOS Shadowrocket (小火箭) Companion Export Guide

When a user has completed Clash/Mihomo optimization on desktop and wants to bring their **4-Gate Anti-"送中" AI Whitelist**, **Mainland China corridor routing**, **encrypted pure-IP DoH**, and **optional dual-subscription failover** to their iPhone/iPad running **Shadowrocket**, generate a tailored `.conf` file using `scripts/generate_shadowrocket_conf.py`.

## Key iOS Shadowrocket Architecture Notes

1. **iOS 50MB NetworkExtension RAM Ceiling (Jetsam Safety)**:
   - Never use multi-megabyte `ChinaMax_Domain.list` (~1.5MB) or full `Advertising.list` inside Shadowrocket, or iOS will randomly OOM-kill the VPN tunnel in the background.
   - The bundled generator strictly uses compact lists via the Mainland-friendly `testingcf.jsdelivr.net` mirror: `China/China_Domain.list` (`DOMAIN-SET`, ~51KB) + `China/China.list` (`RULE-SET`, ~2KB) + native `GEOIP,CN,DIRECT` + `AdvertisingLite.list` (~12KB).
2. **`DOMAIN-SET` vs. `RULE-SET`**:
   - Files ending in `_Domain.list` (dot-prefixed bare domains) MUST use `DOMAIN-SET,<url>,POLICY`; standard rule lists (`DOMAIN-SUFFIX,...`) use `RULE-SET,<url>,POLICY`.
3. **ICU Regex (`NSRegularExpression`) & Zero-Comma Constraint**:
   - Shadowrocket uses `policy-regex-filter=` with no separate `exclude-filter=`; high-multiplier (`>=4x`) and pseudo-info nodes are excluded via ICU negative lookahead `(?!...)`.
   - Because Shadowrocket separates group parameters with commas `,`, regex patterns inside `policy-regex-filter=` must **never contain literal commas**.
4. **Dual-Subscription Failover on iOS**:
   - If the user imports 2 subscriptions into Shadowrocket with distinct naming styles (e.g., `|` vs `【...】`, or vendor prefixes), pass `--primary-regex` and `--backup-regex` to build a `🛡️ 自动容灾 = fallback, 🟢 主力亚太自动, 🟡 备用亚太自动` chain plus 1-tap `⚡ 极速混选`.

## Generating the `.conf` File

```bash
python3 <skill_dir>/scripts/generate_shadowrocket_conf.py \
  --corridor east \
  --exclude-cheap-transit \
  --preferred-region US \
  --preferred-primary-regex "FixedUS-NodePrefix" \
  --ai-audit-json /path/to/verify_ai_nodes_output.json \
  --primary-regex "\\|" \
  --backup-regex "【亚洲】" \
  --output ~/Desktop/shadowrocket-optimized.conf
```

- `--exclude-cheap-transit` (optional, recommended when subscriptions include ample IEPL/专线/VLESS/V6 lines) excludes public-internet `中转|直连` nodes from daily Asia auto groups to prevent high-loss relays from breaking Telegram / long-lived sockets.
- `--preferred-region US` (optional) places `🇺🇸 美国纯净` first in `💎 纯净节点` so Shadowrocket automatically matches the user's Google account region upon import without manual switching.
- `--preferred-primary-regex` (optional, paired with `--preferred-region`) upgrades the preferred clean country group from `url-test` into a `fallback` chain (`固定主力` -> `备胎池`), locking Google/AI traffic to a stable dedicated/fixed IP with automatic failover.
- `📺 视频流媒体` defaults to `⚡ 纯净自动极速` so YouTube stays completely off "送中" relays without burning expensive 3x US traffic packs.

## iPhone Import Steps (Zero Third-Party Servers)

1. Ensure your subscription URL(s) are already imported on Shadowrocket's **Home (首页)** tab.
2. **AirDrop** the generated `.conf` file from Mac to iPhone (or save it to iCloud Drive -> Files app).
3. Tap the `.conf` file on iPhone -> Share -> **Open in Shadowrocket (拷贝到 Shadowrocket)**.
4. In Shadowrocket's **Config (配置)** tab -> tap the newly imported `.conf` under **Local Files (本地文件)** -> tap **Use Config (使用配置)**.
5. Verify in **Settings (设置) -> Latency Test (延迟测试方法)** that `CONNECT` or `GET` is enabled, and confirm **Global Routing (全局路由)** on the Home tab is set to **Config (配置)**.
