// Parameterized Global Script.js Template for Clash Verge Rev / Mihomo Party
// Customize USER_OPTIONS below per Phase 1 detection & Phase 2 user confirmation.

const USER_OPTIONS = {
  // Geographic corridor: "east" (华东沪苏浙) | "south" (华南广深闽) | "north" (华北东北) | "inland" (西南华中西北)
  corridor: "east",
  // Set true ONLY when detect_env.py confirms native global IPv6 on active NIC
  enableIPv6: true,
  // Exclude >= 4x high-multiplier nodes from automatic url-test groups
  excludeHighMultiplierInAuto: true,
  // Optional Scenario 3 Corporate VPN domains & gateway IPs (leave empty [] if Scenario 1/2)
  companyDomains: [], // e.g. ["corp-example.com", "internal.corp"]
  companyVpnGatewayHosts: [], // e.g. ["vpn.corp-example.com"]
  companyVpnGatewayCidrs: [], // e.g. ["203.0.113.10/32"]
  // Optional Scenario 2A extra local outbound proxies (e.g. secondary residential SOCKS5 port)
  extraLocalProxies: [], // e.g. [{ name: "🏠 第二出海通道", type: "socks5", server: "127.0.0.1", port: 12450, udp: true }]
};

// HTTPS Cloudflare 204 prevents entry-relay spoofing of gstatic 204
const LATENCY_TEST_URL = "https://cp.cloudflare.com/generate_204";

const URL_TEST_LAZY = {
  type: "url-test",
  url: LATENCY_TEST_URL,
  interval: 300,
  timeout: 4000,
  tolerance: 50,
  lazy: true,
};

const URL_TEST_EAGER = {
  ...URL_TEST_LAZY,
  lazy: false,
};

const INFO_NODE_REGEX =
  /剩余|流量|到期|重置|官网|建议|套餐|过期|有效|网址|客服|通知|群组|频道|订阅|更新|Traffic|Expire|Reset|Website|Notice|Status/i;
const HIGH_MULTIPLIER_REGEX = /([4-9]|[1-9]\d+)\s*[xX倍]/i;
const TEST_NODE_REGEX = /测试|\btest\b/i;

const REGION_PATTERNS = {
  US: /美国|🇺🇸|美区|United States|\bUS\b/i,
  HK: /香港|🇭🇰|Hong Kong|\bHK\b/i,
  JP: /日本|🇯🇵|Japan|\bJP\b/i,
  TW: /台湾|🇹🇼|Taiwan|\bTW\b/i,
  SG: /新加坡|🇸🇬|狮城|Singapore|\bSG\b/i,
  KR: /韩国|🇰🇷|首尔|Korea|\bKR\b/i,
};

const CORRIDOR_PATTERNS = {
  east: /香港|日本|台湾|新加坡|韩国|🇭🇰|🇯🇵|🇹🇼|🇸🇬|🇰🇷|\b(HK|JP|TW|SG|KR)\b/i,
  south: /香港|台湾|新加坡|🇭🇰|🇹🇼|🇸🇬|\b(HK|TW|SG)\b/i,
  north: /日本|韩国|香港|新加坡|🇯🇵|🇰🇷|🇭🇰|🇸🇬|\b(JP|KR|HK|SG)\b/i,
  inland: /香港|新加坡|日本|台湾|🇭🇰|🇸🇬|🇯🇵|🇹🇼|\b(HK|SG|JP|TW)\b/i,
};

function nodeQualityRank(name) {
  if (/进阶\s*IEPL|IEPL|IPLC|专线|CN2|GIA|9929|V6|Vless/i.test(name)) return 0;
  if (/中转|直连/i.test(name)) return 2;
  return 1;
}

function sortByQuality(names) {
  return [...names].sort((a, b) => nodeQualityRank(a) - nodeQualityRank(b));
}

function unique(arr) {
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    if (item && !seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

function buildDnsConfig() {
  const domesticDoH = [
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
  ];
  const foreignDoH = [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
  ];

  const companyFakeIpFilter = USER_OPTIONS.companyDomains.map((d) => `+.${d}`);
  const companyDnsPolicy = {};
  for (const d of USER_OPTIONS.companyDomains) {
    companyDnsPolicy[`+.${d}`] = ["system"];
  }

  const defaultNs = USER_OPTIONS.enableIPv6
    ? ["223.5.5.5", "119.29.29.29", "2400:3200::1"]
    : ["223.5.5.5", "119.29.29.29"];

  return {
    enable: true,
    ipv6: USER_OPTIONS.enableIPv6,
    "cache-algorithm": "arc",
    "prefer-h3": false,
    "use-hosts": true,
    "use-system-hosts": true,
    "respect-rules": true,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    ...(USER_OPTIONS.enableIPv6
      ? { "fake-ip-range6": "fdfe:dcba:9876::1/64" }
      : {}),
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": [
      ...companyFakeIpFilter,
      "geosite:private",
      "geosite:cn",
      "geosite:connectivity-check",
      "+.lan",
      "+.local",
      "+.arpa",
      "+.home.arpa",
      "time.*.com",
      "time.*.gov",
      "time.*.edu.cn",
      "time.*.apple.com",
      "ntp.*.com",
      "+.pool.ntp.org",
      "localhost.ptlogin2.qq.com",
      "localhost.sec.qq.com",
      "localhost.work.weixin.qq.com",
      "+.msftconnecttest.com",
      "+.msftncsi.com",
      "dns.msftncsi.com",
      "captive.apple.com",
      "+.stun.*.*",
      "+.stun.*.*.*",
      "stun.*.*",
      "stun.*.*.*",
      "+.mcdn.bilivideo.cn",
      "+.market.xiaomi.com",
    ],
    "default-nameserver": defaultNs,
    "proxy-server-nameserver": [
      "https://223.5.5.5/dns-query",
      "https://1.12.12.12/dns-query",
      "223.5.5.5",
      "119.29.29.29",
    ],
    "direct-nameserver": domesticDoH,
    "direct-nameserver-follow-policy": true,
    nameserver: domesticDoH,
    fallback: foreignDoH,
    "fallback-filter": {
      geoip: true,
      "geoip-code": "CN",
      ipcidr: ["240.0.0.0/4", "0.0.0.0/32", "127.0.0.1/32"],
      domain: [
        "+.google.com",
        "+.googleapis.com",
        "+.youtube.com",
        "+.openai.com",
        "+.chatgpt.com",
        "+.anthropic.com",
        "+.claude.ai",
        "+.github.com",
      ],
    },
    // Strict Three-Way DNS Isolation: "system" ONLY for corporate & LAN domains
    "nameserver-policy": {
      ...companyDnsPolicy,
      "geosite:private": ["system"],
      "+.local": ["system"],
      "+.lan": ["system"],
      "+.home.arpa": ["system"],
      "geosite:cn,apple-cn,steam@cn,microsoft@cn,category-games@cn":
        domesticDoH,
      "geosite:geolocation-!cn,gfw,openai,anthropic,google-gemini,category-ai-!cn,google,youtube,github,telegram":
        foreignDoH,
    },
  };
}

function buildRules() {
  const companyRules = [
    ...USER_OPTIONS.companyVpnGatewayHosts.map((h) => `DOMAIN,${h},🎯 全球直连`),
    ...USER_OPTIONS.companyVpnGatewayCidrs.map(
      (c) => `IP-CIDR,${c},🎯 全球直连,no-resolve`
    ),
    ...USER_OPTIONS.companyDomains.map((d) => `DOMAIN-SUFFIX,${d},🎯 全球直连`),
  ];

  return [
    ...companyRules,
    "GEOSITE,private,🎯 全球直连",
    "GEOIP,private,🎯 全球直连,no-resolve",
    "DOMAIN-SUFFIX,local,🎯 全球直连",
    "DOMAIN-SUFFIX,lan,🎯 全球直连",
    "DOMAIN,localhost.ptlogin2.qq.com,🎯 全球直连",
    "DOMAIN,localhost.sec.qq.com,🎯 全球直连",
    "DOMAIN,localhost.work.weixin.qq.com,🎯 全球直连",
    "DOMAIN,captive.apple.com,🎯 全球直连",
    "DOMAIN-SUFFIX,push.apple.com,🎯 全球直连",

    "IP-CIDR,223.5.5.5/32,🎯 全球直连,no-resolve",
    "IP-CIDR,223.6.6.6/32,🎯 全球直连,no-resolve",
    "IP-CIDR,119.29.29.29/32,🎯 全球直连,no-resolve",
    "IP-CIDR,1.12.12.12/32,🎯 全球直连,no-resolve",
    "IP-CIDR,120.53.53.53/32,🎯 全球直连,no-resolve",
    "IP-CIDR,1.1.1.1/32,🚀 节点选择,no-resolve",
    "IP-CIDR,1.0.0.1/32,🚀 节点选择,no-resolve",
    "IP-CIDR,8.8.8.8/32,🌐 Google 服务,no-resolve",
    "IP-CIDR,8.8.4.4/32,🌐 Google 服务,no-resolve",

    // Chinese AI & Domestic CDN Whitelist
    "DOMAIN-SUFFIX,deepseek.com,🎯 全球直连",
    "DOMAIN-SUFFIX,moonshot.cn,🎯 全球直连",
    "DOMAIN-SUFFIX,kimi.com,🎯 全球直连",
    "DOMAIN-SUFFIX,doubao.com,🎯 全球直连",
    "DOMAIN-SUFFIX,coze.cn,🎯 全球直连",
    "DOMAIN-SUFFIX,qwen.ai,🎯 全球直连",
    "DOMAIN-SUFFIX,tongyi.aliyun.com,🎯 全球直连",
    "DOMAIN-SUFFIX,bigmodel.cn,🎯 全球直连",
    "DOMAIN-SUFFIX,zhipuai.cn,🎯 全球直连",
    "DOMAIN-SUFFIX,minimax.chat,🎯 全球直连",
    "DOMAIN-SUFFIX,minimaxi.com,🎯 全球直连",
    "DOMAIN-SUFFIX,siliconflow.cn,🎯 全球直连",
    "DOMAIN-SUFFIX,volces.com,🎯 全球直连",
    "DOMAIN,cn.bing.com,🎯 全球直连",
    "DOMAIN-SUFFIX,bilivideo.com,🎯 全球直连",
    "DOMAIN-SUFFIX,bilivideo.cn,🎯 全球直连",
    "DOMAIN-SUFFIX,steamcontent.com,🎯 全球直连",
    "DOMAIN-SUFFIX,steamserver.net,🎯 全球直连",
    "DOMAIN-SUFFIX,dl.steam.clngaa.com,🎯 全球直连",
    "DOMAIN-SUFFIX,st.dl.bscstorage.net,🎯 全球直连",
    "DOMAIN-SUFFIX,st.dl.eccdnx.com,🎯 全球直连",
    "DOMAIN-SUFFIX,st.dl.pinyuncloud.com,🎯 全球直连",
    "DOMAIN,safebrowsing.googleapis.com,🎯 全球直连",
    "DOMAIN,safebrowsing.urlsec.qq.com,🎯 全球直连",
    "DOMAIN,testingcf.jsdelivr.net,🎯 全球直连",

    "GEOSITE,category-ads-all,🛑 广告拦截",

    // AI Services (Default -> 🇺🇸 美国自动优选 to bypass HK geo-blocks)
    "GEOSITE,openai,🤖 AI 服务",
    "GEOSITE,anthropic,🤖 AI 服务",
    "GEOSITE,google-gemini,🤖 AI 服务",
    "GEOSITE,category-ai-!cn,🤖 AI 服务",
    "DOMAIN-SUFFIX,chatgpt.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,oaistatic.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,oaiusercontent.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,sora.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,claude.ai,🤖 AI 服务",
    "DOMAIN-SUFFIX,claude.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,claudeusercontent.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,anthropic.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,gemini.google.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,aistudio.google.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,deepmind.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,deepmind.google,🤖 AI 服务",
    "DOMAIN-SUFFIX,notebooklm.google.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,notebooklm.google,🤖 AI 服务",
    "DOMAIN-SUFFIX,labs.google,🤖 AI 服务",
    "DOMAIN-SUFFIX,antigravity.google,🤖 AI 服务",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,cursor.sh,🤖 AI 服务",
    "DOMAIN-SUFFIX,cursor.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,cursor-cdn.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,windsurf.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,codeium.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,perplexity.ai,🤖 AI 服务",
    "DOMAIN-SUFFIX,x.ai,🤖 AI 服务",
    "DOMAIN-SUFFIX,grok.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,githubcopilot.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,copilot.microsoft.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,poe.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,mistral.ai,🤖 AI 服务",
    "DOMAIN-SUFFIX,groq.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,huggingface.co,🤖 AI 服务",
    "DOMAIN-SUFFIX,hf.co,🤖 AI 服务",
    "DOMAIN-SUFFIX,openrouter.ai,🤖 AI 服务",
    "DOMAIN-SUFFIX,apple-relay.apple.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,apple-relay.cloudflare.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,apple-relay.fastly-edge.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,cp4.cloudflare.com,🤖 AI 服务",
    "DOMAIN-SUFFIX,gspe1-ssl.ls.apple.com,🤖 AI 服务",

    // GitHub & Dev
    "GEOSITE,github,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,ghcr.io,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,githubusercontent.com,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,githubassets.com,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,npmjs.org,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,npmjs.com,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,pypi.org,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,pythonhosted.org,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,docker.io,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,docker.com,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,brew.sh,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,golang.org,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,pkg.go.dev,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,crates.io,💻 GitHub / 开发",
    "DOMAIN-SUFFIX,stackoverflow.com,💻 GitHub / 开发",

    "GEOSITE,telegram,📲 Telegram",
    "GEOIP,telegram,📲 Telegram,no-resolve",

    "GEOSITE,youtube,📺 国际流媒体",
    "GEOSITE,netflix,📺 国际流媒体",
    "GEOIP,netflix,📺 国际流媒体,no-resolve",
    "GEOSITE,disney,📺 国际流媒体",
    "GEOSITE,spotify,📺 国际流媒体",
    "GEOSITE,tiktok,📺 国际流媒体",

    "GEOSITE,twitter,📱 社交媒体",
    "GEOSITE,x,📱 社交媒体",
    "GEOIP,twitter,📱 社交媒体,no-resolve",
    "DOMAIN-SUFFIX,reddit.com,📱 社交媒体",
    "DOMAIN-SUFFIX,discord.com,📱 社交媒体",
    "DOMAIN-SUFFIX,discord.gg,📱 社交媒体",
    "DOMAIN-SUFFIX,instagram.com,📱 社交媒体",
    "DOMAIN-SUFFIX,facebook.com,📱 社交媒体",
    "GEOIP,facebook,📱 社交媒体,no-resolve",

    "GEOSITE,google,🌐 Google 服务",
    "GEOIP,google,🌐 Google 服务,no-resolve",

    "GEOSITE,apple-cn,🎯 全球直连",
    "GEOSITE,icloud,🍎 Apple 服务",
    "GEOSITE,apple,🍎 Apple 服务",
    "GEOSITE,microsoft@cn,🎯 全球直连",
    "GEOSITE,microsoft,🪟 Microsoft 服务",
    "GEOSITE,steam@cn,🎯 全球直连",
    "GEOSITE,category-games@cn,🎯 全球直连",
    "GEOSITE,steam,🎮 游戏平台",

    "GEOSITE,cn,🎯 全球直连",
    "GEOSITE,tld-cn,🎯 全球直连",
    "DOMAIN-SUFFIX,cn,🎯 全球直连",
    "GEOSITE,gfw,🚀 节点选择",
    "GEOSITE,geolocation-!cn,🚀 节点选择",
    "GEOIP,cn,🎯 全球直连",
    "MATCH,🐟 漏网之鱼",
  ];
}

function buildMultiProviderGroups(providerNames) {
  const getLabel = (p, idx) =>
    idx === 0 ? `🥇 ${p}` : `🛡️ ${p}`;

  const RE2_AUTO_EXCLUDE = USER_OPTIONS.excludeHighMultiplierInAuto
    ? "(?i)([4-9]|[1-9]\\d+)\\s*[xX倍]|测试|\\btest\\b"
    : "(?i)测试|\\btest\\b";
  const corridorMap = {
    east: "(?i)香港|日本|台湾|新加坡|韩国|🇭🇰|🇯🇵|🇹🇼|🇸🇬|🇰🇷|\\b(HK|JP|TW|SG|KR)\\b",
    south: "(?i)香港|台湾|新加坡|🇭🇰|🇹🇼|🇸🇬|\\b(HK|TW|SG)\\b",
    north: "(?i)日本|韩国|香港|新加坡|🇯🇵|🇰🇷|🇭🇰|🇸🇬|\\b(JP|KR|HK|SG)\\b",
    inland: "(?i)香港|新加坡|日本|台湾|🇭🇰|🇸🇬|🇯🇵|🇹🇼|\\b(HK|SG|JP|TW)\\b",
  };
  const RE2_CORRIDOR = corridorMap[USER_OPTIONS.corridor] || corridorMap.east;
  const RE2_US = "(?i)美国|🇺🇸|美区|United States|\\bUS\\b";
  const RE2_AI_NON_HK = "(?i)日本|台湾|新加坡|🇯🇵|🇹🇼|🇸🇬|\\b(JP|TW|SG)\\b";

  const asiaPerProvider = [];
  const usPerProvider = [];
  const aiBackupPerProvider = [];
  const subProviderGroups = [];

  providerNames.forEach((prov, idx) => {
    const isPrimary = idx === 0;
    const tag = getLabel(prov, idx);
    const asiaName = `${tag} 亚太优选`;
    const usName = `${tag} 美国优选`;
    const aiBakName = `${tag} 日新台备选`;
    asiaPerProvider.push(asiaName);
    usPerProvider.push(usName);
    aiBackupPerProvider.push(aiBakName);

    subProviderGroups.push(
      {
        name: asiaName,
        ...(isPrimary ? URL_TEST_EAGER : URL_TEST_LAZY),
        use: [prov],
        filter: RE2_CORRIDOR,
        "exclude-filter": RE2_AUTO_EXCLUDE,
      },
      {
        name: usName,
        ...(isPrimary ? URL_TEST_EAGER : URL_TEST_LAZY),
        use: [prov],
        filter: RE2_US,
        "exclude-filter": RE2_AUTO_EXCLUDE,
      },
      {
        name: aiBakName,
        ...URL_TEST_LAZY,
        use: [prov],
        filter: RE2_AI_NON_HK,
        "exclude-filter": RE2_AUTO_EXCLUDE,
      }
    );
  });

  const FALLBACK_COMMON = {
    type: "fallback",
    url: LATENCY_TEST_URL,
    interval: 180,
    timeout: 4000,
    lazy: false,
  };

  return [
    {
      name: "🚀 节点选择",
      type: "select",
      proxies: [
        "🛡️ 亚太主备容灾 (保流量)",
        "⚡ 亚太极速混选 (无差别)",
        "🛡️ 美国主备容灾 (保流量)",
        "⚡ 美国极速混选 (无差别)",
        ...asiaPerProvider,
        ...usPerProvider,
        "DIRECT",
      ],
      use: providerNames,
    },
    {
      name: "🤖 AI 服务",
      type: "select",
      proxies: [
        "🛡️ 美国主备容灾 (保流量)",
        "⚡ 美国极速混选 (无差别)",
        ...usPerProvider,
        "🚀 节点选择",
      ],
      use: providerNames,
      filter: RE2_US,
    },
    {
      name: "🛡️ 亚太主备容灾 (保流量)",
      ...FALLBACK_COMMON,
      proxies: asiaPerProvider,
    },
    {
      name: "🛡️ 美国主备容灾 (保流量)",
      ...FALLBACK_COMMON,
      proxies: [...usPerProvider, ...aiBackupPerProvider],
    },
    {
      name: "⚡ 亚太极速混选 (无差别)",
      ...URL_TEST_LAZY,
      use: providerNames,
      filter: RE2_CORRIDOR,
      "exclude-filter": RE2_AUTO_EXCLUDE,
    },
    {
      name: "⚡ 美国极速混选 (无差别)",
      ...URL_TEST_LAZY,
      use: providerNames,
      filter: RE2_US,
      "exclude-filter": RE2_AUTO_EXCLUDE,
    },
    {
      name: "🌐 Google 服务",
      type: "select",
      proxies: ["🚀 节点选择", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)", "🛡️ 美国主备容灾 (保流量)"],
    },
    {
      name: "💻 GitHub / 开发",
      type: "select",
      proxies: ["🚀 节点选择", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)", "DIRECT"],
    },
    {
      name: "📺 国际流媒体",
      type: "select",
      proxies: ["🚀 节点选择", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)", "🛡️ 美国主备容灾 (保流量)"],
    },
    {
      name: "📲 Telegram",
      type: "select",
      proxies: ["🚀 节点选择", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)"],
    },
    {
      name: "📱 社交媒体",
      type: "select",
      proxies: ["🚀 节点选择", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)", "🛡️ 美国主备容灾 (保流量)"],
    },
    {
      name: "🎮 游戏平台",
      type: "select",
      proxies: ["🚀 节点选择", "DIRECT", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)"],
    },
    {
      name: "🍎 Apple 服务",
      type: "select",
      proxies: ["DIRECT", "🚀 节点选择", "🛡️ 美国主备容灾 (保流量)", "🛡️ 亚太主备容灾 (保流量)"],
    },
    {
      name: "🪟 Microsoft 服务",
      type: "select",
      proxies: ["DIRECT", "🚀 节点选择", "🛡️ 美国主备容灾 (保流量)", "🛡️ 亚太主备容灾 (保流量)"],
    },
    ...subProviderGroups,
    {
      name: "🎯 全球直连",
      type: "select",
      proxies: ["DIRECT", "🚀 节点选择"],
    },
    {
      name: "🛑 广告拦截",
      type: "select",
      proxies: ["REJECT", "DIRECT"],
    },
    {
      name: "🐟 漏网之鱼",
      type: "select",
      proxies: ["🚀 节点选择", "🛡️ 亚太主备容灾 (保流量)", "⚡ 亚太极速混选 (无差别)", "DIRECT"],
    },
  ];
}

function main(config, profileName) {
  if (!config) return config;

  // Multi-subscription proxy-providers aggregation mode
  const providerObj = config["proxy-providers"];
  if (
    providerObj &&
    typeof providerObj === "object" &&
    Object.keys(providerObj).length > 0
  ) {
    config.ipv6 = USER_OPTIONS.enableIPv6;
    config.dns = buildDnsConfig();
    config["proxy-groups"] = buildMultiProviderGroups(Object.keys(providerObj));
    config.rules = buildRules();
    return config;
  }

  if (!Array.isArray(config.proxies)) return config;

  if (USER_OPTIONS.extraLocalProxies.length > 0) {
    config.proxies.push(...USER_OPTIONS.extraLocalProxies);
  }
  if (config.proxies.length === 0) return config;

  const allRealNames = config.proxies
    .map((p) => (p && typeof p.name === "string" ? p.name : ""))
    .filter((n) => n && !INFO_NODE_REGEX.test(n));
  if (allRealNames.length === 0) return config;

  const isAutoCandidate = (name) =>
    (!USER_OPTIONS.excludeHighMultiplierInAuto ||
      !HIGH_MULTIPLIER_REGEX.test(name)) &&
    !TEST_NODE_REGEX.test(name);

  const pickRegionAuto = (regex) => {
    const matched = allRealNames.filter((n) => regex.test(n));
    const normal = matched.filter(isAutoCandidate);
    return sortByQuality(normal.length > 0 ? normal : matched);
  };

  const usAll = sortByQuality(
    allRealNames.filter((n) => REGION_PATTERNS.US.test(n))
  );
  const usAuto = pickRegionAuto(REGION_PATTERNS.US);
  const hkAuto = pickRegionAuto(REGION_PATTERNS.HK);
  const jpAuto = pickRegionAuto(REGION_PATTERNS.JP);
  const twAuto = pickRegionAuto(REGION_PATTERNS.TW);
  const sgAuto = pickRegionAuto(REGION_PATTERNS.SG);

  const corridorRegex =
    CORRIDOR_PATTERNS[USER_OPTIONS.corridor] || CORRIDOR_PATTERNS.east;
  const corridorPool = pickRegionAuto(corridorRegex);
  const generalAutoPool =
    corridorPool.length > 0
      ? corridorPool
      : sortByQuality(
          allRealNames.filter(isAutoCandidate).length > 0
            ? allRealNames.filter(isAutoCandidate)
            : allRealNames
        );

  const regionAutoGroups = [];
  const regionGroupNames = [];
  const addRegionGroup = (name, nodes, eager) => {
    if (nodes.length > 0) {
      regionAutoGroups.push({
        name,
        ...(eager ? URL_TEST_EAGER : URL_TEST_LAZY),
        proxies: nodes,
      });
      regionGroupNames.push(name);
    }
  };

  addRegionGroup("🇺🇸 美国自动优选", usAuto, true);
  addRegionGroup("🇭🇰 香港自动优选", hkAuto, false);
  addRegionGroup("🇯🇵 日本自动优选", jpAuto, false);
  addRegionGroup("🇹🇼 台湾自动优选", twAuto, false);
  addRegionGroup("🇸🇬 新加坡自动优选", sgAuto, false);

  const hasGroup = (n) => regionGroupNames.includes(n);
  const extraNames = USER_OPTIONS.extraLocalProxies.map((p) => p.name);
  const nonHkAiNodes = allRealNames.filter((n) => !REGION_PATTERNS.HK.test(n));

  config.ipv6 = USER_OPTIONS.enableIPv6;
  config.dns = buildDnsConfig();
  config["proxy-groups"] = [
    {
      name: "🚀 节点选择",
      type: "select",
      proxies: unique([
        "⚡ 自动优选",
        ...regionGroupNames,
        ...extraNames,
        "DIRECT",
        ...allRealNames,
      ]),
    },
    ...(hasGroup("🇺🇸 美国自动优选")
      ? [regionAutoGroups.find((g) => g.name === "🇺🇸 美国自动优选")]
      : []),
    {
      name: "⚡ 自动优选",
      ...URL_TEST_EAGER,
      proxies: generalAutoPool,
    },
    {
      name: "🤖 AI 服务",
      type: "select",
      proxies: unique([
        ...extraNames,
        hasGroup("🇺🇸 美国自动优选") ? "🇺🇸 美国自动优选" : null,
        hasGroup("🇯🇵 日本自动优选") ? "🇯🇵 日本自动优选" : null,
        hasGroup("🇹🇼 台湾自动优选") ? "🇹🇼 台湾自动优选" : null,
        hasGroup("🇸🇬 新加坡自动优选") ? "🇸🇬 新加坡自动优选" : null,
        "🚀 节点选择",
        ...usAll,
        ...nonHkAiNodes,
        ...allRealNames,
      ]),
    },
    {
      name: "🌐 Google 服务",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        "⚡ 自动优选",
        ...regionGroupNames,
        ...allRealNames,
      ]),
    },
    {
      name: "💻 GitHub / 开发",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        "⚡ 自动优选",
        ...regionGroupNames,
        "DIRECT",
        ...allRealNames,
      ]),
    },
    {
      name: "📺 国际流媒体",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        ...regionGroupNames,
        "⚡ 自动优选",
        ...allRealNames,
      ]),
    },
    {
      name: "📲 Telegram",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        hasGroup("🇸🇬 新加坡自动优选") ? "🇸🇬 新加坡自动优选" : null,
        hasGroup("🇭🇰 香港自动优选") ? "🇭🇰 香港自动优选" : null,
        ...regionGroupNames,
        "⚡ 自动优选",
        ...allRealNames,
      ]),
    },
    {
      name: "📱 社交媒体",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        "⚡ 自动优选",
        ...regionGroupNames,
        ...allRealNames,
      ]),
    },
    {
      name: "🎮 游戏平台",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        "DIRECT",
        ...regionGroupNames,
        "⚡ 自动优选",
        ...allRealNames,
      ]),
    },
    {
      name: "🍎 Apple 服务",
      type: "select",
      proxies: unique(["DIRECT", "🚀 节点选择", ...regionGroupNames]),
    },
    {
      name: "🪟 Microsoft 服务",
      type: "select",
      proxies: unique(["DIRECT", "🚀 节点选择", ...regionGroupNames]),
    },
    ...regionAutoGroups.filter((g) => g.name !== "🇺🇸 美国自动优选"),
    {
      name: "🎯 全球直连",
      type: "select",
      proxies: ["DIRECT", "🚀 节点选择"],
    },
    {
      name: "🛑 广告拦截",
      type: "select",
      proxies: ["REJECT", "DIRECT"],
    },
    {
      name: "🐟 漏网之鱼",
      type: "select",
      proxies: unique([
        "🚀 节点选择",
        "⚡ 自动优选",
        hasGroup("🇺🇸 美国自动优选") ? "🇺🇸 美国自动优选" : null,
        "DIRECT",
      ]),
    },
  ];
  config.rules = buildRules();
  return config;
}
