// Parameterized Global Script.js Template (Minimalist 5-Card UI + Hidden Auto-Engine)
// Supports both Single-Subscription profiles and Multi-Subscription (proxy-providers) failover profiles!

const USER_OPTIONS = {
  // Geographic corridor: "east" (华东沪苏浙) | "south" (华南广深闽) | "north" (华北东北) | "inland" (西南华中西北)
  corridor: "east",
  // Set true ONLY when detect_env.py confirms native global IPv6 on active NIC
  enableIPv6: true,
  // Exclude >= 4x high-multiplier nodes from automatic url-test groups
  excludeHighMultiplierInAuto: true,
  // Regex of fake-US, Google-polluted ("送中"), or flaky US nodes detected by scripts/verify_us_nodes.py
  pollutedOrUnstableUsRegex: "",
  // Optional Scenario 3 Corporate VPN domains & gateway IPs (leave empty [] if Scenario 1/2)
  companyDomains: [], // e.g. ["corp-example.com", "internal.corp"]
  companyVpnGatewayHosts: [], // e.g. ["vpn.corp-example.com"]
  companyVpnGatewayCidrs: [], // e.g. ["203.0.113.10/32"]
  // Optional Scenario 2A extra local outbound proxies (e.g. secondary residential SOCKS5 port)
  extraLocalProxies: [], // e.g. [{ name: "🏠 第二出海通道", type: "socks5", server: "127.0.0.1", port: 12450, udp: true }]
};

const LATENCY_TEST_URL = "https://cp.cloudflare.com/generate_204";
// Real-time Pure-US / AI-supported region gate: HK/CN/blocked exits return 403, clean US returns 200
const US_AI_VERIFY_URL =
  "https://ios.chat.openai.com/public-api/mobile/server_status/v1";

const URL_TEST_LAZY = {
  type: "url-test",
  url: LATENCY_TEST_URL,
  interval: 300,
  timeout: 4000,
  tolerance: 50,
  lazy: true,
  hidden: true,
};

const URL_TEST_EAGER = {
  ...URL_TEST_LAZY,
  lazy: false,
};

const URL_TEST_US_STRICT = {
  type: "url-test",
  url: US_AI_VERIFY_URL,
  "expected-status": "200",
  interval: 180,
  timeout: 4500,
  tolerance: 50,
  lazy: false,
  hidden: true,
};

const FALLBACK_HIDDEN = {
  type: "fallback",
  url: LATENCY_TEST_URL,
  interval: 180,
  timeout: 4000,
  lazy: false,
  hidden: true,
};

const FALLBACK_US_STRICT = {
  type: "fallback",
  url: US_AI_VERIFY_URL,
  "expected-status": "200",
  interval: 180,
  timeout: 4500,
  lazy: false,
  hidden: true,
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
    ...USER_OPTIONS.companyVpnGatewayHosts.map((h) => `DOMAIN,${h},DIRECT`),
    ...USER_OPTIONS.companyVpnGatewayCidrs.map(
      (c) => `IP-CIDR,${c},DIRECT,no-resolve`
    ),
    ...USER_OPTIONS.companyDomains.map((d) => `DOMAIN-SUFFIX,${d},DIRECT`),
  ];

  return [
    ...companyRules,
    "GEOSITE,private,DIRECT",
    "GEOIP,private,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN,localhost.ptlogin2.qq.com,DIRECT",
    "DOMAIN,localhost.sec.qq.com,DIRECT",
    "DOMAIN,localhost.work.weixin.qq.com,DIRECT",
    "DOMAIN,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,push.apple.com,DIRECT",

    "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
    "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
    "IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
    "IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
    "IP-CIDR,1.1.1.1/32,🚀 日常出海,no-resolve",
    "IP-CIDR,1.0.0.1/32,🚀 日常出海,no-resolve",
    "IP-CIDR,8.8.8.8/32,🚀 日常出海,no-resolve",
    "IP-CIDR,8.8.4.4/32,🚀 日常出海,no-resolve",

    "DOMAIN-SUFFIX,deepseek.com,DIRECT",
    "DOMAIN-SUFFIX,moonshot.cn,DIRECT",
    "DOMAIN-SUFFIX,kimi.com,DIRECT",
    "DOMAIN-SUFFIX,doubao.com,DIRECT",
    "DOMAIN-SUFFIX,coze.cn,DIRECT",
    "DOMAIN-SUFFIX,qwen.ai,DIRECT",
    "DOMAIN-SUFFIX,tongyi.aliyun.com,DIRECT",
    "DOMAIN-SUFFIX,bigmodel.cn,DIRECT",
    "DOMAIN-SUFFIX,zhipuai.cn,DIRECT",
    "DOMAIN-SUFFIX,minimax.chat,DIRECT",
    "DOMAIN-SUFFIX,minimaxi.com,DIRECT",
    "DOMAIN-SUFFIX,siliconflow.cn,DIRECT",
    "DOMAIN-SUFFIX,volces.com,DIRECT",
    "DOMAIN,cn.bing.com,DIRECT",
    "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
    "DOMAIN-SUFFIX,bilivideo.cn,DIRECT",
    "DOMAIN-SUFFIX,steamcontent.com,DIRECT",
    "DOMAIN-SUFFIX,steamserver.net,DIRECT",
    "DOMAIN-SUFFIX,dl.steam.clngaa.com,DIRECT",
    "DOMAIN-SUFFIX,st.dl.bscstorage.net,DIRECT",
    "DOMAIN-SUFFIX,st.dl.eccdnx.com,DIRECT",
    "DOMAIN-SUFFIX,st.dl.pinyuncloud.com,DIRECT",
    "DOMAIN,safebrowsing.googleapis.com,DIRECT",
    "DOMAIN,safebrowsing.urlsec.qq.com,DIRECT",
    "DOMAIN,testingcf.jsdelivr.net,DIRECT",

    "GEOSITE,category-ads-all,🛑 广告拦截",

    // Overseas AI -> 🤖 AI 专线 (Verified Pure-US pool, avoids HK/polluted geo-blocks)
    "PROCESS-NAME,language_server,🤖 AI 专线",
    "PROCESS-NAME,Antigravity,🤖 AI 专线",
    "PROCESS-NAME,Antigravity Helper,🤖 AI 专线",
    "DOMAIN-KEYWORD,cloudcode-pa,🤖 AI 专线",
    "DOMAIN-KEYWORD,aicode,🤖 AI 专线",
    "DOMAIN-KEYWORD,antigravity,🤖 AI 专线",
    "DOMAIN-SUFFIX,aiplatform.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,ai.google.dev,🤖 AI 专线",
    "DOMAIN-SUFFIX,alkalimakersuiteapplets.pa.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,oauth2.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,oauth2.mtls.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,accounts.google.com,🤖 AI 专线",
    "GEOSITE,openai,🤖 AI 专线",
    "GEOSITE,anthropic,🤖 AI 专线",
    "GEOSITE,google-gemini,🤖 AI 专线",
    "GEOSITE,category-ai-!cn,🤖 AI 专线",
    "DOMAIN-SUFFIX,chatgpt.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,oaistatic.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,oaiusercontent.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,sora.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,claude.ai,🤖 AI 专线",
    "DOMAIN-SUFFIX,claude.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,claudeusercontent.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,anthropic.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,gemini.google.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,aistudio.google.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,deepmind.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,deepmind.google,🤖 AI 专线",
    "DOMAIN-SUFFIX,notebooklm.google.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,notebooklm.google,🤖 AI 专线",
    "DOMAIN-SUFFIX,labs.google,🤖 AI 专线",
    "DOMAIN-SUFFIX,antigravity.google,🤖 AI 专线",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,cursor.sh,🤖 AI 专线",
    "DOMAIN-SUFFIX,cursor.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,cursor-cdn.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,windsurf.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,codeium.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,perplexity.ai,🤖 AI 专线",
    "DOMAIN-SUFFIX,x.ai,🤖 AI 专线",
    "DOMAIN-SUFFIX,grok.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,githubcopilot.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,copilot.microsoft.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,poe.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,mistral.ai,🤖 AI 专线",
    "DOMAIN-SUFFIX,groq.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,huggingface.co,🤖 AI 专线",
    "DOMAIN-SUFFIX,hf.co,🤖 AI 专线",
    "DOMAIN-SUFFIX,openrouter.ai,🤖 AI 专线",
    "DOMAIN-SUFFIX,apple-relay.apple.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,apple-relay.cloudflare.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,apple-relay.fastly-edge.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,cp4.cloudflare.com,🤖 AI 专线",
    "DOMAIN-SUFFIX,gspe1-ssl.ls.apple.com,🤖 AI 专线",

    // Video Streaming -> 📺 视频流媒体
    "GEOSITE,youtube,📺 视频流媒体",
    "GEOSITE,netflix,📺 视频流媒体",
    "GEOIP,netflix,📺 视频流媒体,no-resolve",
    "GEOSITE,disney,📺 视频流媒体",
    "GEOSITE,spotify,📺 视频流媒体",
    "GEOSITE,tiktok,📺 视频流媒体",

    // General Overseas -> 🚀 日常出海
    "GEOSITE,github,🚀 日常出海",
    "GEOSITE,telegram,🚀 日常出海",
    "GEOIP,telegram,🚀 日常出海,no-resolve",
    "GEOSITE,twitter,🚀 日常出海",
    "GEOSITE,x,🚀 日常出海",
    "GEOIP,twitter,🚀 日常出海,no-resolve",
    "GEOIP,facebook,🚀 日常出海,no-resolve",
    "GEOSITE,google,🚀 日常出海",
    "GEOIP,google,🚀 日常出海,no-resolve",

    "GEOSITE,apple-cn,DIRECT",
    "GEOSITE,icloud,DIRECT",
    "GEOSITE,apple,DIRECT",
    "GEOSITE,microsoft@cn,DIRECT",
    "GEOSITE,microsoft,DIRECT",
    "GEOSITE,steam@cn,DIRECT",
    "GEOSITE,category-games@cn,DIRECT",
    "GEOSITE,steam,🚀 日常出海",

    "GEOSITE,cn,DIRECT",
    "GEOSITE,tld-cn,DIRECT",
    "DOMAIN-SUFFIX,cn,DIRECT",
    "GEOSITE,gfw,🚀 日常出海",
    "GEOSITE,geolocation-!cn,🚀 日常出海",
    "GEOIP,cn,DIRECT",
    "MATCH,🚀 日常出海",
  ];
}

function buildMultiProviderGroups(providerNames) {
  const baseExclude = USER_OPTIONS.excludeHighMultiplierInAuto
    ? "([4-9]|[1-9]\\d+)\\s*[xX倍]|测试|\\btest\\b"
    : "测试|\\btest\\b";
  const RE2_AUTO_EXCLUDE = `(?i)${baseExclude}`;
  const RE2_US_CLEAN_EXCLUDE = USER_OPTIONS.pollutedOrUnstableUsRegex
    ? `(?i)${baseExclude}|${USER_OPTIONS.pollutedOrUnstableUsRegex}`
    : RE2_AUTO_EXCLUDE;

  const corridorMap = {
    east: "(?i)香港|日本|台湾|新加坡|韩国|🇭🇰|🇯🇵|🇹🇼|🇸🇬|🇰🇷|\\b(HK|JP|TW|SG|KR)\\b",
    south: "(?i)香港|台湾|新加坡|🇭🇰|🇹🇼|🇸🇬|\\b(HK|TW|SG)\\b",
    north: "(?i)日本|韩国|香港|新加坡|🇯🇵|🇰🇷|🇭🇰|🇸🇬|\\b(JP|KR|HK|SG)\\b",
    inland: "(?i)香港|新加坡|日本|台湾|🇭🇰|🇸🇬|🇯🇵|🇹🇼|\\b(HK|SG|JP|TW)\\b",
  };
  const RE2_CORRIDOR = corridorMap[USER_OPTIONS.corridor] || corridorMap.east;
  const RE2_US = "(?i)美国|🇺🇸|美区|United States|\\bUS\\b";
  const RE2_HK = "(?i)香港|🇭🇰|Hong Kong|\\bHK\\b";
  const RE2_JP = "(?i)日本|🇯🇵|Japan|\\bJP\\b";
  const RE2_TW = "(?i)台湾|🇹🇼|Taiwan|\\bTW\\b";
  const RE2_SG = "(?i)新加坡|🇸🇬|狮城|Singapore|\\bSG\\b";

  const asiaChain = [];
  const usChain = [];
  const hiddenInternalGroups = [];

  providerNames.forEach((prov, idx) => {
    const isPrimary = idx === 0;
    const asiaId = `_内部_${prov}_亚太`;
    const usId = `_内部_${prov}_美国`;
    asiaChain.push(asiaId);
    usChain.push(usId);

    hiddenInternalGroups.push(
      {
        name: asiaId,
        ...(isPrimary ? URL_TEST_EAGER : URL_TEST_LAZY),
        use: [prov],
        filter: RE2_CORRIDOR,
        "exclude-filter": RE2_AUTO_EXCLUDE,
      },
      {
        name: usId,
        ...URL_TEST_US_STRICT,
        use: [prov],
        filter: RE2_US,
        "exclude-filter": RE2_US_CLEAN_EXCLUDE,
      }
    );
  });

  const regionShortcuts = [
    "🇭🇰 香港自动",
    "🇯🇵 日本自动",
    "🇹🇼 台湾自动",
    "🇸🇬 新加坡自动",
    "🇺🇸 美国自动",
  ];

  return [
    {
      name: "🚀 日常出海",
      type: "select",
      proxies: [
        "🛡️ 自动容灾 (主力优先·省流量)",
        "⚡ 极速混选 (多机场谁快用谁)",
        ...regionShortcuts,
        "📋 手动选节点",
        "DIRECT",
      ],
    },
    // Strictly keep ONLY verified AI-clean options inside 🤖 AI 专线 (no unverified regional shortcuts)
    {
      name: "🤖 AI 专线",
      type: "select",
      proxies: [
        "🛡️ 美国容灾 (主力优先·纯正美区)",
        "⚡ 美国极速 (多机场纯正美区竞速)",
        "🇺🇸 美国自动",
      ],
      use: providerNames,
      filter: RE2_US,
      "exclude-filter": USER_OPTIONS.pollutedOrUnstableUsRegex
        ? `(?i)测试|\\btest\\b|${USER_OPTIONS.pollutedOrUnstableUsRegex}`
        : "(?i)测试|\\btest\\b",
    },
    {
      name: "📺 视频流媒体",
      type: "select",
      proxies: ["🚀 日常出海", ...regionShortcuts, "📋 手动选节点"],
    },
    {
      name: "📋 手动选节点",
      type: "select",
      use: providerNames,
    },
    {
      name: "🛑 广告拦截",
      type: "select",
      proxies: ["REJECT", "DIRECT"],
    },

    {
      name: "🛡️ 自动容灾 (主力优先·省流量)",
      ...FALLBACK_HIDDEN,
      proxies: asiaChain,
    },
    {
      name: "⚡ 极速混选 (多机场谁快用谁)",
      ...URL_TEST_LAZY,
      use: providerNames,
      filter: RE2_CORRIDOR,
      "exclude-filter": RE2_AUTO_EXCLUDE,
    },
    {
      name: "🛡️ 美国容灾 (主力优先·纯正美区)",
      ...FALLBACK_US_STRICT,
      proxies: usChain,
    },
    {
      name: "⚡ 美国极速 (多机场纯正美区竞速)",
      ...URL_TEST_US_STRICT,
      use: providerNames,
      filter: RE2_US,
      "exclude-filter": RE2_US_CLEAN_EXCLUDE,
    },
    { name: "🇭🇰 香港自动", ...URL_TEST_LAZY, use: providerNames, filter: RE2_HK, "exclude-filter": RE2_AUTO_EXCLUDE },
    { name: "🇯🇵 日本自动", ...URL_TEST_LAZY, use: providerNames, filter: RE2_JP, "exclude-filter": RE2_AUTO_EXCLUDE },
    { name: "🇹🇼 台湾自动", ...URL_TEST_LAZY, use: providerNames, filter: RE2_TW, "exclude-filter": RE2_AUTO_EXCLUDE },
    { name: "🇸🇬 新加坡自动", ...URL_TEST_LAZY, use: providerNames, filter: RE2_SG, "exclude-filter": RE2_AUTO_EXCLUDE },
    { name: "🇺🇸 美国自动", ...URL_TEST_US_STRICT, use: providerNames, filter: RE2_US, "exclude-filter": RE2_US_CLEAN_EXCLUDE },
    ...hiddenInternalGroups,
  ];
}

function main(config, profileName) {
  if (!config) return config;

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

  const badUsRe = USER_OPTIONS.pollutedOrUnstableUsRegex
    ? new RegExp(USER_OPTIONS.pollutedOrUnstableUsRegex, "i")
    : null;
  const isCleanUs = (n) =>
    REGION_PATTERNS.US.test(n) && (!badUsRe || !badUsRe.test(n));

  const usAll = sortByQuality(allRealNames.filter(isCleanUs));
  const usAutoClean = allRealNames.filter((n) => isCleanUs(n) && isAutoCandidate(n));
  const usAuto = sortByQuality(
    usAutoClean.length > 0 ? usAutoClean : pickRegionAuto(REGION_PATTERNS.US)
  );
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

  const regionGroups = [];
  const regionNames = [];
  const addRegionGroup = (name, nodes, isUsStrict, visible) => {
    if (nodes.length > 0) {
      regionGroups.push({
        name,
        ...(isUsStrict ? URL_TEST_US_STRICT : URL_TEST_LAZY),
        hidden: !visible,
        proxies: nodes,
      });
      regionNames.push(name);
    }
  };

  addRegionGroup("🇺🇸 美国自动优选", usAuto, true, true);
  addRegionGroup("🇭🇰 香港自动", hkAuto, false, false);
  addRegionGroup("🇯🇵 日本自动", jpAuto, false, false);
  addRegionGroup("🇹🇼 台湾自动", twAuto, false, false);
  addRegionGroup("🇸🇬 新加坡自动", sgAuto, false, false);

  const hasGroup = (n) => regionNames.includes(n);
  const extraNames = USER_OPTIONS.extraLocalProxies.map((p) => p.name);

  config.ipv6 = USER_OPTIONS.enableIPv6;
  config.dns = buildDnsConfig();
  config["proxy-groups"] = [
    {
      name: "🚀 日常出海",
      type: "select",
      proxies: unique([
        "⚡ 自动优选",
        ...regionNames,
        ...extraNames,
        "📋 手动选节点",
        "DIRECT",
      ]),
    },
    // Single-subscription 🤖 AI 专线: strictly keep ONLY verified AI-clean US group & verified nodes (exclude unverified regional/HK groups)
    {
      name: "🤖 AI 专线",
      type: "select",
      proxies: unique([
        ...extraNames,
        hasGroup("🇺🇸 美国自动优选") ? "🇺🇸 美国自动优选" : null,
        ...usAll,
      ]),
    },
    ...(hasGroup("🇺🇸 美国自动优选")
      ? [regionGroups.find((g) => g.name === "🇺🇸 美国自动优选")]
      : []),
    {
      name: "📺 视频流媒体",
      type: "select",
      proxies: unique(["🚀 日常出海", ...regionNames, "📋 手动选节点"]),
    },
    {
      name: "📋 手动选节点",
      type: "select",
      proxies: allRealNames,
    },
    {
      name: "🛑 广告拦截",
      type: "select",
      proxies: ["REJECT", "DIRECT"],
    },
    {
      name: "⚡ 自动优选",
      ...URL_TEST_EAGER,
      proxies: generalAutoPool,
    },
    ...regionGroups.filter((g) => g.name !== "🇺🇸 美国自动优选"),
  ];
  config.rules = buildRules();
  return config;
}
