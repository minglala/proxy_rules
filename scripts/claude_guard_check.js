/**
 * Claude 严格分流出口体检面板脚本（纯 Surge JS API）
 *
 * 功能：
 * 1. 通过模块参数传入的 policy 名称（默认「Claude」）发起探测：
 *    - claude.ai/cdn-cgi/trace 的 loc、ip、colo
 *    - api.anthropic.com 可达状态
 *    - 双源并行 IP 画像：api.ipapi.is（兼容付费嵌套格式与免费简化格式）+ ip-api.com，
 *      标记取两源最差值；画像不完整时禁止假绿
 *    - 出口 IP 与 trace IP 是否一致
 *    - IPv6 出口是否存在（双栈泄露风险提示）
 * 2. 真实 DNS 泄露检测（两部分汇总一行）：
 *    - bash.ws 外部解析器测试（触发子域请求不指定 policy，走真实规则与 DNS 路径）
 *    - Surge /v1/dns 缓存核查（排查 Claude 域名是否以真实 IP 命中本地/明文 DNS）
 * 3. 可选通过 $httpAPI 查询当前策略组选中的节点链路作为展示辅助。
 * 4. 输出明确结论行（可用 / 警告 / 不可用 及原因），并使用 $done({ title, content, style })。
 */

const DEFAULT_POLICY = "Claude";

const CLAUDE_TRACE_URL = "https://claude.ai/cdn-cgi/trace";
const ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages";
const IPAPI_IS_URL = "https://api.ipapi.is/";
const IP_API_URL = "http://ip-api.com/json/?fields=status,countryCode,city,isp,org,as,hosting,proxy,query";
const IPV6_PRIMARY_URL = "https://api6.ipify.org";
const IPV6_FALLBACK_URL = "https://ipv6.icanhazip.com";
const BASH_WS_ID_URL = "https://bash.ws/id";
const BASH_WS_RESULT_URL_PREFIX = "https://bash.ws/dnsleak/test/";
const BASH_WS_TRIGGER_COUNT = 5;

const TIMEOUT_MAIN_SEC = 7;
const TIMEOUT_DNS_TRIGGER_SEC = 4;
const TIMEOUT_IPV6_PRIMARY_SEC = 4;
const TIMEOUT_IPV6_FALLBACK_SEC = 3;

const DNS_WAIT_MS = 1200;
const DNS_RETRY_WAIT_MS = 1500;

const HTTP_OK = 200;
const HTTP_BAD_REQUEST = 400;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const HTTP_METHOD_NOT_ALLOWED = 405;
const HTTP_TOO_MANY_REQUESTS = 429;

const BROWSER_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const CLAUDE_DOMAINS = [
    "claude.ai",
    "anthropic.com",
    "claude.com",
    "claudeusercontent.com",
    "clau.de"
];

// Anthropic 官方不支持或高风险受限地区集合（ISO 3166-1 alpha-2）
const UNSUPPORTED_REGIONS = {
    CN: true,
    HK: true,
    MO: true,
    RU: true,
    BY: true,
    IR: true,
    KP: true,
    CU: true,
    SY: true,
    AF: true,
    VE: true
};

// 国家英文名 -> ISO 3166-1 alpha-2 代码映射（用于 ipapi.is 免费格式及 bash.ws）
const COUNTRY_NAME_TO_CODE = {
    // 受限地区
    "china": "CN",
    "people's republic of china": "CN",
    "prc": "CN",
    "hong kong": "HK",
    "hong kong sar": "HK",
    "hong kong s.a.r.": "HK",
    "macao": "MO",
    "macau": "MO",
    "macao sar": "MO",
    "russia": "RU",
    "russian federation": "RU",
    "belarus": "BY",
    "iran": "IR",
    "iran, islamic republic of": "IR",
    "north korea": "KP",
    "korea, democratic people's republic of": "KP",
    "dprk": "KP",
    "cuba": "CU",
    "syria": "SY",
    "syrian arab republic": "SY",
    "afghanistan": "AF",
    "venezuela": "VE",
    "venezuela, bolivarian republic of": "VE",
    // 常见非受限地区
    "singapore": "SG",
    "japan": "JP",
    "united states": "US",
    "united states of america": "US",
    "usa": "US",
    "taiwan": "TW",
    "taiwan, province of china": "TW",
    "south korea": "KR",
    "korea, republic of": "KR",
    "republic of korea": "KR",
    "united kingdom": "GB",
    "great britain": "GB",
    "uk": "GB",
    "germany": "DE",
    "france": "FR",
    "netherlands": "NL",
    "the netherlands": "NL",
    "australia": "AU",
    "canada": "CA",
    "india": "IN",
    // 其他常见地区
    "switzerland": "CH",
    "sweden": "SE",
    "norway": "NO",
    "finland": "FI",
    "ireland": "IE",
    "italy": "IT",
    "spain": "ES",
    "poland": "PL",
    "malaysia": "MY",
    "thailand": "TH",
    "vietnam": "VN",
    "viet nam": "VN",
    "philippines": "PH",
    "indonesia": "ID",
    "brazil": "BR",
    "mexico": "MX",
    "turkey": "TR",
    "türkiye": "TR",
    "united arab emirates": "AE",
    "israel": "IL",
    "south africa": "ZA",
    "new zealand": "NZ",
    "austria": "AT",
    "belgium": "BE",
    "denmark": "DK",
    "czechia": "CZ",
    "czech republic": "CZ",
    "romania": "RO",
    "ukraine": "UA",
    "argentina": "AR",
    "chile": "CL",
    "colombia": "CO"
};

const IPV6_MAX_LEN = 45;
const IPV6_PATTERN = /^[0-9a-fA-F:]+$/;
const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const ISO2_PATTERN = /^[a-z]{2}$/i;
const BASH_WS_ID_PATTERN = /^[a-zA-Z0-9_-]{4,64}$/;

const ENCRYPTED_DNS_SCHEMES = [
    "https://",
    "h3://",
    "tls://",
    "quic://",
    "doh://",
    "dot://",
    "doq://"
];

const LOCAL_OR_CN_DNS_MARKERS = [
    "localhost",
    "127.0.0.1",
    "192.168.",
    "10.",
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "114.114.114.114",
    "180.76.76.76",
    "alidns.com",
    "doh.pub",
    "dns.pub",
    "360.cn"
];

function safeDecode(value) {
    try {
        return decodeURIComponent(value);
    } catch (_) {
        return value;
    }
}

function sleepMs(ms) {
    return new Promise((resolve) => {
        setTimeout(resolve, ms);
    });
}

function mapCountryNameToCode(raw) {
    if (!raw || typeof raw !== "string") {
        return "";
    }
    const trimmed = raw.trim();
    if (!trimmed) {
        return "";
    }
    if (ISO2_PATTERN.test(trimmed)) {
        return trimmed.toUpperCase();
    }
    return COUNTRY_NAME_TO_CODE[trimmed.toLowerCase()] || "";
}

/**
 * 解析 Surge $argument 中的策略组名称。
 * 兼容：
 * - policy=组名（支持 & 或 ; 分隔多个参数）
 * - 裸字符串（直接作为策略组名）
 * - 空值或未替换模板占位符 {{{policy}}}（回退 DEFAULT_POLICY）
 */
function parsePolicyFromArgument() {
    if (typeof $argument === "undefined" || $argument === null) {
        return DEFAULT_POLICY;
    }
    const raw = String($argument).trim();
    if (!raw || raw.indexOf("{{{policy}}}") !== -1) {
        return DEFAULT_POLICY;
    }

    if (raw.indexOf("=") !== -1) {
        const parts = raw.split(/[&;]/);
        for (let i = 0; i < parts.length; i += 1) {
            const pair = parts[i].trim();
            if (!pair) {
                continue;
            }
            const eqIdx = pair.indexOf("=");
            if (eqIdx === -1) {
                continue;
            }
            const key = pair.slice(0, eqIdx).trim();
            const val = safeDecode(pair.slice(eqIdx + 1).trim());
            if (key === "policy") {
                if (!val || val.indexOf("{{{policy}}}") !== -1) {
                    return DEFAULT_POLICY;
                }
                return val;
            }
        }
        return DEFAULT_POLICY;
    }

    return safeDecode(raw) || DEFAULT_POLICY;
}

/**
 * 解析出口体检开关 exit_check（默认关闭）。
 * 仅当 $argument 中 exit_check 为 true/1/yes/on 时开启；缺省、false 或未替换占位符一律关闭，
 * 关闭时 main() 直接返回提示、不发任何探测请求。
 */
function parseExitCheckFromArgument() {
    if (typeof $argument === "undefined" || $argument === null) {
        return false;
    }
    const raw = String($argument).trim();
    if (!raw || raw.indexOf("=") === -1) {
        return false;
    }
    const parts = raw.split(/[&;]/);
    for (let i = 0; i < parts.length; i += 1) {
        const pair = parts[i].trim();
        const eqIdx = pair.indexOf("=");
        if (eqIdx === -1) {
            continue;
        }
        const key = pair.slice(0, eqIdx).trim();
        if (key !== "exit_check") {
            continue;
        }
        const val = safeDecode(pair.slice(eqIdx + 1).trim()).toLowerCase();
        return val === "true" || val === "1" || val === "yes" || val === "on";
    }
    return false;
}

function httpGetAsync(url, policy, timeoutSec, extraHeaders) {
    return new Promise((resolve) => {
        const headers = Object.assign({ "User-Agent": BROWSER_UA }, extraHeaders || {});
        const opts = {
            url,
            timeout: timeoutSec,
            headers
        };
        if (policy) {
            opts.policy = policy;
        }
        try {
            $httpClient.get(opts, (error, response, data) => {
                resolve({
                    error: error ? String(error) : null,
                    status: response ? response.status : 0,
                    body: typeof data === "string" ? data : ""
                });
            });
        } catch (err) {
            resolve({
                error: String(err),
                status: 0,
                body: ""
            });
        }
    });
}

function httpApiAsync(method, path) {
    return new Promise((resolve) => {
        if (typeof $httpAPI !== "function") {
            resolve(null);
            return;
        }
        try {
            $httpAPI(method, path, {}, (res) => {
                resolve(res || null);
            });
        } catch (_) {
            resolve(null);
        }
    });
}

/**
 * 可选：查询策略组当前选中的子策略链（仅展示用，失败或未开放 API 时静默忽略）。
 */
async function lookupSelectedNode(policyName) {
    if (typeof $httpAPI !== "function" || !policyName) {
        return "";
    }
    const groupsMap = await httpApiAsync("GET", "/v1/policy_groups");
    if (!groupsMap || typeof groupsMap !== "object" || !groupsMap[policyName]) {
        return "";
    }

    const chain = [policyName];
    let current = policyName;
    for (let depth = 0; depth < 3; depth += 1) {
        if (!groupsMap[current]) {
            break;
        }
        const encoded = encodeURIComponent(current);
        const sel = await httpApiAsync("GET", `/v1/policy_groups/select?group_name=${encoded}`);
        const next = sel && typeof sel.policy === "string" ? sel.policy.trim() : "";
        if (!next || next === current || chain.indexOf(next) !== -1) {
            break;
        }
        chain.push(next);
        current = next;
    }
    return chain.length > 1 ? chain.join(" -> ") : policyName;
}

function isIpv4Address(ip) {
    if (!ip || typeof ip !== "string") {
        return false;
    }
    const m = ip.trim().match(IPV4_PATTERN);
    if (!m) {
        return false;
    }
    for (let i = 1; i <= 4; i += 1) {
        const n = Number(m[i]);
        if (n < 0 || n > 255) {
            return false;
        }
    }
    return true;
}

function isFakeIp(ip) {
    if (!isIpv4Address(ip)) {
        return false;
    }
    const parts = ip.trim().split(".");
    const first = Number(parts[0]);
    const second = Number(parts[1]);
    return first === 198 && (second === 18 || second === 19);
}

function isIpv6Address(ip) {
    if (!ip || typeof ip !== "string") {
        return false;
    }
    const trimmed = ip.trim();
    if (!trimmed || trimmed.length > IPV6_MAX_LEN) {
        return false;
    }
    return trimmed.indexOf(":") !== -1 && IPV6_PATTERN.test(trimmed);
}

function isRealIp(ip) {
    return (isIpv4Address(ip) && !isFakeIp(ip)) || isIpv6Address(ip);
}

function isRestrictedCountry(code) {
    if (!code) {
        return false;
    }
    return Boolean(UNSUPPORTED_REGIONS[String(code).toUpperCase()]);
}

function parseTraceField(body, field) {
    const reg = new RegExp(`^${field}=([^\\r\\n]+)`, "m");
    const match = body.match(reg);
    return match ? match[1].trim() : "";
}

async function probeClaudeTrace(policyName) {
    const res = await httpGetAsync(CLAUDE_TRACE_URL, policyName, TIMEOUT_MAIN_SEC);
    if (res.error || res.status !== HTTP_OK || !res.body) {
        return {
            ok: false,
            ip: "",
            loc: "",
            colo: "",
            error: res.error || `HTTP ${res.status || 0}`
        };
    }
    const ip = parseTraceField(res.body, "ip");
    const loc = parseTraceField(res.body, "loc").toUpperCase();
    const colo = parseTraceField(res.body, "colo").toUpperCase();
    if (!ip && !loc) {
        return {
            ok: false,
            ip: "",
            loc: "",
            colo: "",
            error: "响应缺少 ip/loc 字段"
        };
    }
    return {
        ok: true,
        ip,
        loc,
        colo,
        error: null
    };
}

async function probeAnthropicApi(policyName) {
    const res = await httpGetAsync(ANTHROPIC_API_URL, policyName, TIMEOUT_MAIN_SEC);
    const status = res.status || 0;

    if (status === HTTP_METHOD_NOT_ALLOWED || status === HTTP_UNAUTHORIZED || status === HTTP_BAD_REQUEST) {
        return { state: "ok", status, label: `可达(${status})` };
    }
    if (status === HTTP_TOO_MANY_REQUESTS) {
        return { state: "rate_limited", status, label: "限流(429)" };
    }
    if (status === HTTP_FORBIDDEN) {
        return { state: "forbidden", status, label: "风控/拒访(403)" };
    }
    if (res.error || status === 0) {
        return { state: "unreachable", status: 0, label: "不可达/超时" };
    }
    return { state: "warn", status, label: `异常(${status})` };
}

/**
 * 解析 api.ipapi.is 响应，同时兼容付费嵌套格式与免费简化格式。
 * 缺失的布尔字段保留为 null，不强转 false，避免免费简化响应伪装成"已确认无风险"。
 */
async function probeIpApiIs(policyName) {
    let res = await httpGetAsync(IPAPI_IS_URL, policyName, TIMEOUT_MAIN_SEC);
    if (res.error || res.status !== HTTP_OK || !res.body) {
        // ipapi.is 偶发 EOF/超时：同源重试一次
        res = await httpGetAsync(IPAPI_IS_URL, policyName, TIMEOUT_MAIN_SEC);
        if (res.error || res.status !== HTTP_OK || !res.body) {
            return { ok: false, source: "ipapi.is", error: res.error || `HTTP ${res.status || 0}` };
        }
    }

    let json = null;
    try {
        json = JSON.parse(res.body);
    } catch (_) {
        return { ok: false, source: "ipapi.is", error: "JSON 解析失败" };
    }

    if (!json || !json.ip) {
        return { ok: false, source: "ipapi.is", error: "响应缺少 ip" };
    }

    const companyObj = json.company && typeof json.company === "object" ? json.company : null;
    const asnObj = json.asn && typeof json.asn === "object" ? json.asn : null;
    const locationObj = json.location && typeof json.location === "object" ? json.location : null;

    const companyType = String(
        (companyObj && companyObj.type) || (asnObj && asnObj.type) || ""
    ).toLowerCase();

    const hasHostingStatus = typeof json.is_datacenter === "boolean" || Boolean(companyType);
    const hasProxyStatus = typeof json.is_proxy === "boolean";

    const isDatacenter = hasHostingStatus
        ? (json.is_datacenter === true || companyType === "hosting")
        : null;
    const isProxy = hasProxyStatus ? json.is_proxy : null;
    const isVpn = typeof json.is_vpn === "boolean" ? json.is_vpn : null;
    const isAbuser = typeof json.is_abuser === "boolean" ? json.is_abuser : null;
    const isTor = typeof json.is_tor === "boolean" ? json.is_tor : null;
    const isBogon = typeof json.is_bogon === "boolean" ? json.is_bogon : null;

    const rawCountryCode = (locationObj && locationObj.country_code) || json.country_code || "";
    const rawCountryName = json.country || (locationObj && locationObj.country) || "";
    const country = mapCountryNameToCode(rawCountryCode) || mapCountryNameToCode(rawCountryName);

    const org = String(
        (asnObj && asnObj.org) ||
        (companyObj && companyObj.name) ||
        (typeof json.company === "string" ? json.company : "")
    ).trim();

    let asn = "";
    if (asnObj && asnObj.asn !== undefined && asnObj.asn !== null && String(asnObj.asn).trim()) {
        const numPart = String(asnObj.asn).trim().replace(/^AS/i, "");
        asn = `AS${numPart}`;
        if (asnObj.org && String(asnObj.org).trim()) {
            asn = `${asn} ${String(asnObj.org).trim()}`;
        }
    } else if (typeof json.asn === "string" && json.asn.trim()) {
        asn = json.asn.trim();
    }

    return {
        ok: true,
        source: "ipapi.is",
        ip: String(json.ip).trim(),
        country,
        org,
        asn,
        companyType,
        hasHostingStatus,
        hasProxyStatus,
        isDatacenter,
        isProxy,
        isVpn,
        isAbuser,
        isTor,
        isBogon
    };
}

async function probeIpApiCom(policyName) {
    const res = await httpGetAsync(IP_API_URL, policyName, TIMEOUT_MAIN_SEC);
    if (res.error || res.status !== HTTP_OK || !res.body) {
        return { ok: false, source: "ip-api", error: res.error || `HTTP ${res.status || 0}` };
    }
    let json = null;
    try {
        json = JSON.parse(res.body);
    } catch (_) {
        return { ok: false, source: "ip-api", error: "JSON 解析失败" };
    }
    if (!json || json.status !== "success" || !json.query) {
        return { ok: false, source: "ip-api", error: "响应异常" };
    }

    const hasHostingStatus = typeof json.hosting === "boolean";
    const hasProxyStatus = typeof json.proxy === "boolean";

    return {
        ok: true,
        source: "ip-api",
        ip: String(json.query).trim(),
        country: mapCountryNameToCode(json.countryCode || ""),
        org: String(json.org || json.isp || "").trim(),
        asn: String(json.as || "").trim(),
        companyType: "",
        hasHostingStatus,
        hasProxyStatus,
        isDatacenter: hasHostingStatus ? json.hosting : null,
        isProxy: hasProxyStatus ? json.proxy : null,
        isVpn: null,
        isAbuser: null,
        isTor: null,
        isBogon: null
    };
}

function formatOrgAsn(asn, org) {
    const a = (asn || "").trim();
    const o = (org || "").trim();
    if (a && o) {
        if (a.toLowerCase().indexOf(o.toLowerCase()) !== -1) {
            return a;
        }
        return `${a} ${o}`;
    }
    return a || o;
}

function mergeIpProfiles(ipapi, ipApiCom) {
    const anySourceOk = ipapi.ok || ipApiCom.ok;
    if (!anySourceOk) {
        return {
            ok: false,
            incomplete: true,
            singleSource: "",
            ip: "",
            country: "",
            orgAsn: "",
            typeLabel: "未知",
            isDatacenter: false,
            isProxy: false,
            isVpn: false,
            isAbuser: false,
            isTor: false,
            isBogon: false,
            flags: [],
            error: `ipapi.is ${ipapi.error}；ip-api ${ipApiCom.error}`
        };
    }

    const ip = (ipApiCom.ok && ipApiCom.ip) || (ipapi.ok && ipapi.ip) || "";
    // 国家代码优先 ip-api.com 的 countryCode，其次 ipapi.is 映射结果
    const country = (ipApiCom.ok && ipApiCom.country) || (ipapi.ok && ipapi.country) || "";

    // 风险标记取两源最差值
    const isDatacenter = ipapi.isDatacenter === true || ipApiCom.isDatacenter === true;
    const isProxy = ipapi.isProxy === true || ipApiCom.isProxy === true;
    const isVpn = ipapi.isVpn === true;
    const isAbuser = ipapi.isAbuser === true;
    const isTor = ipapi.isTor === true;
    const isBogon = ipapi.isBogon === true;

    const flags = [];
    if (isDatacenter) flags.push("datacenter");
    if (isProxy) flags.push("proxy");
    if (isVpn) flags.push("vpn");
    if (isAbuser) flags.push("abuser");
    if (isTor) flags.push("tor");
    if (isBogon) flags.push("bogon");

    const hostingConfirmed = (ipapi.ok && ipapi.hasHostingStatus) || (ipApiCom.ok && ipApiCom.hasHostingStatus);
    const proxyConfirmed = (ipapi.ok && ipapi.hasProxyStatus) || (ipApiCom.ok && ipApiCom.hasProxyStatus);

    let typeLabel = "未知";
    if (isDatacenter) {
        typeLabel = "机房(Hosting)";
    } else if (ipapi.ok && ipapi.companyType === "isp") {
        typeLabel = "住宅ISP";
    } else if (ipapi.ok && ipapi.companyType === "business") {
        typeLabel = "商业宽带";
    } else if (ipapi.ok && ipapi.companyType === "education") {
        typeLabel = "教育网";
    } else if (hostingConfirmed) {
        typeLabel = "非机房";
    }

    const incomplete = !hostingConfirmed || !proxyConfirmed || (typeLabel === "未知" && flags.length === 0);

    let singleSource = "";
    if (ipApiCom.ok && !ipapi.ok) {
        singleSource = "ip-api";
    } else if (ipapi.ok && !ipApiCom.ok) {
        singleSource = "ipapi.is";
    }

    const asn = (ipApiCom.ok && ipApiCom.asn) || (ipapi.ok && ipapi.asn) || "";
    const org = (ipApiCom.ok && ipApiCom.org) || (ipapi.ok && ipapi.org) || "";
    const orgAsn = formatOrgAsn(asn, org);

    return {
        ok: true,
        incomplete,
        singleSource,
        ip,
        country,
        orgAsn,
        typeLabel,
        isDatacenter,
        isProxy,
        isVpn,
        isAbuser,
        isTor,
        isBogon,
        flags,
        error: ""
    };
}

async function probeIpProfiles(policyName) {
    const [ipapi, ipApiCom] = await Promise.all([
        probeIpApiIs(policyName),
        probeIpApiCom(policyName)
    ]);
    return mergeIpProfiles(ipapi, ipApiCom);
}

/**
 * 探测策略组是否存在可用的 IPv6 出口。
 * 若主端点因网络无路由/DNS 无结果直接失败（status === 0），直接视为无 IPv6 出口以避免无谓超时；
 * 仅在主端点返回非 0 异常状态码时回退到备用端点。
 */
async function probeIpv6(policyName) {
    const primary = await httpGetAsync(IPV6_PRIMARY_URL, policyName, TIMEOUT_IPV6_PRIMARY_SEC);
    if (!primary.error && primary.status === HTTP_OK) {
        const ip = primary.body.trim();
        if (isIpv6Address(ip)) {
            return { exists: true, ip };
        }
    }
    if (primary.status !== 0 && primary.status !== HTTP_OK) {
        const fallback = await httpGetAsync(IPV6_FALLBACK_URL, policyName, TIMEOUT_IPV6_FALLBACK_SEC);
        if (!fallback.error && fallback.status === HTTP_OK) {
            const ip = fallback.body.trim();
            if (isIpv6Address(ip)) {
                return { exists: true, ip };
            }
        }
    }
    return { exists: false, ip: "" };
}

function parseBashWsDnsEntries(body) {
    let json = null;
    try {
        json = JSON.parse(body);
    } catch (_) {
        return { ok: false, error: "JSON解析失败", resolvers: [] };
    }
    if (!Array.isArray(json)) {
        return { ok: false, error: "响应非数组", resolvers: [] };
    }

    const seen = {};
    const resolvers = [];
    for (let i = 0; i < json.length; i += 1) {
        const item = json[i];
        // 忽略 bash.ws 自带 conclusion 条目，仅按 type=dns 自行判定
        if (!item || item.type !== "dns" || !item.ip) {
            continue;
        }
        const ip = String(item.ip).trim();
        if (!ip || seen[ip]) {
            continue;
        }
        seen[ip] = true;
        const countryRaw = String(item.country_name || item.country || "").trim();
        const countryCode =
            mapCountryNameToCode(item.country_code || "") ||
            mapCountryNameToCode(item.country || "") ||
            mapCountryNameToCode(item.country_name || "");
        const org = String(item.org || item.isp || item.asn || "").trim();
        resolvers.push({ ip, countryCode, countryRaw, org });
    }
    return { ok: true, error: "", resolvers };
}

/**
 * bash.ws 外部 DNS 解析器实测：
 * 1. 取 test id（走 policyName）
 * 2. 并发请求 1..5.<id>.bash.ws 触发 DNS 解析（严禁指定 policy，让请求走真实规则与 DNS 路径）
 * 3. 拉取 JSON 结果并仅筛选 type=dns 条目自行判定
 */
async function probeBashWsDnsLeak(policyName) {
    const idRes = await httpGetAsync(BASH_WS_ID_URL, policyName, TIMEOUT_MAIN_SEC);
    const id = idRes.body ? idRes.body.trim() : "";
    if (idRes.error || idRes.status !== HTTP_OK || !BASH_WS_ID_PATTERN.test(id)) {
        return { state: "failed", reason: "获取ID失败", resolvers: [], cnResolvers: [] };
    }

    const triggers = [];
    for (let i = 1; i <= BASH_WS_TRIGGER_COUNT; i += 1) {
        triggers.push(httpGetAsync(`https://${i}.${id}.bash.ws/`, null, TIMEOUT_DNS_TRIGGER_SEC));
    }
    await Promise.all(triggers);

    await sleepMs(DNS_WAIT_MS);

    const resultUrl = `${BASH_WS_RESULT_URL_PREFIX}${encodeURIComponent(id)}?json`;
    let res = await httpGetAsync(resultUrl, policyName, TIMEOUT_MAIN_SEC);
    if (res.error || res.status !== HTTP_OK || !res.body) {
        return { state: "failed", reason: res.error || `HTTP ${res.status || 0}`, resolvers: [], cnResolvers: [] };
    }

    let parsed = parseBashWsDnsEntries(res.body);
    if (!parsed.ok) {
        return { state: "failed", reason: parsed.error, resolvers: [], cnResolvers: [] };
    }

    if (parsed.resolvers.length === 0) {
        await sleepMs(DNS_RETRY_WAIT_MS);
        res = await httpGetAsync(resultUrl, policyName, TIMEOUT_MAIN_SEC);
        if (res.error || res.status !== HTTP_OK || !res.body) {
            return { state: "failed", reason: res.error || `HTTP ${res.status || 0}`, resolvers: [], cnResolvers: [] };
        }
        parsed = parseBashWsDnsEntries(res.body);
        if (!parsed.ok) {
            return { state: "failed", reason: parsed.error, resolvers: [], cnResolvers: [] };
        }
    }

    if (parsed.resolvers.length === 0) {
        return { state: "failed", reason: "结果为空", resolvers: [], cnResolvers: [] };
    }

    const cnResolvers = parsed.resolvers.filter((r) => r.countryCode === "CN");
    if (cnResolvers.length > 0) {
        return { state: "leak", reason: "", resolvers: parsed.resolvers, cnResolvers };
    }
    return { state: "ok", reason: "", resolvers: parsed.resolvers, cnResolvers: [] };
}

function isClaudeDomain(domain) {
    if (!domain || typeof domain !== "string") {
        return false;
    }
    const normalized = domain.trim().toLowerCase().replace(/\.$/, "");
    if (!normalized) {
        return false;
    }
    for (let i = 0; i < CLAUDE_DOMAINS.length; i += 1) {
        const suffix = CLAUDE_DOMAINS[i];
        if (normalized === suffix || normalized.endsWith(`.${suffix}`)) {
            return true;
        }
    }
    return false;
}

function extractIps(data) {
    if (Array.isArray(data)) {
        return data.map((v) => String(v || "").trim()).filter(Boolean);
    }
    if (typeof data === "string") {
        return data.split(/[,;\s]+/).map((v) => v.trim()).filter(Boolean);
    }
    return [];
}

function isLocalOrPlaintextServer(server) {
    const s = String(server || "").trim().toLowerCase();
    if (!s || s === "system" || s === "local" || s === "router") {
        return true;
    }
    let encrypted = false;
    for (let i = 0; i < ENCRYPTED_DNS_SCHEMES.length; i += 1) {
        if (s.startsWith(ENCRYPTED_DNS_SCHEMES[i])) {
            encrypted = true;
            break;
        }
    }
    if (!encrypted) {
        return true;
    }
    for (let i = 0; i < LOCAL_OR_CN_DNS_MARKERS.length; i += 1) {
        if (s.indexOf(LOCAL_OR_CN_DNS_MARKERS[i]) !== -1) {
            return true;
        }
    }
    return false;
}

/**
 * 核查 Surge DNS 缓存：若 Claude 相关域名存在非 Fake-IP 的真实 IP 记录且 server 为本地/明文 DNS，报警告。
 */
async function checkSurgeDnsCache() {
    if (typeof $httpAPI !== "function") {
        return { state: "unavailable", hits: [], encryptedHits: [] };
    }
    const res = await httpApiAsync("GET", "/v1/dns");
    if (!res || !Array.isArray(res.dnsCache)) {
        return { state: "unavailable", hits: [], encryptedHits: [] };
    }

    const localHits = [];
    const encryptedHits = [];
    for (let i = 0; i < res.dnsCache.length; i += 1) {
        const entry = res.dnsCache[i];
        if (!entry || !isClaudeDomain(entry.domain)) {
            continue;
        }
        const realIps = extractIps(entry.data).filter(isRealIp);
        if (realIps.length === 0) {
            continue;
        }
        const server = String(entry.server || "").trim();
        if (isLocalOrPlaintextServer(server)) {
            localHits.push({
                domain: String(entry.domain).trim().toLowerCase(),
                ips: realIps,
                server: server || "本地"
            });
        } else {
            encryptedHits.push({
                domain: String(entry.domain).trim().toLowerCase(),
                ips: realIps,
                server
            });
        }
    }

    if (localHits.length > 0) {
        return { state: "leak", hits: localHits, encryptedHits };
    }
    if (encryptedHits.length > 0) {
        return { state: "encrypted_only", hits: [], encryptedHits };
    }
    return { state: "ok", hits: [], encryptedHits: [] };
}

function uniqueStrings(list) {
    const seen = {};
    const out = [];
    for (let i = 0; i < list.length; i += 1) {
        const item = list[i];
        if (item && !seen[item]) {
            seen[item] = true;
            out.push(item);
        }
    }
    return out;
}

function formatBashWsSummary(dnsLeakRes, exitCountry) {
    if (dnsLeakRes.state === "failed") {
        return `未能测(${dnsLeakRes.reason})`;
    }
    if (dnsLeakRes.state === "leak") {
        const cnItems = dnsLeakRes.cnResolvers.slice(0, 2).map((r) => (
            r.org ? `${r.ip} ${r.org}` : r.ip
        ));
        const extra = dnsLeakRes.cnResolvers.length > 2 ? ` 等${dnsLeakRes.cnResolvers.length}台` : "";
        return `发现CN解析器(${cnItems.join(", ")}${extra})`;
    }

    const resolvers = dnsLeakRes.resolvers;
    const countries = uniqueStrings(resolvers.map((r) => r.countryCode || r.countryRaw || "--"));
    const firstOrg = resolvers.map((r) => r.org).find(Boolean) || "";
    const orgPart = firstOrg ? ` · ${firstOrg}` : "";
    const countPart = resolvers.length > 1 ? ` 等 ${resolvers.length} 台` : "";

    let diffHint = "";
    if (exitCountry) {
        const normalizedExit = String(exitCountry).toUpperCase();
        const hasSameCountry = resolvers.some((r) => r.countryCode === normalizedExit);
        if (!hasSameCountry) {
            diffHint = "(与出口异地,非CN)";
        }
    }
    return `解析器: ${countries.join("/")}${orgPart}${countPart}，未见本地解析器${diffHint}`;
}

function formatDnsCacheSummary(dnsCacheRes) {
    if (dnsCacheRes.state === "leak") {
        const servers = uniqueStrings(dnsCacheRes.hits.map((h) => h.server));
        return `Claude 域名曾在本地解析（server=${servers.join(",")}）`;
    }
    if (dnsCacheRes.state === "unavailable") {
        return "缓存未能核查";
    }
    if (dnsCacheRes.state === "encrypted_only") {
        const servers = uniqueStrings(dnsCacheRes.encryptedHits.map((h) => h.server));
        return `缓存仅见加密DNS（server=${servers.join(",")}）`;
    }
    return "缓存未见本地解析";
}

function compareExitIp(ipProfile, traceRes) {
    if (!ipProfile.ok || !traceRes.ok || !ipProfile.ip || !traceRes.ip) {
        return { state: "unknown", label: "无法比对" };
    }
    const a = ipProfile.ip.toLowerCase();
    const b = traceRes.ip.toLowerCase();
    if (a === b) {
        return { state: "match", label: "一致" };
    }
    if (isIpv6Address(a) !== isIpv6Address(b)) {
        return { state: "dual_stack_diff", label: "不一致(IPv4/IPv6双栈差异)" };
    }
    return { state: "mismatch", label: "不一致(出口漂移或非单节点)" };
}

function evaluateVerdict(traceRes, apiRes, ipProfile, compareRes, dnsLeakRes, dnsCacheRes, ipv6Res) {
    const errors = [];
    const warnings = [];

    if (!traceRes.ok) {
        errors.push("Trace不可达");
    } else if (isRestrictedCountry(traceRes.loc)) {
        errors.push(`Trace地区受限(${traceRes.loc})`);
    }

    if (apiRes.state === "forbidden") {
        errors.push("API返回403风控");
    } else if (apiRes.state === "unreachable") {
        errors.push("API不可达");
    }

    if (ipProfile.ok) {
        if (isRestrictedCountry(ipProfile.country)) {
            errors.push(`出口地区受限(${ipProfile.country})`);
        }
        if (ipProfile.isAbuser) {
            errors.push("命中abuser标记");
        }
        if (ipProfile.isTor) {
            errors.push("命中tor标记");
        }
        if (ipProfile.isBogon) {
            errors.push("命中bogon地址");
        }
    }

    // 关键警告前置，确保摘要截断时不会漏掉核心风险
    if (ipProfile.incomplete) {
        warnings.push("IP画像不完整");
    }
    if (ipProfile.isDatacenter) {
        warnings.push("机房IP");
    }
    if (ipProfile.isProxy) {
        warnings.push("命中proxy");
    }
    if (ipProfile.isVpn) {
        warnings.push("命中vpn");
    }

    if (dnsLeakRes.state === "leak") {
        warnings.push("DNS泄露(CN解析器)");
    }
    if (dnsCacheRes.state === "leak") {
        warnings.push("Claude域名曾在本地解析");
    }
    if (dnsLeakRes.state === "failed") {
        warnings.push("DNS泄露未能测");
    }
    if (dnsCacheRes.state === "unavailable") {
        warnings.push("DNS缓存未能核查");
    }

    if (apiRes.state === "rate_limited") {
        warnings.push("API限流(429)");
    } else if (apiRes.state === "warn") {
        warnings.push(`API异常(${apiRes.status})`);
    }

    if (compareRes.state === "dual_stack_diff") {
        warnings.push("双栈出口IP不一致");
    } else if (compareRes.state === "mismatch") {
        warnings.push("出口IP不一致");
    } else if (compareRes.state === "unknown" && ipProfile.ok && traceRes.ok) {
        warnings.push("出口IP无法比对");
    }

    if (ipv6Res.exists) {
        warnings.push("存在IPv6出口(留意双栈)");
    }

    if (errors.length > 0) {
        return {
            style: "error",
            summary: `不可用（${errors.slice(0, 3).join(" / ")}）`
        };
    }
    if (warnings.length > 0) {
        return {
            style: "alert",
            summary: `警告（${warnings.slice(0, 4).join(" / ")}）`
        };
    }
    return {
        style: "good",
        summary: "可用（出口一致、地区合规、未见风险标记与DNS泄露）"
    };
}

function formatTimeNow() {
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    const ss = String(now.getSeconds()).padStart(2, "0");
    return `${hh}:${mm}:${ss}`;
}

async function main() {
    if (!parseExitCheckFromArgument()) {
        $done({
            title: "Claude 出口体检（已关闭）",
            content: "出口体检默认关闭，未执行任何探测。\n如需开启：在模块参数中将 exit_check 改为 true 后刷新本面板。",
            style: "info"
        });
        return;
    }
    const policyName = parsePolicyFromArgument();

    const [routeChain, traceRes, apiRes, ipProfile, ipv6Res, dnsLeakRes, dnsCacheRes] = await Promise.all([
        lookupSelectedNode(policyName),
        probeClaudeTrace(policyName),
        probeAnthropicApi(policyName),
        probeIpProfiles(policyName),
        probeIpv6(policyName),
        probeBashWsDnsLeak(policyName),
        checkSurgeDnsCache()
    ]);

    const compareRes = compareExitIp(ipProfile, traceRes);
    const verdict = evaluateVerdict(traceRes, apiRes, ipProfile, compareRes, dnsLeakRes, dnsCacheRes, ipv6Res);
    const exitCountry = ipProfile.country || (traceRes.ok ? traceRes.loc : "");

    const lines = [];
    lines.push(`结论: ${verdict.summary}`);
    lines.push(`策略: ${routeChain || policyName}`);

    if (traceRes.ok) {
        const coloPart = traceRes.colo ? ` / ${traceRes.colo}` : "";
        lines.push(`Trace: ${traceRes.loc || "--"}${coloPart} | ${traceRes.ip || "-"}`);
    } else {
        lines.push(`Trace: 失败 (${traceRes.error})`);
    }

    lines.push(`API: ${apiRes.label}`);

    if (ipProfile.ok) {
        let flagText = "无风险标记";
        if (ipProfile.flags.length > 0) {
            flagText = ipProfile.flags.join(",");
        } else if (ipProfile.incomplete) {
            flagText = "风险标记缺失";
        }
        const orgAsnPart = ipProfile.orgAsn ? ` | ${ipProfile.orgAsn}` : "";
        const singleSourcePart = ipProfile.singleSource ? ` (单源:${ipProfile.singleSource})` : "";
        lines.push(`IP画像: ${ipProfile.country || "--"} | ${ipProfile.typeLabel}${orgAsnPart} | ${flagText}${singleSourcePart}`);
        lines.push(`出口IP: ${ipProfile.ip} (${compareRes.label})`);
    } else {
        lines.push(`IP画像: 探测失败 (${ipProfile.error})`);
        lines.push(`出口IP: 无法获取 (${compareRes.label})`);
    }

    const bashWsText = formatBashWsSummary(dnsLeakRes, exitCountry);
    const cacheText = formatDnsCacheSummary(dnsCacheRes);
    lines.push(`DNS泄露: ${bashWsText}；${cacheText}`);
    lines.push(`IPv6出口: ${ipv6Res.exists ? `有 (${ipv6Res.ip})` : "无"}`);

    $done({
        title: `Claude 出口体检 (${formatTimeNow()})`,
        content: lines.join("\n"),
        style: verdict.style
    });
}

main().catch((err) => {
    $done({
        title: "Claude 出口体检异常",
        content: `结论: 不可用（脚本异常）\n详情: ${String(err)}`,
        style: "error"
    });
});
