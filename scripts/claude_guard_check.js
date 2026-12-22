/**
 * Claude 严格分流出口体检面板脚本（纯 Surge JS API）
 *
 * 功能：
 * 1. 通过模块参数传入的 policy 名称（默认「Claude」）发起探测：
 *    - claude.ai/cdn-cgi/trace 的 loc、ip、colo
 *    - api.anthropic.com 可达状态
 *    - api.ipapi.is 出口 IP 类型（住宅/商业/教育/机房）与风险标记（proxy/vpn/abuser/tor）
 *    - 出口 IP 与 trace IP 是否一致
 *    - IPv6 出口是否存在（双栈泄露风险提示）
 * 2. 可选通过 $httpAPI 查询当前策略组选中的节点链路作为展示辅助。
 * 3. 输出明确结论行（可用 / 警告 / 不可用 及原因），并使用 $done({ title, content, style })。
 *
 * 诚实声明：
 * 本脚本运行在 Surge 内部且显式指定 policy，无法模拟浏览器或系统底层真实 DNS 解析路径，
 * 因此测不出真正的 DNS 泄露。请务必配合 README 中的外部验证步骤完成完整校验。
 */

const DEFAULT_POLICY = "Claude";

const CLAUDE_TRACE_URL = "https://claude.ai/cdn-cgi/trace";
const ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages";
const IPAPI_IS_URL = "https://api.ipapi.is/";
const IP_API_FALLBACK_URL = "http://ip-api.com/json/?fields=status,countryCode,city,isp,org,as,hosting,proxy,query";
const IPV6_PRIMARY_URL = "https://api6.ipify.org";
const IPV6_FALLBACK_URL = "https://ipv6.icanhazip.com";

const TIMEOUT_MAIN_SEC = 7;
const TIMEOUT_IPV6_PRIMARY_SEC = 4;
const TIMEOUT_IPV6_FALLBACK_SEC = 3;

const HTTP_OK = 200;
const HTTP_BAD_REQUEST = 400;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const HTTP_METHOD_NOT_ALLOWED = 405;
const HTTP_TOO_MANY_REQUESTS = 429;

const BROWSER_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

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

const IPV6_MAX_LEN = 45;
const IPV6_PATTERN = /^[0-9a-fA-F:]+$/;

function safeDecode(value) {
    try {
        return decodeURIComponent(value);
    } catch (_) {
        return value;
    }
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

async function probeIpApiFallback(policyName, primaryError) {
    const res = await httpGetAsync(IP_API_FALLBACK_URL, policyName, TIMEOUT_MAIN_SEC);
    if (res.error || res.status !== HTTP_OK || !res.body) {
        return { ok: false, error: `ipapi.is ${primaryError}；备用源 ${res.error || `HTTP ${res.status || 0}`}` };
    }
    let json = null;
    try {
        json = JSON.parse(res.body);
    } catch (_) {
        return { ok: false, error: `ipapi.is ${primaryError}；备用源 JSON 解析失败` };
    }
    if (!json || json.status !== "success" || !json.query) {
        return { ok: false, error: `ipapi.is ${primaryError}；备用源响应异常` };
    }
    const isDatacenter = Boolean(json.hosting);
    const isProxy = Boolean(json.proxy);
    const flags = [];
    if (isDatacenter) flags.push("datacenter");
    if (isProxy) flags.push("proxy");
    return {
        ok: true,
        ip: String(json.query).trim(),
        country: String(json.countryCode || "").toUpperCase(),
        org: String(json.org || json.isp || "").trim(),
        typeLabel: isDatacenter ? "机房(Hosting)" : "非机房(备用源)",
        isDatacenter,
        isProxy,
        isVpn: false,
        isAbuser: false,
        isTor: false,
        isBogon: false,
        flags
    };
}

async function probeIpApiIs(policyName) {
    let res = await httpGetAsync(IPAPI_IS_URL, policyName, TIMEOUT_MAIN_SEC);
    if (res.error || res.status !== HTTP_OK || !res.body) {
        // ipapi.is 偶发 EOF/超时：同源重试一次，仍失败走备用源
        const firstError = res.error || `HTTP ${res.status || 0}`;
        res = await httpGetAsync(IPAPI_IS_URL, policyName, TIMEOUT_MAIN_SEC);
        if (res.error || res.status !== HTTP_OK || !res.body) {
            return probeIpApiFallback(policyName, firstError);
        }
    }

    let json = null;
    try {
        json = JSON.parse(res.body);
    } catch (_) {
        return probeIpApiFallback(policyName, "JSON 解析失败");
    }

    if (!json || !json.ip) {
        return probeIpApiFallback(policyName, "响应缺少 ip");
    }

    const companyType = String(
        (json.company && json.company.type) || (json.asn && json.asn.type) || ""
    ).toLowerCase();
    const isDatacenter = Boolean(json.is_datacenter) || companyType === "hosting";
    const isProxy = Boolean(json.is_proxy);
    const isVpn = Boolean(json.is_vpn);
    const isAbuser = Boolean(json.is_abuser);
    const isTor = Boolean(json.is_tor);
    const isBogon = Boolean(json.is_bogon);

    let typeLabel = "未知类型";
    if (isDatacenter) {
        typeLabel = "机房(Hosting)";
    } else if (companyType === "isp") {
        typeLabel = "住宅ISP";
    } else if (companyType === "business") {
        typeLabel = "商业宽带";
    } else if (companyType === "education") {
        typeLabel = "教育网";
    }

    const flags = [];
    if (isDatacenter) flags.push("datacenter");
    if (isProxy) flags.push("proxy");
    if (isVpn) flags.push("vpn");
    if (isAbuser) flags.push("abuser");
    if (isTor) flags.push("tor");
    if (isBogon) flags.push("bogon");

    const country = String((json.location && json.location.country_code) || "").toUpperCase();
    const org = String((json.asn && json.asn.org) || (json.company && json.company.name) || "").trim();

    return {
        ok: true,
        ip: String(json.ip).trim(),
        country,
        org,
        typeLabel,
        isDatacenter,
        isProxy,
        isVpn,
        isAbuser,
        isTor,
        isBogon,
        flags
    };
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

function compareExitIp(ipapiRes, traceRes) {
    if (!ipapiRes.ok || !traceRes.ok || !ipapiRes.ip || !traceRes.ip) {
        return { state: "unknown", label: "无法比对" };
    }
    const a = ipapiRes.ip.toLowerCase();
    const b = traceRes.ip.toLowerCase();
    if (a === b) {
        return { state: "match", label: "一致" };
    }
    if (isIpv6Address(a) !== isIpv6Address(b)) {
        return { state: "dual_stack_diff", label: "不一致(IPv4/IPv6双栈差异)" };
    }
    return { state: "mismatch", label: "不一致(出口漂移或非单节点)" };
}

function evaluateVerdict(traceRes, apiRes, ipapiRes, compareRes, ipv6Res) {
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
    } else if (apiRes.state === "rate_limited") {
        warnings.push("API限流(429)");
    } else if (apiRes.state === "warn") {
        warnings.push(`API异常(${apiRes.status})`);
    }

    if (!ipapiRes.ok) {
        warnings.push("IP画像失败");
    } else {
        if (isRestrictedCountry(ipapiRes.country)) {
            errors.push(`出口地区受限(${ipapiRes.country})`);
        }
        if (ipapiRes.isAbuser) {
            errors.push("命中abuser标记");
        }
        if (ipapiRes.isTor) {
            errors.push("命中tor标记");
        }
        if (ipapiRes.isBogon) {
            errors.push("命中bogon地址");
        }
        if (ipapiRes.isDatacenter) {
            warnings.push("机房IP");
        }
        if (ipapiRes.isProxy) {
            warnings.push("命中proxy");
        }
        if (ipapiRes.isVpn) {
            warnings.push("命中vpn");
        }
    }

    if (compareRes.state === "dual_stack_diff") {
        warnings.push("双栈出口IP不一致");
    } else if (compareRes.state === "mismatch") {
        warnings.push("出口IP不一致");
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
        summary: "可用（出口一致、地区合规、未见高危标记）"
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
    const policyName = parsePolicyFromArgument();

    const [routeChain, traceRes, apiRes, ipapiRes, ipv6Res] = await Promise.all([
        lookupSelectedNode(policyName),
        probeClaudeTrace(policyName),
        probeAnthropicApi(policyName),
        probeIpApiIs(policyName),
        probeIpv6(policyName)
    ]);

    const compareRes = compareExitIp(ipapiRes, traceRes);
    const verdict = evaluateVerdict(traceRes, apiRes, ipapiRes, compareRes, ipv6Res);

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

    if (ipapiRes.ok) {
        const flagText = ipapiRes.flags.length > 0 ? ipapiRes.flags.join(",") : "无风险标记";
        const orgPart = ipapiRes.org ? ` | ${ipapiRes.org}` : "";
        lines.push(`IP画像: ${ipapiRes.country || "--"} | ${ipapiRes.typeLabel} | ${flagText}`);
        lines.push(`出口IP: ${ipapiRes.ip} (${compareRes.label})${orgPart}`);
    } else {
        lines.push(`IP画像: 探测失败 (${ipapiRes.error})`);
        lines.push(`一致校验: ${compareRes.label}`);
    }

    lines.push(`IPv6出口: ${ipv6Res.exists ? `有 (${ipv6Res.ip})` : "无"}`);
    lines.push("注: 脚本无法测真实DNS泄露，请按README做外部验证");

    $done({
        title: `Claude 出口体检 (${formatTimeNow()})`,
        content: lines.join("\n"),
        style: verdict.style
    });
}

main().catch((err) => {
    $done({
        title: "Claude 出口体检异常",
        content: `结论: 不可用（脚本异常）\n详情: ${String(err)}\n注: 脚本无法测真实DNS泄露，请按README做外部验证`,
        style: "error"
    });
});
