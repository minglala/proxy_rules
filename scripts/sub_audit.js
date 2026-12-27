/**
 * Surge 双订阅与分组健康审计
 * - 读取 Quick/Staryun 订阅响应头 Subscription-Userinfo（剩余流量/到期）
 * - 检查地区 smart 组是否空组、必检关键字（如「原生」）命中数是否为 0
 * - panel 模式展示结果；cron 模式仅异常时通知，平时静默
 * 订阅链接只经模块参数本地传入，不写入仓库。
 */

const REGION_GROUPS = ["🇭🇰香港", "台湾", "🇸🇬新加坡", "🇯🇵日服", "🇰🇷韩国", "🇺🇲美服", "🇬🇧英国", "🇫🇷法国", "🇦🇺澳大利亚"];
const INFO_NODE_REGEX = /(负载均衡|剩余|流量|过期|到期|重置|官网|套餐)/;
const GB = 1024 * 1024 * 1024;
const DAY_MS = 86400000;

function parseArgs() {
    const out = { mode: "panel", days: 7, gb: 20, grp: "🇰🇷韩国", kw: "原生", quick: "", staryun: "" };
    if (typeof $argument === "undefined" || $argument === null) return out;
    const raw = String($argument);
    // 订阅链接可能含 &，按已知键名边界切分
    const re = /(mode|days|gb|grp|kw|quick|staryun)=/g;
    const marks = [];
    let m;
    while ((m = re.exec(raw)) !== null) marks.push({ key: m[1], start: m.index, valStart: m.index + m[0].length });
    for (let i = 0; i < marks.length; i += 1) {
        const end = i + 1 < marks.length ? marks[i + 1].start - 1 : raw.length;
        let val = raw.slice(marks[i].valStart, end).trim();
        try { val = decodeURIComponent(val); } catch (_) { /* keep raw */ }
        if (val.indexOf("{{{") !== -1 || val === "none") val = "";
        out[marks[i].key] = val;
    }
    if (!out.grp || out.grp === "auto") out.grp = "🇰🇷韩国";
    if (!out.kw || out.kw === "auto") out.kw = "原生";
    out.days = Number(out.days) || 7;
    out.gb = Number(out.gb) || 20;
    return out;
}

function httpApiAsync(method, path) {
    return new Promise((resolve) => {
        if (typeof $httpAPI !== "function") { resolve(null); return; }
        try { $httpAPI(method, path, {}, (res) => resolve(res || null)); }
        catch (_) { resolve(null); }
    });
}

function fetchSubInfo(url) {
    return new Promise((resolve) => {
        if (!url) { resolve({ configured: false }); return; }
        try {
            $httpClient.get({ url, timeout: 10, headers: { "User-Agent": "Surge" } }, (error, response) => {
                if (error || !response) { resolve({ configured: true, ok: false, error: String(error || "no response") }); return; }
                const headers = response.headers || {};
                let info = "";
                for (const k of Object.keys(headers)) {
                    if (k.toLowerCase() === "subscription-userinfo") { info = headers[k]; break; }
                }
                if (!info) { resolve({ configured: true, ok: false, error: "无 Subscription-Userinfo 头" }); return; }
                const fields = {};
                for (const part of String(info).split(";")) {
                    const idx = part.indexOf("=");
                    if (idx > 0) fields[part.slice(0, idx).trim()] = Number(part.slice(idx + 1).trim());
                }
                const used = (fields.upload || 0) + (fields.download || 0);
                const total = fields.total || 0;
                resolve({
                    configured: true, ok: true,
                    remainGB: total > 0 ? (total - used) / GB : null,
                    totalGB: total > 0 ? total / GB : null,
                    expire: fields.expire ? fields.expire * 1000 : null
                });
            });
        } catch (err) { resolve({ configured: true, ok: false, error: String(err) }); }
    });
}

function formatDate(ts) {
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

function subLine(label, info, args, warnings) {
    if (!info.configured) return `${label}: 未配置订阅链接（模块参数填写）`;
    if (!info.ok) { warnings.push(`${label} 订阅读取失败`); return `${label}: 读取失败 (${info.error})`; }
    const parts = [];
    if (info.remainGB !== null) {
        parts.push(`剩余 ${info.remainGB.toFixed(1)}/${info.totalGB.toFixed(0)}GB`);
        if (info.remainGB < args.gb) warnings.push(`${label} 剩余流量 ${info.remainGB.toFixed(1)}GB < ${args.gb}GB`);
    }
    if (info.expire) {
        const days = Math.ceil((info.expire - Date.now()) / DAY_MS);
        parts.push(`到期 ${formatDate(info.expire)}（${days}天）`);
        if (days < args.days) warnings.push(`${label} 还有 ${days} 天到期`);
    }
    return `${label}: ${parts.join(" · ") || "无配额信息"}`;
}

async function main() {
    const args = parseArgs();
    const warnings = [];
    const [quick, staryun, groupsMap] = await Promise.all([
        fetchSubInfo(args.quick),
        fetchSubInfo(args.staryun),
        httpApiAsync("GET", "/v1/policy_groups")
    ]);

    const lines = [subLine("Quick", quick, args, warnings), subLine("Staryun", staryun, args, warnings)];

    if (groupsMap && typeof groupsMap === "object") {
        const counts = [];
        for (const g of REGION_GROUPS) {
            const members = Array.isArray(groupsMap[g]) ? groupsMap[g] : null;
            if (!members) { counts.push(`${g} 缺失`); warnings.push(`地区组 ${g} 不存在`); continue; }
            const nodes = members.filter((x) => x && x.name && !x.isGroup && !INFO_NODE_REGEX.test(x.name));
            counts.push(`${g.replace(/^[^\u4e00-\u9fa5]+/, "")}${nodes.length}`);
            if (nodes.length === 0) warnings.push(`地区组 ${g} 为空组（正则未筛到节点）`);
        }
        lines.push(`地区组节点: ${counts.join(" ")}`);

        const mustMembers = Array.isArray(groupsMap[args.grp]) ? groupsMap[args.grp] : [];
        const hits = mustMembers.filter((x) => x && x.name && x.name.indexOf(args.kw) !== -1).length;
        lines.push(`${args.grp}「${args.kw}」命中: ${hits}`);
        if (hits === 0) warnings.push(`${args.grp} 无「${args.kw}」节点，policy-priority 可能已失效`);
    } else {
        lines.push("分组检查: HTTP API 不可用");
        warnings.push("分组检查失败（HTTP API 不可用）");
    }

    if (args.mode === "cron") {
        if (warnings.length > 0 && typeof $notification !== "undefined") {
            $notification.post("订阅与分组审计异常", warnings.join("；"), lines.join("\n"));
        }
        $done({});
        return;
    }

    const now = new Date();
    const p = (n) => String(n).padStart(2, "0");
    $done({
        title: `订阅与分组审计 (${p(now.getHours())}:${p(now.getMinutes())}:${p(now.getSeconds())})`,
        content: lines.join("\n"),
        style: warnings.length > 0 ? "alert" : "good"
    });
}

main().catch((err) => {
    const args = parseArgs();
    if (args.mode === "cron") {
        if (typeof $notification !== "undefined") $notification.post("订阅与分组审计异常", "脚本执行失败", String(err));
        $done({});
    } else {
        $done({ title: "订阅与分组审计异常", content: `脚本执行失败: ${String(err)}`, style: "error" });
    }
});
