# 自有 Surge 规则集说明（minglala/proxy_rules）

本目录产出用于替代 Surge `[Rule]` 中全部第三方远程规则的自控版本，共 10 个规则文件、替换后的 `[Rule]` 段配置 `updated_rule_section.conf`，以及自动化校验脚本 `verify_own_rules.py`。

> 规则文件风格与已上线的 `google_rules` / `youtube_rules` 保持一致：简体中文头部注释、无策略列、无 `extended-matching`、`IP-CIDR`/`IP-CIDR6` 一律携带 `no-resolve`。本目录产物**尚未 push** 到远程仓库。

## 文件总览

| 文件名 | 格式 | 替代对象 | 有效条数 | 对应策略组 | 策略 |
|---|---|---|---:|---|---|
| `private_rules` | `RULE-SET` | Loyalsoldier `private.txt`（132 条） | 38 | `DIRECT` | 精简自维护（≤40） |
| `reject_rules` | `RULE-SET` | Loyalsoldier `ruleset/reject.txt` | 218,275 | `🈲AdBlock` | 整表复制（GPL-3.0） |
| `meta_rules` | `RULE-SET` | blackmatrix7 `Facebook`（579）+ `Instagram`（11）+ `Whatsapp`（26） | 55 | `Social Media` | 精简自维护（≤80） |
| `spotify_rules` | `RULE-SET` | blackmatrix7 `Spotify`（42） | 29 | `Spotify` | 精简自维护（≤30） |
| `apple_rules` | `RULE-SET` | Loyalsoldier `apple.txt`（165 条 `DOMAIN-SET`） | 46 | `🍎Apple直连` | 精简自维护（≤80，改为 `RULE-SET`） |
| `microsoft_rules` | `RULE-SET` | blackmatrix7 `Microsoft`（683） | 94 | `Ⓜ️Microsoft` | 精简自维护（≤100） |
| `asian_media_rules` | `RULE-SET` | blackmatrix7 `AsianMedia`（40） | 38 | `国内流媒体` | 精简自维护（≤50，覆盖不缩水） |
| `direct_rules` | `RULE-SET` | Loyalsoldier `ruleset/direct.txt` | 108,094 | `🇨🇳Domestic` | 整表复制（GPL-3.0） |
| `global_proxy_rules` | `DOMAIN-SET` | Loyalsoldier `proxy.txt` | 26,944 | `Proxy` | 整表复制（GPL-3.0，保持 `DOMAIN-SET`） |
| `telegram_cidr_rules` | `RULE-SET` | Loyalsoldier `ruleset/telegramcidr.txt`（12 条） | 12 | `Proxy` | 事实数据照录（带 `no-resolve`） |

**总计有效规则数：353,625 条。**

---

## 精简取舍与红线说明

### 小表（精简自维护）

1. **`private_rules`（38 条）**
   - 收录 RFC 6761/8375 本地域名（`localhost`、`local`、`home.arpa` 等）、私有反向解析父域（合并 `100.64-127.in-addr.arpa` 与 `172.16-31.in-addr.arpa` 冗余项）、Tailscale MagicDNS（`ts.net`）及常用路由器管理后台。
   - 涉及公网根域的本地回调主机（如 `router.asus.com`、`instant.arubanetworks.com`、`local.adguard.org`、`localhost.weixin.qq.com`）严格使用 `DOMAIN` 精确匹配，不整段直连公网父域。
   - 不收 `.example` / `.invalid` / `.test` 占位后缀。

2. **`meta_rules`（55 条）**
   - 合并 Facebook / Messenger / Instagram / Threads / WhatsApp / Meta / Oculus 真实服务域名，并保留 AS32934 官方自有 IPv4/IPv6 网段。
   - 剔除各国 ccTLD 灌水、拼写错误域名、垃圾营销域名与第三方云厂商（AWS 等）IP。
   - **红线**：严禁收录 `meta.ai`，严禁使用 `DOMAIN-KEYWORD,meta` 或 `IP-ASN,32934`（`meta.ai` 走 `ai_routing` 模块至智能助理组）。
   - 用 `DOMAIN-KEYWORD`（`facebook`、`fbcdn`、`instagram`、`whatsapp`）替代海量 ccTLD 枚举。

3. **`spotify_rules`（29 条）**
   - 保留 Spotify 全部核心域名、短链、Akamai/Fastly CDN、`DOMAIN-KEYWORD,spotify`、`USER-AGENT,Spotify*` 与固定 IP。
   - 移除移动端 `PROCESS-NAME,com.spotify.music` 与低价值区域新闻子站。

4. **`apple_rules`（46 条，由 `DOMAIN-SET` 改为 `RULE-SET`）**
   - 通过父域后缀合并（包含 `apple.com.akadns.net`、`origin-apple.com.akadns.net`、`itunes-apple.com.akadns.net`、`push-apple.com.akadns.net`、`apple-support.akadns.net`、`apple.com.edgekey.net`、`ls-apple.com.akadns.net` 等），100% 覆盖原 `apple.txt` 全部 165 条域名，并补充 iCloud、App Store、Shazam 等核心生态后缀。
   - Apple 自有段 `IP-CIDR,17.0.0.0/8,🍎Apple直连,no-resolve` 继续保留在 `[Rule]` 段中，不重复写入本文件。

5. **`microsoft_rules`（94 条）**
   - 覆盖微软账号、Windows/Edge、Office 365、OneDrive、Azure、Bing、LinkedIn、GitHub、VS Code、npm、Xbox/Minecraft 核心域。
   - 剔除各国 ccTLD 灌水、拼写错误域名（如 `biing.com`、`bbing.com`）、一次性活动域名与冗余 Akamai 节点；省略 `.cn` 变体，让国内微软/世纪互联域名自然回落到 `🇨🇳Domestic`。
   - **红线**：严禁包含 `githubcopilot.com`、`openai`、`chatgpt` 相关域名或规则，严禁使用 `DOMAIN-KEYWORD,github` 或 `DOMAIN-KEYWORD,copilot`。

6. **`asian_media_rules`（38 条）**
   - 通过后缀合并完整保留原 `AsianMedia.list` 的全部域名覆盖，原样保留 `upos-hz-mirrorakam.akamaized.net`、`cn-hk-eq-bcache-` 关键字与 7 条 IP-CIDR。
   - 补充 Bilibili、爱奇艺、优酷、腾讯视频/WeTV、芒果TV、抖音（**仅国内版**，不含国际版 TikTok）、网易云音乐与 QQ音乐核心域名。

7. **`telegram_cidr_rules`（12 条）**
   - Telegram 官方 IP 段属事实数据，来源为 `https://core.telegram.org/resources/cidr.txt`（14 条网段聚合后对应 11 条段 + 传统兼容段 `95.161.64.0/20`），每行均带 `no-resolve`。

### 三个巨量表（`reject_rules` / `direct_rules` / `global_proxy_rules`）

- **当前策略（2026-12-28 决定）**：三张表均**整表原样复制**自 `Loyalsoldier/surge-rules`（仅在文件头添加来源、GPL-3.0 归属、复制日期与更新方法注释，正文逐行一致、不增删、不排序），行为与现行配置完全一致，只是改为自有仓库托管。
- **未来若需精简的长尾后果与兜底分析**：
  - `FINAL,☁️Others,dns-failed` 的首成员为 `Proxy`，`GEOIP,CN,🇨🇳Domestic` 位于 `FINAL` 之前。
  - 若未来对 `global_proxy_rules` 精简：未命中的国外长尾域名仍由 `FINAL` 兜底走代理，**不会断网**，仅可能多一次本地/GeoIP 判定。
  - 若未来对 `direct_rules` 精简：未命中的国内域名可由 `DOMAIN-SUFFIX,cn`、`DOMAIN-KEYWORD,-cn` 与 `GEOIP,CN` 兜底直连，**不会断网**，仅影响极少数无国内 IP 归属或 CDN 解析漂移域名的路径最优性。
  - 若未来对 `reject_rules` 精简：长尾广告/追踪域名漏网只会多加载少量广告请求，不影响核心连通性，但会降低拦截率。

### 关于 `global_proxy_rules`（`DOMAIN-SET`）头部 `#` 注释的判断

经查阅 Surge 官方手册（`DOMAIN-SET` / Rule Sets 文档），`DOMAIN-SET` 外部文本文件**支持 `#` 与 `//` 开头的行级注释，且会忽略空白行**（以 `.` 开头表示匹配该域及所有子域，不带 `.` 表示精确匹配）。因此 `global_proxy_rules` 安全地保留了 4 行 `#` 开头的 GPL-3.0 来源与归属注释，正文 26,944 行与上游 `proxy.txt` 逐行完全一致。

---

## 来源与开源许可（GPL-3.0）

以下 3 个文件整表复制自 **[Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)**，遵循 **GPL-3.0** 许可证，文件头已保留完整归属声明：

- `reject_rules` ← `https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/reject.txt`
- `direct_rules` ← `https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/direct.txt`
- `global_proxy_rules` ← `https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt`

`telegram_cidr_rules` 依据 Telegram 官方网段清单 `https://core.telegram.org/resources/cidr.txt`（参考聚合表 `Loyalsoldier/surge-rules` `telegramcidr.txt`）照录。

---

## 维护与更新方法

### 1. 刷新三个整表复制文件

```bash
# 示例：更新 reject_rules（direct_rules / global_proxy_rules 同理）
{
  head -n 4 reject_rules
  curl -fsSL --retry 3 https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/reject.txt
} > reject_rules.tmp && mv reject_rules.tmp reject_rules
```

更新 `reject_rules` / `direct_rules` / `global_proxy_rules` 后，请同步更新文件头中的复制日期。

### 2. 更新小表与 Telegram CIDR

- 小表直接编辑对应文件，保持每行 `TYPE,value[,no-resolve]`、不重复、不触碰红线（`meta.ai`、`githubcopilot`、`openai`、`chatgpt`）。
- 定期对比 `https://core.telegram.org/resources/cidr.txt` 更新 `telegram_cidr_rules`，保持所有行末尾带 `,no-resolve`。

### 3. 本地校验

```bash
python3 verify_own_rules.py
```

脚本会检查：格式规范、红线、正负例模拟匹配、三份复制表与上游的逐行一致性（通过 `curl` 现拉比对）以及 `updated_rule_section.conf` 的引用、参数与顺序。全部 `PASS` 且退出码为 `0` 后，再手动推送到 `minglala/proxy_rules` 仓库的 `main` 分支，并用 `updated_rule_section.conf` 替换 Surge 主配置中的 `[Rule]` 段。
