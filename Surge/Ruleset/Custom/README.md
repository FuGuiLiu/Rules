# Surge 个人自定义规则集（Custom）

本目录专门存放个人维护的 Surge 规则，与仓库历史遗留规则隔离，配合上游主力规则集（`skk.moe` + `blackmatrix7`）实现**零重叠、高可读、易维护**的分层分流架构。

---

## 一、设计原则：如何避免规则重复

1. **底层大规则直接用单套上游主力**：去广告、国内直连、全球代理、流媒体等数千/数万条基础底库直接在线引用单套主力（`skk.moe` + `blackmatrix7` 专属细分规则），不把大规则抄进本地，避免过期与跨源重叠。
2. **个人规则放本仓库做高优先级覆写**：日常需要新增的拦截、白名单纠偏、漏网域名、专属应用规则统一收口到本仓库，修改后直接生效，主配置 `.conf` 保持整洁。
3. **严格区分非 IP 与 IP 规则**：非 IP 规则前置，IP 类规则统一加 `,no-resolve` 或后置，避免无谓触发本地 DNS 解析。

---

## 二、目录与优先级一览

按 Surge `[Rule]` 从上到下的匹配优先级排列：

| 优先级 | 文件路径 | 目标策略 | 用途说明 |
| :---: | --- | :---: | --- |
| 1 | `Surge/Ruleset/Custom/Direct.list` | `DIRECT` | 个人强制直连 / 误杀白名单（压过拦截与代理规则） |
| 2 | `Surge/Ruleset/Custom/Reject.list` | `REJECT` | 个人强制拦截（反诈、银行上报、自定义屏蔽） |
| 3 | `Surge/Ruleset/Claude/anthropic.list` | `Anthropic` | Claude / Anthropic 专属分流（固定落地防风控） |
| 4 | `Surge/Ruleset/OpenAI/openai.list` | `ChatGPT` | OpenAI / ChatGPT 专属分流（已剥离 `stripe.com` 防冲突） |
| 5 | `Surge/Ruleset/Bybit/bybit.list` | `Bybit` | Bybit Global + Bybit EU 专属分流（固定落地防风控） |
| 6 | `Surge/Ruleset/Stripe/stripe.list` | `Stripe` | Stripe 支付专属分流（固定落地防风控） |
| 7 | `Surge/Ruleset/Meta/Meta.list` / `MetaIP.list` | `Meta` | Meta 全家桶专属分流（Meta AI / Muse、Facebook、Instagram、Threads、WhatsApp、Messenger、Oculus） |
| 8 | `Surge/Ruleset/HKBank/HKBank.list` / `HKBankIP.list` | `香港银行` | 香港银行与支付宝HK（默认直连，可按需切代理/香港/`REJECT`） |
| 9 | `Surge/Ruleset/Broker/Broker.list` | `港美股券商` | 富途 / 长桥 / IBKR / 老虎 / 嘉信等券商分流 |
| 10 | `Surge/Ruleset/EUFinance/EUFinance.list` | `欧区金融` | N26 / Amex DE / MyFin / Neverless（专绑德/欧节点） |
| 11 | `Surge/Ruleset/Wallet/Wallet.list` | `跨境钱包` | Wise / Revolut / Monzo / iFAST GB / OCBC / dtcpay / Bitget Wallet / PokePay 等 |
| 12 | `Surge/Ruleset/RegionalWallet/RegionalWallet.list` | `区域钱包` | 马来西亚 TnG eWallet / 印尼 GoPay / 尼日利亚 Chipper Cash & Paga |
| 13 | `Surge/Ruleset/USCrypto/USCrypto.list` | `欧美交易所` | Coinbase / Kraken（欧美合规交易所） |
| 14 | `Surge/Ruleset/Binance/Binance.list` | `Binance` | 币安完整官方域（剔除 `appsflayer.com` 等噪音） |
| 15 | `Surge/Ruleset/OKX/OKX.list` | `OKX` | OKX 完整官方域（双端同步） |
| 16 | `Surge/Ruleset/Gemini/Gemini.list` | `Gemini` | Gemini / AI Studio / Antigravity / NotebookLM（置于 Google 前） |
| 17 | `Surge/Ruleset/AITools/AITools.list` | `其它AI工具` | Perplexity / Cursor / Windsurf / Copilot / HuggingFace / OpenRouter / Kiro 等 |
| 18 | `Surge/Ruleset/GitHub/GitHub.list` | `GitHub` | 纯 GitHub 生态（剥离 npmjs 与宽泛 keyword） |
| 19 | `Surge/Ruleset/X/X.list` | `X` | X (Twitter) + Grok / xAI 双端统一分流 |
| 20 | `Surge/Ruleset/Ecommerce/Ecommerce.list` | `跨境电商` | Amazon 全球零售 + eBay（严禁劫持 AWS） |
| 21 | `Surge/Ruleset/GamePlatform/GamePlatform.list` | `游戏平台` | Epic / Blizzard / Nintendo / PSN / Xbox / EA / Riot（排除 Steam） |
| 22 | `Surge/Ruleset/Talkatone/Talkatone.list` / `TalkatoneIP.list` | `Talkatone` | 纯净 Talkatone 专属域名与 IP（绝不误伤 Firebase / Tenor） |
| 23 | `Surge/Ruleset/Custom/Proxy.list` | `自定义代理` | 个人强制代理（置于分应用后、国内直连前，专治漏网域名） |

> 注：`Claude`、`OpenAI`、`Bybit`、`Stripe` 保留原有路径以兼容已有设备引用。

---

## 三、Surge 引用地址速查

```ini
# 个人兜底（置顶）
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Custom/Direct.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Custom/Reject.list,REJECT

# 个人专属服务（置于上游分应用段）
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Claude/anthropic.list,Anthropic
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/OpenAI/openai.list,ChatGPT
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Bybit/bybit.list,Bybit
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Stripe/stripe.list,Stripe
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Meta/Meta.list,Meta
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Meta/MetaIP.list,Meta,no-resolve

# 个人强制代理（置于分应用规则之后、国内直连规则之前）
RULE-SET,https://raw.githubusercontent.com/FuGuiLiu/Rules/refs/heads/master/Surge/Ruleset/Custom/Proxy.list,自定义代理
```

---

## 四、维护规范

- **写法**：`RULE-SET` 文件内不写策略名（只写 `类型,匹配值[,no-resolve]`），例如 `DOMAIN-SUFFIX,example.com`。
- **分组**：新增规则时请放入对应分组注释下，并写明用途，方便日后排查。
- **防冲突**：同一域名不要同时出现在多个专属服务规则文件中；若某域名只需固定直连/拦截，优先写入 `Custom/Direct.list` 或 `Custom/Reject.list`。
