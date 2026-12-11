# Canonical Personal Service Group Rulesets (`Groups/`)

`Groups/manifests/*.json` 是 8 组个人高频服务规则集的唯一数据源，同时将 `common/talkatone/*.yaml` 规范拆分为 Surge 零 DNS 泄露规则集。

## 生成与安全验证

```powershell
python -B Groups/generate.py
python -B Groups/generate.py --check
python -B -m unittest discover -s Groups/tests -v
```

## 涵盖规则集一览

| 分组 | Clash/Mihomo 产物 | Surge 产物 | 安全与取证要点 |
| --- | --- | --- | --- |
| **香港银行** (`HKBank`) | `Clash/RuleSet/HKBank/HKBank.yaml` + `HKBankIP.yaml` | `Surge/Ruleset/HKBank/HKBank.list` + `HKBankIP.list` | 覆盖中银香港、工银亚洲、众安、恒生、汇丰HK、大象银行(原天星)、平安PAObank(`pingandb.com`)、蚂蚁银行、支付宝HK 及主流港行；严格隔离内地 `icbc.com.cn`/`alipay.com`/`bankofchina.com`/`pingan.com`；4 条 IP 段均经 APNIC RDAP 核验归属银行本人，排除所有公有云共享 IP |
| **港美股券商** (`Broker`) | `Clash/RuleSet/Broker/Broker.yaml` | `Surge/Ruleset/Broker/Broker.list` | 覆盖富途/moomoo、长桥、盈透 IBKR、老虎、嘉信、华盛、微牛、第一证券、盈立、复星、TradingView；已剔除第三方统计 SDK 与共享云 IP |
| **跨境钱包** (`Wallet`) | `Clash/RuleSet/Wallet/Wallet.yaml` | `Surge/Ruleset/Wallet/Wallet.list` | 覆盖 Wise、Revolut、新加坡 OCBC（与 `ocbc.com.hk` 零重叠）、N26、Monzo、iFAST、Payoneer、Airwallex、Mercury 及常用虚拟卡 |
| **Gemini** (`Gemini`) | `Clash/RuleSet/Gemini/Gemini.yaml` | `Surge/Ruleset/Gemini/Gemini.list` | 同步 `v2fly/google-deepmind`（含 Gemini / AI Studio / Antigravity / NotebookLM / Cloud Code Assist），须置于 `Google` 之前 |
| **AI 工具** (`AITools`) | `Clash/RuleSet/AITools/AITools.yaml` | `Surge/Ruleset/AITools/AITools.list` | 覆盖 Perplexity、Cursor、Windsurf/Codeium、Kiro、HuggingFace、OpenRouter、Poe、Groq、Together、Mistral、Fireworks、Manus 等 |
| **X (Twitter+Grok)** (`X`) | `Clash/RuleSet/X/X.yaml` | `Surge/Ruleset/X/X.list` | 合并 X/Twitter 与 xAI/Grok，双端一致防同账号跨区风控 |
| **跨境电商** (`Ecommerce`) | `Clash/RuleSet/Ecommerce/Ecommerce.yaml` | `Surge/Ruleset/Ecommerce/Ecommerce.list` | 覆盖 Amazon 全球零售与 eBay，严格排除 `amazonaws.com` / `cloudfront.net` |
| **游戏平台** (`GamePlatform`) | `Clash/RuleSet/GamePlatform/GamePlatform.yaml` | `Surge/Ruleset/GamePlatform/GamePlatform.list` | 覆盖 Epic / Blizzard / Nintendo / PlayStation / Xbox / EA / Riot，与 `Steam` 零重叠 |
| **Talkatone (Surge 同步)** | 复用既有 `common/talkatone/*.yaml` | `Surge/Ruleset/Talkatone/talkatone-{drop,proxy,direct,ip}.list` | 按 Surge 零 DNS 泄露规范拆分非 IP 与 `,no-resolve` IP |

## 自动化安全防线（`Groups/tests/test_rules.py`）

1. **禁止共享根域**：校验黑名单拦截 `aliyuncs.com`、`alicdn.com`、`alipay.com`、`icbc.com.cn`、`bankofchina.com`、`pingan.com`、`cloudflare.com`、`cloudfront.net`、`amazonaws.com`、`appsflyersdk.com`、`crashlytics.com` 等公共云/统计/内地母域。
2. **全仓零冲突**：自动化交叉检测 8 组新规则之间，以及与 `Meta`、`Steam`、`Claude`、`OpenAI`、`Bybit`、`Stripe`、`Custom/Direct`、`Custom/Reject`、`Talkatone` 的零重叠。
3. **非 IP / IP 严格分离**：域名规则文件保证 0 条 IP/ASN；所有 IP 文件保证公网单播 + Surge `,no-resolve`。
