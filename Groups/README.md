# Canonical Personal Service Group Rulesets (`Groups/`)

`Groups/manifests/*.json` 是 16 组个人高频服务规则集的唯一数据源，严格执行**纯非 IP / `,no-resolve` IP 分离**与**高危共享域拦截**。

## 生成与安全验证

```powershell
python -B Groups/generate.py
python -B Groups/generate.py --check
python -B -m unittest discover -s Groups/tests -v
```

## 涵盖规则集一览

| 分组 | Clash/Mihomo 产物 | Surge 产物 | 安全与取证要点 |
| --- | --- | --- | --- |
| **香港银行** (`HKBank`) | `Clash/RuleSet/HKBank/HKBank.yaml` + `HKBankIP.yaml` | `Surge/Ruleset/HKBank/HKBank.list` + `HKBankIP.list` | 覆盖中银香港、工银亚洲、众安、恒生、汇丰HK、大象(`elebank.com`/`airstarbank.com`)、平安PAObank(`paob.com.hk`/`pingandb.com`)、蚂蚁银行、支付宝HK 及主流港行；严格隔离内地母域并移除被去广告遮蔽的统计域；4 条 IP 段经 APNIC RDAP 核验归属银行本人 |
| **港美股券商** (`Broker`) | `Clash/RuleSet/Broker/Broker.yaml` | `Surge/Ruleset/Broker/Broker.list` | 覆盖富途/moomoo、长桥、盈透 IBKR、老虎、嘉信、华盛、微牛、第一证券、盈立、复星、TradingView（保留 `.cn` 域保障单 App 出口 IP 一致） |
| **欧区金融** (`EUFinance`) | `Clash/RuleSet/EUFinance/EUFinance.yaml` | `Surge/Ruleset/EUFinance/EUFinance.list` | 覆盖 N26、Amex DE、MyFin、Neverless，专绑德国/欧盟节点防风控 |
| **跨境钱包** (`Wallet`) | `Clash/RuleSet/Wallet/Wallet.yaml` | `Surge/Ruleset/Wallet/Wallet.list` | 覆盖 Wise、Revolut、Monzo(`monzo.me`)、iFAST GB(`ifastglobalbank.com`/`ifast-azure.com`)、新加坡 OCBC、dtcpay、Bitget Wallet(`web3.bgw.live`/`bitkeep.*`)、PokePay(`pokepay.com`)、RedotPay 等 |
| **区域钱包** (`RegionalWallet`) | `Clash/RuleSet/RegionalWallet/RegionalWallet.yaml` | `Surge/Ruleset/RegionalWallet/RegionalWallet.list` | 覆盖马来西亚 Touch 'n Go eWallet、印尼 GoPay(`gopay.co.id`/`gtflabs.io`/`gojek.com`)、尼日利亚 Chipper Cash & Paga |
| **欧美交易所** (`USCrypto`) | `Clash/RuleSet/USCrypto/USCrypto.yaml` | `Surge/Ruleset/USCrypto/USCrypto.list` | 覆盖 Coinbase 与 Kraken（含 `krak.app`/`payward.com`），与禁美交易所隔离 |
| **Binance** (`Binance`) | `Clash/RuleSet/Binance/Binance.yaml` | `Surge/Ruleset/Binance/Binance.list` | 合并 `v2fly/binance` 与 `bm7` 有效官方域，剔除 `appsflayer.com` 与 AppsFlyer 追踪域，双端一致防风控 |
| **OKX** (`OKX`) | `Clash/RuleSet/OKX/OKX.yaml` | `Surge/Ruleset/OKX/OKX.list` | 同步 `v2fly/okx` 完整 10 条官方域，解决 `bm7` 停更漏域问题 |
| **Bybit** (`Bybit`) | `Clash/RuleSet/Bybit/Bybit.yaml` | `Surge/Ruleset/Bybit/bybit.list` | 合并 Bybit Global 与 Bybit EU (`bybit.eu`/`bybit.nl`) 等全量域，双端一致并保留既有 Surge 路径 |
| **Gemini** (`Gemini`) | `Clash/RuleSet/Gemini/Gemini.yaml` | `Surge/Ruleset/Gemini/Gemini.list` | 同步 `v2fly/google-deepmind`（含 Gemini / AI Studio / Antigravity / NotebookLM / Cloud Code Assist），须置于 `Google` 之前 |
| **AI 工具** (`AITools`) | `Clash/RuleSet/AITools/AITools.yaml` | `Surge/Ruleset/AITools/AITools.list` | 覆盖 Perplexity、Cursor、Windsurf/Codeium、Kiro、GitHub Copilot、HuggingFace、OpenRouter、Poe、Groq、Together、Mistral、Manus 等（须置于 `GitHub` 之前以优先匹配 Copilot 精确子域） |
| **GitHub** (`GitHub`) | `Clash/RuleSet/GitHub/GitHub.yaml` | `Surge/Ruleset/GitHub/GitHub.list` | 纯 GitHub 生态（含精确 S3 Release 与 Azure Actions Blob 域），剥离 `npmjs` 与宽泛 keyword |
| **X (Twitter+Grok)** (`X`) | `Clash/RuleSet/X/X.yaml` | `Surge/Ruleset/X/X.list` | 合并 X/Twitter 与 xAI/Grok，双端一致防同账号跨区风控 |
| **Talkatone** (`Talkatone`) | `Clash/RuleSet/Talkatone/Talkatone.yaml` + `TalkatoneIP.yaml` | `Surge/Ruleset/Talkatone/Talkatone.list` + `TalkatoneIP.list` | 仅含 Talkatone 自有域名与 5 条 `/24` 专属 IP 段，绝不全局拦截 Firebase 或劫持 Tenor / ip-api（旧路径 `common/talkatone/*.yaml` 保留兼容） |
| **跨境电商** (`Ecommerce`) | `Clash/RuleSet/Ecommerce/Ecommerce.yaml` | `Surge/Ruleset/Ecommerce/Ecommerce.list` | 覆盖 Amazon 全球零售与 eBay，严禁 AWS 母域并清理被去广告遮蔽的追踪域 |
| **游戏平台** (`GamePlatform`) | `Clash/RuleSet/GamePlatform/GamePlatform.yaml` | `Surge/Ruleset/GamePlatform/GamePlatform.list` | 覆盖 Epic / Blizzard / Nintendo / PlayStation / Xbox / EA / Riot，与 `Steam` 零重叠 |

## 自动化安全防线（`Groups/tests/test_rules.py`）

1. **禁止共享/误伤根域**：黑名单硬性拦阻 `aliyuncs.com`、`alicdn.com`、`alipay.com`、`icbc.com.cn`、`bankofchina.com`、`pingan.com`、`cloudflare.com`、`cloudfront.net`、`amazonaws.com`、`npmjs.org`、`appsflayer.com`、`appsflyersdk.com`、`crashlytics.com`、`tenor.com`、`ip-api.com`、`firebaseinstallations.googleapis.com` 等。
2. **全仓零意外重叠**：仅允许 2 条经审查的 Copilot 精确子域优先于 `GitHub` 后缀（并由 `Resources` 的 `check-configs.py` 强制校验 `其它AI工具` 位于 `GitHub` 之前），其余与 `Meta`、`Steam`、`Claude`、`OpenAI`、`Bybit`、`Stripe`、`Custom` 全量零重叠。
3. **非 IP / IP 严格分离**：域名文件保证 0 条 IP/ASN；所有 IP 文件保证公网单播 + Surge `,no-resolve`。
