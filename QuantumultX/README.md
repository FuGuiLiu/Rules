# Quantumult X 原生分流规则集

本目录存放由单一真源自动生成的 **Quantumult X 原生 3 列规则文件**（`host` / `host-suffix` / `host-keyword` / `ip-cidr` / `ip6-cidr` / `ip-asn`），在 `[filter_remote]` 中直接以 `opt-parser=false` 加载，无需依赖第三方 JS 解析器即可原生生效。

## 真源来源
- `Groups/manifests/*.json`（16 个自建分组 + `HKBankIP` / `TalkatoneIP`）
- `Meta/rules.json`（`Meta` + `MetaIP`）
- `Steam/rules.json`（`Download` / `Connection` / `Service`）
- `Surge/Ruleset/{Claude,OpenAI,Stripe,Custom}/*.list`（自动将域名与 IP 严格拆分为纯域名表与独立 IP 表）
- `Filter/Custom/NoDnsLeak.list`（零 DNS 泄露兜底：`host-keyword, ., 漏网之鱼`，置于国内纯域名表 `ChinaMaxNoIP` 之后、全部 IP/GeoIP 规则之前）

## 生成与校验

```bash
python -B QuantumultX/generate.py
python -B QuantumultX/generate.py --check
python -B -m unittest discover -s QuantumultX/tests -v
```
