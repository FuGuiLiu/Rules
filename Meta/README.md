# Canonical Meta Ecosystem Rule Assets

`rules.json` is the single canonical data source for the **Meta 全家桶** ruleset, covering Meta corporate / Accounts Center, **Meta AI & Muse (`muse.ai`, Muse Spark, Muse Secure VM, Vibes, Llama)**, Facebook, Messenger, Instagram, Threads, WhatsApp, and Oculus / Meta Quest / Mapillary.

## Generate and Verify

Python 3.10+; standard library only. From the `Rules` repository root:

```powershell
python -B Meta/generate.py
python -B Meta/generate.py --check
python -B -m unittest discover -s Meta/tests -v
```

Generated assets (strictly limited to these 4 files):

| Type | Clash / Mihomo | Surge |
| --- | --- | --- |
| Pure domain rules (non-IP, zero local DNS trigger) | `Clash/RuleSet/Meta/Meta.yaml` (`behavior: classical`) | `Surge/Ruleset/Meta/Meta.list` |
| Official AS32934 IPv4/IPv6 CIDRs | `Clash/RuleSet/Meta/MetaIP.yaml` (`behavior: ipcidr`) | `Surge/Ruleset/Meta/MetaIP.list` (all `,no-resolve`) |

## Design & Zero-DNS-Leak Contract

1. **Strict non-IP / IP split**:
   - `Meta.yaml` / `Meta.list` contain **only** `DOMAIN` and `DOMAIN-SUFFIX` rules (zero `IP-CIDR`, zero `IP-ASN`, zero `PROCESS-NAME`, zero policy suffixes). Place in the per-app domain section **above** broad proxy/GFW/global/domestic rules.
   - `MetaIP.yaml` / `MetaIP.list` contain Meta's 123 global unicast AS32934 IPv4/IPv6 CIDR ranges (80 IPv4 + 43 IPv6) for direct-IP fallbacks (such as WhatsApp voice/video/messaging and Messenger/Instagram edge IPs). Always attach `,no-resolve` and place in the IP rules section (or with `no-resolve` in Surge).
2. **Zero conflict with other personal service groups**:
   - Broad shared third-party domains observed in Meta/Muse CSPs (such as `stripe.com`, `arkoselabs.com`, `cloudfront.net`, `workers.dev`, `fastly-edge.com`, `cloudflare.com`, `akamaihd.net`, `googleapis.com`, `gstatic.com`, `youtube.com`) are deliberately excluded so `Stripe`, `ChatGPT`, `Google`, and `国外媒体` remain unaffected.
   - Only narrow, verified Meta-dedicated hosts on third-party CDNs are included (`d2wd4rtwmj1kpu.cloudfront.net`, `meta-agents-apps.workers.dev`, `meta-ohttp-relay-prod.fastly-edge.com`, `meta.privacy-gateway.cloudflare.com`, `whatsapp-api.arkoselabs.com`, `fbcdn-a.akamaihd.net`).
   - Excluded: unrelated typosquatting spam domains, open-source developer documentation sites (e.g. `react.dev`, `reactjs.org`, `fbidb.io`), and divested/unwound entities (GIPHY, Manus, Kustomer, Scale AI).

## Source Review (2026-12-11)

- **Live HTTP/CSP & JS Bundle Forensics**:
  - `https://muse.ai/` (HTTP 200) CSP & Next.js production chunks: confirmed `muse.ai`, `api.muse.ai`, `production.museai.com` (`museai.com`), `meta.ai` (`agent.meta.ai`, `edge-chat.meta.ai`, `gateway.meta.ai`, `shortwave.meta.ai`), `metaaiusercontent.com`, `ecto1usercontent.com`, `meta-agents-apps.workers.dev`, `d2wd4rtwmj1kpu.cloudfront.net`, `auth.meta.com`, `accountscenter.meta.com`, `fbcdn.net`, `cdninstagram.com`, `fbsbx.com`, `fburl.com`, `fbthirdpartypixel.com`.
  - `https://web.whatsapp.com/` CSP: confirmed `api.muse.ai`, `hatch-api.meta.ai`, `wss://hatch.metaaivm.com` (`metaaivm.com`), `meta-ohttp-relay-prod.fastly-edge.com`, `meta.privacy-gateway.cloudflare.com`, `whatsapp-api.arkoselabs.com`, `whatsapp.com`, `whatsapp.net`.
  - `https://www.threads.com/` & `https://threads.net/` (HTTP 200): confirmed `threads.com` and `threads.net` share Instagram/Meta edge infrastructure (`static.cdninstagram.com`, `fbcdn.net`, `muse.ai`, `agent.meta.ai`).
  - `https://llama.com/` -> `https://dev.meta.ai/` and `https://vibes.ai/`: confirmed `llama.com`, `dev.meta.ai`, `research.meta.ai`, `enterprise.atmeta.com`, `vibes.ai`.
- **Upstream Cross-Check**:
  - `v2fly/domain-list-community`: `data/meta`, `data/meta-ai`, `data/facebook`, `data/messenger`, `data/instagram`, `data/threads`, `data/whatsapp`, `data/oculus`.
  - `MetaCubeX/meta-rules-dat`: `geo/geosite/classical/meta.yaml`, `geo/geosite/classical/meta-ai.yaml`, `geo/geoip/facebook.yaml` (123 verified global unicast CIDRs).
  - `blackmatrix7/ios_rule_script`: `Instagram`, `Whatsapp`, `Threads`, `Facebook` (corroborating `instagr.am`, `whatsapp.biz`).
