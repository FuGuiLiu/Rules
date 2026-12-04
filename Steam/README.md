# Canonical Steam rule assets

`rules.json` is the only runtime data source. Its stable contract is a JSON
object with integer `version: 1` and non-empty `service`, `download`, and
`connection` arrays. Every entry is a classical `DOMAIN,host` or
`DOMAIN-SUFFIX,domain` rule **without a policy**. Optional metadata may be added
without changing that contract. Current counts: service 16, download 8,
connection 2. Array order is preserved in both client formats.

## Generate and verify

Python 3.10+; standard library only. From the Rules repository root:

```powershell
rtk proxy python -B Steam/generate.py
rtk proxy python -B Steam/generate.py --check
rtk proxy python -B -m unittest discover -s Steam/tests -v
rtk git diff --check
```

The CLI locates this repository from its own file, not the working directory.
Generation writes **only** the six files below; `--check` is read-only and exits
nonzero on an invalid manifest or a missing/stale output. There are no network
requests, automatic upstream updates, client-config edits, or publishing steps.

| Category | Clash classical YAML | Surge rule list |
| --- | --- | --- |
| service | `Clash/RuleSet/Steam/Service.yaml` | `Surge/Ruleset/Steam/Service.list` |
| download | `Clash/RuleSet/Steam/Download.yaml` | `Surge/Ruleset/Steam/Download.list` |
| connection | `Clash/RuleSet/Steam/Connection.yaml` | `Surge/Ruleset/Steam/Connection.list` |

The tests verify manifest validity, exact ordered parity, duplicates, illegal
rules, policy-free syntax, representative auth/UI protection, narrow download
and CM boundaries, the one intentional CM overlap, generation scope,
idempotence, missing/stale detection, and the legacy corrections. The reviewed
download boundary is pinned in the tests: changing it requires a deliberate
source review, not merely regenerating files. No consumer tests or config
fixtures from Resources are owned here.

## Routing contract for consumers

Use these categories before generic global/CDN/domestic/IP/final rules, while
preserving the existing security/reject order:

1. `download`: explicit reviewed exceptions; consumer may map to its manual
   download selector (for example Steam直连, offering DIRECT or Steam).
2. `connection`: separately named connection exceptions, **not download hosts**;
   consumer decides their policy independently of the service category.
3. `service`: Steam authentication/API, login, store, community/chat, and UI
   static assets; map to the independent manual Steam selector.

`cm.steampowered.com` intentionally overlaps service suffix `steampowered.com`.
It must be matched as connection **before** service; it does not justify making
`api`, `login`, `store`, `help`, or `checkout.steampowered.com` direct. The tests
exercise this first-match order and ensure all auth/UI samples avoid both
exception categories. Connection policy can be changed without changing domain
classification; the presence of a CM exception is not proof that its traffic
is unrelated to authentication or sessions.

These files do not impose node selection, country restrictions, group nesting,
process rules, DNS changes, or MITM. Consumers may embed the arrays inline and
name their providers `steam-download`, `steam-connection`, and `steam-service`;
no unpublished ruleset URL is needed. Consumer/template parity and native
client/deployment validation belong to the integrating project, not this
small generator. The unit tests are offline rule/static checks, not claims
about live Steam login, connectivity, or iPhone performance.

## Source review (2026-12-04)

Primary Valve HTTPS GETs and the rule maintainers' own source files were
reviewed directly. No account login, session creation, cookies, subscription
material, private tokens, or remote uploads are needed to reproduce this
review. Dynamic endpoint results vary by region/time; samples below are
classification evidence, not a server inventory.

### Service

- Valve store and community login pages:
  <https://store.steampowered.com/login/> and
  <https://steamcommunity.com/login/home/>. Their public page references include
  `api`, `login`, `store`, `help`, `checkout.steampowered.com`,
  `steamcommunity.com`, `cdn/avatars/clan/shared/video.fastly.steamstatic.com`,
  `community/store.steamstatic.com`, `partner.steamgames.com`, and
  `steamsupport.valvesoftware.com`. This supports keeping the entire
  `steamstatic.com` category with service rather than guessing that all static
  resources are game downloads. The Valve support exception is an exact host,
  not the whole `valvesoftware.com` suffix.
- v2fly's maintained Steam source supplies the other Steam-branded service
  suffixes (`steam-chat.com`, `steamusercontent.com`, `steam.tv`, `s.team`) and
  the exact legacy Steam Akamai service hosts retained here. These are
  maintainer classifications, not a claim every host was contacted today:
  <https://github.com/v2fly/domain-list-community/blob/f406839acb33fdf077abf3aa7d6561fce7eed58f/data/steam>
  (last source change at review: 2026-10-22).

### Download

- Valve content directory:
  <https://api.steampowered.com/IContentServerDirectoryService/GetServersForSteamPipe/v1/?cell_id=0&max_servers=20>.
  It returned SteamCache hosts such as `cache7-dfw2.steamcontent.com`.
  A `cell_id=180` query also returned
  `alibaba.cdn.steampipe.steamcontent.com` and
  `fastly.cdn.steampipe.steamcontent.com`. Those are already covered by the
  Steam-owned `steamcontent.com` suffix; no Alibaba/Fastly mother domain is
  necessary.
- The pinned v2fly Steam source above marks `dl.steam.clngaa.com`,
  `st.dl.bscstorage.net`, `st.dl.eccdnx.com`, `st.dl.pinyuncloud.com` as Chinese
  Steam CDN subtrees, and `lv.queniujq.cn` / `xz.pphimalayanrt.com` as exact
  hosts. Only those narrow shapes are imported; the providers' parent domains
  are not. This is current maintainer evidence, not a claim that today's Valve
  content response returned each Chinese CDN.
- Independent maintainer cross-check:
  <https://github.com/blackmatrix7/ios_rule_script/blob/0fa60782abfe70f58da510e90d9086136cf0d855/rule/Surge/SteamCN/SteamCN.list>
  (last source change at review: 2025-06-17). It corroborates the four Chinese
  CDN hosts above and exact `xz.pphimalayanrt.com`. Its broader SteamCN
  classification also includes service/CM entries; it is **not** imported
  wholesale as a download list.
- Exact `steamcdn-a.akamaihd.net` is the explicitly preserved compatibility
  download exception, also present in the maintained v2fly source. It does not
  authorize any other `akamaihd.net` host or the parent suffix.
- Deliberately excluded: ambiguous `steampowered.com.8686c.com` /
  `steamstatic.com.8686c.com` service mirrors, whole `steamusercontent.com`,
  game sites, `steamchina.com`, third-party `steamstat.us`, unreviewed new CDN
  hosts, broad shared-CDN parents, and historical IP ranges. New narrow hosts
  require new evidence and tests, not an automatic widening.

### Connection

- Valve connection directory:
  <https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/v1/?cellid=0&cmtype=websockets>.
  It returned endpoints such as `cmp1-lax1.steamserver.net:443` and
  `cmp2-dfw2.steamserver.net:27018`; only the hostname suffix is classified.
- <https://ruleset.skk.moe/List/non_ip/domestic.conf> was checked at review and
  still contains both `cm.steampowered.com` and `steamserver.net` suffix rules.
  The current Valve sample returned `steamserver.net` rather than legacy CM
  hostnames. The narrow `cm.steampowered.com` suffix is retained as the
  task-required maintained compatibility exception, not misrepresented as an
  endpoint observed in that response. No Valve IP blocks are activated.

## Legacy compatibility

`Clash/RuleSet/Steam/Direct.yaml` is unchanged and is **not** a generated output
or a new default provider. Its historical IP entries remain only for existing
consumers; do not import it into the new auth-safe split.

`Clash/RuleSet/Extra/Game/Steam.yaml` and
`Surge/Ruleset/Extra/Game/Steam.list` retain their broad compatible meaning,
including their old download and third-party status entries. The only changes
are correcting Clash's `steam.list-chat.com` typo to `steam-chat.com`, adding
missing `steamcommunity.com` to both, and removing the repeated exact
`steamusercontent-a.akamaihd.net` entry from both. Do not use these broad legacy
lists as replacements for the category arrays.
