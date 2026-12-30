# Categorized AdBlock & HTTPDNS Rulesets (`AdBlock/`)

`AdBlock/manifests/*.json` 是免证书去广告补充规则、硬编码 HTTPDNS IP 与误杀护栏的唯一数据源。所有条目按广告类型分门别类维护，由 `AdBlock/generate.py` 统一生成 Surge、Clash/Mihomo 与 Quantumult X 三端产物，避免在客户端主配置中零散堆砌单条规则。

## 分类清单（`AdBlock/manifests/`）

| 清单文件 | 目标产物 | 职责 |
| --- | --- | --- |
| `allowlist.json` | `Allow.{list,yaml}` | 误杀护栏（置于上游 `AWAvenue` / `skk.moe` 之前，走 `DIRECT`，保护安全浏览、电商商品图、字节 TNC 调度等） |
| `splash.json` | `Block.{list,yaml}` | 国内 App 开屏广告（仅收录上游未覆盖的精确域名） |
| `ad-sdk.json` | `Block.{list,yaml}` | 第三方广告联盟 SDK 投放与日志域名 |
| `telemetry.json` | `Block.{list,yaml}` | 高频隐私埋点、设备指纹与行为上报域名 |
| `tv-ott.json` | `Block.{list,yaml}` | 智能电视 / OTT 开机与视频广告位 |
| `httpdns-domain.json` | `Block.{list,yaml}` | App 自建 HTTPDNS 域名（迫使 App 回退走系统/网关加密 DNS） |
| `httpdns-ip.json` | `HttpDnsIP.{list,yaml}` | 主流云厂商硬编码 HTTPDNS 专用 IP（严格放后置 IP 区并附 `,no-resolve`，零 DNS 泄露） |

## 常用命令

```bash
# 1. 生成 Surge / Clash / Quantumult X 全部 9 份产物
python3 -B AdBlock/generate.py

# 2. 校验产物与 manifest 一致性
python3 -B AdBlock/generate.py --check

# 3. 运行自动化安全防线测试
uv run --with pyyaml python3 -B -m unittest discover -s AdBlock/tests -v

# 4. 定期上游去重瘦身（检查哪些自建域名已被 skk.moe / AWAvenue 收录）
python3 -B AdBlock/generate.py --check-upstream
```

## AI 流量巡检与入库 SOP

1. **只读采集**：在 Mac 网关侧通过 `surge-cli` 拉取近期局域网设备的流量统计，过滤掉已命中 `REJECT` 与已知业务域名。
2. **取证与分类**：逐条核验漏网候选域名的归属与风险，严禁加入高危父域/共享 CDN 根域，按对应类别写入 `AdBlock/manifests/<category>.json`。
3. **自动回归**：执行 `generate.py` 与 `test_adblock.py`，确认通过 **红线根域保护 / 核心业务零误杀 / 跨服务规则零冲突 / 零 DNS 泄露 / 保护正常公共 DNS IP** 五重校验。
4. **推送生效**：提交并推送 `Rules` 仓库后，Surge Mac / iOS / Mihomo / QX 均通过外部规则集自动拉取更新，无需修改客户端主配置或手动同步 Sub-Store。
