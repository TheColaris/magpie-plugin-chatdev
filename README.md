# magpie-plugin-chatdev

[magpie](https://usemagpie.ai) 的 ChatCode（联通数字化研发平台 / ChatDev）provider 插件：把 ChatDev 客户端的模型网关接入 magpie，自动管理 12 小时有效的 chatcodeToken。

## 功能

- **三条登录链路**：
  1. **本机登录态（自动，推荐）** — 解密 macOS 上 ChatDev 客户端的 `portal-auth.enc`，无需任何输入直接换 token；
  2. **短信验证码** — SM2（C1C3C2）加密手机号发码 → 输码登录（注：绑定多个平台账号的手机号平台侧拒发短信）；
  3. **手动粘贴 token** — 直接填 chatcodeToken，用 `/models/grouped` 校验。
- **动态模型目录** — `GET /gateway/v1/models/grouped` 实时拉取；失败回退内置列表并打 `magpie.fellBack` 保留已选模型。
- **30 分钟定时续期** — token 剩余 <2h 自动走门户链换新，无需重登 ChatDev；401/403 时兜底重换一次。
- **用量窗口** — `usage()` 返回两个窗口：今日 token 消耗（`userTokenTrend`，日期必须 `YYYY-MM-DD`）+ 本月 **AI 提交占比**（`stats/gitCommitRecord`，与 ChatDev 2.0.1 `getPersonalAiCommitRatio` 同口径 Σ`aiTotal`/Σ`additions`，本地时区当月；新增 0 行显示 `--`）。
- **用量查询工具** — 内置 `chatdev_usage` 工具（经 magpie 工具网关以 MCP 工具 `magpie-plugin-chatdev_chatdev_usage` 暴露）：agent 对话内可直接查询指定天数（1–90，默认 7）的每日 token 趋势、区间合计（输入/输出/会话数/消息数）、按模型的 token 分布 Top 8 与本月 AI 提交占比；未登录时返回提示而非报错。
- **请求头 1:1 复刻 ChatDev 2.0.1**（`x-chatcode-session/request/source-type/assistant/plugin-version`）。
- **内置图标** — ChatDev 应用图标以 data URL 内联（`auth.icon` + `package.json` `magpie.icon`），离网环境照常显示。

## 安装

```sh
magpie plugin add https://github.com/TheColaris/magpie-plugin-chatdev
magpie plugin login chatcode     # 选「本机 ChatDev 登录态（自动）」
magpie providers                 # 确认模型已列出
```

前提：本机装有 ChatDev.app ≥ 2.0.1（macOS）且已登录；首次 `plugin login` 走自动链路即可，之后 token 由插件续期。

> 离网/未联 VPN 时 `chatcode.chinaunicom.cn` 不可达：登录与模型拉取都会失败，联上 aTrust 后重试即可（已登录的 token 在有效期内不受影响）。

## 手动安装（本地路径）

```sh
git clone https://github.com/TheColaris/magpie-plugin-chatdev
cd magpie-plugin-chatdev && bun install
magpie plugin add ./magpie-plugin-chatdev
```

## 已知边界

- `portal-auth.enc` 的路径与固定 key 属于 ChatDev 客户端实现细节，客户端升级可能变化；
- 网关侧计量与账号额度以平台为准，插件只做请求转发与 token 管理；
- Bun fetch 直连偶发 `ECONNRESET`，重试即可。

## License

MIT
