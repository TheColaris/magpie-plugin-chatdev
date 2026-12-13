// magpie-plugin-chatdev — ChatDev (China Unicom devops) provider plugin for magpie
//
// 契约来源：ChatDev 2.0.1 客户端（app.asar.unpacked/out/backend/index.js）逆向 +
// 2026-12-02/03 在 magpie 0.1.5407 上实测通过（自动登录 13 模型、provider test ✓）。
// 三条 auth 链路：
//   A. oauth 自动 — 解密本机 ChatDev 登录态 portal-auth.enc → 换取 chatcodeToken
//   B. oauth 短信 — SM2 加密手机号 → 发送验证码 → 输码登录 → 换 token
//   C. api 手动 — 直接粘贴 chatcodeToken（用 /models/grouped 校验）
// 0.2.0 起内置 30 分钟定时续期；缓存在 ~/.cache/magpie/chatcode-provider-auth.json

import { createDecipheriv, createHash, randomUUID } from "node:crypto"
import fs from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { sm2 } from "sm-crypto"

// ---------------------------------------------------------------- constants

const PLATFORM_ORIGIN = "https://devops.chinaunicom.cn"
const GATEWAY_BASE = "https://chatcode.chinaunicom.cn/gateway/v1"
const CAASSIST_BASE = "https://chatcode.chinaunicom.cn/caassist-api-lt/caassist/api"

// ChatDev 2.0.1 硬编码的门户应用头
const UNIPORTAL_TOKEN_HEADERS = {
  appSecret: "da32e1ba6aed02fdac190bb5d9ba752d54cd1f4065b24e3566e3df8881fe9bec",
  appID: "tianti-879973",
}

// ChatDev 2.0.1 renderer 的 SM2 公钥（C1C3C2, mode 1）
const SM2_PUBLIC_KEY =
  "0453b0e8034bd78620aecfb32e4688a27b45b84a8302face1dde8655c961d356d8cab5f66974fdc9ef7decffa8291ef2d16586c451a5649205afe556800e1b0dd4"

// 网关请求 1:1 复刻 ChatDev 2.0.1 的 6 头
const SOURCE_TYPE = "7"
const ASSISTANT_ID = "1028"
const CHATDEV_VERSION = "2.0.1"

// 插件图标：ChatDev（中国联通 ChatDev 客户端）应用图标 64x64，内联 data URL（离网可用）
const PLUGIN_ICON = "data:image/png;base64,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"

const CACHE_FILE = path.join(os.homedir(), ".cache", "magpie", "chatcode-provider-auth.json")
const CACHE_MODE = 0o600

const REFRESH_INTERVAL_MS = 30 * 60 * 1000 // 每 30 分钟检查一次
const REFRESH_THRESHOLD_MS = 2 * 60 * 60 * 1000 // 剩余 <2h 即刷新
const DEFAULT_TTL_MS = 12 * 60 * 60 * 1000 // 平台 access_token 12h
const HTTP_TIMEOUT_MS = 15_000

// uniportal 失效码
const ERR_CODES = new Set([-9999, -100, 90002])

// ---------------------------------------------------------------- utils

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function b64pad(s) {
  return s.length % 4 ? s + "=".repeat(4 - (s.length % 4)) : s
}

function jwtExpMs(token) {
  try {
    const payload = JSON.parse(Buffer.from(b64pad(token.split(".")[1]), "base64url").toString("utf8"))
    return typeof payload?.exp === "number" ? payload.exp * 1000 : 0
  } catch {
    return 0
  }
}

function jwtClaim(token, key) {
  try {
    const payload = JSON.parse(Buffer.from(b64pad(token.split(".")[1]), "base64url").toString("utf8"))
    return payload?.[key]
  } catch {
    return undefined
  }
}

function requestId() {
  return randomUUID().replace(/-/g, "")
}

function formatDateKey(date) {
  const y = date.getFullYear()
  const m = String(date.getMonth() + 1).padStart(2, "0")
  const d = String(date.getDate()).padStart(2, "0")
  return `${y}-${m}-${d}`
}

function isDead(res) {
  // uniportal 失效码 / 401/403
  const code = res?.code ?? res?.data?.code
  if (typeof code === "number" && ERR_CODES.has(code)) return true
  if (typeof code === "string" && ["-9999", "-100", "90002"].includes(code)) return true
  const status = res?.status ?? res?.error?.code
  return status === 401 || status === 403 || status === "401" || status === "403"
}

// ---------------------------------------------------------------- cache

async function cacheRead() {
  try {
    return JSON.parse(await fs.readFile(CACHE_FILE, "utf8"))
  } catch {
    return null
  }
}

async function cacheWrite(data) {
  try {
    await fs.mkdir(path.dirname(CACHE_FILE), { recursive: true })
    await fs.writeFile(CACHE_FILE, JSON.stringify(data, null, 2), { mode: CACHE_MODE })
  } catch {}
}

async function cacheClear() {
  try {
    await fs.rm(CACHE_FILE, { force: true })
  } catch {}
}

// ---------------------------------------------------------------- http

async function httpJson(url, { method = "GET", headers = {}, body, timeout = HTTP_TIMEOUT_MS } = {}) {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(new Error(`timeout ${timeout}ms: ${url}`)), timeout)
  try {
    const res = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: ctrl.signal,
    })
    const text = await res.text()
    let json = null
    try {
      json = JSON.parse(text)
    } catch {
      json = { raw: text.slice(0, 500) }
    }
    if (!res.ok) return { ...json, status: res.status }
    return json
  } finally {
    clearTimeout(timer)
  }
}

// ---------------------------------------------------------------- portal-auth.enc

// ChatDev 2.0.1 createProcessLocalPortalStore：AES-256-CBC，
// key = sha256(EMAIL_CONFIG_KEY || "dev-agents-email-secret-key")，
// 文件格式 base64(iv):base64(ciphertext)
async function readPortalAuth() {
  const encPath = path.join(
    os.homedir(),
    "Library",
    "Application Support",
    "ChatDev",
    "portal-auth.enc",
  )
  let raw
  try {
    raw = await fs.readFile(encPath, "utf8")
  } catch {
    throw new Error("未找到 ChatDev 登录态 portal-auth.enc（需先登录 ChatDev 客户端，且仅支持 macOS）")
  }
  const [ivB64, dataB64] = raw.trim().split(":")
  if (!ivB64 || !dataB64) throw new Error("portal-auth.enc 格式不符（预期 base64(iv):base64(ciphertext)）")
  const key = createHash("sha256").update("dev-agents-email-secret-key", "utf8").digest()
  const decipher = createDecipheriv("aes-256-cbc", key, Buffer.from(ivB64, "base64"))
  const plain = Buffer.concat([decipher.update(Buffer.from(dataB64, "base64")), decipher.final()]).toString("utf8")
  const obj = JSON.parse(plain)
  if (!obj?.accToken || !obj?.sessionId) throw new Error("portal-auth.enc 解密结果缺少 accToken/sessionId")
  return obj
}

// ---------------------------------------------------------------- token chains

// 用 portal 凭据（accToken+sessionId 或 email 补发）换取 chatcodeToken，返回完整缓存态
async function exchangeFromPortal(cred) {
  const cookieBase = `accessToken=${cred.accToken}; jeesite.session.id=${cred.sessionId}`
  let sessionId = cred.sessionId

  // 1) 门户会话可能已过期：space/session 用 accToken 换新 sessionId
  const sess = await httpJson(
    `${PLATFORM_ORIGIN}/platform_portal/api/v1/space/session?userName=${encodeURIComponent(cred.loginUserName || "")}`,
    { headers: { "Content-Type": "application/json", Cookie: `accessToken=${cred.accToken}` } },
  )
  if (sess?.code === 200 && typeof sess?.data === "string" && sess.data) {
    sessionId = sess.data
  } else if (isDead(sess)) {
    throw new Error(`门户会话已失效（code=${sess?.code ?? sess?.status}），请重新登录 ChatDev 客户端`)
  }

  const cookie = `accessToken=${cred.accToken}; jeesite.session.id=${sessionId}`

  // 2) accToken 也可能过期：email 接口（appID/appSecret）补发新 accToken
  let accToken = cred.accToken
  if (cred.userEmail) {
    const tk = await httpJson(
      `${PLATFORM_ORIGIN}/uniportal/token?email=${encodeURIComponent(cred.userEmail)}`,
      { headers: { ...UNIPORTAL_TOKEN_HEADERS, "Content-Type": "application/json" } },
    )
    const newTok = tk?.data?.accessToken
    if (typeof newTok === "string" && newTok.length > 20) {
      accToken = newTok
      cred.accToken = accToken
    }
  }

  // 3) lcdpToken
  const lcdp = await httpJson(`${PLATFORM_ORIGIN}/uniportal/uims/v1/low/user/token`, {
    headers: {
      "Content-Type": "application/json",
      Cookie: `accessToken=${accToken}; jeesite.session.id=${sessionId}`,
    },
  })
  if (isDead(lcdp) || typeof lcdp?.data !== "string" || !lcdp.data) {
    throw new Error(
      `获取 lcdpToken 失败（code=${lcdp?.code ?? lcdp?.status ?? "?"}），门户登录态可能已过期，请重新登录 ChatDev`,
    )
  }

  // 4) chatDev/login → chatcodeToken
  const cc = await httpJson(`${CAASSIST_BASE}/account/chatDev/login?token=${encodeURIComponent(lcdp.data)}`, {
    headers: { "Content-Type": "application/json", Cookie: `jeesite.session.id=${sessionId}` },
  })
  const tok = cc?.data?.access_token
  if (cc?.code !== "00000000" || typeof tok !== "string" || !tok) {
    throw new Error(`chatDev/login 失败（code=${cc?.code ?? cc?.status ?? "?"}），lcdp 凭据可能被平台拒绝`)
  }

  const state = {
    chatcodeToken: tok,
    expiresAt: Date.now() + (typeof cc.data.expires_in === "number" && cc.data.expires_in > 0
      ? cc.data.expires_in * 1000
      : DEFAULT_TTL_MS),
    accToken,
    sessionId,
    email: cred.userEmail || jwtClaim(tok, "email") || "",
    loginName: cred.loginUserName || cred.userName || jwtClaim(tok, "userName") || (cred.userEmail || jwtClaim(tok, "email") || "").split("@")[0] || "",
    updatedAt: Date.now(),
  }
  await cacheWrite(state)
  return state
}

// 自动登录：读本机 ChatDev 登录态
async function autoLogin() {
  const cred = await readPortalAuth()
  return exchangeFromPortal(cred)
}

// 短信登录：mobile → SM2 加密发码 → 输码 login → jeesite → 换链
async function smsLogin(mobile, code) {
  const send = await httpJson(
    `${PLATFORM_ORIGIN}/uniportal/v1/user/send/sms?mobile=${encodeURIComponent(sm2.doEncrypt(mobile, SM2_PUBLIC_KEY, 1))}`,
    { headers: { ...UNIPORTAL_TOKEN_HEADERS, "Content-Type": "application/json" } },
  )
  if (send?.code !== 0 && send?.code !== 200 && send?.code !== "00000000") {
    throw new Error(`短信发送失败（code=${send?.code ?? send?.status ?? "?"}）：${send?.message ?? send?.data ?? "该手机号可能不支持短信登录"}`)
  }
  return finishSmsLogin(mobile, code)
}

// 已收到验证码后的后半段（authorize callback 用）
async function finishSmsLogin(mobile, code) {
  const login = await httpJson(`${PLATFORM_ORIGIN}/uniportal/v1/user/sms/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: { mobile, smsCode: code },
  })
  const accToken = login?.data?.accessToken
  if (!accToken) throw new Error(`短信登录失败（code=${login?.code ?? login?.status ?? "?"}）：${login?.message ?? "验证码无效或已过期"}`)

  // jeesite → sessionId（响应 data 字符串或 Set-Cookie）
  let sessionId = ""
  const je = await httpJson(`${PLATFORM_ORIGIN}/uniportal/v1/user/jeesite`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: `accessToken=${accToken}` },
  })
  if (typeof je?.data === "string" && je.data) sessionId = je.data
  if (!sessionId) {
    const setCookie = je?.headers?.get?.("set-cookie") ?? ""
    const m = /jeesite\.session\.id=([^;]+)/.exec(setCookie)
    if (m) sessionId = m[1]
  }
  if (!sessionId) throw new Error("未能取得 jeesite.session.id")

  return exchangeFromPortal({
    accToken,
    sessionId,
    loginUserName: login?.data?.userName ?? "",
    userEmail: login?.data?.email ?? "",
  })
}

// ---------------------------------------------------------------- usage data

// 聚合一段时间的用量：日趋势（userTokenTrend）+ 区间合计/会话数/模型明细
// （userTokenTotal）+ 本月 AI 提交占比（stats/gitCommitRecord，与 usage() 同口径）。
// 各端点独立 try/catch，缺哪块给哪块 null。
async function collectUsage(token, days) {
  const today = new Date()
  const beginDay = formatDateKey(new Date(today.getFullYear(), today.getMonth(), today.getDate() - (days - 1)))
  const endDay = formatDateKey(today)
  const webHeaders = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${token}`,
    Referer: "https://chatcode.chinaunicom.cn/web/",
    Origin: "https://chatcode.chinaunicom.cn",
  }
  const out = { range: { begin: beginDay, end: endDay } }

  // 日趋势（日期必须 YYYY-MM-DD）
  try {
    const res = await httpJson(`${CAASSIST_BASE}/token/userTokenTrend`, {
      method: "POST",
      headers: webHeaders,
      body: { beginTime: beginDay, endTime: endDay },
    })
    const rows = Array.isArray(res?.data) ? res.data : []
    out.days = rows
      .map((r) => {
        const tin = Number(r?.tokensIn ?? 0)
        const tout = Number(r?.tokensOut ?? 0)
        return {
          date: r?.statDate,
          tokensIn: tin,
          tokensOut: tout,
          total: Number(r?.totalTokens ?? tin + tout),
        }
      })
      .sort((a, b) => String(a.date).localeCompare(String(b.date)))
  } catch {}

  // 区间合计 + 会话数 + Top 模型（明细分页拉取，最多 3 页）
  try {
    const details = []
    let agg = null
    for (let page = 1; page <= 3; page++) {
      const res = await httpJson(`${CAASSIST_BASE}/token/userTokenTotal`, {
        method: "POST",
        headers: webHeaders,
        body: { beginTime: beginDay, endTime: endDay, pageNo: page, pageSize: 100 },
      })
      if (String(res?.code) !== "00000000" || !res?.data) break
      agg = res.data
      if (Array.isArray(res.data.details)) details.push(...res.data.details)
      if (page >= Number(res.data.totalPages ?? 1)) break
    }
    if (agg) {
      out.summary = {
        tokensIn: Number(agg.tokensIn ?? 0),
        tokensOut: Number(agg.tokensOut ?? 0),
        totalTokens: Number(agg.totalTokens ?? 0),
        chats: Number(agg.chatCount ?? 0),
        userMessages: Number(agg.userMsgCount ?? 0),
      }
      const byModel = new Map()
      for (const d of details) {
        const k = d?.modelName || "unknown"
        byModel.set(k, (byModel.get(k) ?? 0) + Number(d?.totalTokens ?? 0))
      }
      const sum = [...byModel.values()].reduce((a, b) => a + b, 0)
      out.topModels = [...byModel.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8)
        .map(([model, tokens]) => ({
          model,
          tokens,
          share: sum > 0 ? Math.round((1000 * tokens) / sum) / 10 : null,
        }))
    }
  } catch {}

  // 本月 AI 提交占比
  try {
    const month = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}`
    const lastDay = String(new Date(today.getFullYear(), today.getMonth() + 1, 0).getDate()).padStart(2, "0")
    const res = await httpJson(`${CAASSIST_BASE}/stats/gitCommitRecord`, {
      method: "POST",
      headers: {
        ...webHeaders,
        Accept: "application/json, text/plain, */*",
        Referer: "https://chatcode.chinaunicom.cn/unicode/",
      },
      body: { beginTime: `${month}-01 00:00:00`, endTime: `${month}-${lastDay} 23:59:59` },
    })
    if (String(res?.code) === "00000000" && Array.isArray(res?.data)) {
      let added = 0
      let ai = 0
      let commits = 0
      for (const r of res.data) {
        const num = (v) => {
          const n = typeof v === "number" ? v : Number(v)
          return Number.isFinite(n) && n > 0 ? n : 0
        }
        added += num(r?.additions)
        ai += num(r?.aiTotal)
        commits++
      }
      out.aiCommits = {
        month,
        commits,
        addedLines: added,
        aiLines: ai,
        ratioPercent: added > 0 ? Math.round((1000 * ai) / added) / 10 : null,
      }
    }
  } catch {}

  return out
}

// ---------------------------------------------------------------- plugin

const FELL_BACK = Symbol.for("magpie.fellBack")

function fallbackModels() {
  return {
    "maas/deepseek-v4-flash": {
      name: "DeepSeek V4 Flash (maas)",
      limit: { context: 131072, output: 8192 },
      tool_call: true, reasoning: false, attachment: false,
      modalities: { input: ["text"], output: ["text"] },
      cost: { input: 0, output: 0 },
    },
    "maas/glm-5.3-flash": {
      name: "GLM 5.3 Flash (maas)",
      limit: { context: 131072, output: 8192 },
      tool_call: true, reasoning: false, attachment: false,
      modalities: { input: ["text"], output: ["text"] },
      cost: { input: 0, output: 0 },
    },
  }
}

export const ChatcodePlugin = async (_input, options = {}) => {
  const gatewayBase = options.gatewayBase ?? GATEWAY_BASE
  let renewalTimer = null

  // 续期：剩余 <2h 或已过期时走 portal 链换新 token
  async function ensureFreshToken() {
    const cached = await cacheRead()
    const remain = cached ? (cached.expiresAt ?? 0) - Date.now() : -1
    if (cached?.chatcodeToken && remain > REFRESH_THRESHOLD_MS) return cached
    if (!cached?.accToken || !cached?.sessionId) return cached // 没有 portal 凭据无从续期
    try {
      return await exchangeFromPortal(cached)
    } catch {
      return cached // 续期失败先用旧的，401 时 loader 再兜底
    }
  }

  function startRenewalTimer() {
    if (renewalTimer) return
    renewalTimer = setInterval(() => {
      ensureFreshToken().catch(() => {})
    }, REFRESH_INTERVAL_MS)
    renewalTimer.unref?.()
  }

  return {
    async config(cfg) {
      cfg.provider ??= {}
      cfg.provider.chatcode ??= {
        name: "ChatDev",
        npm: "@ai-sdk/openai-compatible",
        api: gatewayBase,
        models: fallbackModels(),
      }
    },

    auth: {
      provider: "chatcode",
      icon: PLUGIN_ICON,

      methods: [
        {
          type: "oauth",
          label: "本机 ChatDev 登录态（自动）",
          async authorize() {
            const state = await autoLogin()
            startRenewalTimer()
            return {
              url: "",
              method: "auto",
              callback: async () => ({
                type: "success",
                access: state.chatcodeToken,
                refresh: state.accToken,
                expires: state.expiresAt,
              }),
            }
          },
        },
        {
          type: "oauth",
          label: "短信验证码登录",
          prompts: [
            { type: "text", key: "mobile", message: "手机号" },
          ],
          async authorize(input) {
            const mobile = String(input?.mobile ?? "").trim()
            if (!/^1\d{10}$/.test(mobile)) return { type: "failed", error: "请输入 11 位手机号" }
            // 发送验证码，然后交给 magpie 弹输码框（method: "code"）
            const { sm2: sm2m } = await import("sm-crypto")
            const send = await httpJson(
              `${PLATFORM_ORIGIN}/uniportal/v1/user/send/sms?mobile=${encodeURIComponent(sm2m.doEncrypt(mobile, SM2_PUBLIC_KEY, 1))}`,
              { headers: { ...UNIPORTAL_TOKEN_HEADERS, "Content-Type": "application/json" } },
            )
            if (send?.code !== 0 && send?.code !== 200 && send?.code !== "00000000") {
              return { type: "failed", error: `验证码发送失败（code=${send?.code ?? send?.status ?? "?"}）：该手机号可能绑定了多个平台账号，不支持短信登录` }
            }
            return {
              url: "",
              instructions: "验证码已发送，请查收短信",
              method: "code",
              callback: async (code) => {
                const state = await finishSmsLogin(mobile, String(code ?? "").trim())
                startRenewalTimer()
                return {
                  type: "success",
                  access: state.chatcodeToken,
                  refresh: state.accToken,
                  expires: state.expiresAt,
                }
              },
            }
          },
        },
        {
          type: "api",
          label: "手动粘贴 chatcodeToken",
          prompts: [
            { type: "text", key: "key", message: "chatcodeToken（JWT，12h 有效）" },
          ],
          async authorize(input) {
            const key = String(input?.key ?? "").trim()
            if (!key) return { type: "failed", error: "chatcodeToken 必填" }
            const probe = await httpJson(`${gatewayBase}/models/grouped`, {
              headers: { Authorization: `Bearer ${key}` },
            })
            if (probe?.status === 401 || probe?.status === 403) {
              return { type: "failed", error: "token 校验失败（401/403），请确认未过期" }
            }
            await cacheWrite({
              chatcodeToken: key,
              expiresAt: jwtExpMs(key) || Date.now() + DEFAULT_TTL_MS,
              updatedAt: Date.now(),
            })
            return { type: "success", key }
          },
        },
      ],

      async loader(getAuth) {
        const auth = await getAuth()
        let token = auth?.access ?? auth?.key ?? ""
        let refreshedOnce = false

        const fetchImpl = async (input, init) => {
          const req = new Request(input, init)
          // 先试缓存的 token；没缓存或请求为 chat.completions 时确保持久新鲜
          if (!token) {
            const cached = await ensureFreshToken()
            token = cached?.chatcodeToken ?? ""
          }
          if (!token) {
            throw new Error("ChatCode 未登录：请 magpie plugin login chatcode")
          }
          const headers = new Headers(req.headers)
          headers.set("Authorization", `Bearer ${token}`)
          headers.set("x-chatcode-session", requestId())
          headers.set("x-chatcode-request", requestId())
          headers.set("x-chatcode-source-type", SOURCE_TYPE)
          headers.set("x-chatcode-assistant", ASSISTANT_ID)
          headers.set("x-chatcode-plugin-version", CHATDEV_VERSION)
          const res = await fetch(req.url, {
            method: req.method,
            headers,
            body: init?.body ?? req.body,
            signal: req.signal,
            // Bun/undici: duplex 必须显式（body 存在时）
            ...(init?.body ?? req.body ? { duplex: "half" } : {}),
          })
          // 401/403：清缓存 → 重新兑换 → 重试一次
          if ((res.status === 401 || res.status === 403) && !refreshedOnce) {
            refreshedOnce = true
            await cacheClear()
            const retry = await (async () => {
              try {
                return await autoLogin()
              } catch {
                return null
              }
            })()
            if (retry?.chatcodeToken) {
              token = retry.chatcodeToken
              headers.set("Authorization", `Bearer ${token}`)
              return fetch(req.url, {
                method: req.method,
                headers,
                body: init?.body ?? req.body,
                signal: req.signal,
                ...(init?.body ?? req.body ? { duplex: "half" } : {}),
              })
            }
          }
          return res
        }

        startRenewalTimer()
        return { baseURL: gatewayBase, apiKey: token || "chatcode", fetch: fetchImpl }
      },

      async usage() {
        const cached = await ensureFreshToken()
        const token = cached?.chatcodeToken
        if (!token) return { plan: "ChatDev", user: cached?.loginName || (cached?.email || "").split("@")[0] || undefined, windows: [] }
        const today = formatDateKey(new Date())
        const windows = []
        // 今日 token 用量（userTokenTrend，日期必须 YYYY-MM-DD）
        try {
          const res = await httpJson(`${CAASSIST_BASE}/token/userTokenTrend`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${token}`,
              Referer: "https://chatcode.chinaunicom.cn/web/",
              Origin: "https://chatcode.chinaunicom.cn",
            },
            body: { beginTime: today, endTime: today },
          })
          const rows = Array.isArray(res?.data) ? res.data : []
          let used = 0
          for (const r of rows) {
            used += Number(r?.tokensIn ?? 0) + Number(r?.tokensOut ?? 0)
          }
          windows.push({ name: "今日", span: 86400, used })
        } catch {}

        // 本月 AI 提交占比（stats/gitCommitRecord，与 ChatDev 2.0.1
        // getPersonalAiCommitRatio 同口径：Σ aiTotal / Σ additions，本地时区当月）
        try {
          const now = new Date()
          const monthStart = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-01 00:00:00`
          const lastDay = String(new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate()).padStart(2, "0")
          const monthEnd = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${lastDay} 23:59:59`
          const res = await httpJson(`${CAASSIST_BASE}/stats/gitCommitRecord`, {
            method: "POST",
            headers: {
              Accept: "application/json, text/plain, */*",
              "Content-Type": "application/json",
              Authorization: `Bearer ${token}`,
              Referer: "https://chatcode.chinaunicom.cn/unicode/",
              Origin: "https://chatcode.chinaunicom.cn",
            },
            body: { beginTime: monthStart, endTime: monthEnd },
          })
          if (String(res?.code) === "00000000" && Array.isArray(res?.data)) {
            let added = 0
            let ai = 0
            let commits = 0
            for (const r of res.data) {
              const num = (v) => {
                const n = typeof v === "number" ? v : Number(v)
                return Number.isFinite(n) && n > 0 ? n : 0
              }
              added += num(r?.additions)
              ai += num(r?.aiTotal)
              commits++
            }
            const pct = added > 0 ? (100 * ai) / added : null
            const w = {
              name: "AI 提交占比",
              used: pct ?? 0,
              display: added > 0 ? `${pct.toFixed(1)}% · ${ai}/${added} 行 · ${commits} commits` : "--",
              aside: true, // 展示性指标，不是额度
            }
            windows.push(w)
          }
        } catch {}

        return { plan: "ChatDev", user: cached?.loginName || (cached?.email || "").split("@")[0] || undefined, windows }
      },
    },

    // 用量查询 tool：agent 对话内可查 ChatDev token 用量（经 magpie 工具网关
    // 以 MCP 工具 chatdev_chatdev_usage 暴露；未登录时 fail-soft 提示）
    tool: {
      chatdev_usage: {
        description:
          "查询 ChatDev（中国联通 AI 编码平台）的 token 用量与 AI 提交占比。" +
          "默认返回最近 7 天：每日 token 数、区间合计（输入/输出/会话数/消息数）、" +
          "按模型的 token 分布 Top 8，以及本月 AI 提交行数占比。days 可传 1–90。",
        args: {
          type: "object",
          properties: {
            days: {
              type: "number",
              description: "统计区间天数（1–90，默认 7；日趋势最长由平台返回为准）",
            },
          },
        },
        async execute(args) {
          const days = Math.min(90, Math.max(1, Math.trunc(Number(args?.days) || 7)))
          const cached = await ensureFreshToken()
          const token = cached?.chatcodeToken
          if (!token) {
            return {
              error: "ChatDev 未登录，无法查询用量。请在 magpie 中登录 chatcode provider（magpie plugin login chatcode）。",
            }
          }
          const data = await collectUsage(token, days)
          return {
            user: cached?.loginName || (cached?.email || "").split("@")[0] || undefined,
            ...data,
          }
        },
      },
    },

    provider: {
      id: "chatcode",

      async models(provider) {
        try {
          const cached = await cacheRead()
          const token = cached?.chatcodeToken
          if (!token) return { ...provider.models, [FELL_BACK]: true }
          const grouped = await httpJson(`${gatewayBase}/models/grouped`, {
            headers: { Authorization: `Bearer ${token}` },
          })
          const out = {}
          if (grouped && typeof grouped === "object" && !grouped.status) {
            for (const [groupKey, entry] of Object.entries(grouped)) {
              const gname = entry?.name ?? groupKey
              for (const m of Array.isArray(entry?.models) ? entry.models : []) {
                if (!m?.id) continue
                out[m.id] = {
                  name: gname && gname !== "default" ? `${m.name ?? m.id} (${gname})` : (m.name ?? m.id),
                  limit: {
                    context: Number(m?.contextWindow) > 0 ? Number(m.contextWindow) : 131072,
                    output: Number(m?.maxTokens) > 0 ? Number(m.maxTokens) : 8192,
                  },
                  tool_call: true,
                  reasoning: Boolean(m?.supportsReasoning),
                  attachment: Boolean(m?.supportsImages),
                  modalities: { input: ["text"], output: ["text"] },
                  cost: { input: 0, output: 0 },
                }
              }
            }
          }
          if (!Object.keys(out).length) {
            return { ...provider.models, [FELL_BACK]: true }
          }
          return out
        } catch {
          return { ...provider.models, [FELL_BACK]: true }
        }
      },
    },
  }
}
