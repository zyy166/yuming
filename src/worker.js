/*
 * 域名监控系统 - Cloudflare Workers
 * 使用KV存储域名信息，支持Telegram通知
 * 功能：域名到期监控、自动通知、域名管理
 */

// ================================
// 配置常量区域
// ================================

// iconfont阿里巴巴图标库（仅加载CSS，避免第三方脚本读取登录页输入）
const ICONFONT_CSS = '//at.alicdn.com/t/c/font_4973034_1qunj5fctpb.css';

// 网站图标和背景图片
const DEFAULT_LOGO = 'https://acg.suyanw.cn/api.php'; // 默认logo，外置变量为LOGO_URL
const DEFAULT_BACKGROUND = 'https://s.rmimg.com/2025-03-08/1741437475-609963-478700f4-62b0-423a-acb4-4dab5285c596.jpg'; // 默认背景，外置变量为BACKGROUND_URL
const DEFAULT_MOBILE_BACKGROUND = 'https://cdn.jsdelivr.net/gh/kamanfaiz/CF-Domain-AutoCheck@main/img/mobile2.png'; // 默认移动端背景，外置变量为MOBILE_BACKGROUND_URL

// 登录密码设置（必须通过 TOKEN 环境变量或此常量配置，不再提供默认密码）
const DEFAULT_TOKEN = ''; // 代码内兜底密码，外置变量为TOKEN

// Telegram通知配置
const DEFAULT_TG_TOKEN = ''; // Telegram机器人Token，外置变量为TG_TOKEN
const DEFAULT_TG_ID = '';    // Telegram聊天ID，外置变量为TG_ID

// 网站标题配置
const DEFAULT_SITE_NAME = ''; // 默认网站标题，外置变量为SITE_NAME

// 时区配置（用于剩余天数、静默时段和汇总报告）
const DEFAULT_TIMEZONE = 'Asia/Shanghai';

// 备注颜色白名单
const NOTE_COLOR_CLASSES = ['tag-blue', 'tag-green', 'tag-red', 'tag-yellow', 'tag-purple', 'tag-pink', 'tag-indigo', 'tag-gray'];

// 运行时环境（ES Module 部署时由 fetch/scheduled 注入）
let ENV = {};
let DOMAIN_MONITOR = null;
let TOKEN = '';
let SITE_NAME = '';
let LOGO_URL = '';
let BACKGROUND_URL = '';
let MOBILE_BACKGROUND_URL = '';
let TG_TOKEN = '';
let TG_ID = '';
let TIMEZONE = '';

function envString(name) {
  const value = ENV ? ENV[name] : undefined;
  if (value === undefined || value === null) return '';
  return String(value);
}

function setupEnv(env) {
  ENV = env || {};
  DOMAIN_MONITOR = ENV.DOMAIN_MONITOR || null;
  TOKEN = envString('TOKEN');
  SITE_NAME = envString('SITE_NAME');
  LOGO_URL = envString('LOGO_URL');
  BACKGROUND_URL = envString('BACKGROUND_URL');
  MOBILE_BACKGROUND_URL = envString('MOBILE_BACKGROUND_URL');
  TG_TOKEN = envString('TG_TOKEN');
  TG_ID = envString('TG_ID');
  TIMEZONE = envString('TIMEZONE') || DEFAULT_TIMEZONE;
}

function getTimeZone() {
  return TIMEZONE || DEFAULT_TIMEZONE;
}

// ================================
// 工具函数区域
// ================================

// 格式化日期函数（日期字符串直接截取，避免时区偏移）
function formatDate(dateString) {
  if (dateString === null || dateString === undefined || dateString === '') return '';
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(dateString));
  if (match) return `${match[1]}-${match[2]}-${match[3]}`;
  const date = new Date(dateString);
  if (isNaN(date.getTime())) return '';
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

// JSON响应工具函数
function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

// HTML转义函数，防止XSS攻击
function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// Telegram HTML模式下只需转义 & < >
function escapeTelegramHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// 按行拆分Telegram消息，避免超过4096字符上限
function splitTelegramMessage(text, maxLength = 4000) {
  const safeText = String(text || '');
  if (safeText.length <= maxLength) return [safeText];
  const chunks = [];
  let current = '';
  for (const line of safeText.split('\n')) {
    const addition = (current ? '\n' : '') + line;
    if ((current + addition).length > maxLength && current) {
      chunks.push(current);
      current = line;
    } else {
      current += addition;
    }
    while (current.length > maxLength) {
      chunks.push(current.slice(0, maxLength));
      current = current.slice(maxLength);
    }
  }
  if (current) chunks.push(current);
  return chunks;
}

// 校验 YYYY-MM-DD 日期是否真实存在
function isValidDateString(value) {
  if (typeof value !== 'string') return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function toDateOnly(value) {
  return isValidDateString(value) ? String(value).slice(0, 10) : '';
}

// 获取指定时区下的日期/时间部分
function getZonedParts(date = new Date()) {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone: getTimeZone(),
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  });
  const parts = {};
  for (const part of formatter.formatToParts(date)) {
    if (part.type !== 'literal') parts[part.type] = part.value;
  }
  return {
    year: Number(parts.year),
    month: Number(parts.month),
    day: Number(parts.day),
    hour: Number(parts.hour) % 24,
    minute: Number(parts.minute)
  };
}

// 按自然日计算剩余天数，避免时区与时分秒导致的偏差
function daysUntilDate(dateString, now = new Date()) {
  if (!isValidDateString(String(dateString))) return NaN;
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(dateString));
  const expiryUtc = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  const today = getZonedParts(now);
  const todayUtc = Date.UTC(today.year, today.month - 1, today.day);
  return Math.round((expiryUtc - todayUtc) / 86400000);
}

function getTodayString(now = new Date()) {
  const parts = getZonedParts(now);
  return `${parts.year}-${String(parts.month).padStart(2, '0')}-${String(parts.day).padStart(2, '0')}`;
}

// 限制为 http/https 链接，阻止 javascript: 等协议
function sanitizeHttpUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return '';
  try {
    const url = new URL(value.trim());
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    return url.toString();
  } catch (e) {
    return '';
  }
}

function normalizeNoteColor(value) {
  return NOTE_COLOR_CLASSES.includes(value) ? value : '';
}

function normalizeTimeString(value, fallback) {
  return /^([01]\d|2[0-3]):[0-5]\d$/.test(value) ? value : fallback;
}

function sanitizeText(value, maxLength = 500) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[\u0000-\u001F\u007F]/g, '').slice(0, maxLength);
}

// 统一价格结构，并计算年度成本
function normalizePrice(price) {
  if (price === null || price === undefined || price === '') return null;
  let value;
  let currency = '¥';
  let unit = 'year';
  if (typeof price === 'object') {
    value = Number(price.value);
    currency = sanitizeText(price.currency, 8) || '¥';
    unit = ['year', 'month', 'day'].includes(price.unit) ? price.unit : 'year';
  } else {
    value = Number(price);
  }
  if (!Number.isFinite(value) || value < 0) return null;
  return { value, currency, unit };
}

function getAnnualizedPriceInfo(price) {
  const normalized = normalizePrice(price);
  if (!normalized) return null;
  let value = normalized.value;
  if (normalized.unit === 'month') value *= 12;
  else if (normalized.unit === 'day') value *= 365;
  return { value, currency: normalized.currency || '¥' };
}

function formatCostSummary(costByCurrency) {
  const entries = Object.entries(costByCurrency).filter(([, value]) => value > 0);
  if (entries.length === 0) return '¥0.00';
  return entries.map(([currency, value]) => String(currency) + value.toFixed(2)).join(' + ');
}

function normalizeRenewCycle(cycle) {
  const value = Number(cycle && cycle.value);
  const unit = cycle && ['year', 'month', 'day'].includes(cycle.unit) ? cycle.unit : 'year';
  return {
    value: Number.isFinite(value) && value > 0 && value <= 100 ? Math.floor(value) : 1,
    unit
  };
}

function normalizeNotifySettings(settings, fallback) {
  const source = settings ? Object.assign({}, fallback || {}, settings) : (fallback || {});
  const days = Number(source.notifyDays);
  return {
    useGlobalSettings: source.useGlobalSettings !== false,
    enabled: source.enabled !== false,
    notifyDays: Number.isFinite(days) && days >= 1 && days <= 365 ? Math.floor(days) : 30
  };
}

// 给所有响应补充安全头
function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  headers.set('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://at.alicdn.com",
    "font-src 'self' data: https://at.alicdn.com",
    "img-src * data: blob:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
    "form-action 'self'"
  ].join('; '));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function logError(context, error) {
  console.error('[domain-monitor] ' + context + ':', error && error.stack ? error.stack : error);
}

// 从Cookie中提取指定字段的值
function getCookieValue(cookieHeader, name) {
  const cookies = cookieHeader.split(';');
  for (const cookie of cookies) {
    const [key, ...valueParts] = cookie.trim().split('=');
    if (key === name) {
      return valueParts.join('=');
    }
  }
  return null;
}

// 生成随机session token
function generateSessionToken() {
  return crypto.randomUUID() + crypto.randomUUID().replace(/-/g, '');
}

// 生成CSRF token
function generateCsrfToken() {
  return crypto.randomUUID().replace(/-/g, '');
}

// 常量时间比较，降低密码时序侧信道风险
function secureEqual(a, b) {
  const left = String(a || '');
  const right = String(b || '');
  let difference = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    difference |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return difference === 0;
}

// 验证session token并返回session数据
async function validateSession(request) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const sessionToken = getCookieValue(cookieHeader, 'session');
  if (!sessionToken) return null;
  
  try {
    const sessionStr = await DOMAIN_MONITOR.get('session:' + sessionToken);
    if (!sessionStr) return null;
    
    const session = JSON.parse(sessionStr);
    if (new Date(session.expiresAt) < new Date()) {
      // Session expired, clean up
      await DOMAIN_MONITOR.delete('session:' + sessionToken);
      return null;
    }
    return session;
  } catch (e) {
    console.log('Session validation error:', e.message);
    return null;
  }
}

// 检查登录限流
async function checkLoginRateLimit(ip) {
  try {
    const failStr = await DOMAIN_MONITOR.get('login_fail:' + ip);
    if (!failStr) return { allowed: true };
    
    const failData = JSON.parse(failStr);
    const now = Date.now();
    
    // 如果锁定时间已过，清除记录
    if (failData.lockedUntil && now < failData.lockedUntil) {
      return { allowed: false, retryAfter: Math.ceil((failData.lockedUntil - now) / 1000 / 60) };
    }
    
    // 锁定已过期或失败次数已重置
    if (failData.lockedUntil && now >= failData.lockedUntil) {
      await DOMAIN_MONITOR.delete('login_fail:' + ip);
      return { allowed: true };
    }
    
    return { allowed: true };
  } catch (e) {
    console.log('Rate limit check error:', e.message);
    return { allowed: true }; // 出错时允许登录，不阻断正常使用
  }
}

// 记录登录失败
async function recordLoginFailure(ip) {
  try {
    const failStr = await DOMAIN_MONITOR.get('login_fail:' + ip);
    let failData = failStr ? JSON.parse(failStr) : { count: 0, firstFailAt: Date.now() };
    
    failData.count = (failData.count || 0) + 1;
    failData.lastFailAt = Date.now();
    
    // 超过5次失败，锁定15分钟
    if (failData.count >= 5) {
      failData.lockedUntil = Date.now() + 15 * 60 * 1000; // 15分钟
    }
    
    // 设置1小时后自动过期
    await DOMAIN_MONITOR.put('login_fail:' + ip, JSON.stringify(failData), { expirationTtl: 3600 });
  } catch (e) {
    console.log('Record login failure error:', e.message);
  }
}

// 清除登录失败记录
async function clearLoginFailures(ip) {
  try {
    await DOMAIN_MONITOR.delete('login_fail:' + ip);
  } catch (e) {
    console.log('Clear login failures error:', e.message);
  }
}

// WhoisJSON API查询函数
async function queryDomainWhois(domain) {
  // 方案1：尝试 who.cx API
  try {
    const response = await fetch('https://who.cx/api/whois?q=' + encodeURIComponent(domain), {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' }
    });

    if (response.ok) {
      const data = await response.json();
      // 如果who.cx返回了有效数据，解析并返回
      if (data && (data.name || data.domain || data.created || data.expires)) {
        return {
          success: true,
          domain: data.name || data.domain || domain,
          registered: data.registered !== false,
          registrationDate: data.created ? formatDate(data.created) : (data.registrationDate || null),
          expiryDate: data.expires ? formatDate(data.expires) : (data.expiryDate || null),
          lastUpdated: data.changed ? formatDate(data.changed) : (data.lastUpdated || null),
          registrar: data.registrar ? (data.registrar.name || data.registrar) : (data.registrar || null),
          registrarUrl: data.registrar ? (data.registrar.url || null) : null,
          nameservers: data.nameserver || data.nameservers || [],
          status: data.status || [],
          dnssec: data.dnssec || null,
          source: 'who.cx',
          raw: data
        };
      }
    }
    // who.cx API不可用（可能返回410），继续尝试RDAP
    console.log('who.cx API unavailable, falling back to RDAP');
  } catch (e) {
    console.log('who.cx query failed:', e.message, '- trying RDAP');
  }

  // 方案2：使用RDAP协议 (rdap.org 作为bootstrap)
  try {
    const rdapResponse = await fetch('https://rdap.org/domain/' + encodeURIComponent(domain), {
      method: 'GET',
      headers: { 'Accept': 'application/rdap+json' }
    });

    if (!rdapResponse.ok) {
      throw new Error('RDAP查询失败: ' + rdapResponse.status);
    }

    const rdapData = await rdapResponse.json();

    // 解析RDAP标准格式
    let registrar = null;
    let registrarUrl = null;
    if (rdapData.entities) {
      for (const entity of rdapData.entities) {
        if (entity.roles && entity.roles.includes('registrar')) {
          if (entity.vcardArray && entity.vcardArray[1]) {
            for (const vcard of entity.vcardArray[1]) {
              if (vcard[0] === 'fn') {
                registrar = vcard[3];
              }
            }
          }
          // 查找registrar的URL
          if (entity.links) {
            for (const link of entity.links) {
              if (link.rel === 'related' && link.type === 'text/html') {
                registrarUrl = link.href;
                break;
              }
            }
          }
        }
      }
    }

    // 解析事件日期
    let registrationDate = null;
    let expiryDate = null;
    let lastUpdated = null;
    if (rdapData.events) {
      for (const event of rdapData.events) {
        if (event.eventAction === 'registration') {
          registrationDate = formatDate(event.eventDate);
        } else if (event.eventAction === 'expiration') {
          expiryDate = formatDate(event.eventDate);
        } else if (event.eventAction === 'last changed') {
          lastUpdated = formatDate(event.eventDate);
        }
      }
    }

    // 解析nameservers
    let nameservers = [];
    if (rdapData.nameservers) {
      nameservers = rdapData.nameservers.map(ns => ns.ldhName || ns.unicodeName || '').filter(n => n);
    }

    return {
      success: true,
      domain: rdapData.ldhName ? rdapData.ldhName.toLowerCase() : domain,
      registered: true,
      registrationDate: registrationDate,
      expiryDate: expiryDate,
      lastUpdated: lastUpdated,
      registrar: registrar,
      registrarUrl: registrarUrl,
      nameservers: nameservers,
      status: rdapData.status || [],
      dnssec: rdapData.secureDNS ? rdapData.secureDNS : null,
      source: 'RDAP',
      raw: rdapData
    };
  } catch (rdapError) {
    return {
      success: false,
      error: 'WHOIS查询失败: ' + rdapError.message,
      domain: domain
    };
  }
}

// 检查KV是否已配置
function isKVConfigured() {
  return DOMAIN_MONITOR !== null && DOMAIN_MONITOR !== undefined;
}

// ================================
// HTML模板区域
// ================================

// 登录页面模板
const getLoginHTML = (title) => `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${escapeHtml(title)}</title>
    <!-- 添加网站图标(favicon) -->
    <link rel="icon" href="${LOGO_URL || DEFAULT_LOGO}" type="image/png">
    <link rel="shortcut icon" href="${LOGO_URL || DEFAULT_LOGO}" type="image/png">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-9ndCyUaIbzAi2FUVXJi0CjmCapSmO7SnpJef0486qhLnuZ2cdeRhO02iuK6FUUVM" crossorigin="anonymous">
    <!-- 添加阿里巴巴iconfont图标库支持 -->
    <link rel="stylesheet" href="${ICONFONT_CSS}">
    <style>
        body {
            margin: 0;
            padding: 0;
            height: 100vh;
            background-image: url('${BACKGROUND_URL || DEFAULT_BACKGROUND}');
            background-size: cover;
            background-position: center;
            background-repeat: no-repeat;
            font-family: 'PingFang SC', 'Microsoft YaHei', sans-serif;
            display: flex;
            align-items: center;
            justify-content: center;
            position: relative;
            overflow: hidden;
        }
        
        /* 登录界面移动端背景图片适配 */
        @media (max-width: 768px) {
            body {
                background-image: url('${MOBILE_BACKGROUND_URL || DEFAULT_MOBILE_BACKGROUND || BACKGROUND_URL || DEFAULT_BACKGROUND}');
                background-attachment: scroll;
                background-position: center;
            }
        }
        
        body::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background-color: rgba(0, 0, 0, 0.4); /* 这里调整登录界面背景图的黑色蒙版不透明度 */
            z-index: 1;
        }
        
        .github-corner {
            position: fixed;
            top: 0;
            right: 0;
            width: 0;
            height: 0;
            border-style: solid;
            border-width: 0 100px 100px 0;
            border-color: transparent rgba(53, 83, 248, 0.9) transparent transparent;
            color: white;
            text-decoration: none;
            z-index: 1000;
            transition: all 0.3s ease;
            overflow: visible; /* 确保图标不会被裁剪 */
        }
        .github-corner:hover {
            border-color: transparent rgba(99, 122, 250, 0.8) transparent transparent;
        }
        .github-corner i {
            position: absolute;
            top: 18px;
            right: -82.5px;
            font-size: 40px;
            transform: rotate(45deg); /* 顺时针旋转45度 */
            line-height: 1;
            display: inline-block; /* 确保图标有确定的尺寸 */
            width: 40px; /* 设置宽度与字体大小相同 */
            height: 40px; /* 设置高度与字体大小相同 */
            text-align: center; /* 文本居中 */
        }
        .login-container {
            background-color: rgba(255, 255, 255, 0.25);
            border-radius: 16px;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.1);
            padding: 35px;
            width: 90%;
            max-width: 400px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.18);
            position: relative;
            z-index: 10;
        }
        .login-title {
            text-align: center;
            color: #ffffff;
            margin-bottom: 25px;
            font-weight: 600;
            display: flex;
            align-items: center;
            justify-content: center; /* 保持居中 */
            text-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
            margin-left: 0; /* 保留无左边距 */
            margin-right: auto;
            width: 100%;
            padding-left: 0; /* 完全移除左内边距 */
            margin-right: 8px; /* 添加右边距以平衡 */
        }
        .login-logo {
            height: 64px;
            width: 64px;
            margin-right: 0px; /* 控制logo和标题文字之间的间距 */
            filter: drop-shadow(0 2px 4px rgba(0, 0, 0, 0.3));
            vertical-align: middle;
        }
        .form-control {
            background-color: rgba(255, 255, 255, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.3);
            padding: 14px;
            height: auto;
            color: #fff;
            font-size: 1.05rem;
            border-radius: 10px;
            transition: all 0.3s ease;
        }
        .form-control::placeholder {
            color: rgba(255, 255, 255, 0.8);
        }
        .form-control:focus {
            background-color: rgba(255, 255, 255, 0.25);
            border-color: rgba(255, 255, 255, 0.5);
            box-shadow: 0 0 0 0.25rem rgba(255, 255, 255, 0.2);
            color: #fff;
        }
        .btn-login {
            background-color: rgba(53, 83, 248, 0.9); // 登录按钮的颜色
            border: none;
            color: white;
            padding: 12px;
            width: 100%;
            font-weight: 500;
            font-size: 1.05rem;
            border-radius: 10px;
            margin-top: 10px;
            transition: all 0.3s ease;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.2);
        }
        .btn-login:hover {
            background-color: rgba(99, 122, 250, 0.8);  // 登录按钮的悬停颜色
            transform: translateY(-2px);
            box-shadow: 0 6px 15px rgba(0, 0, 0, 0.3);
        }
        .error-message {
            color: #ffcccc;
            margin-top: 15px;
            text-align: center;
            display: none;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
    </style>
</head>
<body>
    <a href="https://github.com/kamanfaiz/CF-Domain-Autocheck" target="_blank" class="github-corner" title="GitHub Repository">
        <i class="iconfont icon-github1"></i>
    </a>
    <div class="login-container">
        <div style="display: flex; flex-direction: column; align-items: center; width: 100%;">
            <h2 class="login-title">
                <img src="${LOGO_URL || DEFAULT_LOGO}" alt="Logo" class="login-logo">
                <span>${title}</span>
            </h2>
            <form id="loginForm" style="width: 100%;">
                <div class="mb-3">
                    <input type="password" class="form-control" id="password" placeholder="请输入访问密码" required>
                </div>
                <button type="submit" class="btn btn-login"><i class="iconfont icon-mima" style="margin-right: 5px;"></i>登录</button>
                <div id="errorMessage" class="error-message">密码错误，请重试</div>
            </form>
        </div>
    </div>
    
    <script>
        document.getElementById('loginForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const password = document.getElementById('password').value;
            const errorElement = document.getElementById('errorMessage');
            
            try {
                const response = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: password })
                });
                let data = {};
                try { data = await response.json(); } catch (jsonError) {}
                if (response.ok) {
                    if (data.csrfToken) {
                        try { localStorage.setItem('csrfToken', data.csrfToken); } catch (storageError) {}
                    }
                    window.location.href = '/dashboard';
                    return;
                }
                errorElement.textContent = data.error || ('登录失败（HTTP ' + response.status + '）');
                errorElement.style.display = 'block';
            } catch (error) {
                errorElement.textContent = '网络错误，请稍后重试';
                errorElement.style.display = 'block';
            }
        });
    </script>
</body>
</html>
`;

// 主界面模板
const getHTMLContent = (title, csrfToken = '') => `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="${escapeHtml(csrfToken)}">
    <title>${escapeHtml(title)}</title>
    <!-- 添加网站图标(favicon) -->
    <link rel="icon" href="${LOGO_URL || DEFAULT_LOGO}" type="image/png">
    <link rel="shortcut icon" href="${LOGO_URL || DEFAULT_LOGO}" type="image/png">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-9ndCyUaIbzAi2FUVXJi0CjmCapSmO7SnpJef0486qhLnuZ2cdeRhO02iuK6FUUVM" crossorigin="anonymous">
    <!-- 添加阿里巴巴iconfont图标库支持 -->
    <link rel="stylesheet" href="${ICONFONT_CSS}">
        <!-- 添加登出脚本 -->
    <script>
        // 登出使用 POST，避免 GET 请求被第三方触发
        function logout() {
            fetch('/logout', { method: 'POST' })
                .catch(function() {})
                .then(function() { window.location.href = '/'; });
        }
    </script>
    <style>
        :root {
            --primary-color: #4e54c8;
            --secondary-color: #6c757d;
            --success-color:rgb(0, 255, 60);
            --danger-color:rgb(255, 0, 25);
            --warning-color:rgb(255, 230, 0);
            --info-color: #17a2b8;
            --light-color: #f8f9fa;
            --dark-color: #343a40;
            --domain-note-spacing: 2px; /* 域名和备注标签之间的间距 */
            --domain-line-height: 1.15; /* 域名换行后的行高 */
        }
        
        body {
            font-family: 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background-image: url('${BACKGROUND_URL || DEFAULT_BACKGROUND}');
            background-size: cover;
            background-position: center;
            background-repeat: no-repeat;
            background-attachment: fixed;
            padding-top: 20px;
            position: relative;
            min-height: 100vh;
        }
        
        /* 移动端背景图片优化 */
        @media (max-width: 768px) {
            body {
                background-attachment: scroll;
                background-size: cover;
                background-position: center top;
                min-height: 100vh;
                /* 移动端使用专门的背景图片，如果没有则回退到桌面端背景图片 */
                background-image: url('${MOBILE_BACKGROUND_URL || DEFAULT_MOBILE_BACKGROUND || BACKGROUND_URL || DEFAULT_BACKGROUND}');
            }
            
            /* 使用伪元素固定背景，避免缩放问题 */
            body::after {
                content: '';
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100vh;
                background-image: url('${MOBILE_BACKGROUND_URL || DEFAULT_MOBILE_BACKGROUND || BACKGROUND_URL || DEFAULT_BACKGROUND}');
                background-size: cover;
                background-position: center;
                background-repeat: no-repeat;
                z-index: -2;
                pointer-events: none;
            }
        }
        
        body::before {
            content: '';
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background-color: rgba(0, 0, 0, 0.55); /* 这里调整登录后界面背景图的黑色蒙版不透明度 */
            z-index: -1;
        }
        
        .navbar {
            background-color: rgba(255, 255, 255, 0.25);
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.18);
            margin-bottom: 24px;
            padding: 14px 20px;
            border-radius: 16px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: relative;
            z-index: 2;
        }
        
        .navbar-brand {
            display: flex;
            align-items: center;
            font-weight: 600;
            color: #ffffff;
            font-size: 1.7rem;
            text-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
            gap: 2px; /* 使用gap属性统一控制子元素之间的间距 */
        }
        
        .navbar-brand i {
            font-size: 1.8rem;
            color: white;
            margin: 0; /* 移除所有margin */
        }
        
        .logo-link {
            display: flex;
            align-items: center;
            margin-right: 0px;
            text-decoration: none;
        }
        
        .logo-img {
            height: 64px;
            width: 64px;
            object-fit: contain;
            transition: transform 0.3s ease;
        }
        
        .logo-img:hover {
            transform: scale(1.1);
            cursor: pointer;
            filter: brightness(1.2);
        }
        
        @keyframes pulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.1); }
            100% { transform: scale(1); }
        }
        
        .logo-img.refreshing {
            animation: pulse 0.8s ease-in-out;
        }
        
        .navbar-actions {
            margin-left: auto;
            display: flex;
            align-items: center;
        }
        
        .btn-logout {
            margin-left: 10px;
            background-color: transparent;
            border: 1px solid #dc3545;
            color: #dc3545;
            padding: 5px 15px;
            border-radius: 5px;
            font-size: 0.9rem;
            cursor: pointer;
            transition: all 0.2s;
        }
        
        .btn-logout:hover {
            background-color: #dc3545;
            color: white;
        }
        
        .container {
            max-width: 1200px;
            position: relative;
            z-index: 1;
        }
        
        .page-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 16px;
            padding: 12px 20px;
            background-color: rgba(255, 255, 255, 0.25);
            border: 1px solid rgba(255, 255, 255, 0.18);
            border-radius: 16px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
            position: relative;
            z-index: 2;
        }
        
        .page-title {
            font-size: 1.3rem;
            font-weight: 600;
            color: #ffffff;
            margin: 0;
            display: flex;
            align-items: center;
            text-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        
        .page-title i {
            margin-right: 8px;
            font-size: 1.2rem;
        }
        
        .btn-action-group {
            display: flex;
            flex-direction: row;
            align-items: center;
            gap: 10px;
            margin-left: auto;
        }
        
        .btn-primary {
            background-color: var(--primary-color);
            border-color: var(--primary-color);
        }
        
        .btn-primary:hover {
            background-color: #3f44ae;
            border-color: #3f44ae;
        }
        
        .card {
            border: 2px solid rgba(255, 255, 255, 0.3);
            border-radius: 16px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
            margin-bottom: 8px; /* 进一步减小卡片间的垂直间距 */
            transition: transform 0.2s ease-out, box-shadow 0.2s ease-out;
            overflow: hidden !important; /* 确保内容不会溢出 */
            will-change: transform;
            position: relative;
            z-index: 1; /* 设置卡片的基础z-index */
            width: 100%;
            background-color: rgba(255, 255, 255, 0.25);
        }
        
        /* ===== 卡片头部样式 - 开始 ===== */
        /* 卡片头部容器 */
        .card-header {
            background-color: rgba(255, 255, 255, 0.1);
            border-bottom: 1px solid rgba(255, 255, 255, 0.18);
            padding: 15px 0; /* 移除左右内边距，改为在各元素上单独控制 */
            padding-top: 12px;
            padding-bottom: 12px;
            position: relative;
            display: flex;
            align-items: center;
            justify-content: space-between;
            overflow: hidden; /* 防止内容溢出 */
            border-top-left-radius: 16px;
            border-top-right-radius: 16px;
            gap: 0; /* 移除间距，改为在各元素上单独控制 */
            min-height: 84px; /* 最小高度 */
            height: auto; /* 自动调整高度以适应内容 */
            max-height: 140px; /* 最大高度限制 */
            box-sizing: border-box; /* 确保padding不会增加元素高度 */
        }
        
        /* 状态指示圆点 */
        .status-dot {
            display: inline-block;
            width: 10px;
            height: 10px;
            border-radius: 50%;
            margin-right: 10px; /* 与域名文字的间距 */
            margin-left: 20px; /* 与卡片左边的间距 */
            vertical-align: middle;
            flex-shrink: 0;
        }
        
        .status-dot.expired {
            background-color: var(--danger-color);
            box-shadow: 0 0 5px var(--danger-color);
        }
        
        .status-dot.warning {
            background-color: var(--warning-color);
            box-shadow: 0 0 5px var(--warning-color);
        }
        
        .status-dot.safe {
            background-color: var(--success-color);
            box-shadow: 0 0 5px var(--success-color);
        }
        
        /* 域名标题区域 */
        .domain-header {
            display: flex;
            flex-direction: column;
            justify-content: center;
            flex: 1;
            min-width: 0; /* 解决flex子项目溢出问题 */
            max-width: calc(100% - 2px); /* 限制最大宽度，为右侧状态标签留出空间 */
            overflow: hidden; /* 确保内容不会溢出 */
            padding-left: 5px; /* 与小圆点的间距 */
            padding-right: 2px; /* 与右侧状态标签的间距 */
            transition: all 0.3s ease; /* 添加过渡效果 */
            min-height: 60px; /* 最小高度，可根据内容自动增加 */
            height: auto; /* 自动调整高度以适应内容 */
            max-height: 120px; /* 设置最大高度限制 */
        }
        
        .domain-header h5 {
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis; /* 添加省略号 */
            color: #ffffff;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
            font-size: 1.25rem; /* 设置域名字体大小 */
            font-weight: 600; /* 加粗字体 */
            transition: white-space 0.3s ease; /* 添加过渡效果 */
            margin: 0; /* 重置所有margin */
            line-height: 1.5;
        }
        
        /* 展开状态下的域名显示 */
        .domain-card.expanded .domain-header h5 {
            white-space: normal; /* 允许换行 */
            word-wrap: break-word; /* 确保长单词也能换行 */
            word-break: break-all; /* 在任何字符间换行 */
        }
        
        /* 域名容器样式 */
        .domain-name-container {
            display: flex;
            flex-direction: column;
        }
        
        /* 域名标题样式 */
        .domain-title {
            display: inline-block;
            margin-bottom: 0; /* 确保没有额外的底部边距 */
        }
        
        /* 备注标签样式 */
        .domain-header .domain-meta {
            font-size: 0.75rem;
            color: rgba(255, 255, 255, 0.8);
            line-height: 1.2;
        }
        
        /* 展开状态下的域名显示 */
        .domain-card.expanded .domain-title {
            display: block; /* 确保域名可以正常换行 */
        }
        
        /* 域名文字样式 */
        .domain-text {
            display: inline;
        }
        
        /* 展开状态下域名文字样式 */
        .domain-card.expanded .domain-title .domain-text {
            display: inline-block;
            line-height: var(--domain-line-height); /* 控制行高，即行间距 */
        }
        
        /* 确保展开状态下域名文字能够正确换行 */
        .domain-card.expanded .domain-title {
            word-break: break-all;
            word-wrap: break-word;
        }
        
        /* 间隔元素样式 */
        .spacer {
            display: block;
            width: 100%;
            /* 高度由内联样式通过CSS变量控制 */
            flex-shrink: 0; /* 防止被压缩 */
        }
        
        /* 自定义备注样式 - 多种颜色标签风格 */
        .domain-meta .text-info, .domain-meta [class*="tag-"], .note-preview {
            background-color: #3B82F6; /* 默认蓝色 */
            color: white !important;
            font-weight: 500;
            padding: 3px 12px;
            border-radius: 16px;
            display: inline-block;
            font-size: 0.8rem;
            box-shadow: 0 1px 3px rgba(59, 130, 246, 0.3);
            letter-spacing: 0.2px;
        }
        
        /* 自定义备注颜色类 - 只修改颜色，保留原有样式 */
        .text-info.tag-blue { background-color: #3B82F6 !important; box-shadow: 0 1px 3px rgba(59, 130, 246, 0.3) !important; }
        .text-info.tag-green { background-color: #10B981 !important; box-shadow: 0 1px 3px rgba(16, 185, 129, 0.3) !important; }
        .text-info.tag-red { background-color: #EF4444 !important; box-shadow: 0 1px 3px rgba(239, 68, 68, 0.3) !important; }
        .text-info.tag-yellow { background-color: #F59E0B !important; box-shadow: 0 1px 3px rgba(245, 158, 11, 0.3) !important; }
        .text-info.tag-purple { background-color: #8B5CF6 !important; box-shadow: 0 1px 3px rgba(139, 92, 246, 0.3) !important; }
        .text-info.tag-pink { background-color: #EC4899 !important; box-shadow: 0 1px 3px rgba(236, 72, 153, 0.3) !important; }
        .text-info.tag-indigo { background-color: #6366F1 !important; box-shadow: 0 1px 3px rgba(99, 102, 241, 0.3) !important; }
        .text-info.tag-gray { background-color: #6B7280 !important; box-shadow: 0 1px 3px rgba(107, 114, 128, 0.3) !important; }
        
        /* 分类容器样式 */
        .domain-group-container {
            margin-bottom: 4px; /* 分类之间的间距 */
        }
        
        /* 主容器底部间距统一 */
        .container {
            margin-bottom: 60px; /* 统一设置与页脚的间距 */
        }
        
        /* 空状态容器间距 - 桌面端 */
        .empty-state-container {
            margin-top: 2px !important; /* 与分类标题和卡片的间距保持一致 */
            margin-bottom: 0 !important; /* 确保空状态容器底部间距与其他状态一致 */
        }
        
        /* 确保分类标题与卡片左对齐 */
        .col-12.px-1-5 {
            padding-left: 0.375rem !important; /* 与卡片列相同的左内边距 */
        }
        
        /* 分类标题样式 */
        .category-header {
            padding: 8px 0; /* 移除左右内边距 */
            margin-bottom: 2px; /* 分类标题和卡片的间距 */
            margin-left: 10px; /* 增加左边距，使文字与卡片对齐 */
            display: block; /* 改为块级元素，确保宽度占满 */
            min-width: 120px;
        }
        
        .category-title {
            margin: 0;
            padding: 0;
            color: white;
            font-size: 1.3rem;
            font-weight: 600;
            text-shadow: 0 2px 4px rgba(0, 0, 0, 0.4);
            display: flex;
            align-items: center;
        }

        /* 毛玻璃风格的统计徽章 */
        .count-badge {
            background: rgba(255, 255, 255, 0.15);
            border: 1px solid rgba(255, 255, 255, 0.2);
            color: rgba(255, 255, 255, 0.9);
            padding: 0.25rem 0.5rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            margin-left: 0.5rem;
        }
        
        /* 状态区域 */
.domain-status {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    flex-shrink: 0; /* 防止被压缩 */
    min-width: 100px; /* 增加最小宽度，确保状态标签有足够空间 */
    padding-right: 20px; /* 下拉按钮与卡片右边的间距 */
    margin-left: 10px; /* 与域名区域的间距 */
}
        
        .domain-status .badge {
            margin-right: 10px; /* 与下拉箭头的间距 */
            white-space: nowrap; /* 确保标签文本不换行 */
            padding: 5px 10px;
            border-radius: 20px;
            font-weight: 500;
            color: white;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
        
        .badge .iconfont {
            margin-right: 3px;
            font-size: 0.9rem;
            vertical-align: middle;
            color: white;
        }
        
        /* 下拉按钮 */
        .toggle-details {
            padding: 0;
            margin-left: 0; /* 与状态标签的间距 */
            color: white;
            background: none;
            border: none;
            box-shadow: none;
            position: relative;
            width: 24px;
            height: 24px;
            display: flex;
            align-items: center;
            justify-content: center;
            line-height: 1;
            text-decoration: none !important;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
        
        .toggle-details:hover {
            color: rgba(255, 255, 255, 0.8);
        }
        
        /* 图标容器 */
        .toggle-icon-container {
            position: relative;
            width: 16px;
            height: 16px;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden; /* 防止内容溢出 */
            line-height: 1;
        }
        
        /* 箭头图标 */
        .toggle-icon {
            font-size: 16px;
            transition: transform 0.3s ease;
            margin-right: 0 !important; /* 覆盖默认的margin-right */
            display: block;
            line-height: 1;
        }
        /* ===== 卡片头部样式 - 结束 ===== */
        
        .card-body .d-flex {
            margin-right: 0;
            padding-right: 0;
            overflow: visible !important;
        }
        
        /* 移除单独的百分比值样式，改为直接在SVG中使用text元素 */
        
        .card-header,
        .card-body {
            padding-left: 0; /* 移除左内边距 */
            padding-right: 0; /* 移除右内边距 */
            position: relative;
        }
        
        /* 卡片头部相关样式已移至上方统一管理区域 */
        
        /* 骨架屏样式 */
        .skeleton-card {
            background-color: rgba(255, 255, 255, 0.1);
            border-radius: 12px;
            overflow: hidden;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
            animation: skeleton-pulse 1.5s infinite ease-in-out;
        }
        
        .skeleton-header {
            background-color: rgba(255, 255, 255, 0.15);
            padding: 16px;
            border-top-left-radius: 12px;
            border-top-right-radius: 12px;
        }
        
        .skeleton-text-lg {
            height: 24px;
            background-color: rgba(255, 255, 255, 0.2);
            border-radius: 4px;
            margin-bottom: 8px;
            width: 70%;
        }
        
        .skeleton-text-sm {
            height: 16px;
            background-color: rgba(255, 255, 255, 0.2);
            border-radius: 4px;
            width: 50%;
        }
        
        .skeleton-text {
            height: 16px;
            background-color: rgba(255, 255, 255, 0.2);
            border-radius: 4px;
            margin-bottom: 8px;
            width: 90%;
        }
        
        .skeleton-progress {
            height: 24px;
            background-color: rgba(255, 255, 255, 0.2);
            border-radius: 12px;
            margin-top: 16px;
        }
        
        @keyframes skeleton-pulse {
            0% {
                opacity: 0.6;
            }
            50% {
                opacity: 0.8;
            }
            100% {
                opacity: 0.6;
            }
        }
        
        /* 自定义测试成功消息的颜色 */
        .telegram-test-success {
            color:rgb(19, 221, 144) !important; /* 紫色 */
            font-weight: 500;
        }
        
        /* 状态区域样式已移至上方统一管理区域 */
        
        .progress-circle-container {
            display: flex;
            justify-content: flex-end;
            align-items: flex-start; /* 改为顶部对齐，确保右上角固定 */
            padding-right: 10px;
            padding-top: 5px; /* 添加顶部间距保持位置 */
            box-sizing: border-box;
            overflow: visible;
            position: absolute;
            right: 0;
            top: 0; /* 改为顶部对齐 */
            transform: none; /* 移除垂直居中变换 */
            z-index: 10; /* 提高z-index值确保在文本上方 */
            min-width: 90px; /* 再次增加最小宽度适应更大的圆圈 */
        }
        
        .progress-circle {
            position: relative;
            width: 85px; /* 再次增加宽度 */
            height: 85px; /* 再次增加高度 */
            margin: 0;
            box-sizing: border-box;
            overflow: visible;
            z-index: 6; /* 降低z-index值 */
        }
        
        .progress-circle-bg {
            width: 100%;
            height: 100%;
            border-radius: 50%;
            border: 6px solid #f5f5f5;
            box-sizing: border-box;
            position: relative;
            display: flex;
            justify-content: center;
            align-items: center;
            z-index: 7; /* 降低z-index值 */
        }
        
        .progress-circle-value {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            display: flex;
            justify-content: center;
            align-items: center;
            font-size: 0.95rem;
            font-weight: bold;
        }
        
        .progress-ring {
            position: relative;
            transform: rotate(-90deg); /* 从12点钟方向开始 */
            z-index: 8; /* 降低z-index值 */
        }
        
        /* 添加样式使SVG中的文本不旋转 */
        .progress-ring text {
            transform: rotate(90deg); /* 抵消父元素的旋转 */
            fill: #ffffff; /* 改为白色 */
            font-size: 14px;
            font-weight: bold;
            font-family: 'PingFang SC', 'Microsoft YaHei', sans-serif;
            dominant-baseline: central;
            text-anchor: middle;
            paint-order: stroke;
            stroke: rgba(0, 0, 0, 0.3); /* 改为半透明黑色描边 */
            stroke-width: 1px;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3); /* 添加文字阴影 */
        }
        
        .progress-ring-circle {
            transition: stroke-dashoffset 0.35s;
            transform-origin: center;
            z-index: 9; /* 降低z-index值 */
        }
        
        /* 进度条百分比文字样式 */
        .progress-percent-text {
            font-size: 18px; /* 再次增加字体大小以适应更大的圆圈 */
            font-weight: bold;
            color: #ffffff;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
        
        .card-body {
            padding: 12px 15px;
            padding-left: 20px; /* 恢复卡片内容的左内边距 */
            padding-right: 20px; /* 恢复卡片内容的右内边距 */
            overflow: visible !important;
        }
        
        /* 折叠区域样式 */
        .collapse {
            margin: 0;
            padding: 0;
        }
        
        .domain-card {
            transition: transform 0.2s ease-out, box-shadow 0.2s ease-out;
        }
        
        .domain-card:hover {
            transform: translateY(-3px);
            box-shadow: 0 8px 16px rgba(0,0,0,0.15);
        }
        
        /* 域名列样式 */
        .domain-column {
            display: flex;
            flex-direction: column;
        }
        
        /* 完全移除底部边框，仅在展开状态下显示 */
        .domain-card .card::after {
            content: none; /* 默认不显示任何内容 */
        }
        
        /* 展开状态下显示底部边框 */
        .domain-card.expanded .card {
            border-bottom: 1px solid rgba(255, 255, 255, 0.18);
            border-bottom-left-radius: 16px;
            border-bottom-right-radius: 16px;
        }
        
        /* 域名列样式 */
        .domain-column {
            display: flex;
            flex-direction: column;
        }
        
        /* 状态指示圆点样式已移至上方统一管理区域 */
        
        /* 域名卡片容器样式 */
        .domain-card-container {
            margin-bottom: 12px; /* 统一设置卡片间距 */
            position: relative;
            border-radius: 16px; /* 确保容器也有圆角 */
            overflow: hidden; /* 防止内容溢出 */
        }
        
        /* Badge样式已移至上方统一管理区域 */
        
        /* 下拉按钮相关样式已移至上方统一管理区域 */
        
        /* 当展开时旋转箭头 */
        .toggle-details:not(.collapsed) .toggle-icon {
            transform: rotate(90deg);
        }
        
        /* 折叠内容样式 */
        .details-content {
            padding-top: 10px;
        }
        
        .domain-tag {
            display: inline-block;
            padding: 3px 8px;
            margin-left: 8px;
            border-radius: 20px;
            background-color: #f8f9fa;
            color: #666;
            font-size: 0.75rem;
            font-weight: normal;
            vertical-align: middle;
        }
        
        .domain-info {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            color: rgba(255, 255, 255, 0.8);
            font-size: 0.75rem;
        }
        
        .domain-actions {
            display: flex;
            gap: 5px;
            justify-content: flex-end;
        }
        
        .domain-actions .btn {
            padding: 5px 10px;
            font-size: 0.85rem;
        }
        
        .badge {
            padding: 5px 10px;
            border-radius: 20px;
            font-weight: 500;
        }
        
        .btn-action {
            padding: 5px 10px;
            border-radius: 6px;
            font-size: 0.8rem;
            font-weight: 500;
            transition: all 0.2s;
        }
        
        .btn-action:hover {
            /* 移除浮动效果，只保留颜色变化 */
        }
        
        .btn-outline-primary {
            color: var(--primary-color);
            border-color: var(--primary-color);
        }
        
        .btn-outline-primary:hover {
            background-color: var(--primary-color);
            color: white;
        }
        
        .btn-outline-success {
            color: var(--success-color);
            border-color: var(--success-color);
        }
        
        .btn-outline-success:hover {
            background-color: var(--success-color);
            color: white;
        }
        
        .btn-outline-danger {
            color: var(--danger-color);
            border-color: var(--danger-color);
        }
        
        .btn-outline-danger:hover {
            background-color: var(--danger-color);
            color: white;
        }
        
        .btn-outline-info {
            color: var(--info-color);
            border-color: var(--info-color);
        }
        
        .btn-outline-info:hover {
            background-color: var(--info-color);
            color: white;
        }
        
        /* 视图按钮样式 */
        .view-option {
            color: rgb(223, 223, 223) !important; /* 未选状态使用灰色文字 */
            background-color: rgba(204, 204, 204, 0.8) !important; /* 未选状态的背景色 */
            border-color:rgba(109, 109, 109, 0.3) !important; /* 修改边框颜色 */
        }
        
        .view-option.btn-info {
            background-color:rgb(255, 255, 255) !important; /* 修改选中状态背景色为蓝色 */
            color: rgb(31, 34, 39) !important; /* 选中状态使用白色文字 */
        }
        
        .view-option .view-text {
            font-weight: 500;
        }
        
        /* 添加新域名按钮自定义样式 */
        .add-domain-btn {
            background-color:rgb(42, 175, 86) !important; /* 绿色 */
            border-color:rgba(33, 148, 72, 0.8) !important;
        }
        
        .add-domain-btn:hover {
            background-color:rgb(24, 216, 120) !important; /* 深绿色 */
            border-color:rgba(38, 190, 114, 0.8) !important;
        }

        /* 分类管理按钮样式，与添加域名按钮保持一致 */
        .category-manage-btn {
            background-color:rgb(42, 175, 86) !important; /* 绿色 */
            border-color:rgba(33, 148, 72, 0.8) !important;
        }

        .category-manage-btn:hover {
            background-color:rgb(24, 216, 120) !important; /* 深绿色 */
            border-color:rgba(38, 190, 114, 0.8) !important;
        }
        
        /* 排序按钮自定义样式 */
        .sort-btn {
            background-color: rgb(0, 123, 255) !important; /* 蓝色 */
            border-color: rgba(0, 111, 230, 0.8) !important;
        }
        
        .sort-btn:hover {
            background-color: rgb(0, 162, 255) !important; /* 蓝色 */
            border-color: rgba(23, 137, 202, 0.8) !important;
        }
        

        
        /* 排序选项的勾选图标样式 */
        .sort-check {
            visibility: hidden;
            margin-right: 5px;
            /* 使用与文字相同的颜色 */
            color: inherit;
        }
        
        .sort-option.active .sort-check {
            visibility: visible;
        }
        
        /* 排序选项选中状态样式 - 只显示勾符号，不使用背景色 */
        .sort-option.active {
            background-color: transparent !important;
            color: white !important;
        }
        
        /* 确保所有排序选项文字左对齐 */
        .dropdown-item {
            display: flex;
            align-items: center;
        }
        
        /* 添加iconfont图标的通用样式 */
        .iconfont {
            font-size: 1rem;
            vertical-align: middle;
            margin-right: 4px;
        }
        
        /* 按钮中的图标特殊样式 */
        .btn-action .iconfont {
            font-size: 0.9rem;
        }
        
        /* WHOIS查询按钮样式 */
        .whois-query-btn {
            color: white !important;
            background-color: #0d6efd !important;
            border-color: #0d6efd !important;
        }
        
        .whois-query-btn:hover {
            color: white !important;
            background-color: #0b5ed7 !important;
            border-color: #0a58ca !important;
        }
        
        .whois-query-btn:focus,
        .whois-query-btn:active {
            color: white !important;
            background-color: #0a58ca !important;
            border-color: #0a53be !important;
            box-shadow: 0 0 0 0.25rem rgba(13, 110, 253, 0.25) !important;
        }
        
        .whois-query-btn:disabled {
            color: white !important;
            background-color: #6c757d !important;
            border-color: #6c757d !important;
        }
        
        /* 确保WHOIS查询按钮中的图标也是白色 */
        .whois-query-btn .iconfont {
            color: white !important;
        }
        
        .whois-query-btn:hover .iconfont,
        .whois-query-btn:focus .iconfont,
        .whois-query-btn:active .iconfont,
        .whois-query-btn:disabled .iconfont {
            color: white !important;
        }
        
        /* WHOIS清除按钮样式 */
        .whois-clear-btn {
            color: white !important;
            background-color: #dc3545 !important;
            border-color: #dc3545 !important;
        }
        
        .whois-clear-btn:hover {
            color: white !important;
            background-color: #c82333 !important;
            border-color: #bd2130 !important;
        }
        
        .whois-clear-btn:focus,
        .whois-clear-btn:active {
            color: white !important;
            background-color: #bd2130 !important;
            border-color: #b21f2d !important;
            box-shadow: 0 0 0 0.25rem rgba(220, 53, 69, 0.25) !important;
        }
        
        .whois-clear-btn:disabled {
            color: white !important;
            background-color: #dc3545 !important;
            border-color: #dc3545 !important;
            opacity: 0.65;
        }
        
        /* 确保WHOIS清除按钮中的图标也是白色 */
        .whois-clear-btn .iconfont {
            color: white !important;
        }
        
        .whois-clear-btn:hover .iconfont,
        .whois-clear-btn:focus .iconfont,
        .whois-clear-btn:active .iconfont,
        .whois-clear-btn:disabled .iconfont {
            color: white !important;
        }
        
        /* 表单和模态框中的图标统一样式 */
        .modal-body .iconfont {
            color: #555;
        }
        
        /* 大号图标样式 */
        .iconfont-lg {
            font-size: 1.5rem;
        }
        
        /* 不同颜色的图标 */
        .icon-primary { color: var(--primary-color); }
        .icon-success { color: var(--success-color); }
        .icon-danger { color: var(--danger-color); }
        .icon-warning { color: var(--warning-color); }
        .icon-info { color: var(--info-color); }
        
        .domain-actions {
            display: flex;
            justify-content: space-between;
            margin-top: 10px;
            gap: 5px;
            margin-bottom: 8px;
        }
        
        .domain-actions .btn {
            flex-grow: 1;
            text-align: center;
            padding: 8px 0;
            border-radius: 6px;
            font-weight: 500;
            font-size: 0.85rem;
        }
        
        /* 纯图标按钮样式 - 用于替换文字按钮 */
        .btn-icon-only {
            width: 40px;
            height: 40px;
            padding: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            border-radius: 50%;
            flex-grow: 1;
            max-width: 40px;
        }
        
        .btn-icon-only .iconfont {
            margin: 0;
            font-size: 1.2rem;
        }
        
        /* 纯图标链接样式 */
        .link-icon-only {
            width: 40px;
            height: 40px;
            padding: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            border-radius: 50%;
            flex-grow: 1;
            max-width: 40px;
        }
        
        .link-icon-only .iconfont {
            margin: 0;
            font-size: 1.2rem;
        }
        
        /* 域名操作按钮行样式 */
        .domain-actions {
            display: flex;
            justify-content: space-between;
            gap: 3px;
            margin-top: 12px;
            margin-bottom: 8px;
            flex-wrap: nowrap;
            width: 100%;
        }
        
        .domain-actions .btn,
        .domain-actions a.btn {
            flex: 1;
            padding: 6px 2px;
            font-size: 0.7rem;
            white-space: nowrap;
            text-align: center;
            overflow: hidden;
            text-overflow: ellipsis;
            color: white;
            border: none;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
            transition: transform 0.2s ease-out, box-shadow 0.2s ease-out;
        }
        
        .domain-actions .btn:hover,
        .domain-actions a.btn:hover {
            /* 移除浮动效果，只保留颜色变化 */
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
            color: white;
        }
        
        .domain-actions .iconfont {
            margin-right: 2px;
            font-size: 0.85rem;
            display: inline-block !important;
            vertical-align: middle;
            color: white;
        }
        
        /* 按钮颜色 */
        .btn-primary, .btn-outline-primary {
            background-color: rgba(47, 103, 167, 0.9);
            border-color: rgba(37, 86, 141, 0.3);
        }
        
        /* 在这里添加悬停样式 */
        .btn-primary:hover {
            background-color: rgba(0, 119, 255, 0.7);
            border-color: rgba(0, 119, 255, 0.3);
        }
        
        .btn-success, .btn-outline-success {
            background-color: rgba(40, 167, 69, 0.7);
            border-color: rgba(40, 167, 69, 0.3);
        }

        .btn-success:hover {
            background-color: rgba(69, 211, 102, 0.8);
            border-color: rgba(47, 196, 81, 0.3);
        }
        
        /* 自定义状态标签颜色 */
        .bg-success {
            background-color: rgba(42, 165, 93, 0.8) !important;
        }
        
        .btn-info, .btn-outline-info {
            background-color: rgba(23, 162, 184, 0.7);
            border-color: rgba(23, 162, 184, 0.3);
        }
        
        .btn-warning, .btn-outline-warning {
            background-color: rgba(255, 193, 7, 0.7);
            border-color: rgba(255, 193, 7, 0.3);
        }
        
        .btn-danger, .btn-outline-danger {
            background-color: rgba(220, 53, 69, 0.7);
            border-color: rgba(220, 53, 69, 0.3);
        }
        
        .btn-secondary, .btn-outline-secondary {
            background-color: rgba(108, 117, 125, 0.7);
            border-color: rgba(108, 117, 125, 0.3);
        }
        
        /* 续期链接样式已整合到按钮行中 */
        
        .test-notify-btn {
            width: 100%;
            border-radius: 6px;
            padding: 8px 0;
            font-weight: 500;
            font-size: 0.85rem;
            background-color: white;
            border: 1px solid #17a2b8;
            color: #17a2b8;
        }
        
        .test-notify-btn:hover {
            background-color: #17a2b8;
            color: white;
        }
        
        .card-text {
            margin-bottom: 6px;
            color: rgba(255, 255, 255, 0.9);
            font-size: 0.85rem;
            display: flex;
            align-items: center;
            padding-left: 2px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        
        .card-text strong {
            color: #ffffff;
            font-weight: 600;
            font-size: 0.85rem;
            margin-right: 4px;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
        
        .card-text .iconfont {
            margin-right: 6px;
            color: rgba(255, 255, 255, 0.9);
            font-size: 0.85rem;
            width: 16px;
            text-align: center;
            display: inline-flex;
            justify-content: center;
        }
        
        .modal-content {
            border-radius: 16px;
            border: 1px solid rgba(255, 255, 255, 0.18);
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            background-color: rgba(255, 255, 255, 0.25);
            overflow: hidden; /* 确保内部元素不会超出圆角边界 */
        }
        
        .modal-header {
            border-bottom: 1px solid rgba(255, 255, 255, 0.18);
            background-color: rgba(255, 255, 255, 0.1);
            padding: 15px 20px;
            color: white;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
            border-top-left-radius: 16px;
            border-top-right-radius: 16px;
        }
        
        .modal-footer {
            border-top: 1px solid rgba(255, 255, 255, 0.18);
            padding: 15px 20px;
            border-bottom-left-radius: 16px;
            border-bottom-right-radius: 16px;
            background-color: rgba(255, 255, 255, 0.05);
        }
        
        /* 确保下拉菜单显示在最上层 */
        .dropdown-menu {
            z-index: 1050 !important;
            background-color: rgba(60, 65, 70, 0.85) !important; /* 更浅的背景色 */
            border: 1px solid rgba(255, 255, 255, 0.25) !important;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.35) !important;
            padding: 8px !important;
            border-radius: 10px !important;
        }
        
        .dropdown-item {
            font-size: 0.85rem;
            padding: 0.5rem 1rem;
            color: white !important;
            border-radius: 6px;
            margin-bottom: 2px;
            font-weight: 500;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
        
        .dropdown-item:hover {
            background-color: rgba(255, 255, 255, 0.25) !important;
            color: white !important;
        }
        
        .dropdown-divider {
            border-top: 1px solid rgba(255, 255, 255, 0.25) !important;
            margin: 6px 0;
        }
        
        /* 自定义间距类 */
        .px-1-5 {
            padding-left: 0.375rem !important;
            padding-right: 0.375rem !important;
        }
        
        .form-label {
            font-weight: 500;
            color: white;
            display: flex;
            align-items: center;
            gap: 5px;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.3);
        }
        
        .form-label .iconfont,
        .modal-body h6 .iconfont,
        .modal-body .form-text .iconfont {
            color: rgba(255, 255, 255, 0.9);
            margin-right: 0;
            font-size: 0.95rem;
        }
        
        .modal-body {
            color: white;
        }
        
        .modal-body .form-text {
            color: rgba(255, 255, 255, 0.8);
        }
        
        .form-control {
            border-radius: 10px;
            border: 1px solid rgba(255, 255, 255, 0.15);
            padding: 10px 15px;
            background-color: rgba(30, 30, 50, 0.9) !important;
            color: white;
        }
        
        .form-control:focus {
            border-color: rgba(255, 255, 255, 0.5);
            box-shadow: 0 0 0 0.2rem rgba(255, 255, 255, 0.25);
            background-color: rgba(255, 255, 255, 0.25);
            color: white;
        }
        
        .form-control::placeholder {
            color: rgba(255, 255, 255, 0.7);
        }
        
        /* 自动填充高亮样式 */
        .form-control.auto-filled,
        .form-select.auto-filled {
            background-color: rgba(74, 222, 128, 0.15) !important;
            border-color: rgba(74, 222, 128, 0.6) !important;
            box-shadow: 0 0 0 0.2rem rgba(74, 222, 128, 0.25) !important;
            animation: autoFillGlow 2s ease-in-out;
        }
        
        @keyframes autoFillGlow {
            0% {
                background-color: rgba(74, 222, 128, 0.3);
                box-shadow: 0 0 0 0.3rem rgba(74, 222, 128, 0.4);
            }
            100% {
                background-color: rgba(74, 222, 128, 0.15);
                box-shadow: 0 0 0 0.2rem rgba(74, 222, 128, 0.25);
            }
        }
        
        .form-select {
            background-color: rgba(30, 30, 50, 0.9) !important;
            border: 1px solid rgba(255, 255, 255, 0.15);
            color: white !important;
            border-radius: 10px;
        }
        
        .input-group-text {
            background-color: rgba(30, 30, 50, 0.9) !important;
            border: 1px solid rgba(255, 255, 255, 0.15);
            color: white !important;
            border-radius: 10px 0 0 10px;
        }
        
        .form-select:focus {
            border-color: rgba(255, 255, 255, 0.5);
            box-shadow: 0 0 0 0.2rem rgba(255, 255, 255, 0.25);
            background-color: rgba(30, 30, 50, 0.95) !important;
        }
        
        /* 添加select下拉选项的样式 */
        .form-select option {
            background-color: #333;
            color: white;
            padding: 8px;
        }
        
        .alert {
            border-radius: 8px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.05);
        }
        
        @media (max-width: 768px) {
            .domain-card {
                flex-direction: column;
            }
            
            .domain-card .card-header {
                width: 100%;
                border-right: none;
                border-bottom: 1px solid rgba(255, 255, 255, 0.18);
            }
            
            .domain-card .btn {
                padding: 0.2rem 0.3rem;
                font-size: 0.65rem;
            }
            
            .domain-actions {
                flex-wrap: nowrap;
                gap: 2px;
                margin-top: 8px;
                margin-bottom: 5px;
            }
            
            .domain-actions .btn,
            .domain-actions a.btn {
                padding: 3px 1px;
                font-size: 0.65rem;
            }
            
            .domain-actions .iconfont {
                margin-right: 1px;
                font-size: 0.75rem;
            }
            
            .page-header {
                flex-direction: column;
                align-items: flex-start;
                gap: 10px;
            }
            
            .btn-action-group {
                width: 100%;
                display: flex;
                justify-content: flex-end;
            }
            
            /* 移动端导航栏按钮只显示图标，隐藏文字 */
            .btn-action span {
                display: none !important;
            }
            
            /* 移动端WHOIS按钮只显示图标，但保持和输入框的整体性 */
            .whois-query-btn span,
            .whois-clear-btn span {
                display: none !important;
            }
            
            .whois-query-btn,
            .whois-clear-btn {
                display: flex !important;
                align-items: center !important;
                justify-content: center !important;
                padding: 0.375rem 0.75rem !important;
                min-width: 44px !important;
            }
            
            .whois-query-btn .iconfont,
            .whois-clear-btn .iconfont {
                font-size: 1.1rem !important;
                line-height: 1 !important;
                margin: 0 !important;
            }
            
            .view-text {
                display: none !important;
            }
            
            /* 移动端空状态容器间距调整 - 只影响空状态提示框 */
            .empty-state-container {
                margin-top: 2px !important; /* 与分类标题和卡片的间距保持一致 */
                margin-bottom: 0 !important; /* 确保空状态容器底部间距与其他状态一致 */
            }
            
        /* 移动端空状态提示框内容居中优化 */
        .empty-state-container .py-3 {
            height: 140px !important;
            padding: 0.5rem !important;
        }
        
        /* 调整按钮间距和大小 */
        .btn-action {
            min-width: 40px;
            padding: 8px 10px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        /* 确保按钮内的图标居中 */
        .btn-action .iconfont {
            margin: 0 !important;
            line-height: 1;
        }
        
        /* 拖拽排序样式 */
        .sortable-categories {
            min-height: 100px;
        }
        
        .category-item {
            cursor: move;
            transition: all 0.3s ease;
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            margin-bottom: 8px;
            background: rgba(255, 255, 255, 0.2);
        }
        
        .category-item:hover {
            background: rgba(255, 255, 255, 0.15);
            border-color: rgba(255, 255, 255, 0.3);
        }
        
        .category-item.dragging {
            opacity: 0.5;
            transform: rotate(5deg);
            z-index: 1000;
        }
        
        .category-item.drag-over {
            border-color: #007bff;
            background: rgba(0, 123, 255, 0.1);
        }
        
        .drag-handle {
            cursor: grab;
            color: rgba(255, 255, 255, 0.7);
            margin-right: 8px;
        }
        
        .drag-handle:active {
            cursor: grabbing;
        }
        
        .domain-card {
            cursor: move;
            transition: all 0.3s ease;
        }
        
        .domain-card.dragging {
            opacity: 0.5;
            transform: rotate(2deg);
            z-index: 1000;
        }
        
        .domain-card.drag-over {
            border-color: #28a745;
            background: rgba(40, 167, 69, 0.1);
        }
        
        .domain-column {
            min-height: 200px;
        }
        
        /* ===== 浅色主题样式 ===== */
        } /* close @media mobile */
        body.light-theme {
            background-image: none !important;
            background-color: #f0f2f5 !important;
        }
        body.light-theme::before {
            background-color: transparent !important;
            display: none !important;
        }
        body.light-theme::after {
            display: none !important;
        }
        body.light-theme .navbar {
            background-color: rgba(255, 255, 255, 0.95) !important;
            border-bottom: 1px solid rgba(0, 0, 0, 0.1) !important;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08) !important;
        }
        body.light-theme .navbar-brand,
        body.light-theme .navbar-actions .btn span,
        body.light-theme .navbar-actions .btn i {
            color: #333 !important;
        }
        body.light-theme .page-header {
            background-color: rgba(255, 255, 255, 0.9) !important;
            border: 1px solid rgba(0, 0, 0, 0.1) !important;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08) !important;
        }
        body.light-theme .page-title {
            color: #333 !important;
        }
        body.light-theme .page-title .count-badge {
            color: #666 !important;
        }
        body.light-theme .card {
            background-color: rgba(255, 255, 255, 0.95) !important;
            border: 2px solid rgba(0, 0, 0, 0.1) !important;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08) !important;
        }
        body.light-theme .card-header {
            background-color: rgba(0, 0, 0, 0.03) !important;
            border-bottom: 1px solid rgba(0, 0, 0, 0.1) !important;
        }
        body.light-theme .domain-title,
        body.light-theme .domain-text,
        body.light-theme .card-text,
        body.light-theme .text-white,
        body.light-theme .text-white-50 {
            color: #333 !important;
        }
        body.light-theme .text-white-50 {
            color: #888 !important;
        }
        body.light-theme .text-info {
            color: #0d6efd !important;
        }
        body.light-theme .stat-card {
            background-color: rgba(255, 255, 255, 0.95) !important;
            border: 2px solid rgba(0, 0, 0, 0.1) !important;
        }
        body.light-theme .stat-label {
            color: #666 !important;
        }
        body.light-theme .category-header {
            border-bottom: 2px solid rgba(0, 0, 0, 0.1) !important;
        }
        body.light-theme .category-title {
            color: #333 !important;
        }
        body.light-theme .count-badge {
            color: #888 !important;
        }
        body.light-theme .form-control,
        body.light-theme .form-select {
            background-color: #fff !important;
            color: #333 !important;
            border: 1px solid rgba(0, 0, 0, 0.15) !important;
        }
        body.light-theme .input-group-text {
            background-color: rgba(0, 0, 0, 0.05) !important;
            color: #666 !important;
            border: 1px solid rgba(0, 0, 0, 0.15) !important;
        }
        body.light-theme .progress-ring-circle-bg {
            stroke: #e0e0e0 !important;
        }
        body.light-theme .progress-percent-text {
            color: #333 !important;
        }
        body.light-theme .modal-content {
            background-color: #fff !important;
        }
        body.light-theme .modal-header,
        body.light-theme .modal-body,
        body.light-theme .modal-footer {
            color: #333 !important;
        }
        body.light-theme .alert-info {
            background-color: #d1ecf1 !important;
            color: #0c5460 !important;
        }
        body.light-theme .alert-warning {
            background-color: #fff3cd !important;
            color: #856404 !important;
        }
        body.light-theme .alert-danger {
            background-color: #f8d7da !important;
            color: #721c24 !important;
        }
        body.light-theme .domain-card {
            background-color: rgba(255, 255, 255, 0.95) !important;
        }
        body.light-theme .domain-actions .btn {
            color: #333 !important;
        }
        body.light-theme .domain-actions .btn span {
            color: #333 !important;
        }
        body.light-theme .status-dot.safe {
            background-color: #28a745 !important;
        }
        body.light-theme .status-dot.warning {
            background-color: #ffc107 !important;
        }
        body.light-theme .status-dot.expired {
            background-color: #dc3545 !important;
        }

        /* === 核弹方案：一次性覆盖所有白色文字 === */
        /* 第一步：light-theme 下所有元素默认深色文字 */
        body.light-theme,
        body.light-theme * {
            color: #333 !important;
        }
        /* 第二步：恢复需要保持彩色的元素 */
        /* Bootstrap text-* 类保持各自颜色 */
        body.light-theme .text-success { color: #198754 !important; }
        body.light-theme .text-danger { color: #dc3545 !important; }
        body.light-theme .text-warning { color: #b8860b !important; }
        body.light-theme .text-info { color: #0d6efd !important; }
        body.light-theme .text-primary { color: #0d6efd !important; }
        body.light-theme .text-secondary { color: #6c757d !important; }
        body.light-theme .text-muted { color: #6c757d !important; }
        /* 链接保持蓝色 */
        body.light-theme a:not(.btn):not(.navbar-brand):not(.dropdown-item) { color: #0d6efd !important; }
        body.light-theme .navbar-brand, body.light-theme .navbar-brand i { color: #333 !important; }
        body.light-theme .dropdown-item { color: #333 !important; }
        /* 实色按钮上的白色文字保持白色 */
        body.light-theme .btn-danger,
        body.light-theme .btn-danger *,
        body.light-theme .btn-success,
        body.light-theme .btn-success *,
        body.light-theme .btn-primary,
        body.light-theme .btn-primary *,
        body.light-theme .btn-info,
        body.light-theme .btn-info *,
        body.light-theme .btn-warning,
        body.light-theme .btn-warning *,
        body.light-theme .btn-secondary,
        body.light-theme .btn-secondary * { color: #fff !important; }
        /* outline 按钮文字深色 */
        body.light-theme .btn-outline-primary { color: #0d6efd !important; }
        body.light-theme .btn-outline-success { color: #198754 !important; }
        body.light-theme .btn-outline-danger { color: #dc3545 !important; }
        body.light-theme .btn-outline-info { color: #0d6efd !important; }
        body.light-theme .btn-outline-light { color: #333 !important; }
        body.light-theme .btn-outline-dark { color: #333 !important; }
        /* badge 保持白色文字（在有颜色的背景上） */
        body.light-theme .badge,
        body.light-theme .badge * { color: #fff !important; }
        /* WHOIS 按钮保持白色文字 */
        body.light-theme .whois-query-btn,
        body.light-theme .whois-query-btn *,
        body.light-theme .whois-clear-btn,
        body.light-theme .whois-clear-btn * { color: #fff !important; }
        /* domain-meta 标签保持白色文字（蓝色背景上） */
        body.light-theme .domain-meta .text-info,
        body.light-theme .domain-meta [class*="tag-"],
        body.light-theme .note-preview,
        body.light-theme .note-preview * { color: #fff !important; }
        /* stat-value 保持深色 */
        body.light-theme .stat-value { color: #333 !important; }
        /* stat-label 灰色 */
        body.light-theme .stat-label { color: #666 !important; }
        /* count-badge 灰色 */
        body.light-theme .count-badge { color: #888 !important; }
        /* placeholder 深色 */
        body.light-theme .form-control::placeholder { color: rgba(0,0,0,0.5) !important; }
        /* 去掉 text-shadow */
        body.light-theme [style*="text-shadow"] { text-shadow: none !important; }
        /* sort-option.active 需要深色文字（透明背景） */
        body.light-theme .sort-option.active { color: #333 !important; }
        /* progress-percent-text 深色 */
        body.light-theme .progress-percent-text { color: #333 !important; }
    </style>
</head>
<body>
    <div class="container">
        <!-- 导航栏 -->
        <nav class="navbar">
            <span class="navbar-brand">
                            <a href="javascript:void(0);" class="logo-link" id="refreshLogo" title="点击刷新页面">
                <img src="${LOGO_URL || DEFAULT_LOGO}" alt="Logo" class="logo-img">
            </a>
                <i class="iconfont icon-domain iconfont-lg"></i>
                <span style="color: white; text-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);">${title}</span>
            </span>
            <div class="navbar-actions">
                <button class="btn btn-outline-light me-2" id="themeToggleBtn" title="切换主题">
                    <span id="themeIcon">🌙</span>
                </button>
                <button class="btn btn-secondary me-3" data-bs-toggle="modal" data-bs-target="#settingsModal">
                    <i class="iconfont icon-gear" style="color: white;"></i> <span style="color: white;">系统设置</span>
                </button>
                <button class="btn btn-danger" onclick="logout()">
                    <i class="iconfont icon-sign-out-alt" style="color: white;"></i> <span style="color: white;">退出</span>
                </button>
            </div>
        </nav>
        
        <!-- 页面标题和操作按钮 -->
        <div class="page-header">
            <h1 class="page-title"><i class="iconfont icon-list-ul"></i> 域名列表 <span class="count-badge" id="totalDomainCount">(0)</span></h1>
            <div class="btn-action-group">
                                  <div class="btn-group me-2">
                      <button class="btn btn-outline-info btn-action view-option" data-view="collapse-all" type="button" style="transition: background-color 0.2s, color 0.2s;">
                         <i class="iconfont icon-quanjusuoxiao"></i> <span class="view-text">折叠</span>
                      </button>
                      <button class="btn btn-outline-info btn-action view-option" data-view="expand-all" type="button" style="transition: background-color 0.2s, color 0.2s;">
                         <i class="iconfont icon-quanjufangda"></i> <span class="view-text">展开</span>
                      </button>
                  </div>
                <button class="btn btn-success btn-action category-manage-btn" data-bs-toggle="modal" data-bs-target="#categoryManageModal">
                    <i class="iconfont icon-fenlei" style="color: white;"></i> <span style="color: white;">分类管理</span>
                </button>
                <button class="btn btn-success btn-action add-domain-btn" data-bs-toggle="modal" data-bs-target="#addDomainModal">
                    <i class="iconfont icon-jia" style="color: white;"></i> <span style="color: white;">添加域名</span>
                </button>
                <div class="dropdown">
                    <button class="btn btn-info btn-action" type="button" id="importExportDropdown" data-bs-toggle="dropdown" aria-expanded="false">
                        <i class="iconfont icon-file-import" style="color: white;"></i> <span style="color: white;">导入/导出</span>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end" aria-labelledby="importExportDropdown">
                        <li><a class="dropdown-item" href="#" id="importDomainsBtn"><i class="iconfont icon-upload"></i> 导入域名(CSV/Excel)</a></li>
                        <li><a class="dropdown-item" href="#" id="exportDomainsBtn"><i class="iconfont icon-download"></i> 导出域名(CSV)</a></li>
                    </ul>
                </div>
                <div class="dropdown">
                    <button class="btn btn-danger btn-action sort-btn" type="button" id="sortDropdown" data-bs-toggle="dropdown" aria-expanded="false">
                        <i class="iconfont icon-paixu" style="color: white;"></i> <span style="color: white;">域名排序</span>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end" aria-labelledby="sortDropdown">
                        <li><a class="dropdown-item sort-option" data-sort="suffix" data-order="asc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按域名后缀升序</a></li>
                        <li><a class="dropdown-item sort-option" data-sort="suffix" data-order="desc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按域名后缀降序</a></li>
                        <li><hr class="dropdown-divider"></li>
                        <li><a class="dropdown-item sort-option" data-sort="name" data-order="asc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按域名升序</a></li>
                        <li><a class="dropdown-item sort-option" data-sort="name" data-order="desc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按域名降序</a></li>
                        <li><hr class="dropdown-divider"></li>
                        <li><a class="dropdown-item sort-option" data-sort="daysLeft" data-order="asc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按剩余天数升序</a></li>
                        <li><a class="dropdown-item sort-option" data-sort="daysLeft" data-order="desc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按剩余天数降序</a></li>
                        <li><hr class="dropdown-divider"></li>
                        <li><a class="dropdown-item sort-option" data-sort="customNote" data-order="asc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按备注升序</a></li>
                        <li><a class="dropdown-item sort-option" data-sort="customNote" data-order="desc" href="#"><i class="iconfont icon-gou1 sort-check"></i> 按备注降序</a></li>
                    </ul>
                </div>
            </div>
        </div>
        
        <!-- 统计卡片区域 -->
        <div class="row g-2 mb-3" id="statsContainer" style="display: none;">
            <div class="col-md-3 col-sm-6">
                <div class="card stat-card text-center">
                    <div class="card-body py-2">
                        <div class="stat-icon" style="font-size: 1.5rem;">📊</div>
                        <div class="stat-value" id="statTotalDomains" style="font-size: 1.8rem; font-weight: bold; color: #fff;">0</div>
                        <div class="stat-label" style="color: rgba(255,255,255,0.8); font-size: 0.85rem;">总域名数</div>
                    </div>
                </div>
            </div>
            <div class="col-md-3 col-sm-6">
                <div class="card stat-card text-center">
                    <div class="card-body py-2">
                        <div class="stat-icon" style="font-size: 1.5rem;">⚠️</div>
                        <div class="stat-value" id="statExpiringSoon" style="font-size: 1.8rem; font-weight: bold; color: #ffd700;">0</div>
                        <div class="stat-label" style="color: rgba(255,255,255,0.8); font-size: 0.85rem;">即将到期(≤30天)</div>
                    </div>
                </div>
            </div>
            <div class="col-md-3 col-sm-6">
                <div class="card stat-card text-center">
                    <div class="card-body py-2">
                        <div class="stat-icon" style="font-size: 1.5rem;">🚫</div>
                        <div class="stat-value" id="statExpired" style="font-size: 1.8rem; font-weight: bold; color: #ff5555;">0</div>
                        <div class="stat-label" style="color: rgba(255,255,255,0.8); font-size: 0.85rem;">已过期</div>
                    </div>
                </div>
            </div>
            <div class="col-md-3 col-sm-6">
                <div class="card stat-card text-center">
                    <div class="card-body py-2">
                        <div class="stat-icon" style="font-size: 1.5rem;">💰</div>
                        <div class="stat-value" id="statTotalCost" style="font-size: 1.8rem; font-weight: bold; color: #50fa7b;">¥0</div>
                        <div class="stat-label" style="color: rgba(255,255,255,0.8); font-size: 0.85rem;">年度续费成本</div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- 搜索与筛选区域 -->
        <div class="row g-2 mb-3" id="searchFilterBar">
            <div class="col-md-5">
                <div class="input-group">
                    <span class="input-group-text"><i class="iconfont icon-search"></i></span>
                    <input type="text" class="form-control" id="domainSearchInput" placeholder="搜索域名名称...">
                </div>
            </div>
            <div class="col-md-3">
                <select class="form-select" id="statusFilter">
                    <option value="all">全部状态</option>
                    <option value="normal">正常</option>
                    <option value="expiring">即将到期</option>
                    <option value="expired">已过期</option>
                </select>
            </div>
            <div class="col-md-3">
                <select class="form-select" id="categoryFilter">
                    <option value="all">全部分类</option>
                </select>
            </div>
            <div class="col-md-1">
                <button class="btn btn-outline-info w-100" id="clearFilterBtn" title="清除筛选"><i class="iconfont icon-xmark"></i></button>
            </div>
        </div>
        
        <div class="row g-1" id="domainListContainer">
            <!-- 域名卡片将通过JavaScript动态生成 -->
            <div class="col-md-6 col-lg-4 domain-column px-1-5" id="column-1"></div>
            <div class="col-md-6 col-lg-4 domain-column px-1-5" id="column-2"></div>
            <div class="col-md-6 col-lg-4 domain-column px-1-5" id="column-3"></div>
        </div>
    </div>
    
    <!-- 添加域名模态框 -->
    <div class="modal fade" id="addDomainModal" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">添加新域名</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <form id="addDomainForm">
                        <input type="hidden" id="domainId" value="">
                        <div class="mb-3">
                            <label for="domainName" class="form-label"><i class="iconfont icon-earth-full"></i> 域名 <span style="color: red;">*</span></label>
                            <div class="input-group">
                                <input type="text" class="form-control" id="domainName" placeholder="请输入域名，如example.com" required>
                                <button class="btn btn-outline-primary whois-query-btn" type="button" id="whoisQueryBtn">
                                    <i class="iconfont icon-magnifying-glass"></i><span> 查询</span>
                                </button>
                                <button class="btn btn-outline-danger whois-clear-btn" type="button" id="whoisClearBtn" title="清除自动填充的信息">
                                    <i class="iconfont icon-qingchu"></i><span> 清除</span>
                                </button>
                            </div>
                            <div class="form-text">输入域名后点击"查询"可自动填充注册信息</div>
                            <div id="whoisQueryStatus" class="mt-2" style="display: none;"></div>
                        </div>
                        <div class="mb-3">
                            <label for="registrar" class="form-label"><i class="iconfont icon-house-chimney"></i> 注册厂商</label>
                            <input type="text" class="form-control" id="registrar" placeholder="请输入注册厂商名称，如阿里云、腾讯云等">
                        </div>
                        <div class="mb-3">
                            <label for="domainCategory" class="form-label"><i class="iconfont icon-fenlei"></i> 分类</label>
                            <select class="form-select" id="domainCategory">
                                <option value="">选择分类</option>
                                <!-- 分类选项将通过JavaScript动态生成 -->
                            </select>
                            <small class="form-text">不选择将放入默认分类</small>
                        </div>
                        <!-- 添加自定义备注字段 -->
                        <div class="mb-3">
                            <label for="customNote" class="form-label"><i class="iconfont icon-tags"></i> 自定义备注</label>
                            <div class="input-group">
                                <input type="text" class="form-control" id="customNote" placeholder="添加备注信息">
                                <select class="form-select" id="noteColor" style="max-width: 120px;">
                                    <option value="tag-blue" selected>蓝色</option>
                                    <option value="tag-green">绿色</option>
                                    <option value="tag-red">红色</option>
                                    <option value="tag-yellow">黄色</option>
                                    <option value="tag-purple">紫色</option>
                                    <option value="tag-pink">粉色</option>
                                    <option value="tag-indigo">靛蓝</option>
                                    <option value="tag-gray">灰色</option>
                                </select>
                            </div>
                            <div class="form-text d-flex align-items-center justify-content-between">
                                <span>将显示在卡片头部域名下方（可选）</span>
                                <div id="notePreview" style="display: none;" class="text-info note-preview">预览</div>
                            </div>
                        </div>
                        <div class="mb-3">
                            <label for="registrationDate" class="form-label"><i class="iconfont icon-calendar-days"></i> 注册时间 <span style="color: red;">*</span></label>
                            <input type="date" class="form-control" id="registrationDate" required>
                            <div class="form-text">域名首次注册的时间</div>
                        </div>
                        
                        <!-- 续期周期设置 -->
                        <div class="mb-3">
                            <label for="renewCycle" class="form-label"><i class="iconfont icon-repeat"></i> 续期周期 <span style="color: red;">*</span></label>
                            <div class="input-group">
                                <input type="number" class="form-control" id="renewCycleValue" value="1" min="1" max="100">
                                <select class="form-select" id="renewCycleUnit">
                                    <option value="year" selected>年</option>
                                    <option value="month">月</option>
                                    <option value="day">日</option>
                                </select>
                            </div>
                            <div class="form-text">域名的常规续期周期，用于计算进度条和到期日期</div>
                        </div>
                        
                        <div class="mb-3">
                            <label for="expiryDate" class="form-label"><i class="iconfont icon-calendar-days"></i> 到期日期 <span style="color: red;">*</span></label>
                            <input type="date" class="form-control" id="expiryDate" required>
                            <div class="form-text text-info">根据注册时间和续期周期自动计算，可手动调整</div>
                        </div>
                        
                        <!-- 价格设置 -->
                        <div class="mb-3">
                            <label for="price" class="form-label"><i class="iconfont icon-licai"></i> 价格</label>
                            <div class="input-group">
                                <select class="form-select" id="priceCurrency" style="max-width: 80px;">
                                    <option value="¥" selected>¥</option>
                                    <option value="$">$</option>
                                    <option value="€">€</option>
                                    <option value="£">£</option>
                                    <option value="₽">₽</option>
                                </select>
                                <input type="number" class="form-control" id="priceValue" value="" min="0" step="0.01" placeholder="输入价格">
                                <select class="form-select" id="priceUnit" style="max-width: 110px;">
                                    <option value="year" selected>年</option>
                                    <option value="month">月</option>
                                    <option value="day">日</option>
                                </select>
                            </div>
                            <div class="form-text">域名的价格，支持多国货币</div>
                        </div>
                        
                        <!-- 添加续费链接字段 -->
                        <div class="mb-3">
                            <label for="renewLink" class="form-label"><i class="iconfont icon-link"></i> 续费链接</label>
                            <input type="url" class="form-control" id="renewLink" placeholder="https://example.com/renew">
                            <div class="form-text">域名续费的直达链接</div>
                        </div>
                        
                        <!-- 上次续期时间设置 -->
                        <div class="mb-3" id="lastRenewedContainer" style="display: none;">
                            <div class="d-flex align-items-center">
                                <label class="form-label mb-0 me-3">上次续期时间:</label>
                                <span id="lastRenewedDisplay" class="text-white me-2"></span>
                                <button type="button" class="btn btn-sm btn-danger" id="clearLastRenewed"><span style="color: white;">清除</span></button>
                            </div>
                            <input type="hidden" id="lastRenewed" value="">
                            <div class="form-text">清除后将不再显示上次续期信息，请慎重操作！！</div>
                        </div>
                        
                        <!-- 通知设置 -->
                        <hr>
                        <h6 class="mb-3" style="display: flex; align-items: center; gap: 5px;"><i class="iconfont icon-paper-plane" style="color: white;"></i> 通知设置</h6>
                        <div class="mb-3 form-check">
                            <input type="checkbox" class="form-check-input" id="useGlobalSettings" checked>
                            <label class="form-check-label" for="useGlobalSettings">使用全局通知设置</label>
                        </div>
                        <div id="domainNotifySettings" style="display: none;">
                            <div class="mb-3 form-check">
                                <input type="checkbox" class="form-check-input" id="notifyEnabled" checked>
                                <label class="form-check-label" for="notifyEnabled">启用到期通知</label>
                            </div>
                            <div class="mb-3">
                                <label for="domainNotifyDays" class="form-label"><i class="iconfont icon-lingdang"></i> 提前通知天数</label>
                                <input type="number" class="form-control" id="domainNotifyDays" min="1" max="90" value="30">
                            </div>
                        </div>
                    </form>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 取消</span></button>
                                <button type="button" class="btn btn-primary" id="saveDomainBtn"><span style="color: white;"><i class="iconfont icon-save-3-fill"></i> 保存</span></button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- 分类管理模态框 -->
    <div class="modal fade" id="categoryManageModal" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">分类管理</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <form id="categoryForm">

                        <div class="mb-3">
                            <label for="categoryName" class="form-label"><i class="iconfont icon-shapes"></i> 分类名称 <span style="color: red;">*</span></label>
                            <input type="text" class="form-control" id="categoryName" placeholder="例如: 生产环境" maxlength="50" required>
                        </div>
                        <div class="mb-3">
                            <label for="categoryDescription" class="form-label"><i class="iconfont icon-bianji"></i> 描述</label>
                            <input type="text" class="form-control" id="categoryDescription" placeholder="分类描述" maxlength="100">
                        </div>
                        <div class="mb-3">
                            <button type="button" class="btn btn-primary" id="addCategoryBtn">
                                <i class="iconfont icon-jia" style="color: white;"></i> <span style="color: white;">添加分类</span>
                            </button>
                        </div>
                        
                        <hr class="my-4">
                        
                        <h6 class="mb-3" style="display: flex; align-items: center; gap: 5px;"><i class="iconfont icon-list-ul" style="color: white;"></i> 现有分类 <small class="text-muted">(拖拽排序)</small></h6>
                        <div id="categoryList" class="sortable-categories">
                            <!-- 分类列表将通过JavaScript动态生成 -->
                            <div class="text-center p-3 text-muted">
                                <i class="iconfont icon-loading"></i> 加载中...
                            </div>
                        </div>
                    </form>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 关闭</span></button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- 设置模态框 -->
    <div class="modal fade" id="settingsModal" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">系统设置</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <form id="settingsForm">
                        <h6 class="mb-3" style="display: flex; align-items: center; gap: 5px;"><i class="iconfont icon-telegram" style="color: white;"></i> Telegram通知设置</h6>
                        <div class="mb-3 form-check">
                            <input type="checkbox" class="form-check-input" id="telegramEnabled">
                            <label class="form-check-label" for="telegramEnabled">启用Telegram通知</label>
                        </div>
                        <div id="telegramSettings" style="display: none;">
                            <div class="mb-3">
                                <label for="telegramToken" class="form-label"><i class="iconfont icon-key"></i> 机器人Token</label>
                                <input type="password" class="form-control" id="telegramToken" autocomplete="off" placeholder="留空表示保持原值">
                                <div class="form-text">在Telegram中找到@BotFather创建机器人并获取Token</div>
                            </div>
                            <div class="mb-3">
                                <label for="telegramChatId" class="form-label"><i class="iconfont icon-robot-2-fill"></i> 聊天ID</label>
                                <input type="text" class="form-control" id="telegramChatId" placeholder="如已在环境变量中配置则可留空">
                                <div class="form-text">可以使用@userinfobot获取个人ID，或将机器人添加到群组后获取群组ID</div>
                            </div>
                            <div class="mb-3">
                                <label for="notifyDays" class="form-label"><i class="iconfont icon-lingdang"></i> 提前通知天数</label>
                                <input type="number" class="form-control" id="notifyDays" min="1" max="90" value="30">
                                <div class="form-text">域名到期前多少天开始发送通知</div>
                            </div>
                            <div class="mb-3">
                                <button type="button" class="btn btn-info" id="testTelegramBtn"><i class="iconfont icon-paper-plane" style="color: white;"></i> <span style="color: white;">测试Telegram通知</span></button>
                                <span id="testResult" class="ms-2"></span>
                            </div>
                        </div>
                        
                        <hr class="my-3">
                        
                        <h6 class="mb-3" style="display: flex; align-items: center; gap: 5px;"><i class="iconfont icon-lingdang" style="color: white;"></i> 通知静默时段</h6>
                        <div class="mb-3 form-check">
                            <input type="checkbox" class="form-check-input" id="quietHoursEnabled">
                            <label class="form-check-label" for="quietHoursEnabled">启用静默时段（此时间段内不发送通知）</label>
                        </div>
                        <div id="quietHoursSettings" style="display: none;">
                            <div class="row mb-3">
                                <div class="col-md-6">
                                    <label for="quietHoursStart" class="form-label">开始时间</label>
                                    <input type="time" class="form-control" id="quietHoursStart" value="23:00">
                                </div>
                                <div class="col-md-6">
                                    <label for="quietHoursEnd" class="form-label">结束时间</label>
                                    <input type="time" class="form-control" id="quietHoursEnd" value="08:00">
                                </div>
                            </div>
                            <div class="form-text">例如设置 23:00-08:00，则在此时间段内不发送到期通知</div>
                        </div>
                        
                        <hr class="my-3">
                        
                        <h6 class="mb-3" style="display: flex; align-items: center; gap: 5px;"><i class="iconfont icon-file-text-fill" style="color: white;"></i> 定期汇总报告</h6>
                        <div class="mb-3 form-check">
                            <input type="checkbox" class="form-check-input" id="summaryReportEnabled">
                            <label class="form-check-label" for="summaryReportEnabled">启用定期汇总报告</label>
                        </div>
                        <div id="summaryReportSettings" style="display: none;">
                            <div class="mb-3">
                                <label for="summaryReportFrequency" class="form-label">报告频率</label>
                                <select class="form-select" id="summaryReportFrequency">
                                    <option value="weekly">每周</option>
                                    <option value="monthly">每月</option>
                                </select>
                            </div>
                            <div class="form-text">将定期发送包含所有域名状态、续费成本和到期清单的汇总通知</div>
                        </div>
                        
                        <hr class="my-3">
                        
                        <h6 class="mb-3" style="display: flex; align-items: center; gap: 5px;"><i class="iconfont icon-bullhorn" style="color: white;"></i> 分级提醒</h6>
                        <div class="mb-3 form-check">
                            <input type="checkbox" class="form-check-input" id="tieredReminderEnabled" checked>
                            <label class="form-check-label" for="tieredReminderEnabled">启用分级提醒（30/14/7/3/1天分级通知）</label>
                        </div>
                        <div class="form-text">开启后，域名到期前会在 30天、14天、7天、3天、1天 分别发送一次提醒。关闭后仅按"提前通知天数"发送一次提醒。</div>
                    </form>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 取消</span></button>
                                <button type="button" class="btn btn-primary" id="saveSettingsBtn"><span style="color: white;"><i class="iconfont icon-save-3-fill"></i> 保存设置</span></button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- WHOIS查询结果模态框 -->
    <div class="modal fade" id="whoisResultModal" tabindex="-1">
        <div class="modal-dialog modal-lg">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title" id="whoisResultModalLabel">WHOIS查询结果</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body" id="whoisResultContent">
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 关闭</span></button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- 确认删除模态框 -->
    <div class="modal fade" id="deleteDomainModal" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">确认删除</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <p>确定要删除域名 <span id="deleteModalDomainName"></span> 吗？此操作不可撤销。</p>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 取消</span></button>
                    <button type="button" class="btn btn-danger" id="confirmDeleteBtn"><span style="color: white;"><i class="iconfont icon-shanchu"></i> 删除</span></button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- 续期模态框 -->
    <div class="modal fade" id="renewDomainModal" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">域名续期</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <p>为域名 <span id="renewModalDomainName"></span> 续期</p>
                    <div class="mb-3">
                        <label for="renewPeriod" class="form-label"><i class="iconfont icon-repeat"></i> 续期周期</label>
                        <div class="input-group">
                            <input type="number" class="form-control" id="renewPeriodValue" min="1" max="100" value="1">
                            <select class="form-select" id="renewPeriodUnit">
                                <option value="year" selected>年</option>
                                <option value="month">月</option>
                                <option value="day">日</option>
                            </select>
                        </div>
                    </div>
                    <div class="mb-3">
                        <label for="newExpiryDate" class="form-label"><i class="iconfont icon-calendar-days"></i> 新到期日期</label>
                        <input type="date" class="form-control" id="newExpiryDate" readonly>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><i class="iconfont icon-xmark"></i> 取消</button>
                    <button type="button" class="btn btn-success" id="confirmRenewBtn"><i class="iconfont icon-arrows-rotate"></i> 确认续期</button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- 确认删除分类模态框 -->
    <div class="modal fade" id="deleteCategoryModal" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">删除分类</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <p>确定要删除分类 <strong id="deleteCategoryModalName"></strong> 吗？</p>
                    <p class="text-warning">该分类下的域名将自动移动到默认分类中。此操作不可撤销。</p>
                    
                    <div class="form-check mt-3">
                        <input class="form-check-input" type="checkbox" id="confirmDeleteCheckbox">
                        <label class="form-check-label" for="confirmDeleteCheckbox">
                            我确认要删除此分类
                        </label>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 取消</span></button>
                    <button type="button" class="btn btn-danger" id="confirmDeleteCategoryBtn" disabled><span style="color: white;"><i class="iconfont icon-shanchu"></i> 删除</span></button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- 批量添加域名到分类模态框 -->
    <div class="modal fade" id="batchAddDomainsModal" tabindex="-1">
        <div class="modal-dialog modal-lg">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">批量添加域名到分类: <span id="targetCategoryName"></span></h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body">
                    <div class="mb-3">
                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <label class="form-label mb-0"><i class="iconfont icon-list-ul"></i> 选择要添加的域名</label>
                            <div>
                                <button type="button" class="btn btn-sm btn-outline-primary" id="selectAllDomains">全选</button>
                                <button type="button" class="btn btn-sm btn-outline-secondary" id="deselectAllDomains">取消全选</button>
                            </div>
                        </div>
                        <div id="domainCheckboxList" style="max-height: 400px; overflow-y: auto; border: 1px solid rgba(255, 255, 255, 0.2); border-radius: 8px; padding: 10px; background: rgba(255, 255, 255, 0.05);">
                            <!-- 域名复选框列表将通过JavaScript动态生成 -->
                            <div class="text-center p-3 text-muted">
                                <i class="iconfont icon-loading"></i> 加载中...
                            </div>
                        </div>
                        <div class="form-text mt-2">
                            已选择 <span id="selectedDomainsCount" class="fw-bold text-primary">0</span> 个域名
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal"><span style="color: white;"><i class="iconfont icon-xmark"></i> 取消</span></button>
                    <button type="button" class="btn btn-success" id="confirmBatchAddBtn"><span style="color: white;"><i class="iconfont icon-check"></i> 确认添加</span></button>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js" integrity="sha384-geWF76RCwLtnZ8qwWowPQNguL3RmwHVBC9FhGdlKrxdiJJigb/j/68SIy3Te4Bkz" crossorigin="anonymous"></script>
    <!-- 已在头部引入iconfont图标库，此处无需重复引入 -->
    <script>
        // 全局变量
        let domains = [];
        let currentDomainId = null;
        let currentCategoryId = null;
        let telegramConfig = {};
        let currentSortField = 'daysLeft'; // 默认按剩余天数升序
        let currentSortOrder = 'asc'; // 默认排序顺序
        let viewMode = 'expand-all'; // 默认查看模式：auto-collapse (自动折叠), expand-all (全部展开), collapse-all (全部折叠)
        
        // 将天数转换为年月日格式
        function formatDaysToYMD(days) {
          if (days <= 0) return '';
          
          const years = Math.floor(days / 365);
          const remainingDaysAfterYears = days % 365;
          const months = Math.floor(remainingDaysAfterYears / 30);
          const remainingDays = remainingDaysAfterYears % 30;
          
          let result = '';
          
          if (years > 0) {
            result += years + '年';
          }
          
          if (months > 0) {
            result += months + '个月';
          }
          
          if (remainingDays > 0) {
            result += remainingDays + '天';
          }
          
          return result;
        }
        
        // HTML转义函数，防止XSS攻击
        function escapeHtml(str) {
            if (str === null || str === undefined) return '';
            return String(str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#039;');
        }
        
        // 格式化日期函数（优先截取日期部分，避免时区偏移）
        function formatDate(dateString) {
            if (dateString === null || dateString === undefined || dateString === '') return '';
            const match = /^(\\d{4})-(\\d{2})-(\\d{2})/.exec(String(dateString));
            if (match) return match[1] + '-' + match[2] + '-' + match[3];
            const date = new Date(dateString);
            if (isNaN(date.getTime())) return '';
            const year = date.getFullYear();
            const month = String(date.getMonth() + 1).padStart(2, '0');
            const day = String(date.getDate()).padStart(2, '0');
            return year + '-' + month + '-' + day;
        }
        
        // 将 YYYY-MM-DD 解析为本地日期，避免 UTC 偏移
        function parseDateOnly(dateString) {
            const match = /^(\\d{4})-(\\d{2})-(\\d{2})/.exec(String(dateString));
            if (!match) return new Date(dateString);
            return new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
        }
        
        // 按自然日计算剩余天数
        function daysLeftFromDate(dateString) {
            const match = /^(\\d{4})-(\\d{2})-(\\d{2})/.exec(String(dateString));
            if (!match) return NaN;
            const expiry = parseDateOnly(dateString);
            const now = new Date();
            const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
            return Math.round((expiry - today) / 86400000);
        }
        
        // 仅允许 http/https 链接，并转义后用于属性
        function getSafeHref(value) {
            if (!value) return '';
            try {
                const url = new URL(String(value), window.location.origin);
                if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
                return escapeHtml(url.href);
            } catch (error) {
                return '';
            }
        }
        
        const NOTE_COLOR_CLASSES = ['tag-blue', 'tag-green', 'tag-red', 'tag-yellow', 'tag-purple', 'tag-pink', 'tag-indigo', 'tag-gray'];
        function getNoteColorClass(value) {
            return NOTE_COLOR_CLASSES.includes(value) ? value : 'tag-blue';
        }
        
        // 计算年度成本（兼容旧版数字价格）
        function getAnnualPriceInfo(price) {
            if (!price) return null;
            let value;
            let unit = 'year';
            let currency = '¥';
            if (typeof price === 'object') {
                value = Number(price.value);
                unit = price.unit;
                currency = price.currency || '¥';
            } else {
                value = Number(price);
            }
            if (!Number.isFinite(value) || value < 0) return null;
            if (unit === 'month') value *= 12;
            else if (unit === 'day') value *= 365;
            return { value, currency };
        }
        
        function formatCostSummary(costByCurrency) {
            const entries = Object.entries(costByCurrency).filter(([, value]) => value > 0);
            if (entries.length === 0) return '¥0.00';
            return entries.map(([currency, value]) => String(currency) + value.toFixed(2)).join(' + ');
        }
        
        // 页面加载完成后执行
        // CSRF Token自动注入：拦截所有fetch写请求，自动添加X-CSRF-Token头
        const _originalFetch = window.fetch;
        window.fetch = function(input, init) {
            init = init || {};
            const method = (init.method || 'GET').toUpperCase();
            if (method === 'POST' || method === 'PUT' || method === 'DELETE') {
                init.headers = init.headers || {};
                // 如果headers是Headers对象，转换为普通对象
                if (init.headers instanceof Headers) {
                    const newHeaders = {};
                    init.headers.forEach((value, key) => { newHeaders[key] = value; });
                    init.headers = newHeaders;
                }
                const csrfMeta = document.querySelector('meta[name="csrf-token"]');
                let storedToken = null;
                try { storedToken = localStorage.getItem('csrfToken'); } catch (storageError) {}
                const csrfToken = (csrfMeta && csrfMeta.getAttribute('content')) || storedToken;
                if (csrfToken) {
                    init.headers['X-CSRF-Token'] = csrfToken;
                }
            }
            return _originalFetch.call(this, input, init);
        };
        
        document.addEventListener('DOMContentLoaded', () => {
            // 主题切换 - 最简版本
            var themeBtn = document.getElementById('themeToggleBtn');
            var themeIcon = document.getElementById('themeIcon');
            try {
                var savedTheme = localStorage.getItem('theme');
                if (savedTheme === 'light') {
                    document.body.classList.add('light-theme');
                    if (themeIcon) themeIcon.textContent = '☀️';
                }
            } catch(e) {}
            if (themeBtn) {
                themeBtn.onclick = function() {
                    var isLight = document.body.classList.toggle('light-theme');
                    try { localStorage.setItem('theme', isLight ? 'light' : 'dark'); } catch(e) {}
                    if (themeIcon) themeIcon.textContent = isLight ? '☀️' : '🌙';
                };
            }
            
            // 设置事件监听器
            setupEventListeners();
            
            // 确保DOM元素已完全加载
            setTimeout(() => {
                // 使用Promise.all并行加载数据
                Promise.all([loadDomains(), loadCategories(), loadTelegramConfig()])
                    .catch(error => showAlert('danger', '数据加载失败: ' + error.message));
            }, 300);
            
            // 设置初始视图模式为全部展开
            setTimeout(() => {
                const expandAllButton = document.querySelector('.view-option[data-view="expand-all"]');
                if (expandAllButton) {
                    expandAllButton.classList.remove('btn-outline-info');
                    expandAllButton.classList.add('btn-info');
                }
            }, 500); // 延迟执行确保DOM已经加载完成
        });
        
        // 全局变量用于存储当前查询的控制器
        let currentWhoisController = null;
        
        // 设置事件监听器
        function setupEventListeners() {
            // Logo点击刷新页面
            // 搜索框事件
            document.getElementById('domainSearchInput').addEventListener('input', function() {
                searchKeyword = this.value.trim();
                renderDomainList();
            });
            
            // 状态筛选事件
            document.getElementById('statusFilter').addEventListener('change', function() {
                statusFilterValue = this.value;
                renderDomainList();
            });
            
            // 分类筛选事件
            document.getElementById('categoryFilter').addEventListener('change', function() {
                categoryFilterValue = this.value;
                renderDomainList();
            });
            
            // 清除筛选按钮
            document.getElementById('clearFilterBtn').addEventListener('click', function() {
                document.getElementById('domainSearchInput').value = '';
                document.getElementById('statusFilter').value = 'all';
                document.getElementById('categoryFilter').value = 'all';
                searchKeyword = '';
                statusFilterValue = 'all';
                categoryFilterValue = 'all';
                renderDomainList();
            });
            
            document.getElementById('refreshLogo').addEventListener('click', function() {
                // 添加刷新动画效果
                const logoImg = this.querySelector('.logo-img');
                logoImg.classList.add('refreshing');
                
                // 延迟刷新页面，让用户看到动画效果
                setTimeout(() => {
                    window.location.reload();
                }, 300);
            });
            
            // 保存域名按钮
            document.getElementById('saveDomainBtn').addEventListener('click', saveDomain);
            
            // 确认删除按钮
            document.getElementById('confirmDeleteBtn').addEventListener('click', deleteDomain);
            
            // 分类管理相关事件
            const addCategoryBtn = document.getElementById('addCategoryBtn');
            if (addCategoryBtn) {
                addCategoryBtn.addEventListener('click', addCategory);
            }
            
            // 分类管理模态框显示时加载分类列表
            const categoryModal = document.getElementById('categoryManageModal');
            if (categoryModal) {
                categoryModal.addEventListener('shown.bs.modal', function() {
                    loadCategories();
                });
            }
            
            // 确认续期按钮
            document.getElementById('confirmRenewBtn').addEventListener('click', renewDomain);
            
            // 确认删除分类按钮
            document.getElementById('confirmDeleteCategoryBtn').addEventListener('click', confirmDeleteCategory);
            
            // 删除分类确认勾选框
            document.getElementById('confirmDeleteCheckbox').addEventListener('change', function() {
                const deleteBtn = document.getElementById('confirmDeleteCategoryBtn');
                deleteBtn.disabled = !this.checked;
            });
            
            // 添加域名按钮点击事件 - 清空表单
            document.querySelector('.add-domain-btn').addEventListener('click', function() {
                resetForm(); // 重置表单，确保显示空白表单
            });
            
            // 监听模态框关闭事件，取消正在进行的查询
            document.getElementById('addDomainModal').addEventListener('hidden.bs.modal', function() {
                if (currentWhoisController) {
                    currentWhoisController.abort();
                    currentWhoisController = null;
                }
                // 清除自动填充的高亮样式
                document.getElementById('registrar').classList.remove('auto-filled');
                document.getElementById('registrationDate').classList.remove('auto-filled');
                document.getElementById('expiryDate').classList.remove('auto-filled');
                document.getElementById('renewCycleValue').classList.remove('auto-filled');
                document.getElementById('renewCycleUnit').classList.remove('auto-filled');
            });
            
            // 添加模态框焦点管理 - 让Bootstrap自己处理aria-hidden
            const modals = ['addDomainModal', 'categoryManageModal', 'settingsModal', 'deleteDomainModal', 'renewDomainModal', 'deleteCategoryModal', 'whoisResultModal'];
            modals.forEach(modalId => {
                const modalElement = document.getElementById(modalId);
                if (modalElement) {
                    // 模态框显示时确保焦点陷阱正确工作
                    modalElement.addEventListener('shown.bs.modal', function() {
                        // 将焦点设置到模态框的第一个可聚焦元素
                        const firstFocusable = this.querySelector('input:not([disabled]):not([aria-hidden="true"]), button:not([disabled]):not([aria-hidden="true"]), select:not([disabled]):not([aria-hidden="true"]), textarea:not([disabled]):not([aria-hidden="true"]), [tabindex]:not([tabindex="-1"]):not([aria-hidden="true"])');
                        if (firstFocusable) {
                            setTimeout(() => {
                                firstFocusable.focus();
                            }, 150);
                        }
                    });
                    
                    // 确保模态框内的元素在隐藏时不会获得焦点
                    modalElement.addEventListener('hide.bs.modal', function() {
                        // 移除可能残留的焦点
                        if (document.activeElement && this.contains(document.activeElement)) {
                            document.activeElement.blur();
                        }
                    });
                }
            });
            
            // 清除上次续期时间按钮
            document.getElementById('clearLastRenewed').addEventListener('click', function() {
                document.getElementById('lastRenewed').value = '';
                document.getElementById('lastRenewedDisplay').textContent = '已清除';
                document.getElementById('lastRenewedDisplay').classList.add('text-danger');
                
                // 清除上次续期时间后，重新根据注册时间和续期周期计算到期日期
                calculateExpiryDate();
            });
            
            // WHOIS自动查询按钮
            document.getElementById('whoisQueryBtn').addEventListener('click', async function() {
                const domainInput = document.getElementById('domainName');
                const domain = domainInput.value.trim();
                
                if (!domain) {
                    showWhoisStatus('请先输入域名', 'danger');
                    return;
                }
                
                // 验证域名格式 - 更宽松的域名格式验证
                const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.[a-zA-Z]{2,}$/;
                if (!domainRegex.test(domain)) {
                    showWhoisStatus('仅支持自动查询一级域名', 'danger');
                    return;
                }
                
                // 验证是否为一级域名（只能有一个点）
                const dotCount = domain.split('.').length - 1;
                
                if (dotCount !== 1) {
                    if (dotCount === 0) {
                        showWhoisStatus('请输入完整的域名（如：example.com）', 'danger');
                    } else {
                        showWhoisStatus('只能查询一级域名，不支持二级域名查询（检测到' + dotCount + '个点）', 'danger');
                    }
                    return;
                }
                
                // 取消之前的查询
                if (currentWhoisController) {
                    currentWhoisController.abort();
                }
                
                // 创建新的查询控制器
                currentWhoisController = new AbortController();
                
                await performWhoisQuery(domain, currentWhoisController);
            });
            
            // WHOIS清除按钮
            document.getElementById('whoisClearBtn').addEventListener('click', function() {
                // 清除域名输入框
                document.getElementById('domainName').value = '';
                
                // 清除自动填充的字段
                document.getElementById('registrar').value = '';
                document.getElementById('registrationDate').value = '';
                document.getElementById('expiryDate').value = '';
                document.getElementById('renewCycleValue').value = '1';
                document.getElementById('renewCycleUnit').value = 'year';
                
                // 清除高亮样式
                document.getElementById('registrar').classList.remove('auto-filled');
                document.getElementById('registrationDate').classList.remove('auto-filled');
                document.getElementById('expiryDate').classList.remove('auto-filled');
                document.getElementById('renewCycleValue').classList.remove('auto-filled');
                document.getElementById('renewCycleUnit').classList.remove('auto-filled');
                
                // 清除查询状态信息
                const statusDiv = document.getElementById('whoisQueryStatus');
                if (statusDiv) {
                    statusDiv.style.display = 'none';
                    statusDiv.innerHTML = '';
                }
                
                // 显示清除成功提示
                showWhoisStatus('已清除自动填充的域名信息', 'info');
            });
            
            // 续期值或单位变化时更新新到期日期
            document.getElementById('renewPeriodValue').addEventListener('input', updateNewExpiryDate);
            document.getElementById('renewPeriodUnit').addEventListener('change', updateNewExpiryDate);
            
            // 注册时间和续期周期变化时自动计算到期日期
            document.getElementById('registrationDate').addEventListener('change', calculateExpiryDate);
            document.getElementById('renewCycleValue').addEventListener('input', calculateExpiryDate);
            document.getElementById('renewCycleUnit').addEventListener('change', calculateExpiryDate);
            
            // Telegram启用状态变化
            document.getElementById('telegramEnabled').addEventListener('change', function() {
                document.getElementById('telegramSettings').style.display = this.checked ? 'block' : 'none';
            });
            
            // 静默时段开关
            document.getElementById('quietHoursEnabled').addEventListener('change', function() {
                document.getElementById('quietHoursSettings').style.display = this.checked ? 'block' : 'none';
            });
            
            // 汇总报告开关
            document.getElementById('summaryReportEnabled').addEventListener('change', function() {
                document.getElementById('summaryReportSettings').style.display = this.checked ? 'block' : 'none';
            });
            
            // 保存设置按钮
            document.getElementById('saveSettingsBtn').addEventListener('click', saveSettings);
            
            // 导出域名数据
            document.getElementById('exportDomainsBtn').addEventListener('click', async function(e) {
                e.preventDefault();
                try {
                    const response = await fetch('/api/export');
                    if (!response.ok) throw new Error('导出失败');
                    const result = await response.json();
                    if (result.success) {
                        const blob = new Blob([JSON.stringify(result.data, null, 2)], { type: 'application/json' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = 'domains-backup-' + new Date().toISOString().split('T')[0] + '.json';
                        a.click();
                        URL.revokeObjectURL(url);
                        showAlert('success', '导出成功');
                    }
                } catch (error) {
                    showAlert('danger', '导出失败: ' + error.message);
                }
            });
            
            // 导入域名数据
            document.getElementById('importDomainsBtn').addEventListener('click', function(e) {
                e.preventDefault();
                const input = document.createElement('input');
                input.type = 'file';
                input.accept = '.json';
                input.onchange = async function(event) {
                    const file = event.target.files[0];
                    if (!file) return;
                    try {
                        const text = await file.text();
                        const data = JSON.parse(text);
                        const response = await fetch('/api/import', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ data: data })
                        });
                        const result = await response.json();
                        if (result.success) {
                            showAlert('success', result.message + '（域名' + result.importedDomains + '个，分类' + result.importedCategories + '个）');
                            await loadDomains();
                        } else {
                            showAlert('danger', result.error || '导入失败');
                        }
                    } catch (error) {
                        showAlert('danger', '导入失败: ' + error.message);
                    }
                };
                input.click();
            });
            
            // 测试Telegram按钮
            document.getElementById('testTelegramBtn').addEventListener('click', testTelegram);
            
            // 域名通知设置 - 全局/自定义切换
            document.getElementById('useGlobalSettings').addEventListener('change', function() {
                document.getElementById('domainNotifySettings').style.display = this.checked ? 'none' : 'block';
            });
            
            // 窗口大小变化监听器 - 用于移动端排序修复
            let resizeTimer;
            let lastWidth = window.innerWidth;
            
            window.addEventListener('resize', function() {
                // 防抖处理，避免频繁重新渲染
                clearTimeout(resizeTimer);
                resizeTimer = setTimeout(function() {
                    const currentWidth = window.innerWidth;
                    
                    // 只有在宽度发生显著变化时才重新渲染（避免移动端滑动时地址栏显示/隐藏导致的高度变化）
                    const widthChanged = Math.abs(currentWidth - lastWidth) > 50;
                    
                    if (widthChanged) {
                        // 重新渲染域名列表以适应新的屏幕尺寸
                        renderDomainList();
                        lastWidth = currentWidth;
                    }
                }, 300); // 增加延迟时间，减少触发频率
            });
            
            // 根据注册时间和续期周期自动计算到期日期
            function calculateExpiryDate() {
                const registrationDate = document.getElementById('registrationDate').value;
                const lastRenewed = document.getElementById('lastRenewed').value;
                const renewCycleValue = parseInt(document.getElementById('renewCycleValue').value) || 1;
                const renewCycleUnit = document.getElementById('renewCycleUnit').value;
                
                if (!registrationDate) {
                    // 如果没有注册时间，清空到期日期
                    document.getElementById('expiryDate').value = '';
                    return;
                }
                
                // 如果有上次续期时间，则从上次续期时间开始计算；否则从注册时间开始计算
                const baseDate = parseDateOnly(lastRenewed || registrationDate);
                if (isNaN(baseDate.getTime())) {
                    document.getElementById('expiryDate').value = '';
                    return;
                }
                const expiryDate = new Date(baseDate);
                
                // 根据续期周期单位计算到期日期
                switch(renewCycleUnit) {
                    case 'year':
                        expiryDate.setFullYear(baseDate.getFullYear() + renewCycleValue);
                        break;
                    case 'month':
                        expiryDate.setMonth(baseDate.getMonth() + renewCycleValue);
                        break;
                    case 'day':
                        expiryDate.setDate(baseDate.getDate() + renewCycleValue);
                        break;
                }
                
                document.getElementById('expiryDate').value = formatDate(expiryDate);
            }
            
            // 监听备注文本和颜色变化
            document.getElementById('customNote').addEventListener('input', updateNotePreview);
            document.getElementById('noteColor').addEventListener('change', updateNotePreview);
            
            // 当模态框显示时初始化预览
            document.getElementById('addDomainModal').addEventListener('shown.bs.modal', function() {
                updateNotePreview();
            });
            
            // 排序选项点击事件
            document.querySelectorAll('.sort-option').forEach(option => {
                option.addEventListener('click', async function(e) {
                    e.preventDefault();
                    currentSortField = this.dataset.sort;
                    currentSortOrder = this.dataset.order;
                    await renderDomainList();
                    
                                // 不再更新排序按钮文本，只保留"域名排序"
            // 但仍然需要更新勾选状态
                    
                    // 更新勾选状态
                    document.querySelectorAll('.sort-option').forEach(opt => {
                        opt.classList.remove('active');
                    });
                    this.classList.add('active');
                });
            });
            
            // 视图模式选项点击事件
            document.querySelectorAll('.view-option').forEach(option => {
                option.addEventListener('click', function(e) {
                    const newViewMode = this.dataset.view;
                    
                    // 设置视图模式
                    viewMode = newViewMode;
                    
                    // 直接获取所有卡片详情元素
                    const allDetails = document.querySelectorAll('.domain-card .collapse');
                    
                    // 根据模式直接进行操作
                    if (newViewMode === 'expand-all') {
                        // 直接展开所有卡片
                        allDetails.forEach(detail => {
                            // 手动添加show类，强制显示
                            detail.classList.add('show');
                            detail.style.height = 'auto'; // 确保内容显示
                            detail.style.overflow = 'visible';
                            
                            // 获取父级卡片
                            const domainCard = detail.closest('.domain-card');
                            if (domainCard) {
                                // 在父级卡片中寻找toggle按钮
                                const btn = domainCard.querySelector('.toggle-details');
                                if (btn) {
                                    btn.classList.remove('collapsed');
                                    btn.setAttribute('aria-expanded', 'true');
                                }
                                // 添加展开状态类，使域名可以换行显示
                                domainCard.classList.add('expanded');
                            }
                        });
                        
                        // 高亮"全部展开"按钮
                        document.querySelectorAll('.view-option').forEach(btn => {
                            if (btn.dataset.view === 'expand-all') {
                                btn.classList.remove('btn-outline-info');
                                btn.classList.add('btn-info');
                            } else {
                                btn.classList.add('btn-outline-info');
                                btn.classList.remove('btn-info');
                            }
                        });
                    } else if (newViewMode === 'collapse-all' || newViewMode === 'auto-collapse') {
                        // 直接折叠所有卡片
                        allDetails.forEach(detail => {
                            // 手动移除show类，强制隐藏
                            detail.classList.remove('show');
                            detail.style.height = '0px'; // 强制隐藏高度
                            detail.style.overflow = 'hidden';
                            
                            // 获取父级卡片
                            const domainCard = detail.closest('.domain-card');
                            if (domainCard) {
                                // 在父级卡片中寻找toggle按钮
                                const btn = domainCard.querySelector('.toggle-details');
                                if (btn) {
                                    btn.classList.add('collapsed');
                                    btn.setAttribute('aria-expanded', 'false');
                                }
                                // 移除展开状态类，恢复省略号显示
                                domainCard.classList.remove('expanded');
                            }
                        });
                        
                        // 高亮"全部折叠"按钮
                        document.querySelectorAll('.view-option').forEach(btn => {
                            if (btn.dataset.view === 'collapse-all') {
                                btn.classList.remove('btn-outline-info');
                                btn.classList.add('btn-info');
                            } else {
                                btn.classList.add('btn-outline-info');
                                btn.classList.remove('btn-info');
                            }
                        });
                    }
                });
            });
            
            // 添加点击空白处折叠卡片的功能
            document.addEventListener('click', function(e) {
                // 检查是否处于"折叠"模式
                const collapseButton = document.querySelector('.view-option[data-view="collapse-all"]');
                if (collapseButton && collapseButton.classList.contains('btn-info')) {
                    // 确保点击的是空白处，而不是卡片内部或其他功能按钮
                    if (
                        !e.target.closest('.domain-card') && 
                        !e.target.closest('.btn') && 
                        !e.target.closest('.modal') && 
                        !e.target.closest('.navbar') &&
                        !e.target.closest('.page-header') &&
                        !e.target.closest('.dropdown-menu')
                    ) {
                        // 获取所有展开的卡片
                        const expandedCards = document.querySelectorAll('.domain-card .collapse.show');
                        
                        // 折叠所有展开的卡片
                        expandedCards.forEach(detail => {
                            // 使用Bootstrap的collapse方法实现平滑的折叠动画
                            const bsCollapse = bootstrap.Collapse.getInstance(detail);
                            if (bsCollapse) {
                                bsCollapse.hide();
                            }
                            
                            // 获取父级卡片
                            const domainCard = detail.closest('.domain-card');
                            if (domainCard) {
                                // 监听折叠完成事件，移除展开状态类
                                detail.addEventListener('hidden.bs.collapse', function() {
                                    // 移除展开状态类，恢复省略号显示
                                    domainCard.classList.remove('expanded');
                                }, {once: true}); // 只执行一次
                                
                                // 在父级卡片中寻找toggle按钮并更新状态
                                const btn = domainCard.querySelector('.toggle-details');
                                if (btn) {
                                    btn.classList.add('collapsed');
                                    btn.setAttribute('aria-expanded', 'false');
                                }
                            }
                        });
                    }
                }
            });
            
            // 初始加载时设置默认排序选项
            const defaultSortOption = document.querySelector('.sort-option[data-sort="' + currentSortField + '"][data-order="' + currentSortOrder + '"]');
            if (defaultSortOption) {
                // 不再更新排序按钮文本，保持"域名排序"
                
                // 设置默认选项为激活状态
                defaultSortOption.classList.add('active');
            } else {
                // 如果找不到匹配的选项，默认选择按剩余天数升序
                const daysLeftAscOption = document.querySelector('.sort-option[data-sort="daysLeft"][data-order="asc"]');
                if (daysLeftAscOption) {
                    daysLeftAscOption.classList.add('active');
                    currentSortField = 'daysLeft';
                    currentSortOrder = 'asc';
                }
            }
            
            // 表头排序点击事件
            document.addEventListener('click', async function(e) {
                if (e.target.tagName === 'TH') {
                    const field = e.target.dataset.sort;
                    if (field) {
                        if (currentSortField === field) {
                            // 切换排序顺序
                            currentSortOrder = currentSortOrder === 'asc' ? 'desc' : 'asc';
                        } else {
                            currentSortField = field;
                            currentSortOrder = 'asc';
                        }
                        await renderDomainList();
                    }
                }
            });
        }
        
        // 自定义备注颜色预览函数
        function updateNotePreview() {
            const noteText = document.getElementById('customNote').value.trim();
            const noteColor = document.getElementById('noteColor').value;
            const notePreview = document.getElementById('notePreview');
            
            if (noteText) {
                // 更新预览文字和显示状态
                notePreview.textContent = noteText;
                notePreview.style.display = 'inline-block';
                
                // 移除所有颜色类但保留基本样式
                notePreview.className = 'text-info note-preview';
                // 添加选中的颜色类
                notePreview.classList.add(noteColor);
                
                // 使用内联样式强制设置颜色
                const colorMap = {
                    'tag-blue': '#3B82F6',
                    'tag-green': '#10B981',
                    'tag-red': '#EF4444',
                    'tag-yellow': '#F59E0B',
                    'tag-purple': '#8B5CF6',
                    'tag-pink': '#EC4899',
                    'tag-indigo': '#6366F1',
                    'tag-gray': '#6B7280'
                };
                notePreview.style.backgroundColor = colorMap[noteColor] || '#3B82F6';
            } else {
                notePreview.style.display = 'none';
            }
        }
        
        // 加载所有域名
        async function loadDomains() {
            // 先尝试显示加载状态，但不阻止后续操作
            try {
                showDomainLoadingState();
            } catch (loadingError) {
                console.log('显示加载状态失败:', loadingError.message);
            }
            
            try {
                const response = await fetch('/api/domains');
                
                if (!response.ok) {
                    throw new Error('获取域名列表失败: ' + response.status);
                }
                
                domains = await response.json();
                
                // 确保DOM元素已加载后再渲染
                setTimeout(async () => {
                    await renderDomainList();
                }, 100);
                
                return domains; // 返回加载的域名数据
            } catch (error) {
                showAlert('danger', '加载域名列表失败: ' + error.message);
                throw error;
            }
        }
        
        // 显示域名加载中的状态
        function showDomainLoadingState() {
            // 使用document.querySelector作为备选方法
            const domainListContainer = document.getElementById('domainListContainer') || document.querySelector('#domainListContainer');
            
            if (!domainListContainer) {
                return;
            }
            
            try {
                // 创建骨架屏
                domainListContainer.innerHTML = 
                    '<div class="col-md-6 col-lg-4 domain-column px-1-5">' +
                        generateSkeletonCard() +
                        generateSkeletonCard() +
                    '</div>' +
                    '<div class="col-md-6 col-lg-4 domain-column px-1-5">' +
                        generateSkeletonCard() +
                        generateSkeletonCard() +
                    '</div>' +
                    '<div class="col-md-6 col-lg-4 domain-column px-1-5">' +
                        generateSkeletonCard() +
                        generateSkeletonCard() +
                    '</div>';
            } catch (error) {
                console.log('骨架屏设置失败:', error.message);
            }
        }
        
        // 生成骨架屏卡片
        function generateSkeletonCard() {
            return '<div class="domain-card skeleton-card mb-3">' +
                '<div class="domain-header skeleton-header">' +
                    '<div class="skeleton-text-lg"></div>' +
                    '<div class="skeleton-text-sm"></div>' +
                '</div>' +
                '<div class="domain-body">' +
                    '<div class="skeleton-text"></div>' +
                    '<div class="skeleton-text"></div>' +
                    '<div class="skeleton-progress"></div>' +
                '</div>' +
            '</div>';
        }
        
        // 加载Telegram配置
        async function loadTelegramConfig() {
            try {
                const response = await fetch('/api/telegram/config');
                if (!response.ok) throw new Error('获取Telegram配置失败');
                
                telegramConfig = await response.json();
                
                // 更新表单
                document.getElementById('telegramEnabled').checked = telegramConfig.enabled;
                document.getElementById('telegramSettings').style.display = telegramConfig.enabled ? 'block' : 'none';
                document.getElementById('notifyDays').value = telegramConfig.notifyDays || 30;
                
                // 加载静默时段配置
                document.getElementById('quietHoursEnabled').checked = telegramConfig.quietHoursEnabled || false;
                document.getElementById('quietHoursSettings').style.display = telegramConfig.quietHoursEnabled ? 'block' : 'none';
                document.getElementById('quietHoursStart').value = telegramConfig.quietHoursStart || '23:00';
                document.getElementById('quietHoursEnd').value = telegramConfig.quietHoursEnd || '08:00';
                
                // 加载汇总报告配置
                document.getElementById('summaryReportEnabled').checked = telegramConfig.summaryReportEnabled || false;
                document.getElementById('summaryReportSettings').style.display = telegramConfig.summaryReportEnabled ? 'block' : 'none';
                document.getElementById('summaryReportFrequency').value = telegramConfig.summaryReportFrequency || 'weekly';
                document.getElementById('tieredReminderEnabled').checked = telegramConfig.tieredReminderEnabled !== false;
                
                // 处理聊天ID的显示
                if (telegramConfig.chatIdFromEnv) {
                    // 如果聊天ID来自环境变量，显示固定文本
                    document.getElementById('telegramChatId').value = '';
                    document.getElementById('telegramChatId').placeholder = '已通过环境变量配置';
                    document.getElementById('telegramChatId').disabled = false; // 允许用户编辑
                } else {
                    // 显示用户设置的聊天ID
                    document.getElementById('telegramChatId').value = telegramConfig.chatId || '';
                    document.getElementById('telegramChatId').placeholder = '如已在环境变量中配置则可留空';
                    document.getElementById('telegramChatId').disabled = false;
                }
                
                // 处理Token的显示
                if (telegramConfig.tokenFromEnv) {
                    // 如果Token来自环境变量，显示固定文本
                    document.getElementById('telegramToken').value = '';
                    document.getElementById('telegramToken').placeholder = '已通过环境变量配置';
                    document.getElementById('telegramToken').disabled = false; // 允许用户编辑
                } else {
                    // Token 不再回显；留空保存表示保持原值
                    document.getElementById('telegramToken').value = '';
                    document.getElementById('telegramToken').placeholder = telegramConfig.hasToken ? '已配置（留空保持不变）' : '请输入 Bot Token';
                    document.getElementById('telegramToken').disabled = false;
                }
            } catch (error) {
                console.log('Telegram配置加载失败:', error.message);
            }
        }
        
        // 保存设置
        async function saveSettings() {
            const enabled = document.getElementById('telegramEnabled').checked;
            const botToken = document.getElementById('telegramToken').value;
            const chatId = document.getElementById('telegramChatId').value;
            const notifyDays = parseInt(document.getElementById('notifyDays').value) || 30;
            const quietHoursEnabled = document.getElementById('quietHoursEnabled').checked;
            const quietHoursStart = document.getElementById('quietHoursStart').value || '23:00';
            const quietHoursEnd = document.getElementById('quietHoursEnd').value || '08:00';
            const summaryReportEnabled = document.getElementById('summaryReportEnabled').checked;
            const summaryReportFrequency = document.getElementById('summaryReportFrequency').value || 'weekly';
            const tieredReminderEnabled = document.getElementById('tieredReminderEnabled').checked;
            
            try {
                const response = await fetch('/api/telegram/config', {
                    headers: { 'Content-Type': 'application/json' },
                    method: 'POST',
                    body: JSON.stringify({
                        enabled, botToken, chatId, notifyDays,
                        quietHoursEnabled, quietHoursStart, quietHoursEnd,
                        summaryReportEnabled, summaryReportFrequency,
                        tieredReminderEnabled
                    })
                });
                
                if (!response.ok) {
                    try {
                        const error = await response.json();
                        throw new Error(error.error || '保存设置失败');
                    } catch (jsonError) {
                        // 如果响应不是JSON格式，直接使用状态文本
                        throw new Error('保存设置失败: ' + response.statusText);
                    }
                }
                
                telegramConfig = await response.json();
                showAlert('success', '设置保存成功');
                
                // 关闭模态框
                bootstrap.Modal.getInstance(document.getElementById('settingsModal')).hide();
            } catch (error) {
                showAlert('danger', error.message);
            }
        }
        
        // 测试Telegram通知
        async function testTelegram() {
            const testResult = document.getElementById('testResult');
            testResult.textContent = '发送中...';
            testResult.className = 'ms-2 text-info';
            
            try {
                const response = await fetch('/api/telegram/test', {
                    method: 'POST'
                });
                
                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(error.error || '测试失败');
                }
                
                const result = await response.json();
                testResult.textContent = '测试成功！请检查Telegram是否收到消息';
                testResult.className = 'ms-2 telegram-test-success';
            } catch (error) {
                testResult.textContent = '测试失败: ' + error.message;
                testResult.className = 'ms-2 text-danger';
            }
        }
        
        // 搜索和筛选状态
        let searchKeyword = '';
        let statusFilterValue = 'all';
        let categoryFilterValue = 'all';
        
        // 渲染域名列表
        async function renderDomainList() {
            // 更新总域名数量统计
            const totalDomainCountElement = document.getElementById('totalDomainCount');
            if (totalDomainCountElement) {
                totalDomainCountElement.textContent = '(' + domains.length + ')';
            }
            
            // 计算并更新统计卡片
            let expiringSoonCount = 0;
            let expiredCount = 0;
            const costByCurrency = {};
            domains.forEach(domain => {
                const daysLeft = daysLeftFromDate(domain.expiryDate);
                if (daysLeft <= 0) expiredCount++;
                else if (daysLeft <= 30) expiringSoonCount++;
                const priceInfo = getAnnualPriceInfo(domain.price);
                if (priceInfo && priceInfo.value > 0) {
                    costByCurrency[priceInfo.currency] = (costByCurrency[priceInfo.currency] || 0) + priceInfo.value;
                }
            });
            
            const statsContainer = document.getElementById('statsContainer');
            if (statsContainer) {
                statsContainer.style.display = 'flex';
                document.getElementById('statTotalDomains').textContent = domains.length;
                document.getElementById('statExpiringSoon').textContent = expiringSoonCount;
                document.getElementById('statExpired').textContent = expiredCount;
                document.getElementById('statTotalCost').textContent = formatCostSummary(costByCurrency);
            }
            
            // 应用搜索和筛选
            let filteredDomains = domains;
            if (searchKeyword) {
                const keyword = searchKeyword.toLowerCase();
                filteredDomains = filteredDomains.filter(d => d.name.toLowerCase().includes(keyword));
            }
            if (statusFilterValue !== 'all') {
                filteredDomains = filteredDomains.filter(domain => {
                    const daysLeft = daysLeftFromDate(domain.expiryDate);
                    if (statusFilterValue === 'expired') return daysLeft <= 0;
                    if (statusFilterValue === 'expiring') return daysLeft > 0 && daysLeft <= 30;
                    if (statusFilterValue === 'normal') return daysLeft > 30;
                    return true;
                });
            }
            if (categoryFilterValue !== 'all') {
                filteredDomains = filteredDomains.filter(d => d.categoryId === categoryFilterValue);
            }
            
            // 获取domainListContainer
            const domainListContainer = document.getElementById('domainListContainer');
            if (!domainListContainer) {
                return;
            }
            
            if (domains.length === 0) {
                // 显示无域名记录提示
                domainListContainer.innerHTML = '<div class="col-12"><div class="alert alert-info">暂无域名记录，请点击右上角按钮添加域名。</div></div>';
                return;
            }
            
            if (filteredDomains.length === 0) {
                domainListContainer.innerHTML = '<div class="col-12"><div class="alert alert-warning">没有符合筛选条件的域名，请调整搜索或筛选条件。</div></div>';
                return;
            }
            
            // 清空容器
            domainListContainer.innerHTML = '';
            
            // 获取全局通知设置
            const globalNotifyDays = telegramConfig.notifyDays || 30;
            
            // 计算每个域名的剩余天数
            domains.forEach(domain => {
                domain.daysLeft = daysLeftFromDate(domain.expiryDate);
            });
            
            // 按照指定字段和顺序排序
            sortDomains(domains, currentSortField, currentSortOrder);
            
            // 使用本地分类数据，如果为空则从API获取
            let categoryList = categories.length > 0 ? categories : [];
            if (categoryList.length === 0) {
                try {
                    const response = await fetch('/api/categories');
                    if (response.ok) {
                        categoryList = await response.json();
                        // 同步到全局变量
                        categories = categoryList;
                    }
                } catch (error) {
                    // 如果获取分类失败，创建默认分类
                    categoryList = [{
                        id: 'default',
                        name: '默认分类',
                        description: '未指定分类的域名',
                        order: 0,
                        isDefault: true
                    }];
                    // 同步到全局变量
                    categories = categoryList;
                }
            }
                
                // 按分类分组域名
    const domainGroups = {};
    
    // 初始化所有分类组
    categoryList.forEach(category => {
        domainGroups[category.id] = {
            id: category.id,  // 添加ID字段
            name: category.name,
            description: category.description,
            domains: [],
            order: category.order,
            isDefault: category.isDefault
        };
    });
    
    // 将域名分配到不同的分组
    filteredDomains.forEach(domain => {
        // 确保向后兼容：如果域名没有categoryId，根据是否有注册商信息决定分类
        if (!domain.categoryId) {
            if (domain.registrar && domain.registrar.trim() !== '') {
                // 如果有注册商但没有分类，先保持原有的注册商分组逻辑，但标记为需要迁移
                domain.categoryId = 'default';
            } else {
                // 没有注册商信息的域名放入默认分类
                domain.categoryId = 'default';
            }
        }
        
        // 将域名添加到对应分类，如果分类不存在则放入默认分类
        const categoryId = domain.categoryId || 'default';
        if (domainGroups[categoryId]) {
            domainGroups[categoryId].domains.push(domain);
        } else {
            domainGroups['default'].domains.push(domain);
        }
    });
            
            // 处理域名分组
            const renderGroup = (categoryData) => {
                // 如果该分组没有域名，跳过（但默认分类有域名时才显示）
                if (categoryData.domains.length === 0 && categoryData.isDefault) return;
                
                const groupName = categoryData.name;
                const groupDomains = categoryData.domains;
                
                // 创建分类容器，用于包含标题和卡片
                const groupContainer = document.createElement('div');
                groupContainer.className = 'domain-group-container'; // 移除mb-4类，使用CSS中定义的margin
                domainListContainer.appendChild(groupContainer);
                
                // 创建分类标题行
                const categoryRow = document.createElement('div');
                categoryRow.className = 'row'; // 移除额外的margin类
                categoryRow.innerHTML = 
                    '<div class="col-12 px-1-5">' + /* 添加与卡片列相同的内边距类 */
                        '<div class="category-header">' +
                            '<h5 class="category-title">' + groupName + ' <span class="count-badge">(' + groupDomains.length + ')</span></h5>' +
                        '</div>' +
                    '</div>';
                groupContainer.appendChild(categoryRow);
                
                // 创建域名卡片行容器
                const domainsRow = document.createElement('div');
                domainsRow.className = 'row g-2';
                groupContainer.appendChild(domainsRow);
                
                // 创建三列布局
                const column1 = document.createElement('div');
                const column2 = document.createElement('div');
                const column3 = document.createElement('div');
                column1.className = 'col-md-6 col-lg-4 domain-column px-1-5';
                column2.className = 'col-md-6 col-lg-4 domain-column px-1-5';
                column3.className = 'col-md-6 col-lg-4 domain-column px-1-5';
                domainsRow.appendChild(column1);
                domainsRow.appendChild(column2);
                domainsRow.appendChild(column3);
                
                // 如果分类下没有域名，显示提示信息
                if (groupDomains.length === 0) {
                    const emptyMessage = document.createElement('div');
                    emptyMessage.className = 'col-12 empty-state-container';
                    emptyMessage.innerHTML = 
                        '<div class="text-center py-3 rounded" style="background: rgba(255, 255, 255, 0.15); border: 1px solid rgba(255, 255, 255, 0.3); color: rgba(255, 255, 255, 0.9); display: table; width: 100%; height: 160px;">' +
                            '<div style="display: table-cell; vertical-align: middle; width: 100%;">' +
                                '<i class="iconfont icon-folder-open" style="font-size: 32px; opacity: 0.6; display: block; margin-bottom: 10px;"></i>' +
                                '<p class="mb-1 small">该分类下暂无域名</p>' +
                                '<small class="opacity-75" style="display: block; margin-bottom: 15px;">在此分类下添加域名</small>' +
                                '<button class="btn btn-primary btn-sm add-domain-to-category" data-category-id="' + categoryData.id + '" data-category-name="' + categoryData.name + '">' +
                                    '<i class="iconfont icon-jia" style="color: white;"></i> <span style="color: white;">添加域名</span>' +
                                '</button>' +
                            '</div>' +
                        '</div>';
                    domainsRow.appendChild(emptyMessage);
                    return; // 跳过域名卡片创建
                }
                
                // 为每个域名创建卡片，并按列分配
                groupDomains.forEach((domain, index) => {
                    try {
                    // 检测屏幕尺寸，决定分配策略
                    let columnIndex;
                    const isMobile = window.innerWidth < 768; // Bootstrap的md断点
                    
                    if (isMobile) {
                        // 移动端：所有域名都放在第一列，保持排序顺序
                        columnIndex = 0;
                    } else {
                        // PC端：按列分配，轮询分配到各列
                        columnIndex = index % 3;
                    }
                    
                    const targetColumn = columnIndex === 0 ? column1 : (columnIndex === 1 ? column2 : column3);
                    // 创建卡片容器
                    const domainCard = document.createElement('div');
                    domainCard.className = 'mb-2'; // 简化类名，不再需要列类
                    
                    const daysLeft = domain.daysLeft;
                    
                    // 确保通知设置存在
                    if (!domain.notifySettings) {
                        domain.notifySettings = { useGlobalSettings: true, enabled: true, notifyDays: 30 };
                    }
                    
                    // 获取该域名的通知设置
                    const notifySettings = domain.notifySettings;
                    // 如果使用全局设置，使用全局通知天数
                    const notifyDays = notifySettings.useGlobalSettings ? globalNotifyDays : notifySettings.notifyDays;
                    
                    // 状态标签逻辑
                    let statusClass = 'safe';
                    let statusText = '<i class="iconfont icon-circle-check"></i> 正常';
                    let statusBadge = 'success';
                    
                    // 进度条颜色逻辑（先初始化，后面根据百分比设置）
                    let progressColor = 'rgba(0, 255, 76, 0.9)'; // 默认绿色
                    
                    // 设置状态标签
                    if (daysLeft <= 0) {
                        statusClass = 'expired';
                        statusText = '<i class="iconfont icon-triangle-exclamation"></i> 已过期';
                        statusBadge = 'danger';
                    } else if (daysLeft <= 30) {  // 修改为固定30天，按需求调整
                        statusClass = 'warning';
                        statusText = '<i class="iconfont icon-bullhorn"></i> 即将到期';
                        statusBadge = 'warning';
                    }
                    
                    // 计算域名有效期的百分比进度
                    let progressPercent = 0;
                    
                    // 获取域名的续期周期设置，如果没有则使用默认值（1年）
                    let cycleDays = 365; // 默认为1年
                    
                    if (domain.renewCycle) {
                        // 根据续期周期单位计算天数
                        switch(domain.renewCycle.unit) {
                            case 'year':
                                cycleDays = domain.renewCycle.value * 365;
                                break;
                            case 'month':
                                // 更精确地计算月份的实际天数
                                if (domain.renewCycle.value === 1) {
                                    const currentDate = new Date(domain.expiryDate);
                                    const nextMonth = new Date(currentDate);
                                    nextMonth.setMonth(nextMonth.getMonth() + 1);
                                    cycleDays = Math.round((nextMonth - currentDate) / (1000 * 60 * 60 * 24));
                                } else {
                                    const currentDate = new Date(domain.expiryDate);
                                    const futureDate = new Date(currentDate);
                                    futureDate.setMonth(futureDate.getMonth() + domain.renewCycle.value);
                                    cycleDays = Math.round((futureDate - currentDate) / (1000 * 60 * 60 * 24));
                                }
                                break;
                            case 'day':
                                cycleDays = domain.renewCycle.value;
                                break;
                            default:
                                cycleDays = 365;
                        }
                    }
                    
                    // 简化进度条计算逻辑
                    if (daysLeft <= 0) {
                        // 已过期域名，但如果有lastRenewed字段，说明已续期
                        if (domain.lastRenewed) {
                            const today = new Date();
                            const newDaysLeft = daysLeftFromDate(domain.expiryDate);
                            
                            if (newDaysLeft >= cycleDays) {
                                progressPercent = 100;
                            } else {
                                // 使用精确计算，四舍五入后取整数位
                                progressPercent = Math.round((newDaysLeft / cycleDays) * 100);
                            }
                        } else {
                            progressPercent = 0;
                        }
                    } else {
                        // 未过期域名
                        if (daysLeft >= cycleDays) {
                            progressPercent = 100;
                        } else {
                            // 使用精确计算，四舍五入后取整数位
                            progressPercent = Math.round((daysLeft / cycleDays) * 100);
                        }
                    }
                    
                    // 确保进度百分比在0-100范围内
                    if (progressPercent < 0) progressPercent = 0;
                    if (progressPercent > 100) progressPercent = 100;
                    
                    // 根据百分比设置进度条颜色
                    if (progressPercent < 10) {
                        progressColor = 'rgba(231, 18, 64, 0.9)'; // 小于10%显示红色
                    } else if (progressPercent < 30) {
                        progressColor = 'rgba(255, 208, 0, 0.9)'; // 10%-30%显示黄色
                    } else {
                        progressColor = 'rgba(0, 255, 76, 0.9)'; // 大于30%显示绿色
                    }
                    
                    // 创建圆环进度条样式
                    let progressCircleHtml = '';
                    
                    // 使用SVG实现圆环进度条
                    const radius = 36; // 再次增加圆环半径
                    const circumference = 2 * Math.PI * radius; // 圆环周长
                    const offset = circumference - (progressPercent / 100) * circumference; // 计算偏移量
                    
                    // 创建SVG圆环进度条，增加SVG尺寸
                    const svgSize = 85; // 再次增加SVG容器大小
                    const svgCenter = svgSize / 2; // 居中
                    
                    // SVG圆环和百分比分开处理
                    const percentText = progressPercent + '%';
                    
                    if (daysLeft <= 0) {
                        // 已过期域名显示简化的进度条，但保留0%文本
                        progressCircleHtml = 
                            '<div style="position:relative; width:' + svgSize + 'px; height:' + svgSize + 'px;">' +
                            '<svg class="progress-ring" width="' + svgSize + '" height="' + svgSize + '" viewBox="0 0 ' + svgSize + ' ' + svgSize + '">' +
                            '<circle class="progress-ring-circle-bg" stroke="#f5f5f5" stroke-width="6" fill="transparent" r="' + radius + '" cx="' + svgCenter + '" cy="' + svgCenter + '"/>' +
                            '</svg>' +
                            '<div style="position:absolute; top:0; left:0; right:0; bottom:0; display:flex; align-items:center; justify-content:center; z-index:9999;">' +
                            '<span class="progress-percent-text">0%</span>' +
                            '</div>' +
                            '</div>';
                    } else {
                        // 正常域名显示完整进度条
                        progressCircleHtml = 
                            '<div style="position:relative; width:' + svgSize + 'px; height:' + svgSize + 'px;">' +
                            '<svg class="progress-ring" width="' + svgSize + '" height="' + svgSize + '" viewBox="0 0 ' + svgSize + ' ' + svgSize + '">' +
                            '<circle class="progress-ring-circle-bg" stroke="#f5f5f5" stroke-width="6" fill="transparent" r="' + radius + '" cx="' + svgCenter + '" cy="' + svgCenter + '"/>' +
                            '<circle class="progress-ring-circle" stroke="' + progressColor + '" stroke-width="6" fill="transparent" ' +
                            'stroke-dasharray="' + circumference + ' ' + circumference + '" ' +
                            'style="stroke-dashoffset:' + offset + 'px;" ' +
                            'r="' + radius + '" cx="' + svgCenter + '" cy="' + svgCenter + '"/>' +
                            '</svg>' +
                            '<div style="position:absolute; top:0; left:0; right:0; bottom:0; display:flex; align-items:center; justify-content:center; z-index:9999;">' +
                            '<span class="progress-percent-text">' + percentText + '</span>' +
                            '</div>' +
                            '</div>';
                    }
                    
                    // 准备通知信息和上次续期信息
                    let infoHtml = '';
                    
                    // 添加通知信息
                    if (notifySettings.enabled) {
                        const effectiveNotifyDays = notifySettings.useGlobalSettings ? globalNotifyDays : notifySettings.notifyDays;
                        const notifyLabel = notifySettings.useGlobalSettings ? '全局通知: ' : '自定义通知: ';
                        infoHtml += '<small class="text-white d-inline-block me-3">' + 
                            notifyLabel + effectiveNotifyDays + '天' + 
                            '</small>';
                    } else {
                        infoHtml += '<small class="text-white d-inline-block me-3">通知已禁用</small>';
                    }
                    
                    // 添加上次续期信息
                    if (domain.lastRenewed) {
                        infoHtml += '<small class="text-white d-inline-block">上次续期: ' + formatDate(domain.lastRenewed) + '</small>';
                    }
                    
                    // 生成价格信息HTML
                    let priceHtml = '';
                    if (domain.price && domain.price.value !== null && domain.price.value !== undefined && domain.price.value !== '') {
                        priceHtml = ' <span class="text-white-50">(' + escapeHtml(domain.price.currency) + Number(domain.price.value) + 
                        '/' + (domain.price.unit === 'year' ? '年' : domain.price.unit === 'month' ? '月' : '日') + 
                        ')</span>';
                    }
                    
                                    const cardHtml = '<div class="card domain-card ' + statusClass + ' mb-2" data-domain-id="' + escapeHtml(domain.id) + '">' +
                '<div class="card-header">' +
                '<span class="status-dot ' + statusClass + '"></span>' +
                '<div class="domain-header">' +
                (domain.customNote && domain.customNote.trim() !== '' ? 
                    // 有备注时的布局 - 标签在域名下方
                    '<div class="domain-name-container" style="display: flex; flex-direction: column; justify-content: flex-start; height: 100%;">' +
                    '<h5 class="mb-0 domain-title" style="word-break: break-all;"><span class="domain-text" style="line-height: var(--domain-line-height);">' + escapeHtml(domain.name) + '</span></h5>' +
                    '<div class="spacer" style="height: var(--domain-note-spacing);"></div>' +
                    '<div class="domain-meta">' +
                                                    '<span class="text-info ' + getNoteColorClass(domain.noteColor) + '" style="background-color: ' + 
                                (domain.noteColor === 'tag-blue' ? '#3B82F6' : 
                                domain.noteColor === 'tag-green' ? '#10B981' :
                                domain.noteColor === 'tag-red' ? '#EF4444' : 
                                domain.noteColor === 'tag-yellow' ? '#F59E0B' :
                                domain.noteColor === 'tag-purple' ? '#8B5CF6' :
                                domain.noteColor === 'tag-pink' ? '#EC4899' :
                                domain.noteColor === 'tag-indigo' ? '#6366F1' :
                                domain.noteColor === 'tag-gray' ? '#6B7280' : '#3B82F6') + 
                                ' !important">' + escapeHtml(domain.customNote) + '</span>' +
                    '</div>' +
                    '</div>'
                    : 
                    // 无备注时的布局 - 保持与有备注布局相同的结构，只是没有备注标签
                    '<div class="domain-name-container" style="display: flex; flex-direction: column; justify-content: flex-start; height: 100%;">' +
                    '<h5 class="mb-0 domain-title" style="word-break: break-all;"><span class="domain-text" style="line-height: var(--domain-line-height);">' + escapeHtml(domain.name) + '</span></h5>' +
                    '<div class="spacer" style="height: var(--domain-note-spacing);"></div>' +
                    '<div class="domain-meta"></div>' +
                    '</div>'
                ) +
                '</div>' +
                        '<div class="domain-status">' +
                        '<span class="badge bg-' + statusBadge + '">' + statusText + '</span>' +
                        '<button class="btn btn-sm btn-link toggle-details" data-bs-toggle="collapse" data-bs-target="#details-' + escapeHtml(domain.id) + '" aria-expanded="true" aria-controls="details-' + escapeHtml(domain.id) + '">' +
                        '<span class="toggle-icon-container">' +
                        '<i class="iconfont icon-angle-up toggle-icon"></i>' +
                        '</span>' +
                        '</button>' +
                        '</div>' +
                        '</div>' +
                        '<div class="collapse show" id="details-' + escapeHtml(domain.id) + '">' +
                        '<div class="card-body pb-2">' +
                        '<div class="d-flex justify-content-between align-items-start mb-2" style="position: relative;">' +
                        '<div class="flex-grow-1" style="padding-right: 95px; min-width: 0;">' +
                        (domain.registrar ? '<p class="card-text mb-1" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap; width: 100%; display: block;"><i class="iconfont icon-house-chimney"></i><strong>注册厂商:</strong> ' + escapeHtml(domain.registrar) + '</p>' : '') +
                        (domain.registrationDate ? '<p class="card-text mb-1 text-nowrap" style="overflow: hidden; text-overflow: ellipsis;"><i class="iconfont icon-calendar-days"></i><strong>注册时间:</strong>' + formatDate(domain.registrationDate) + '</p>' : '') +
                        '<p class="card-text mb-1 text-nowrap" style="overflow: hidden; text-overflow: ellipsis;"><i class="iconfont icon-rili"></i><strong>到期日期:</strong>' + formatDate(domain.expiryDate) + '</p>' +
                        '<p class="card-text mb-1 text-nowrap" style="overflow: hidden; text-overflow: ellipsis;"><i class="iconfont icon-repeat"></i><strong>续期周期:</strong>' + 
                        (domain.renewCycle ? domain.renewCycle.value + ' ' + 
                        (domain.renewCycle.unit === 'year' ? '年' : 
                         domain.renewCycle.unit === 'month' ? '月' : '天') : '1 年') + 
                        priceHtml + '</p>' +
                        '<p class="card-text mb-0 text-nowrap" style="overflow: hidden; text-overflow: ellipsis;"><i class="iconfont icon-hourglass-start"></i><strong>剩余天数:</strong>' + (daysLeft > 0 ? daysLeft + ' 天 <span class="text-white-50">(' + formatDaysToYMD(daysLeft) + ')</span>' : '已过期') + '</p>' +
                        '</div>' +
                        '<div class="progress-circle-container">' +
                        '<div class="progress-circle">' +
                        progressCircleHtml +
                        '</div>' +
                        '</div>' +
                        '</div>' +
                        (infoHtml ? '<div class="domain-info mb-2">' + infoHtml + '</div>' : '') +
                        '<div class="domain-actions">' +
                        '<button class="btn btn-sm btn-primary edit-domain" data-id="' + escapeHtml(domain.id) + '" title="编辑域名"><i class="iconfont icon-pencil"></i> 编辑</button>' +
                        '<button class="btn btn-sm btn-success renew-domain" data-id="' + escapeHtml(domain.id) + '" data-name="' + escapeHtml(domain.name) + '" data-expiry="' + escapeHtml(domain.expiryDate) + '" title="续期域名"><i class="iconfont icon-arrows-rotate"></i> 续期</button>' +
                        '<button class="btn btn-sm btn-secondary whois-query-domain" data-domain="' + escapeHtml(domain.name) + '" title="WHOIS查询"><i class="iconfont icon-search"></i> 查询</button>' +
                        '<button class="btn btn-sm btn-info test-domain-notify" data-id="' + escapeHtml(domain.id) + '" title="测试通知"><i class="iconfont icon-paper-plane"></i> 测试</button>' +
                        (getSafeHref(domain.renewLink) ? 
                        '<a href="' + getSafeHref(domain.renewLink) + '" target="_blank" rel="noopener noreferrer" class="btn btn-sm btn-warning" title="前往续期页面"><i class="iconfont icon-link"></i> 链接</a>' : 
                        '<button class="btn btn-sm btn-secondary" disabled title="未设置续期链接"><i class="iconfont icon-link"></i> 链接</button>') +
                        '<button class="btn btn-sm btn-danger delete-domain" data-id="' + escapeHtml(domain.id) + '" data-name="' + escapeHtml(domain.name) + '" title="删除域名"><i class="iconfont icon-shanchu"></i> 删除</button>' +
                        '</div>' +
                        '</div>' +
                        '</div>' +
                        '</div>';
                    domainCard.innerHTML = cardHtml;
                    
                    // 将卡片添加到对应的列中
                    targetColumn.appendChild(domainCard);
                    } catch (cardErr) {
                        console.error('创建域名卡片失败:', domain?.name, cardErr.message, cardErr.stack);
                    }
                });
            };
            
                // 按分类顺序渲染域名分组
    const sortedCategories = Object.values(domainGroups).sort((a, b) => a.order - b.order);
    
    // 按order顺序渲染所有分类（包括默认分类）
    sortedCategories.forEach(category => {
        try {
            renderGroup(category);
        } catch (e) {
            console.error('渲染分类失败:', category.name, e.message, e.stack);
            const errDiv = document.createElement('div');
            errDiv.className = 'alert alert-danger';
            errDiv.textContent = '渲染分类"' + category.name + '"失败: ' + e.message;
            domainListContainer.appendChild(errDiv);
        }
    });
            
            // 添加事件监听器
            document.querySelectorAll('.edit-domain').forEach(button => {
                button.addEventListener('click', () => editDomain(button.dataset.id));
            });
            
            document.querySelectorAll('.delete-domain').forEach(button => {
                button.addEventListener('click', () => showDeleteModal(button.dataset.id, button.dataset.name));
            });
            
            // 分类下添加域名按钮事件
            document.querySelectorAll('.add-domain-to-category').forEach(button => {
                button.addEventListener('click', async () => {
                    const categoryId = button.getAttribute('data-category-id');
                    await openAddDomainModal(categoryId);
                });
            });
            
            document.querySelectorAll('.renew-domain').forEach(button => {
                button.addEventListener('click', () => showRenewModal(button.dataset.id, button.dataset.name, button.dataset.expiry));
            });
            
            // 添加测试通知按钮的事件监听器
            document.querySelectorAll('.test-domain-notify').forEach(button => {
                button.addEventListener('click', () => testDomainNotification(button.dataset.id));
            });
            
            // 添加WHOIS查询按钮的事件监听器
            document.querySelectorAll('.whois-query-domain').forEach(button => {
                button.addEventListener('click', async function() {
                    const domainName = this.dataset.domain;
                    const btn = this;
                    const originalHtml = btn.innerHTML;
                    btn.disabled = true;
                    btn.innerHTML = '<i class="spinner-border spinner-border-sm"></i>';
                    try {
                        const response = await fetch('/api/whois', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ domain: domainName })
                        });
                        const result = await response.json();
                        if (result.success) {
                            // 构建WHOIS结果HTML
                            let whoisHtml = '<div class="whois-result">';
                            whoisHtml += '<p><strong>域名:</strong> ' + escapeHtml(result.domain) + '</p>';
                            if (result.registrar) whoisHtml += '<p><strong>注册商:</strong> ' + escapeHtml(result.registrar) + '</p>';
                            if (result.registrationDate) whoisHtml += '<p><strong>注册日期:</strong> ' + escapeHtml(result.registrationDate) + '</p>';
                            if (result.expiryDate) whoisHtml += '<p><strong>到期日期:</strong> ' + escapeHtml(result.expiryDate) + '</p>';
                            if (result.lastUpdated) whoisHtml += '<p><strong>最后更新:</strong> ' + escapeHtml(result.lastUpdated) + '</p>';
                            if (result.nameservers && result.nameservers.length > 0) {
                                whoisHtml += '<p><strong>NS服务器:</strong><br>' + result.nameservers.map(ns => escapeHtml(ns)).join('<br>') + '</p>';
                            }
                            if (result.status && result.status.length > 0) {
                                whoisHtml += '<p><strong>状态:</strong> ' + result.status.map(s => escapeHtml(s)).join(', ') + '</p>';
                            }
                            if (result.source) whoisHtml += '<p class="text-muted"><small>数据来源: ' + result.source + '</small></p>';
                            whoisHtml += '</div>';
                            
                            document.getElementById('whoisResultContent').innerHTML = whoisHtml;
                            document.getElementById('whoisResultModalLabel').textContent = 'WHOIS查询结果 - ' + domainName;
                            new bootstrap.Modal(document.getElementById('whoisResultModal')).show();
                        } else {
                            showAlert('danger', 'WHOIS查询失败: ' + (result.error || '未知错误'));
                        }
                    } catch (e) {
                        showAlert('danger', '查询请求失败: ' + e.message);
                    } finally {
                        btn.disabled = false;
                        btn.innerHTML = originalHtml;
                    }
                });
            });
            
            // 添加下拉按钮的事件监听器
            document.querySelectorAll('.toggle-details').forEach(button => {
                // 监听Bootstrap折叠/展开事件，更新域名显示样式
                const collapseTarget = document.querySelector(button.getAttribute('data-bs-target'));
                if (collapseTarget) {
                    // 监听展开事件
                    collapseTarget.addEventListener('shown.bs.collapse', function() {
                        // 找到包含此折叠内容的卡片
                        const domainCard = this.closest('.domain-card');
                        if (domainCard) {
                            // 添加expanded类，使域名可以换行显示
                            domainCard.classList.add('expanded');
                        }
                    });
                    
                    // 监听折叠事件
                    collapseTarget.addEventListener('hidden.bs.collapse', function() {
                        // 找到包含此折叠内容的卡片
                        const domainCard = this.closest('.domain-card');
                        if (domainCard) {
                            // 移除expanded类，使域名显示省略号
                            domainCard.classList.remove('expanded');
                        }
                    });
                }
                
                // 原有的点击事件处理
                button.addEventListener('click', function(e) {
                    // 如果当前是全部折叠模式，点击切换按钮会切换到自动折叠模式
                    // 但如果是全部展开模式，则保持该模式
                    if (viewMode === 'collapse-all') {
                        // 先阻止默认的bootstrap折叠/展开行为
                        e.preventDefault();
                        e.stopPropagation();
                        
                        // 切换到自动折叠模式
                        viewMode = 'auto-collapse';
                        
                        // 获取当前按钮对应的卡片详情
                        const collapseTarget = document.querySelector(button.getAttribute('data-bs-target'));
                        
                        // 折叠所有其他卡片
                        document.querySelectorAll('.collapse.show').forEach(detail => {
                            if (detail !== collapseTarget) {
                                bootstrap.Collapse.getInstance(detail)?.hide();
                            }
                        });
                        
                        // 切换当前卡片的状态
                        const collapseInstance = bootstrap.Collapse.getInstance(collapseTarget);
                        if (collapseInstance) {
                            if (collapseTarget.classList.contains('show')) {
                                collapseInstance.hide();
                            } else {
                                collapseInstance.show();
                            }
                        }
                    } else if (viewMode === 'expand-all') {
                        // 在全部展开模式下，只处理折叠操作，不改变viewMode
                        const collapseTarget = document.querySelector(button.getAttribute('data-bs-target'));
                        const collapseInstance = bootstrap.Collapse.getInstance(collapseTarget);
                        
                        // 只有当用户尝试折叠卡片时才处理
                        if (collapseTarget.classList.contains('show')) {
                            // 先阻止默认的bootstrap折叠行为
                            e.preventDefault();
                            e.stopPropagation();
                            
                            // 手动折叠当前卡片
                            collapseInstance?.hide();
                        }
                        // 如果是尝试展开一个已折叠的卡片，使用默认行为
                    }
                    // 在自动折叠模式下，使用默认的bootstrap行为
                });
            });
        }
        
        // 保存域名
        async function saveDomain() {
            const domainId = document.getElementById('domainId').value;
            const name = document.getElementById('domainName').value;
            const expiryDate = document.getElementById('expiryDate').value;
            const registrationDate = document.getElementById('registrationDate').value;
            const registrar = document.getElementById('registrar').value;
            const categoryId = document.getElementById('domainCategory').value || 'default';
            const customNote = document.getElementById('customNote').value;
            const noteColor = document.getElementById('noteColor').value;
            const renewLink = document.getElementById('renewLink').value;
            
            // 获取续期周期设置
            const renewCycleValue = parseInt(document.getElementById('renewCycleValue').value) || 1;
            const renewCycleUnit = document.getElementById('renewCycleUnit').value;
            
            // 获取价格设置
            const priceValue = document.getElementById('priceValue').value ? parseFloat(document.getElementById('priceValue').value) : null;
            const priceCurrency = document.getElementById('priceCurrency').value;
            const priceUnit = document.getElementById('priceUnit').value;
            
            // 获取上次续期时间，如果用户清除了则设为null
            const lastRenewed = document.getElementById('lastRenewed').value || null;
            
            // 获取通知设置
            const useGlobalSettings = document.getElementById('useGlobalSettings').checked;
            const notifyEnabled = document.getElementById('notifyEnabled').checked;
            const notifyDays = parseInt(document.getElementById('domainNotifyDays').value) || 30;
            
            if (!name || !registrationDate || !expiryDate) {
                showAlert('danger', '域名、注册时间和到期日期为必填项');
                return;
            }
            
            // 确保通知设置字段存在且正确
            const notifySettings = {
                useGlobalSettings: useGlobalSettings,
                enabled: notifyEnabled,
                notifyDays: notifyDays
            };
            
            // 构建价格对象
            const priceObj = priceValue !== null ? {
                value: priceValue,
                currency: priceCurrency,
                unit: priceUnit
            } : null;
            
            const domainData = {
                name,
                expiryDate,
                registrationDate,
                registrar,
                categoryId,
                customNote,
                noteColor,
                renewLink,
                lastRenewed,
                renewCycle: {
                    value: renewCycleValue,
                    unit: renewCycleUnit
                },
                price: priceObj,
                notifySettings: notifySettings
            };
                    
                    try {
                        let response;
                        if (domainId) {
                            // 更新现有域名
                            domainData.id = domainId;
                            response = await fetch('/api/domains/' + domainId, {
                                headers: { 'Content-Type': 'application/json' },
                                method: 'PUT',
                                body: JSON.stringify(domainData)
                            });
                        } else {
                            // 添加新域名
                            response = await fetch('/api/domains', {
                                headers: { 'Content-Type': 'application/json' },
                                method: 'POST',
                                body: JSON.stringify(domainData)
                            });
                        }
                        
                        if (!response.ok) throw new Error('保存域名失败');
                        
                        // 关闭模态框并重新加载域名列表
                        bootstrap.Modal.getInstance(document.getElementById('addDomainModal')).hide();
                        resetForm();
                        await loadDomains();
                        showAlert('success', domainId ? '域名更新成功' : '域名添加成功');
                    } catch (error) {
                        showAlert('danger', '保存域名失败: ' + error.message);
                    }
                }
                
                // 打开添加域名模态框并预选分类
                async function openAddDomainModal(categoryId) {
                    // 重置表单
                    resetForm();
                    
                    // 设置模态框标题为添加模式
                    document.querySelector('#addDomainModal .modal-title').textContent = '添加域名';
                    
                    // 确保分类数据已加载
                    let currentCategories = categories;
                    if (!currentCategories || currentCategories.length === 0) {
                        try {
                            const response = await fetch('/api/categories');
                            if (response.ok) {
                                currentCategories = await response.json();
                                categories = currentCategories; // 同步到全局变量
                            }
                        } catch (error) {
                            // 加载分类失败时静默处理
                        }
                    }
                    
                    // 立即更新分类选择框，传入分类数据和预选分类
                    updateCategorySelect(currentCategories, categoryId);
                    
                    // 显示模态框
                    const modal = new bootstrap.Modal(document.getElementById('addDomainModal'));
                    modal.show();
                    
                    // 预选分类（在模态框显示后再次设置确保正确）
                    modal._element.addEventListener('shown.bs.modal', function() {
                        updateCategorySelect(currentCategories, categoryId);
                    }, { once: true });
                }
                
                // 编辑域名
                function editDomain(id) {
                    const domain = domains.find(d => d.id === id);
                    if (!domain) return;
                    
                    document.getElementById('domainId').value = domain.id;
                    document.getElementById('domainName').value = domain.name;
                    document.getElementById('expiryDate').value = domain.expiryDate;
                    document.getElementById('registrationDate').value = domain.registrationDate !== undefined ? domain.registrationDate : '';
                    document.getElementById('registrar').value = domain.registrar !== undefined ? domain.registrar : '';
                    // 设置分类选择
                    updateCategorySelect(categories, domain.categoryId || 'default');
                    document.getElementById('customNote').value = domain.customNote !== undefined ? domain.customNote : '';
                    // 设置标签颜色（如果有）
                    if (domain.noteColor) {
                        document.getElementById('noteColor').value = domain.noteColor;
                    } else {
                        document.getElementById('noteColor').value = 'tag-blue'; // 默认蓝色
                    }
                    document.getElementById('renewLink').value = domain.renewLink !== undefined ? domain.renewLink : '';
                    
                    // 设置续期周期
                    if (domain.renewCycle) {
                        document.getElementById('renewCycleValue').value = domain.renewCycle.value || 1;
                        document.getElementById('renewCycleUnit').value = domain.renewCycle.unit || 'year';
                    } else {
                        document.getElementById('renewCycleValue').value = 1;
                        document.getElementById('renewCycleUnit').value = 'year';
                    }
                    
                    // 设置价格
                    if (domain.price) {
                        document.getElementById('priceValue').value = domain.price.value;
                        document.getElementById('priceCurrency').value = domain.price.currency || '¥';
                        document.getElementById('priceUnit').value = domain.price.unit || 'year';
                    } else {
                        document.getElementById('priceValue').value = '';
                        document.getElementById('priceCurrency').value = '¥';
                        document.getElementById('priceUnit').value = 'year';
                    }
                    
                    // 显示上次续期时间（如果有）
                    const lastRenewedContainer = document.getElementById('lastRenewedContainer');
                    const lastRenewedDisplay = document.getElementById('lastRenewedDisplay');
                    const lastRenewed = document.getElementById('lastRenewed');
                    
                    if (domain.lastRenewed) {
                        lastRenewedContainer.style.display = 'block';
                        lastRenewedDisplay.textContent = formatDate(domain.lastRenewed);
                        lastRenewed.value = domain.lastRenewed;
                    } else {
                        lastRenewedContainer.style.display = 'none';
                        lastRenewedDisplay.textContent = '';
                        lastRenewed.value = '';
                    }
                    
                    // 设置通知选项
                    const notifySettings = domain.notifySettings || { useGlobalSettings: true, enabled: true, notifyDays: 30 };
                    document.getElementById('useGlobalSettings').checked = notifySettings.useGlobalSettings;
                    document.getElementById('notifyEnabled').checked = notifySettings.enabled;
                    document.getElementById('domainNotifyDays').value = notifySettings.notifyDays || 30;
                    document.getElementById('domainNotifySettings').style.display = notifySettings.useGlobalSettings ? 'none' : 'block';
                    
                    document.querySelector('#addDomainModal .modal-title').textContent = '编辑域名';
                    const modal = new bootstrap.Modal(document.getElementById('addDomainModal'));
                    modal.show();
                    
                    // 在编辑模式下的设置
                    setTimeout(() => {
                        // 等待模态框完全显示后执行
                        document.getElementById('expiryDate').removeAttribute('readonly');
                        const expiryLabel = document.querySelector('label[for="expiryDate"]');
                        if (expiryLabel) {
                            expiryLabel.innerHTML = '<i class="iconfont icon-calendar-days"></i> 到期日期 <span style="color: red;">*</span>';
                            const helpText = expiryLabel.nextElementSibling && expiryLabel.nextElementSibling.nextElementSibling;
                            if (helpText) {
                                helpText.textContent = '根据注册时间和续期周期自动计算，可手动调整';
                                helpText.className = 'form-text text-info';
                            }
                        }
                        updateNotePreview(); // 更新备注预览
                    }, 100);
                }
                
                // 显示删除确认模态框
                function showDeleteModal(id, name) {
                    currentDomainId = id;
                    document.getElementById('deleteModalDomainName').textContent = name;
                    const modal = new bootstrap.Modal(document.getElementById('deleteDomainModal'));
                    modal.show();
                }
                
                // 删除域名
                async function deleteDomain() {
                    if (!currentDomainId) return;
                    
                    try {
                        const response = await fetch('/api/domains/' + currentDomainId, {
                            method: 'DELETE'
                        });
                        
                        if (!response.ok) throw new Error('删除域名失败');
                        
                        // 关闭模态框并重新加载域名列表
                        bootstrap.Modal.getInstance(document.getElementById('deleteDomainModal')).hide();
                        currentDomainId = null;
                        await loadDomains();
                        showAlert('success', '域名删除成功');
                    } catch (error) {
                        showAlert('danger', '删除域名失败: ' + error.message);
                    }
                }
                
                // 显示续期模态框
                function showRenewModal(id, name, expiryDate) {
                    currentDomainId = id;
                    document.getElementById('renewModalDomainName').textContent = name;
                    
                    // 获取域名的续期周期设置
                    const domain = domains.find(d => d.id === id);
                    if (domain && domain.renewCycle) {
                        document.getElementById('renewPeriodValue').value = domain.renewCycle.value;
                        document.getElementById('renewPeriodUnit').value = domain.renewCycle.unit;
                    } else {
                        document.getElementById('renewPeriodValue').value = 1;
                        document.getElementById('renewPeriodUnit').value = 'year';
                    }
                    
                    // 计算新的到期日期
                    updateNewExpiryDate();
                    
                    const modal = new bootstrap.Modal(document.getElementById('renewDomainModal'));
                    modal.show();
                }
                
                // 更新新到期日期
                function updateNewExpiryDate() {
                    const domain = domains.find(d => d.id === currentDomainId);
                    if (!domain) return;
                    
                    const renewValue = parseInt(document.getElementById('renewPeriodValue').value) || 1;
                    const renewUnit = document.getElementById('renewPeriodUnit').value;
                    
                    // 未过期从原到期日续期；已过期从今天开始计算，避免续期后仍处于过期状态
                    const match = /^(\\d{4})-(\\d{2})-(\\d{2})/.exec(String(domain.expiryDate));
                    const expiryDate = match
                        ? new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
                        : new Date(domain.expiryDate);
                    const now = new Date();
                    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
                    const baseDate = isNaN(expiryDate.getTime()) || expiryDate < today ? today : expiryDate;
                    const newExpiryDate = new Date(baseDate);
                    
                    // 根据选择的单位添加时间
                    switch(renewUnit) {
                        case 'year':
                            newExpiryDate.setFullYear(baseDate.getFullYear() + renewValue);
                            break;
                        case 'month':
                            newExpiryDate.setMonth(baseDate.getMonth() + renewValue);
                            break;
                        case 'day':
                            newExpiryDate.setDate(baseDate.getDate() + renewValue);
                            break;
                    }
                    
                    document.getElementById('newExpiryDate').value = formatDate(newExpiryDate);
                }
                
                // 续期域名
                async function renewDomain() {
                    if (!currentDomainId) return;
                    
                    const renewValue = parseInt(document.getElementById('renewPeriodValue').value) || 1;
                    const renewUnit = document.getElementById('renewPeriodUnit').value;
                    const newExpiryDate = document.getElementById('newExpiryDate').value;
                    
                    try {
                        const response = await fetch('/api/domains/' + currentDomainId + '/renew', {
                            headers: { 'Content-Type': 'application/json' },
                            method: 'POST',
                            body: JSON.stringify({ 
                                value: renewValue, 
                                unit: renewUnit, 
                                newExpiryDate 
                            })
                        });
                        
                        if (!response.ok) throw new Error('域名续期失败');
                        
                        // 关闭模态框并重新加载域名列表
                        bootstrap.Modal.getInstance(document.getElementById('renewDomainModal')).hide();
                        currentDomainId = null;
                        await loadDomains();
                        showAlert('success', '域名续期成功');
                    } catch (error) {
                        showAlert('danger', '域名续期失败: ' + error.message);
                    }
                }
                
                // 重置表单
                function resetForm() {
                    document.getElementById('domainId').value = '';
                    document.getElementById('domainName').value = '';
                    document.getElementById('expiryDate').value = '';
                    document.getElementById('registrationDate').value = '';
                    document.getElementById('registrar').value = '';
                    document.getElementById('customNote').value = '';
                    document.getElementById('noteColor').value = 'tag-blue'; // 重置为默认蓝色
                    document.getElementById('renewLink').value = '';
                    
                    // 重置续期周期设置
                    document.getElementById('renewCycleValue').value = '1';
                    document.getElementById('renewCycleUnit').value = 'year';
                    
                    // 重置价格设置
                    document.getElementById('priceValue').value = '';
                    document.getElementById('priceCurrency').value = '¥';
                    document.getElementById('priceUnit').value = 'year';
                    
                    // 重置上次续期时间
                    document.getElementById('lastRenewed').value = '';
                    document.getElementById('lastRenewedContainer').style.display = 'none';
                    document.getElementById('lastRenewedDisplay').textContent = '';
                    document.getElementById('lastRenewedDisplay').classList.remove('text-danger');
                    
                    // 重置通知设置
                    document.getElementById('useGlobalSettings').checked = true;
                    document.getElementById('notifyEnabled').checked = true;
                    document.getElementById('domainNotifyDays').value = '30';
                    document.getElementById('domainNotifySettings').style.display = 'none';
                    
                    // 重置到期日期字段状态（添加新域名时保持可编辑）
                    document.getElementById('expiryDate').removeAttribute('readonly');
                    const expiryLabel = document.querySelector('label[for="expiryDate"]');
                    if (expiryLabel) {
                        expiryLabel.innerHTML = '<i class="iconfont icon-calendar-days"></i> 到期日期 <span style="color: red;">*</span>';
                        const helpText = expiryLabel.nextElementSibling && expiryLabel.nextElementSibling.nextElementSibling;
                        if (helpText) {
                            helpText.textContent = '根据注册时间和续期周期自动计算，可手动调整';
                            helpText.className = 'form-text text-info';
                        }
                    }
                    
                    // 重置WHOIS查询状态
                    const whoisStatus = document.getElementById('whoisQueryStatus');
                    if (whoisStatus) {
                        whoisStatus.style.display = 'none';
                        whoisStatus.innerHTML = '';
                    }
                    
                    document.querySelector('#addDomainModal .modal-title').textContent = '添加新域名';
                }
                
                // ================================
                // 分类管理功能
                // ================================
                
                // 全局变量存储分类数据
                let categories = [];
                
                // 加载分类数据
                async function loadCategories() {
                    // 更新分类筛选下拉框
                    const categoryFilter = document.getElementById('categoryFilter');
                    if (categoryFilter) {
                        try {
                            const catResponse = await fetch('/api/categories');
                            if (catResponse.ok) {
                                const cats = await catResponse.json();
                                categoryFilter.innerHTML = '<option value="all">全部分类</option>';
                                cats.forEach(cat => {
                                    const option = document.createElement('option');
                                    option.value = cat.id;
                                    option.textContent = cat.name;
                                    categoryFilter.appendChild(option);
                                });
                            }
                        } catch (e) {
                            console.log('更新分类筛选失败:', e.message);
                        }
                    }
                    try {
                        const response = await fetch('/api/categories');
                        if (response.ok) {
                            categories = await response.json();
                            updateCategorySelect();
                            // 只有在分类管理模态框存在时才渲染分类列表
                            if (document.getElementById('categoryList')) {
                                renderCategoryList();
                            }
                        }
                    } catch (error) {
                        // 加载分类失败时静默处理
                    }
                }
                
                // 更新分类选择下拉框
                function updateCategorySelect(categoryData = null, selectedCategoryId = null) {
                    const categorySelect = document.getElementById('domainCategory');
                    if (!categorySelect) return;
                    
                    // 使用传入的数据或全局数据
                    const dataToUse = categoryData || categories;
                    
                    // 清空现有选项
                    categorySelect.innerHTML = '';
                    
                    // 检查分类数据是否存在
                    if (!dataToUse || !Array.isArray(dataToUse)) {
                        return;
                    }
                    
                    // 首先添加默认分类
                    const defaultCategory = dataToUse.find(cat => cat.isDefault);
                    if (defaultCategory) {
                        const option = document.createElement('option');
                        option.value = defaultCategory.id;
                        option.textContent = defaultCategory.name;
                        // 如果没有指定选择的分类，或者指定的就是默认分类，则选中默认分类
                        option.selected = !selectedCategoryId || selectedCategoryId === defaultCategory.id;
                        categorySelect.appendChild(option);
                    }
                    
                    // 然后添加用户自定义分类
                    dataToUse.filter(cat => !cat.isDefault).forEach(category => {
                        const option = document.createElement('option');
                        option.value = category.id;
                        option.textContent = category.name;
                        // 如果指定的分类是当前分类，则选中
                        option.selected = selectedCategoryId === category.id;
                        categorySelect.appendChild(option);
                    });
                }
                
                // 渲染分类列表
                function renderCategoryList() {
                    const categoryList = document.getElementById('categoryList');
                    if (!categoryList) return;
                    
                    if (categories.length === 0) {
                        categoryList.innerHTML = '<div class="text-center p-3 text-muted">暂无分类</div>';
                        return;
                    }
                    
                    categoryList.innerHTML = '';
                    
                    // 显示所有分类，包括默认分类
                    categories.forEach((category, index) => {
                        const categoryItem = document.createElement('div');
                        categoryItem.className = 'mb-3 p-3 rounded category-item';
                        categoryItem.setAttribute('data-id', category.id);
                        categoryItem.setAttribute('draggable', 'true');
                        categoryItem.style.cssText = 'background: rgba(255, 255, 255, 0.1); border: 1px solid rgba(255, 255, 255, 0.2); backdrop-filter: blur(10px);';
                        
                        const isDefault = category.isDefault;
                        const defaultBadge = isDefault ? '<span class="badge bg-info ms-2">默认</span>' : '';
                        
                        categoryItem.innerHTML = 
                            '<div class="d-flex justify-content-between align-items-start">' +
                                '<div class="d-flex align-items-center flex-grow-1">' +
                                    '<i class="iconfont icon-grip-vertical drag-handle me-3" style="color: rgba(255, 255, 255, 0.7); cursor: grab;"></i>' +
                                    '<div>' +
                                        '<h6 class="mb-1 fw-bold text-white">' + escapeHtml(category.name) + defaultBadge + '</h6>' +
                                        '<small class="text-light opacity-75">' + escapeHtml(category.description || '无描述') + '</small>' +
                                    '</div>' +
                                '</div>' +
                                '<div class="d-flex gap-2 ms-3">' +
                                    '<button type="button" class="btn btn-success batch-add-domains" data-id="' + escapeHtml(category.id) + '" data-name="' + escapeHtml(category.name) + '" title="批量添加域名" style="width: 32px; height: 32px; padding: 0; display: flex; align-items: center; justify-content: center; border-radius: 6px; line-height: 1;">' +
                                        '<i class="iconfont icon-jia" style="color: white; font-size: 14px; display: block; line-height: 1; margin: 0; vertical-align: middle;"></i>' +
                                    '</button>' +
                                    (!isDefault ?
                                        '<button type="button" class="btn btn-primary edit-category" data-id="' + escapeHtml(category.id) + '" title="编辑" style="width: 32px; height: 32px; padding: 0; display: flex; align-items: center; justify-content: center; border-radius: 6px; line-height: 1;">' +
                                            '<i class="iconfont icon-pencil" style="color: white; font-size: 14px; display: block; line-height: 1; margin: 0; vertical-align: middle;"></i>' +
                                        '</button>' +
                                        '<button type="button" class="btn btn-outline-danger delete-category" data-id="' + escapeHtml(category.id) + '" title="删除" style="width: 32px; height: 32px; padding: 0; display: flex; align-items: center; justify-content: center; border-radius: 6px; line-height: 1;">' +
                                            '<i class="iconfont icon-shanchu" style="color: white; font-size: 14px; display: block; line-height: 1; margin: 0; vertical-align: middle;"></i>' +
                                        '</button>' :
                                        '<span class="text-muted small">系统分类</span>'
                                    ) +
                                '</div>' +
                            '</div>';
                        categoryList.appendChild(categoryItem);
                    });
                    
                    // 添加事件监听器
                    bindCategoryEvents();
                    
                    // 初始化拖拽排序
                    initCategoryDragSort();
                }
                
                // 绑定分类管理事件
                function bindCategoryEvents() {
                    // 批量添加域名到分类
                    document.querySelectorAll('.batch-add-domains').forEach(btn => {
                        btn.addEventListener('click', function() {
                            const categoryId = this.dataset.id;
                            const categoryName = this.dataset.name;
                            showBatchAddDomainsModal(categoryId, categoryName);
                        });
                    });
                    
                    // 编辑分类
                    document.querySelectorAll('.edit-category').forEach(btn => {
                        btn.addEventListener('click', function() {
                            const categoryId = this.dataset.id;
                            editCategory(categoryId);
                        });
                    });
                    
                    // 删除分类
                    document.querySelectorAll('.delete-category').forEach(btn => {
                        btn.addEventListener('click', function() {
                            const categoryId = this.dataset.id;
                            deleteCategory(categoryId);
                        });
                    });
                }
                
                // 初始化分类拖拽排序
                function initCategoryDragSort() {
                    const categoryList = document.getElementById('categoryList');
                    if (!categoryList) return;
                    
                    const categoryItems = categoryList.querySelectorAll('.category-item');
                    if (!categoryItems.length) return;
                    
                    let draggedElement = null;
                    
                    // 拖拽开始
                    function handleCategoryDragStart(e) {
                        draggedElement = this;
                        this.classList.add('dragging');
                        e.dataTransfer.effectAllowed = 'move';
                    }
                    
                    // 拖拽结束
                    function handleCategoryDragEnd(e) {
                        this.classList.remove('dragging');
                        categoryList.querySelectorAll('.category-item').forEach(item => {
                            item.classList.remove('drag-over');
                        });
                        
                        // 拖拽结束后保存新顺序
                        if (draggedElement) {
                            const newOrder = getNewCategoryOrder();
                            updateCategoryOrder(newOrder);
                        }
                        
                        draggedElement = null;
                    }
                    
                    // 拖拽经过
                    function handleCategoryDragOver(e) {
                        e.preventDefault();
                        e.dataTransfer.dropEffect = 'move';
                        
                        const dragging = categoryList.querySelector('.dragging');
                        if (!dragging) return;
                        
                        const afterElement = getCategoryDragAfterElement(categoryList, e.clientY);
                        
                        if (afterElement == null) {
                            categoryList.appendChild(dragging);
                        } else {
                            categoryList.insertBefore(dragging, afterElement);
                        }
                    }
                    
                    // 获取拖拽后应该插入的位置
                    function getCategoryDragAfterElement(container, y) {
                        const draggableElements = [...container.querySelectorAll('.category-item:not(.dragging)')];
                        
                        return draggableElements.reduce((closest, child) => {
                            const box = child.getBoundingClientRect();
                            const offset = y - box.top - box.height / 2;
                            
                            if (offset < 0 && offset > closest.offset) {
                                return { offset: offset, element: child };
                            } else {
                                return closest;
                            }
                        }, { offset: Number.NEGATIVE_INFINITY }).element;
                    }
                    
                    // 绑定事件到每个分类项
                    categoryItems.forEach(item => {
                        item.addEventListener('dragstart', handleCategoryDragStart);
                        item.addEventListener('dragend', handleCategoryDragEnd);
                    });
                    
                    // 为容器添加dragover事件
                    categoryList.addEventListener('dragover', handleCategoryDragOver);
                }
                
                // 获取拖拽后的元素位置
                function getDragAfterElement(container, y) {
                    const draggableElements = [...container.querySelectorAll('.category-item:not(.dragging)')];
                    
                    return draggableElements.reduce((closest, child) => {
                        const box = child.getBoundingClientRect();
                        const offset = y - box.top - box.height / 2;
                        
                        if (offset < 0 && offset > closest.offset) {
                            return { offset: offset, element: child };
                        } else {
                            return closest;
                        }
                    }, { offset: Number.NEGATIVE_INFINITY }).element;
                }
                
                // 获取新的分类顺序
                function getNewCategoryOrder() {
                    const categoryItems = document.querySelectorAll('.category-item');
                    const newOrder = [];
                    
                    categoryItems.forEach((item, index) => {
                        const categoryId = item.getAttribute('data-id');
                        const category = categories.find(cat => cat.id === categoryId);
                        if (category) {
                            newOrder.push({
                                id: categoryId,
                                order: index
                            });
                        }
                    });
                    
                    return newOrder;
                }
                
                // 更新分类顺序
                async function updateCategoryOrder(newOrder) {
                    try {
                        const response = await fetch('/api/categories/reorder', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ order: newOrder })
                        });
                        
                        if (!response.ok) {
                            throw new Error('更新分类顺序失败');
                        }
                        
                        const result = await response.json();
                        if (result.success) {
                            // 更新本地分类数据
                            newOrder.forEach((item, index) => {
                                const category = categories.find(cat => cat.id === item.id);
                                if (category) {
                                    category.order = index;
                                }
                            });
                            
                            // 重新排序分类数组
                            categories.sort((a, b) => a.order - b.order);
                            
                            // 立即重新渲染域名列表以显示新的分类顺序
                            await renderDomainList();
                            
                            showAlert('success', '分类顺序已更新');
                        }
                    } catch (error) {
                        showAlert('danger', error.message);
                    }
                }
                
                
                // 添加分类
                async function addCategory() {
                    const nameInput = document.getElementById('categoryName');
                    const descInput = document.getElementById('categoryDescription');
                    
                    if (!nameInput || !descInput) {
                        return;
                    }
                    
                    const name = nameInput.value.trim();
                    const description = descInput.value.trim();
                    
                    if (!name) {
                        showAlert('danger', '分类名称不能为空');
                        return;
                    }
                    
                    try {
                        const response = await fetch('/api/categories', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ name, description })
                        });
                        
                        if (!response.ok) {
                            const error = await response.json();
                            throw new Error(error.error || '添加分类失败');
                        }
                        
                        // 清空输入框
                        if (nameInput) nameInput.value = '';
                        if (descInput) descInput.value = '';
                        
                        // 重新加载分类列表和域名列表
                        await loadCategories();
                        await loadDomains(); // 刷新域名列表以更新分类选择框
                        showAlert('success', '分类添加成功');
                    } catch (error) {
                        showAlert('danger', error.message);
                    }
                }
                
                // 编辑分类
                function editCategory(categoryId) {
                    const category = categories.find(cat => cat.id === categoryId);
                    if (!category) return;
                    
                    // 找到对应的分类项目
                    const categoryItems = document.querySelectorAll('#categoryList .category-item');
                    let targetItem = null;
                    
                    categoryItems.forEach(item => {
                        if (item.querySelector('[data-id="' + categoryId + '"]')) {
                            targetItem = item;
                        }
                    });
                    
                    if (!targetItem) return;
                    
                    // 保存原始内容
                    const originalContent = targetItem.innerHTML;
                    
                    // 判断是否为默认分类
                    const isDefault = categoryId === 'default';
                    
                    // 默认分类不可编辑
                    if (isDefault) {
                        showAlert('info', '默认分类不可编辑');
                        return;
                    }
                    
                    // 替换为编辑表单
                    const formHTML = '<div class="p-3 rounded" style="background: rgba(255, 255, 255, 0.1); border: 1px solid rgba(255, 255, 255, 0.2);">' +
                        '<div class="mb-3">' +
                            '<label class="form-label text-white small">分类名称</label>' +
                            '<input type="text" class="form-control form-control-sm" id="editName_' + escapeHtml(categoryId) + '" value="' + escapeHtml(category.name) + '" maxlength="50">' +
                        '</div>' +
                        '<div class="mb-3">' +
                            '<label class="form-label text-white small">描述</label>' +
                            '<input type="text" class="form-control form-control-sm" id="editDesc_' + escapeHtml(categoryId) + '" value="' + escapeHtml(category.description || '') + '" maxlength="100">' +
                        '</div>' +
                        '<div class="d-flex gap-2">' +
                            '<button type="button" class="btn btn-success btn-sm save-edit" data-id="' + categoryId + '">' +
                                '<i class="iconfont icon-check" style="color: white;"></i> <span style="color: white;">保存</span>' +
                            '</button>' +
                            '<button type="button" class="btn btn-secondary btn-sm cancel-edit" data-id="' + categoryId + '">' +
                                '<i class="iconfont icon-xmark" style="color: white;"></i> <span style="color: white;">取消</span>' +
                            '</button>' +
                        '</div>' +
                    '</div>';
                    
                    targetItem.innerHTML = formHTML;
                    
                    // 添加保存按钮事件
                    targetItem.querySelector('.save-edit').addEventListener('click', function() {
                        const nameInput = document.getElementById('editName_' + categoryId);
                        const descInput = document.getElementById('editDesc_' + categoryId);
                        
                        const newName = nameInput.value.trim();
                        const newDesc = descInput.value.trim();
                        
                        if (!newName) {
                            showAlert('danger', '分类名称不能为空');
                            nameInput.focus();
                            return;
                        }
                        
                        updateCategory(categoryId, newName, newDesc);
                    });
                    
                    // 添加取消按钮事件
                    targetItem.querySelector('.cancel-edit').addEventListener('click', async function() {
                        await loadCategories(); // 重新加载分类列表以恢复原始内容
                    });
                    
                    // 聚焦到名称输入框
                    document.getElementById('editName_' + categoryId).focus();
                }
                
                // 更新分类
                async function updateCategory(categoryId, name, description) {
                    try {
                        const response = await fetch('/api/categories/' + categoryId, {
                            method: 'PUT',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ name, description })
                        });
                        
                        if (!response.ok) {
                            const error = await response.json();
                            throw new Error(error.error || '更新分类失败');
                        }
                        
                        await loadCategories();
                        await loadDomains(); // 同时刷新域名列表，因为分类名称变化会影响显示
                        showAlert('success', '分类更新成功');
                    } catch (error) {
                        showAlert('danger', error.message);
                    }
                }
                
                // 显示删除分类确认模态框
                function deleteCategory(categoryId) {
                    const category = categories.find(cat => cat.id === categoryId);
                    if (!category) return;
                    
                    currentCategoryId = categoryId;
                    document.getElementById('deleteCategoryModalName').textContent = category.name;
                    
                    // 重置勾选框状态
                    const checkbox = document.getElementById('confirmDeleteCheckbox');
                    const deleteBtn = document.getElementById('confirmDeleteCategoryBtn');
                    checkbox.checked = false;
                    deleteBtn.disabled = true;
                    
                    const modal = new bootstrap.Modal(document.getElementById('deleteCategoryModal'));
                    modal.show();
                }
                
                // 确认删除分类
                async function confirmDeleteCategory() {
                    if (!currentCategoryId) return;
                    
                    try {
                        const response = await fetch('/api/categories/' + currentCategoryId, {
                            method: 'DELETE'
                        });
                        
                        if (!response.ok) {
                            const error = await response.json();
                            throw new Error(error.error || '删除分类失败');
                        }
                        
                        // 关闭模态框
                        bootstrap.Modal.getInstance(document.getElementById('deleteCategoryModal')).hide();
                        currentCategoryId = null;
                        
                        await loadCategories();
                        await loadDomains(); // 重新加载域名以更新显示
                        showAlert('success', '分类删除成功');
                    } catch (error) {
                        showAlert('danger', error.message);
                    }
                }
                
                // 移动分类顺序
                async function moveCategoryOrder(categoryId, direction) {
                    try {
                        const response = await fetch('/api/categories/' + categoryId + '/move', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ direction })
                        });
                        
                        if (!response.ok) {
                            const error = await response.json();
                            throw new Error(error.error || '移动分类失败');
                        }
                        
                        await loadCategories();
                        await loadDomains(); // 同时刷新域名列表，因为分类顺序变化会影响显示
                        showAlert('success', '分类顺序更新成功');
                    } catch (error) {
                        showAlert('danger', error.message);
                    }
                }
                // ================================
                // 批量添加域名到分类功能
                // ================================
                
                // 全局变量存储目标分类ID
                let targetCategoryId = null;
                
                // 显示批量添加域名模态框
                async function showBatchAddDomainsModal(categoryId, categoryName) {
                    targetCategoryId = categoryId;
                    
                    // 设置分类名称
                    document.getElementById('targetCategoryName').textContent = categoryName;
                    
                    // 加载并渲染域名列表
                    await renderDomainCheckboxList(categoryId);
                    
                    // 显示模态框
                    const modal = new bootstrap.Modal(document.getElementById('batchAddDomainsModal'));
                    modal.show();
                    
                    // 绑定全选/取消全选按钮事件
                    document.getElementById('selectAllDomains').onclick = function() {
                        document.querySelectorAll('#domainCheckboxList input[type="checkbox"]').forEach(checkbox => {
                            checkbox.checked = true;
                        });
                        updateSelectedCount();
                    };
                    
                    document.getElementById('deselectAllDomains').onclick = function() {
                        document.querySelectorAll('#domainCheckboxList input[type="checkbox"]').forEach(checkbox => {
                            checkbox.checked = false;
                        });
                        updateSelectedCount();
                    };
                    
                    // 绑定确认添加按钮事件
                    document.getElementById('confirmBatchAddBtn').onclick = function() {
                        confirmBatchAddDomains();
                    };
                }
                
                // 渲染域名复选框列表
                async function renderDomainCheckboxList(targetCategoryId) {
                    const container = document.getElementById('domainCheckboxList');
                    
                    // 确保域名数据已加载
                    if (!domains || domains.length === 0) {
                        try {
                            const response = await fetch('/api/domains');
                            if (response.ok) {
                                domains = await response.json();
                            }
                        } catch (error) {
                            container.innerHTML = '<div class="text-center p-3 text-danger">加载域名列表失败</div>';
                            return;
                        }
                    }
                    
                    // 过滤出不在目标分类中的域名
                    const availableDomains = domains.filter(domain => {
                        const domainCategoryId = domain.categoryId || 'default';
                        return domainCategoryId !== targetCategoryId;
                    });
                    
                    if (availableDomains.length === 0) {
                        container.innerHTML = '<div class="text-center p-3 text-muted">没有可添加的域名</div>';
                        updateSelectedCount();
                        return;
                    }
                    
                    // 生成复选框列表
                    let html = '';
                    availableDomains.forEach(domain => {
                        const categoryName = getCategoryNameById(domain.categoryId || 'default');
                        const daysLeft = daysLeftFromDate(domain.expiryDate);
                        
                        let statusClass = 'success';
                        if (daysLeft < 0) statusClass = 'danger';
                        else if (daysLeft <= 30) statusClass = 'warning';
                        
                        html += '<div class="form-check mb-2 p-2" style="background: rgba(255, 255, 255, 0.05); border-radius: 6px;">' +
                            '<input class="form-check-input domain-checkbox" type="checkbox" value="' + escapeHtml(domain.id) + '" id="domain_' + escapeHtml(domain.id) + '" onchange="updateSelectedCount()">' +
                            '<label class="form-check-label d-flex justify-content-between align-items-center flex-grow-1" for="domain_' + escapeHtml(domain.id) + '" style="cursor: pointer; width: 100%;">' +
                                '<span>' +
                                    '<strong class="text-white">' + escapeHtml(domain.name) + '</strong>' +
                                    (domain.customNote ? '<span class="badge ' + getNoteColorClass(domain.noteColor) + ' ms-2">' + escapeHtml(domain.customNote) + '</span>' : '') +
                                '</span>' +
                                '<span class="text-' + statusClass + ' small">' +
                                    '当前分类: ' + escapeHtml(categoryName) + ' | 剩余: ' + daysLeft + '天' +
                                '</span>' +
                            '</label>' +
                        '</div>';
                    });
                    
                    container.innerHTML = html;
                    updateSelectedCount();
                }
                
                // 获取分类名称
                function getCategoryNameById(categoryId) {
                    if (!categories || categories.length === 0) return '未分类';
                    const category = categories.find(cat => cat.id === categoryId);
                    return category ? category.name : '未分类';
                }
                
                // 更新已选择域名数量
                function updateSelectedCount() {
                    const checkedBoxes = document.querySelectorAll('#domainCheckboxList input[type="checkbox"]:checked');
                    document.getElementById('selectedDomainsCount').textContent = checkedBoxes.length;
                }
                
                // 确认批量添加域名到分类
                async function confirmBatchAddDomains() {
                    if (!targetCategoryId) return;
                    
                    const checkedBoxes = document.querySelectorAll('#domainCheckboxList input[type="checkbox"]:checked');
                    const selectedDomainIds = Array.from(checkedBoxes).map(cb => cb.value);
                    
                    if (selectedDomainIds.length === 0) {
                        showAlert('warning', '请至少选择一个域名');
                        return;
                    }
                    
                    try {
                        // 调用后端API批量更新域名分类
                        const response = await fetch('/api/domains/batch-update-category', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                domainIds: selectedDomainIds,
                                categoryId: targetCategoryId
                            })
                        });
                        
                        if (!response.ok) {
                            const error = await response.json();
                            throw new Error(error.error || '批量添加失败');
                        }
                        
                        // 关闭模态框
                        bootstrap.Modal.getInstance(document.getElementById('batchAddDomainsModal')).hide();
                        
                        // 重新加载域名列表
                        await loadDomains();
                        
                        showAlert('success', '成功添加 ' + selectedDomainIds.length + ' 个域名到分类');
                    } catch (error) {
                        showAlert('danger', '批量添加失败: ' + error.message);
                    }
                }
                
                
                // 显示WHOIS查询状态
                function showWhoisStatus(message, type = 'info') {
                    const statusDiv = document.getElementById('whoisQueryStatus');
                    statusDiv.style.display = 'block';
                    statusDiv.className = 'alert alert-' + type + ' py-2';
                    statusDiv.innerHTML = '<i class="iconfont icon-' + (type === 'info' ? 'loading' : type === 'success' ? 'check-circle' : 'exclamation-circle') + '"></i> ' + escapeHtml(message);
                    
                    // 3秒后自动隐藏非错误消息
                    if (type !== 'danger') {
                        setTimeout(() => {
                            statusDiv.style.display = 'none';
                        }, 3000);
                    }
                }
                
                // 执行WHOIS查询并填充表单
                async function performWhoisQuery(domain, controller) {
                    const queryBtn = document.getElementById('whoisQueryBtn');
                    const originalText = queryBtn.innerHTML;
                    
                    try {
                        // 显示查询中状态
                        queryBtn.disabled = true;
                        queryBtn.innerHTML = '<i class="spinner-border spinner-border-sm me-2"></i>查询中...';
                        showWhoisStatus('正在查询域名信息，请稍候...', 'info');
                        
                        // 调用后端API，支持取消
                        const response = await fetch('/api/whois', {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/json'
                            },
                            body: JSON.stringify({ domain: domain }),
                            signal: controller.signal
                        });
                        
                        const result = await response.json();
                        
                        if (!response.ok) {
                            throw new Error(result.error || 'API请求失败');
                        }
                        
                        if (result.success) {
                            // 查询成功，填充表单数据
                            const fillResult = fillFormWithWhoisData(result);
                            if (fillResult) {
                                showWhoisStatus('域名信息查询成功，已自动填充相关字段', 'success');
                            }
                        } else {
                            // 查询失败
                            showWhoisStatus('查询失败: ' + (result.error || '未知错误'), 'danger');
                        }
                        
                    } catch (error) {
                        // 如果是用户取消的请求，不显示错误信息
                        if (error.name === 'AbortError') {
                            showWhoisStatus('查询已取消', 'info');
                        } else {
                            showWhoisStatus('查询失败: ' + error.message, 'danger');
                        }
                    } finally {
                        // 恢复按钮状态
                        queryBtn.disabled = false;
                        queryBtn.innerHTML = originalText;
                        
                        // 清除控制器引用
                        if (currentWhoisController === controller) {
                            currentWhoisController = null;
                        }
                    }
                }
                
                // 使用WHOIS数据填充表单
                function fillFormWithWhoisData(whoisData) {
                    let filledFields = []; // 记录成功填充的字段
                    let missingFields = []; // 记录缺失的字段
                    
                    // 清除之前的高亮样式
                    document.getElementById('registrar').classList.remove('auto-filled');
                    document.getElementById('registrationDate').classList.remove('auto-filled');
                    document.getElementById('expiryDate').classList.remove('auto-filled');
                    document.getElementById('renewCycleValue').classList.remove('auto-filled');
                    document.getElementById('renewCycleUnit').classList.remove('auto-filled');
                    
                    // 填充注册商
                    if (whoisData.registrar) {
                        const registrarField = document.getElementById('registrar');
                        registrarField.value = whoisData.registrar;
                        registrarField.classList.add('auto-filled');
                        filledFields.push('注册商');
                    } else {
                        missingFields.push('注册商');
                    }
                    
                    // 填充注册日期
                    if (whoisData.registrationDate) {
                        const registrationDateField = document.getElementById('registrationDate');
                        registrationDateField.value = whoisData.registrationDate;
                        registrationDateField.classList.add('auto-filled');
                        filledFields.push('注册日期');
                    } else {
                        missingFields.push('注册日期');
                    }
                    
                    // 填充到期日期
                    if (whoisData.expiryDate) {
                        const expiryDateField = document.getElementById('expiryDate');
                        expiryDateField.value = whoisData.expiryDate;
                        expiryDateField.classList.add('auto-filled');
                        filledFields.push('到期日期');
                    } else {
                        missingFields.push('到期日期');
                    }
                    
                    // 自动计算续期周期（仅当有注册日期和到期日期时）
                    if (whoisData.registrationDate && whoisData.expiryDate) {
                        calculateRenewCycle(whoisData.registrationDate, whoisData.expiryDate);
                        // 为自动计算的续期周期添加高亮效果
                        document.getElementById('renewCycleValue').classList.add('auto-filled');
                        document.getElementById('renewCycleUnit').classList.add('auto-filled');
                        filledFields.push('续期周期');
                    }
                    
                    // 根据填充结果显示相应提示
                    if (filledFields.length > 0) {
                        let message = '已自动填充: ' + filledFields.join('、');
                        if (missingFields.length > 0) {
                            message += '；未查询到: ' + missingFields.join('、');
                        }
                        showWhoisStatus(message, 'success');
                        return true;
                    } else {
                        showWhoisStatus('未能获取到任何有效的域名信息', 'warning');
                        return false;
                    }
                }
                
                // 根据注册时间和到期时间计算续期周期
                function calculateRenewCycle(registrationDate, expiryDate) {
                    try {
                        const regDate = new Date(registrationDate);
                        const expDate = new Date(expiryDate);
                        
                        // 计算时间差（毫秒）
                        const timeDiff = expDate.getTime() - regDate.getTime();
                        
                        // 转换为天数
                        const daysDiff = Math.round(timeDiff / (1000 * 60 * 60 * 24));
                        
                        // 根据天数推算续期周期
                        if (daysDiff >= 360 && daysDiff <= 370) {
                            // 1年 (365天左右，考虑闰年)
                            document.getElementById('renewCycleValue').value = '1';
                            document.getElementById('renewCycleUnit').value = 'year';
                        } else if (daysDiff >= 720 && daysDiff <= 740) {
                            // 2年
                            document.getElementById('renewCycleValue').value = '2';
                            document.getElementById('renewCycleUnit').value = 'year';
                        } else if (daysDiff >= 1080 && daysDiff <= 1110) {
                            // 3年
                            document.getElementById('renewCycleValue').value = '3';
                            document.getElementById('renewCycleUnit').value = 'year';
                        } else if (daysDiff >= 1800 && daysDiff <= 1830) {
                            // 5年
                            document.getElementById('renewCycleValue').value = '5';
                            document.getElementById('renewCycleUnit').value = 'year';
                        } else if (daysDiff >= 3600 && daysDiff <= 3670) {
                            // 10年
                            document.getElementById('renewCycleValue').value = '10';
                            document.getElementById('renewCycleUnit').value = 'year';
                        } else if (daysDiff >= 28 && daysDiff <= 31) {
                            // 1个月
                            document.getElementById('renewCycleValue').value = '1';
                            document.getElementById('renewCycleUnit').value = 'month';
                        } else if (daysDiff >= 85 && daysDiff <= 95) {
                            // 3个月
                            document.getElementById('renewCycleValue').value = '3';
                            document.getElementById('renewCycleUnit').value = 'month';
                        } else if (daysDiff >= 175 && daysDiff <= 185) {
                            // 6个月
                            document.getElementById('renewCycleValue').value = '6';
                            document.getElementById('renewCycleUnit').value = 'month';
                        } else {
                            // 其他情况，计算最接近的年数
                            const years = Math.round(daysDiff / 365);
                            if (years >= 1) {
                                document.getElementById('renewCycleValue').value = years.toString();
                                document.getElementById('renewCycleUnit').value = 'year';
                            } else {
                                // 小于1年的情况，按月计算
                                const months = Math.round(daysDiff / 30);
                                document.getElementById('renewCycleValue').value = Math.max(1, months).toString();
                                document.getElementById('renewCycleUnit').value = 'month';
                            }
                        }
                    } catch (error) {
                        // 出错时使用默认值
                        document.getElementById('renewCycleValue').value = '1';
                        document.getElementById('renewCycleUnit').value = 'year';
                    }
                }
                
                // 显示提示信息
                function showAlert(type, message) {
                    const alertDiv = document.createElement('div');
                    alertDiv.className = 'alert alert-' + type + ' alert-dismissible fade show position-fixed top-0 start-50 translate-middle-x mt-3';
                    alertDiv.style.zIndex = '9999';
                    alertDiv.style.boxShadow = '0 4px 12px rgba(0,0,0,0.15)';
                    alertDiv.style.borderRadius = '8px';
                    alertDiv.style.minWidth = '300px';
                    alertDiv.style.maxWidth = '80%';
                    
                    // 根据消息类型选择合适的图标
                    let iconClass = '';
                    switch(type) {
                        case 'success':
                            iconClass = 'icon-success';
                            break;
                        case 'danger':
                            iconClass = 'icon-error';
                            break;
                        case 'warning':
                            iconClass = 'icon-warning';
                            break;
                        case 'info':
                            iconClass = 'icon-info';
                            break;
                    }
                    
                    alertDiv.innerHTML = '<i class="iconfont ' + iconClass + '"></i> ' + escapeHtml(message) +
                        '<button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>';
                    document.body.appendChild(alertDiv);
                    
                    // 3秒后自动消失
                    setTimeout(() => {
                        alertDiv.classList.remove('show');
                        setTimeout(() => alertDiv.remove(), 300);
                    }, 3000);
                }
                


                // 添加测试单个域名通知的函数
                async function testDomainNotification(domainId) {
                    try {
                        const response = await fetch('/api/domains/' + domainId + '/test-notify', {
                            method: 'POST'
                        });
                        
                        if (!response.ok) {
                            const error = await response.json();
                            throw new Error(error.error || '测试失败');
                        }
                        
                        const result = await response.json();
                        showAlert('success', '通知测试成功！请检查Telegram是否收到消息');
                    } catch (error) {
                        showAlert('danger', '测试通知失败: ' + error.message);
                    }
                }

                // 按照指定字段和顺序排序域名
                function sortDomains(domains, field, order) {
                    domains.sort((a, b) => {
                        let valueA, valueB;
                        
                        // 根据字段提取排序值
                        switch (field) {
                            case 'name':
                                valueA = a.name.toLowerCase();
                                valueB = b.name.toLowerCase();
                                break;
                            case 'suffix':
                                // 获取域名后缀并反转字符串用于排序（从后往前排序）
                                const getSuffixForSort = (domain) => {
                                    return domain.toLowerCase().split('').reverse().join('');
                                };
                                valueA = getSuffixForSort(a.name);
                                valueB = getSuffixForSort(b.name);
                                break;
                            case 'customNote':
                                valueA = (a.customNote || '').toLowerCase();
                                valueB = (b.customNote || '').toLowerCase();
                                break;
                            case 'expiryDate':
                                valueA = new Date(a.expiryDate).getTime();
                                valueB = new Date(b.expiryDate).getTime();
                                break;
                            case 'daysLeft':
                                valueA = a.daysLeft;
                                valueB = b.daysLeft;
                                break;
                            case 'notifyDays':
                                const notifySettingsA = a.notifySettings || { useGlobalSettings: true, notifyDays: 30 };
                                const notifySettingsB = b.notifySettings || { useGlobalSettings: true, notifyDays: 30 };
                                valueA = notifySettingsA.useGlobalSettings ? (telegramConfig.notifyDays || 30) : notifySettingsA.notifyDays;
                                valueB = notifySettingsB.useGlobalSettings ? (telegramConfig.notifyDays || 30) : notifySettingsB.notifyDays;
                                break;
                            default:
                                valueA = a.daysLeft;
                                valueB = b.daysLeft;
                        }
                        
                        // 根据排序顺序返回比较结果
                        if (order === 'asc') {
                            return valueA > valueB ? 1 : valueA < valueB ? -1 : 0;
                        } else {
                            return valueA < valueB ? 1 : valueA > valueB ? -1 : 0;
                        }
                    });
                }
            </script>
        </body>
    </html>
`;

// ================================
// 主请求处理函数
// ================================

// 处理请求
async function handleRequest(request) {
  const url = new URL(request.url);
  const path = url.pathname;
  
  // 配置检测API（在KV检查之前处理）
  if (path === '/api/check-setup' && request.method === 'GET') {
    return await checkSetupStatus();
  }
  
  // 检查是否已配置KV空间
  if (!isKVConfigured()) {
    // 如果请求是"完成设置"按钮的操作
    if (path === '/setup-complete') {
      return Response.redirect(url.origin, 302);
    }
    
    // 显示设置向导页面
    return new Response(getSetupHTML(), {
      headers: {
        'Content-Type': 'text/html;charset=UTF-8',
      },
    });
  }
  
  // 获取标题
  // 优先级：环境变量 > 代码变量 > 默认值'域名到期监控'
  let siteTitle = '域名到期监控';
  if (SITE_NAME) {
    siteTitle = SITE_NAME;
  } else if (DEFAULT_SITE_NAME) {
    siteTitle = DEFAULT_SITE_NAME;
  }

  // 获取正确的密码
  // 优先级：环境变量 > 代码变量；均未配置时禁止登录
  const correctPassword = TOKEN || DEFAULT_TOKEN;

  // 检查是否已经登录（通过签名session token）
  const cookieHeader = request.headers.get('Cookie') || '';
  const session = await validateSession(request);
  const isAuthenticated = session !== null;
  
  // 处理登录POST请求
  if (path === '/login' && request.method === 'POST') {
    try {
      if (!correctPassword) {
        return new Response(JSON.stringify({ success: false, error: '系统未配置访问密码，请先设置 TOKEN 环境变量' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      const requestData = await request.json();
      const submittedPassword = typeof requestData.password === 'string' ? requestData.password : '';
      
      // 获取客户端IP用于限流
      const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';
      
      // 检查登录限流
      const rateLimit = await checkLoginRateLimit(clientIp);
      if (!rateLimit.allowed) {
        return new Response(JSON.stringify({ success: false, error: '登录尝试过多，请' + rateLimit.retryAfter + '分钟后再试' }), {
          status: 429,
          headers: {
            'Content-Type': 'application/json',
            'Retry-After': String(rateLimit.retryAfter * 60),
          },
        });
      }
      
      if (secureEqual(submittedPassword, correctPassword)) {
        // 密码正确，清除失败记录
        await clearLoginFailures(clientIp);
        
        // 生成session token和CSRF token
        const sessionToken = generateSessionToken();
        const csrfToken = generateCsrfToken();
        const now = new Date();
        const expiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000); // 24小时过期
        
        // 存储session到KV
        const sessionData = {
          ip: clientIp,
          csrfToken: csrfToken,
          createdAt: now.toISOString(),
          expiresAt: expiresAt.toISOString()
        };
        await DOMAIN_MONITOR.put('session:' + sessionToken, JSON.stringify(sessionData), { expirationTtl: 86400 });
        
        // 设置session cookie并返回CSRF token
        return new Response(JSON.stringify({ success: true, csrfToken: csrfToken }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Set-Cookie': 'session=' + sessionToken + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400' + (url.protocol === 'https:' ? '; Secure' : ''),
          },
        });
      } else {
        // 密码错误，记录失败
        await recordLoginFailure(clientIp);
        return new Response(JSON.stringify({ success: false, error: '密码错误' }), {
          status: 401,
          headers: {
            'Content-Type': 'application/json',
          },
        });
      }
    } catch (error) {
      logError('Login request failed', error);
      return new Response(JSON.stringify({ success: false, error: '请求格式错误' }), {
        status: 400,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    }
  }
  
  // 处理dashboard页面请求
  if (path === '/dashboard') {
    if (isAuthenticated) {
      // 已登录，显示主页面
      const htmlContent = getHTMLContent(siteTitle, session.csrfToken);
      const response = new Response(htmlContent, {
        headers: {
          'Content-Type': 'text/html;charset=UTF-8',
          'Cache-Control': 'no-store',
        },
      });
      
      return response;
    } else {
      // 未登录，重定向到登录页面
      return Response.redirect(url.origin, 302);
    }
  }
  
  // 登出功能（仅接受 POST，避免被第三方 GET 请求触发）
  if (path === '/logout') {
    if (request.method !== 'POST') {
      return Response.redirect(url.origin, 302);
    }
    const oldSessionToken = getCookieValue(cookieHeader, 'session');
    if (oldSessionToken) {
      try {
        await DOMAIN_MONITOR.delete('session:' + oldSessionToken);
      } catch (e) {
        logError('Logout session delete failed', e);
      }
    }
    return new Response(JSON.stringify({ success: true }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Set-Cookie': 'session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' + (url.protocol === 'https:' ? '; Secure' : ''),
      },
    });
  }
  
  // 根路径或任何其他路径（除了/api和/dashboard）都显示登录页面
  if (path === '/' || (!path.startsWith('/api/') && path !== '/dashboard')) {
    // 如果已登录，重定向到dashboard
    if (isAuthenticated) {
      return Response.redirect(url.origin + '/dashboard', 302);
    }
    
    const loginHtml = getLoginHTML(siteTitle);
    return new Response(loginHtml, {
      headers: {
        'Content-Type': 'text/html;charset=UTF-8',
      },
    });
  }
  
  // API 路由处理
  if (path.startsWith('/api/')) {
    // 检查是否已登录
    if (!isAuthenticated) {
      return jsonResponse({ error: '未授权访问', success: false }, 401);
    }
    
    // CSRF校验：对写操作(POST/PUT/DELETE)验证X-CSRF-Token
    if (request.method === 'POST' || request.method === 'PUT' || request.method === 'DELETE') {
      // 导出和whois查询不需要CSRF校验（GET请求不受影响）
      const csrfToken = request.headers.get('X-CSRF-Token');
      if (!csrfToken || csrfToken !== session.csrfToken) {
        return jsonResponse({ error: 'CSRF校验失败', success: false }, 403);
      }
    }
    
    return await handleApiRequest(request);
  }
  
  // 如果都不匹配，返回登录页面
  const loginHtml = getLoginHTML(siteTitle);
  return new Response(loginHtml, {
    headers: {
      'Content-Type': 'text/html;charset=UTF-8',
    },
  });
}

// ================================
// API处理函数区域
// ================================

// 处理API请求
async function handleApiRequest(request) {
  const url = new URL(request.url);
  const path = url.pathname;
  
  // 获取所有域名
  if (path === '/api/domains' && request.method === 'GET') {
    try {
      const domains = await getDomains();
      return jsonResponse(domains);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '获取域名列表失败' }, 500);
    }
  }
  
  // 添加新域名
  if (path === '/api/domains' && request.method === 'POST') {
    try {
      const domainData = await request.json();
      const domain = await addDomain(domainData);
      return jsonResponse(domain, 201);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '添加域名失败' }, 400);
    }
  }
  
  // 更新域名
  if (path.match(/^\/api\/domains\/[^\/]+$/) && request.method === 'PUT') {
    const id = path.split('/').pop();
    try {
      const domainData = await request.json();
      const domain = await updateDomain(id, domainData);
      return jsonResponse(domain);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '更新域名失败' }, 400);
    }
  }
  
  // 删除域名
  if (path.match(/^\/api\/domains\/[^\/]+$/) && request.method === 'DELETE') {
    const id = path.split('/').pop();
    try {
      await deleteDomain(id);
      return jsonResponse({ success: true });
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '删除域名失败' }, 400);
    }
  }
  
  // 域名续期
  if (path.match(/^\/api\/domains\/[^\/]+\/renew$/) && request.method === 'POST') {
    const id = path.split('/')[3];
    try {
      const renewData = await request.json();
      const domain = await renewDomain(id, renewData);
      return jsonResponse(domain);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '域名续期失败' }, 400);
    }
  }
  
  // 获取Telegram配置
  if (path === '/api/telegram/config' && request.method === 'GET') {
    try {
      const config = await getTelegramConfig();
      return jsonResponse(config);
    } catch (error) {
      logError('Get telegram config failed', error);
      return jsonResponse({ error: '获取Telegram配置失败' }, 500);
    }
  }
  
  // 保存Telegram配置
  if (path === '/api/telegram/config' && request.method === 'POST') {
    try {
      const configData = await request.json();
      const config = await saveTelegramConfig(configData);
      return jsonResponse(config);
    } catch (error) {
      logError('Save telegram config failed', error);
      return jsonResponse({ error: '保存Telegram配置失败: ' + error.message }, 400);
    }
  }
  
  // 测试Telegram通知
  if (path === '/api/telegram/test' && request.method === 'POST') {
    try {
      const result = await testTelegramNotification();
      return jsonResponse(result);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '测试Telegram通知失败: ' + error.message }, 400);
    }
  }

  // 测试单个域名的通知
  if (path.match(/^\/api\/domains\/[^\/]+\/test-notify$/) && request.method === 'POST') {
    const id = path.split('/')[3];
    try {
      const result = await testSingleDomainNotification(id);
      return jsonResponse(result);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '测试通知失败: ' + error.message }, 400);
    }
  }
  
  // ================================
  // 分类管理API
  // ================================
  
  // 获取所有分类
  if (path === '/api/categories' && request.method === 'GET') {
    try {
      const categories = await getCategories();
      return jsonResponse(categories);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '获取分类列表失败' }, 500);
    }
  }
  
  // 添加新分类
  if (path === '/api/categories' && request.method === 'POST') {
    try {
      const categoryData = await request.json();
      const category = await addCategory(categoryData);
      return jsonResponse(category, 201);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: error.message || '添加分类失败' }, 400);
    }
  }
  
  // 更新分类
  if (path.match(/^\/api\/categories\/[^\/]+$/) && request.method === 'PUT') {
    const id = path.split('/').pop();
    try {
      const categoryData = await request.json();
      const category = await updateCategory(id, categoryData);
      return jsonResponse(category);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: error.message || '更新分类失败' }, 400);
    }
  }
  
  // 删除分类
  if (path.match(/^\/api\/categories\/[^\/]+$/) && request.method === 'DELETE') {
    const id = path.split('/').pop();
    try {
      await deleteCategory(id);
      return jsonResponse({ success: true });
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: error.message || '删除分类失败' }, 400);
    }
  }
  
  // 分类排序（上移/下移）
  if (path.match(/^\/api\/categories\/[^\/]+\/move$/) && request.method === 'POST') {
    const id = path.split('/')[3];
    try {
      const { direction } = await request.json();
      await moveCategoryOrder(id, direction);
      return jsonResponse({ success: true });
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: error.message || '移动分类失败' }, 400);
    }
  }
  
  // 分类拖拽排序
  if (path === '/api/categories/reorder' && request.method === 'POST') {
    try {
      const { order } = await request.json();
      await reorderCategories(order);
      return jsonResponse({ success: true });
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: error.message || '更新分类顺序失败' }, 400);
    }
  }
  
  // 批量更新域名分类
  if (path === '/api/domains/batch-update-category' && request.method === 'POST') {
    try {
      const { domainIds, categoryId } = await request.json();
      
      if (!domainIds || !Array.isArray(domainIds) || domainIds.length === 0) {
        return jsonResponse({ error: '域名ID列表不能为空' }, 400);
      }
      
      if (!categoryId) {
        return jsonResponse({ error: '分类ID不能为空' }, 400);
      }
      
      // 获取所有域名
      const domains = await getDomains();
      
      // 更新指定域名的分类
      let updatedCount = 0;
      for (const domainId of domainIds) {
        const domainIndex = domains.findIndex(d => d.id === domainId);
        if (domainIndex !== -1) {
          domains[domainIndex].categoryId = categoryId;
          updatedCount++;
        }
      }
      
      // 保存更新后的域名列表
      await DOMAIN_MONITOR.put('domains', JSON.stringify(domains));
      
      return jsonResponse({
        success: true,
        updatedCount: updatedCount,
        message: `成功更新 ${updatedCount} 个域名的分类`
      });
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: '批量更新分类失败: ' + error.message }, 400);
    }
  }

  // WHOIS域名查询
  if (path === '/api/whois' && request.method === 'POST') {
    try {
      const { domain } = await request.json();
      if (!domain) {
        return jsonResponse({ error: '域名参数不能为空' }, 400);
      }
      
      // 验证域名格式（支持多级域名，如 example.com、example.co.uk、sub.example.com）
      const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$/;
      if (!domainRegex.test(domain)) {
        return jsonResponse({ error: '域名格式不正确，请输入有效的域名（如：example.com）' }, 400);
      }
      
      const result = await queryDomainWhois(domain);
      return jsonResponse(result);
    } catch (error) {
      logError('API ' + path, error);
      return jsonResponse({ error: 'WHOIS查询失败: ' + error.message }, 400);
    }
  }
  
  // 数据导出
  if (path === '/api/export' && request.method === 'GET') {
    try {
      const domains = await getDomains();
      const categories = await getCategories();
      const telegramConfigStr = await DOMAIN_MONITOR.get('telegram_config') || '{}';
      let telegramConfig = {};
      try { telegramConfig = JSON.parse(telegramConfigStr); } catch (e) { telegramConfig = {}; }
      const { botToken, ...safeTelegramConfig } = telegramConfig;
      
      return jsonResponse({
        success: true,
        data: {
          domains: domains,
          categories: categories,
          telegramConfig: Object.assign({}, safeTelegramConfig, { hasBotToken: !!botToken }),
          exportDate: new Date().toISOString(),
          version: '1.0'
        }
      });
    } catch (error) {
      logError('Export failed', error);
      return jsonResponse({ error: '导出失败: ' + error.message }, 500);
    }
  }
  
  // 数据导入
  if (path === '/api/import' && request.method === 'POST') {
    try {
      const { data } = await request.json();
      if (!data || !data.domains) {
        return jsonResponse({ error: '导入数据格式不正确' }, 400);
      }
      
      let importedDomains = 0;
      let importedCategories = 0;
      const categoryIdMap = {};
      
      // 导入分类，并建立旧 ID -> 新 ID 映射
      if (data.categories && Array.isArray(data.categories)) {
        const existingCategories = await getCategories();
        for (const cat of data.categories) {
          const oldId = String(cat.id || '');
          const name = sanitizeText(cat.name, 50).trim();
          if (!name) continue;
          const existing = existingCategories.find(c => c.name === name);
          if (existing) {
            if (oldId) categoryIdMap[oldId] = existing.id;
            continue;
          }
          try {
            const created = await addCategory({ name, description: cat.description });
            if (oldId) categoryIdMap[oldId] = created.id;
            importedCategories++;
          } catch (catError) {
            logError('Import category failed: ' + name, catError);
          }
        }
      }
      
      // 导入域名，并重写 categoryId
      if (data.domains && Array.isArray(data.domains)) {
        const existingDomains = await getDomains();
        const existingNames = new Set(existingDomains.map(d => String(d.name || '').toLowerCase()));
        for (const domain of data.domains) {
          const name = sanitizeText(domain.name, 253).trim();
          if (!name || existingNames.has(name.toLowerCase())) continue;
          const payload = Object.assign({}, domain, {
            name,
            categoryId: categoryIdMap[String(domain.categoryId || '')] || 'default'
          });
          try {
            await addDomain(payload);
            existingNames.add(name.toLowerCase());
            importedDomains++;
          } catch (domainError) {
            logError('Import domain failed: ' + name, domainError);
          }
        }
      }
      
      // 导入Telegram配置：保留原有 Token（导出文件不包含 Token）
      if (data.telegramConfig && typeof data.telegramConfig === 'object') {
        try {
          const existingStr = await DOMAIN_MONITOR.get('telegram_config') || '{}';
          let existing = {};
          try { existing = JSON.parse(existingStr); } catch (e) { existing = {}; }
          const incoming = data.telegramConfig;
          await saveTelegramConfig(Object.assign({}, incoming, {
            botToken: typeof incoming.botToken === 'string' && incoming.botToken ? incoming.botToken : (existing.botToken || ''),
            chatId: typeof incoming.chatId === 'string' && incoming.chatId ? incoming.chatId : (existing.chatId || '')
          }));
        } catch (configError) {
          logError('Import telegram config failed', configError);
        }
      }
      
      return jsonResponse({
        success: true,
        message: '导入成功',
        importedDomains: importedDomains,
        importedCategories: importedCategories
      });
    } catch (error) {
      logError('Import failed', error);
      return jsonResponse({ error: '导入失败: ' + error.message }, 400);
    }
  }
  
  // 404 - 路由不存在
  return jsonResponse({ error: '未找到请求的资源' }, 404);
}

// ================================
// 配置检测函数区域
// ================================

// 检查KV绑定状态
async function checkKVBinding() {
  try {
    if (!DOMAIN_MONITOR) {
      return {
        isValid: false,
        error: 'DOMAIN_MONITOR KV namespace is not bound',
        message: 'KV存储空间未绑定'
      };
    }
    
    // 尝试访问KV存储
    await DOMAIN_MONITOR.get('test');
    return {
      isValid: true,
      message: 'KV存储空间已正确绑定'
    };
  } catch (error) {
    return {
      isValid: false,
      error: error.message,
      message: 'KV存储空间访问失败'
    };
  }
}

// 检查完整的配置状态
async function checkSetupStatus() {
  try {
    const kvStatus = await checkKVBinding();
    
    if (!kvStatus.isValid) {
      return new Response(JSON.stringify({
        success: false,
        message: kvStatus.message,
        details: kvStatus.error,
        nextStep: 'bindKV'
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    
    // 获取正确的密码配置
    const correctPassword = TOKEN || DEFAULT_TOKEN;
    
    // 检查是否需要认证（域名监控系统默认需要认证）
    const authRequired = true;
    const hasAuth = !!(authRequired && correctPassword);
    
    const result = {
      success: true,
      message: hasAuth ? '配置检查完成' : 'KV已绑定，但尚未配置 TOKEN 环境变量，登录功能已禁用',
      kvBound: true,
      authRequired: authRequired,
      hasAuth: hasAuth,
      nextStep: hasAuth ? 'login' : 'setToken'
    };
    
    return new Response(JSON.stringify(result), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });
  } catch (error) {
    logError('Setup status check failed', error);
    return new Response(JSON.stringify({
      success: false,
      message: '配置检查失败',
      details: error.message,
      nextStep: 'retry'
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
}

// ================================
// 数据操作函数区域
// ================================

// 获取所有域名
async function getDomains() {
  const domainsStr = await DOMAIN_MONITOR.get('domains') || '[]';
  let domains = [];
  try { domains = JSON.parse(domainsStr); } catch (e) { domains = []; }
  if (!Array.isArray(domains)) domains = [];
  domains = domains.filter(domain => domain && typeof domain === 'object');
  
  // 数据迁移：为没有categoryId的域名添加默认分类
  let needUpdate = false;
  domains.forEach(domain => {
    if (!domain.categoryId) {
      domain.categoryId = 'default';
      needUpdate = true;
    }
  });
  
  // 如果有数据需要更新，保存到KV
  if (needUpdate) {
    await DOMAIN_MONITOR.put('domains', JSON.stringify(domains));
  }
  
  // 按order排序，如果没有order字段则按创建时间排序
  domains.sort((a, b) => {
    if (a.order !== undefined && b.order !== undefined) {
      return a.order - b.order;
    }
    return new Date(a.createdAt || 0) - new Date(b.createdAt || 0);
  });
  
  return domains;
}

// 添加新域名
async function addDomain(domainData) {
  const domains = await getDomains();
  const name = sanitizeText(domainData.name, 253).trim();
  const registrationDate = toDateOnly(domainData.registrationDate);
  const expiryDate = toDateOnly(domainData.expiryDate);
  
  if (!name || !registrationDate || !expiryDate) {
    throw new Error('域名、注册时间和到期日期为必填项');
  }
  if (!isValidDateString(domainData.registrationDate) || !isValidDateString(domainData.expiryDate)) {
    throw new Error('注册时间或到期日期格式无效，应为 YYYY-MM-DD');
  }
  
  const domain = {
    id: crypto.randomUUID(),
    name,
    registrationDate,
    expiryDate,
    registrar: sanitizeText(domainData.registrar, 200),
    categoryId: sanitizeText(domainData.categoryId, 100) || 'default',
    customNote: sanitizeText(domainData.customNote, 500),
    noteColor: normalizeNoteColor(domainData.noteColor),
    renewLink: sanitizeHttpUrl(domainData.renewLink),
    renewCycle: normalizeRenewCycle(domainData.renewCycle),
    price: normalizePrice(domainData.price),
    lastRenewed: domainData.lastRenewed ? toDateOnly(domainData.lastRenewed) || null : null,
    notifySettings: normalizeNotifySettings(domainData.notifySettings),
    createdAt: new Date().toISOString(),
    order: domains.length + 1
  };
  
  domains.push(domain);
  await DOMAIN_MONITOR.put('domains', JSON.stringify(domains));
  return domain;
}

// 更新域名
async function updateDomain(id, domainData) {
  const domains = await getDomains();
  const index = domains.findIndex(d => d.id === id);
  if (index === -1) {
    throw new Error('域名不存在');
  }
  
  const existing = domains[index];
  const name = sanitizeText(domainData.name, 253).trim();
  const registrationDate = toDateOnly(domainData.registrationDate);
  const expiryDate = toDateOnly(domainData.expiryDate);
  
  if (!name || !registrationDate || !expiryDate) {
    throw new Error('域名、注册时间和到期日期为必填项');
  }
  if (!isValidDateString(domainData.registrationDate) || !isValidDateString(domainData.expiryDate)) {
    throw new Error('注册时间或到期日期格式无效，应为 YYYY-MM-DD');
  }
  
  domains[index] = {
    ...existing,
    name,
    expiryDate,
    registrationDate,
    registrar: domainData.registrar !== undefined ? sanitizeText(domainData.registrar, 200) : existing.registrar,
    categoryId: domainData.categoryId !== undefined ? (sanitizeText(domainData.categoryId, 100) || 'default') : existing.categoryId,
    customNote: domainData.customNote !== undefined ? sanitizeText(domainData.customNote, 500) : existing.customNote,
    noteColor: domainData.noteColor !== undefined ? normalizeNoteColor(domainData.noteColor) : existing.noteColor,
    renewLink: domainData.renewLink !== undefined ? sanitizeHttpUrl(domainData.renewLink) : existing.renewLink,
    renewCycle: domainData.renewCycle !== undefined ? normalizeRenewCycle(domainData.renewCycle) : existing.renewCycle,
    price: domainData.price !== undefined ? normalizePrice(domainData.price) : existing.price,
    lastRenewed: domainData.lastRenewed !== undefined
      ? (domainData.lastRenewed ? toDateOnly(domainData.lastRenewed) || null : null)
      : existing.lastRenewed,
    notifySettings: domainData.notifySettings !== undefined
      ? normalizeNotifySettings(domainData.notifySettings, existing.notifySettings)
      : normalizeNotifySettings(existing.notifySettings),
    updatedAt: new Date().toISOString()
  };
  
  await DOMAIN_MONITOR.put('domains', JSON.stringify(domains));
  return domains[index];
}

// 删除域名
async function deleteDomain(id) {
  const domains = await getDomains();
  
  // 过滤掉要删除的域名
  const newDomains = domains.filter(d => d.id !== id);
  
  // 如果长度相同，说明没有找到要删除的域名
  if (newDomains.length === domains.length) {
    throw new Error('域名不存在');
  }
  
  // 保存到KV
  await DOMAIN_MONITOR.put('domains', JSON.stringify(newDomains));
  
  return true;
}

// 域名续期
async function renewDomain(id, renewData) {
  const domains = await getDomains();
  
  // 查找域名索引
  const index = domains.findIndex(d => d.id === id);
  if (index === -1) {
    throw new Error('域名不存在');
  }
  
  const now = new Date();
  const newExpiryDate = toDateOnly(renewData.newExpiryDate);
  if (!newExpiryDate) {
    throw new Error('续期后的到期日期无效，应为 YYYY-MM-DD');
  }
  const renewCycle = normalizeRenewCycle({ value: renewData.value, unit: renewData.unit });
  
  domains[index] = {
    ...domains[index],
    expiryDate: newExpiryDate,
    renewCycle,
    updatedAt: now.toISOString(),
    lastRenewed: now.toISOString()
  };
  
  await DOMAIN_MONITOR.put('domains', JSON.stringify(domains));
  // 清除旧的分级提醒状态，续期后重新按新到期日提醒
  try {
    await DOMAIN_MONITOR.delete('notify_state:' + id);
  } catch (e) {
    logError('Reset notify state failed', e);
  }
  
  return domains[index];
}

function buildPublicTelegramConfig(config) {
  const tokenFromEnv = !!TG_TOKEN;
  const chatIdFromEnv = !!TG_ID;
  const tokenFromCode = !tokenFromEnv && !!DEFAULT_TG_TOKEN;
  const chatIdFromCode = !chatIdFromEnv && !!DEFAULT_TG_ID;
  return {
    enabled: !!config.enabled,
    chatId: chatIdFromEnv || chatIdFromCode ? '' : (config.chatId || ''),
    botToken: '', // 永不回显 Token；留空保存表示保持原值
    chatIdFromEnv: chatIdFromEnv || chatIdFromCode,
    tokenFromEnv: tokenFromEnv || tokenFromCode,
    hasToken: tokenFromEnv || tokenFromCode || !!config.botToken,
    notifyDays: Number(config.notifyDays) || 30,
    quietHoursEnabled: !!config.quietHoursEnabled,
    quietHoursStart: config.quietHoursStart || '23:00',
    quietHoursEnd: config.quietHoursEnd || '08:00',
    summaryReportEnabled: !!config.summaryReportEnabled,
    summaryReportFrequency: config.summaryReportFrequency || 'weekly',
    tieredReminderEnabled: config.tieredReminderEnabled !== false
  };
}

// 获取Telegram配置（不返回真实 Token）
async function getTelegramConfig() {
  const configStr = await DOMAIN_MONITOR.get('telegram_config') || '{}';
  let config = {};
  try { config = JSON.parse(configStr); } catch (e) { config = {}; }
  return buildPublicTelegramConfig(config);
}

// 保存Telegram配置
async function saveTelegramConfig(configData) {
  const existingStr = await DOMAIN_MONITOR.get('telegram_config') || '{}';
  let existing = {};
  try { existing = JSON.parse(existingStr); } catch (e) { existing = {}; }
  
  const incomingToken = typeof configData.botToken === 'string' ? configData.botToken.trim() : '';
  const incomingChatId = typeof configData.chatId === 'string' ? configData.chatId.trim() : '';
  const botToken = configData.clearBotToken === true ? '' : (incomingToken || existing.botToken || '');
  const chatId = configData.clearChatId === true ? '' : (incomingChatId || existing.chatId || '');
  
  const notifyDays = Number(configData.notifyDays);
  const config = {
    enabled: !!configData.enabled,
    botToken,
    chatId,
    notifyDays: Number.isFinite(notifyDays) && notifyDays >= 1 && notifyDays <= 365 ? Math.floor(notifyDays) : 30,
    quietHoursEnabled: !!configData.quietHoursEnabled,
    quietHoursStart: normalizeTimeString(configData.quietHoursStart, '23:00'),
    quietHoursEnd: normalizeTimeString(configData.quietHoursEnd, '08:00'),
    summaryReportEnabled: !!configData.summaryReportEnabled,
    summaryReportFrequency: configData.summaryReportFrequency === 'monthly' ? 'monthly' : 'weekly',
    tieredReminderEnabled: configData.tieredReminderEnabled !== false
  };
  
  if (config.enabled) {
    const effectiveToken = TG_TOKEN || config.botToken || DEFAULT_TG_TOKEN;
    const effectiveChatId = TG_ID || config.chatId || DEFAULT_TG_ID;
    if (!effectiveToken) {
      throw new Error('启用Telegram通知需要提供机器人Token或在环境变量中配置');
    }
    if (!effectiveChatId) {
      throw new Error('启用Telegram通知需要提供聊天ID或在环境变量中配置');
    }
  }
  
  await DOMAIN_MONITOR.put('telegram_config', JSON.stringify(config));
  return buildPublicTelegramConfig(config);
}

// 测试Telegram通知
async function testTelegramNotification() {
  const config = await getTelegramConfigWithToken();
  
  if (!config.enabled) {
    throw new Error('Telegram通知未启用');
  }
  
  if (!config.botToken) {
    throw new Error('未配置Telegram机器人Token');
  }
  
  if (!config.chatId) {
    throw new Error('未配置Telegram聊天ID');
  }
  
  const message = '这是一条来自域名监控系统的测试通知，如果您收到此消息，表示Telegram通知配置成功！';
  
  const result = await sendTelegramMessage(config, message);
  return { success: true, message: '测试通知已发送' };
}

// 获取完整的Telegram配置（包括token）
async function getTelegramConfigWithToken() {
  const configStr = await DOMAIN_MONITOR.get('telegram_config') || '{}';
  let config = {};
  try { config = JSON.parse(configStr); } catch (e) { config = {}; }
  
  // 优先级：环境变量 > KV 配置 > 代码常量
  const botToken = TG_TOKEN || config.botToken || DEFAULT_TG_TOKEN || '';
  const chatId = TG_ID || config.chatId || DEFAULT_TG_ID || '';
  const notifyDays = Number(config.notifyDays);
  
  return {
    enabled: !!config.enabled,
    botToken,
    chatId,
    notifyDays: Number.isFinite(notifyDays) && notifyDays >= 1 && notifyDays <= 365 ? Math.floor(notifyDays) : 30,
    quietHoursEnabled: !!config.quietHoursEnabled,
    quietHoursStart: config.quietHoursStart || '23:00',
    quietHoursEnd: config.quietHoursEnd || '08:00',
    summaryReportEnabled: !!config.summaryReportEnabled,
    summaryReportFrequency: config.summaryReportFrequency === 'monthly' ? 'monthly' : 'weekly',
    tieredReminderEnabled: config.tieredReminderEnabled !== false
  };
}

// ================================
// 通知功能区域
// ================================
// 分类管理函数区域
// ================================

// 获取所有分类
async function getCategories() {
  const categoriesStr = await DOMAIN_MONITOR.get('categories') || '[]';
  let categories = [];
  try { categories = JSON.parse(categoriesStr); } catch (e) { categories = []; }
  if (!Array.isArray(categories)) categories = [];
  categories = categories.filter(category => category && typeof category === 'object');
  
  // 确保默认分类存在
  const hasDefault = categories.some(cat => cat.id === 'default');
  if (!hasDefault) {
    // 如果不存在默认分类，添加到数组开头
    const defaultCategory = {
      id: 'default',
      name: '默认分类',
      description: '未指定分类的域名',
      order: 0,
      isDefault: true
    };
    categories.unshift(defaultCategory);
  } else {
    // 如果已存在默认分类，只更新必要属性
    const defaultIndex = categories.findIndex(cat => cat.id === 'default');
    categories[defaultIndex] = {
      ...categories[defaultIndex],
      name: '默认分类',
      description: '未指定分类的域名',
      isDefault: true
    };
  }
  
  // 按order排序
  categories.sort((a, b) => a.order - b.order);
  
  return categories;
}

// 添加新分类
async function addCategory(categoryData) {
  const name = sanitizeText(categoryData.name, 50).trim();
  const description = sanitizeText(categoryData.description, 200).trim();
  
  if (!name) {
    throw new Error('分类名称不能为空');
  }
  
  const categories = await getCategories();
  
  // 检查分类名是否已存在
  if (categories.some(cat => cat.name === name)) {
    throw new Error('分类名称已存在');
  }
  
  // 生成新ID
  const id = 'cat_' + Date.now() + '_' + Math.random().toString(36).slice(2, 11);
  
  // 计算新的order值（最大值+1）
  const maxOrder = categories.reduce((max, cat) => Number.isFinite(Number(cat.order)) ? Math.max(max, Number(cat.order)) : max, 0);
  
  const newCategory = {
    id,
    name,
    description: description || '',
    order: maxOrder + 1,
    isDefault: false,
    createdAt: new Date().toISOString()
  };
  
  categories.push(newCategory);
  await DOMAIN_MONITOR.put('categories', JSON.stringify(categories));
  
  return newCategory;
}

// 更新分类
async function updateCategory(id, categoryData) {
  const name = sanitizeText(categoryData.name, 50).trim();
  const description = sanitizeText(categoryData.description, 200).trim();
  
  const categories = await getCategories();
  const categoryIndex = categories.findIndex(cat => cat.id === id);
  
  if (categoryIndex === -1) {
    throw new Error('分类不存在');
  }
  
  // 默认分类不允许修改
  if (id === 'default') {
    throw new Error('默认分类不可修改');
  }
  
  if (!name) {
    throw new Error('分类名称不能为空');
  }
  
  // 检查分类名是否与其他分类重复
  const existingCategory = categories.find(cat => cat.name === name && cat.id !== id);
  if (existingCategory) {
    throw new Error('分类名称已存在');
  }
  
  // 更新分类信息
  categories[categoryIndex] = {
    ...categories[categoryIndex],
    name,
    description,
    updatedAt: new Date().toISOString()
  };
  
  await DOMAIN_MONITOR.put('categories', JSON.stringify(categories));
  
  return categories[categoryIndex];
}

// 删除分类
async function deleteCategory(id) {
  if (id === 'default') {
    throw new Error('不能删除默认分类');
  }
  
  const categories = await getCategories();
  const categoryIndex = categories.findIndex(cat => cat.id === id);
  
  if (categoryIndex === -1) {
    throw new Error('分类不存在');
  }
  
  // 检查该分类下是否有域名
  const domains = await getDomains();
  const domainsInCategory = domains.filter(domain => domain.categoryId === id);
  
  if (domainsInCategory.length > 0) {
    // 将该分类下的域名移动到默认分类
    for (const domain of domainsInCategory) {
      domain.categoryId = 'default';
    }
    await DOMAIN_MONITOR.put('domains', JSON.stringify(domains));
  }
  
  // 删除分类
  categories.splice(categoryIndex, 1);
  await DOMAIN_MONITOR.put('categories', JSON.stringify(categories));
  
  return true;
}

// 移动分类顺序
async function moveCategoryOrder(id, direction) {
  if (id === 'default') {
    throw new Error('不能移动默认分类');
  }
  
  const categories = await getCategories();
  const categoryIndex = categories.findIndex(cat => cat.id === id);
  
  if (categoryIndex === -1) {
    throw new Error('分类不存在');
  }
  
  // 筛选出非默认分类进行排序操作
  const nonDefaultCategories = categories.filter(cat => !cat.isDefault);
  const nonDefaultIndex = nonDefaultCategories.findIndex(cat => cat.id === id);
  
  if (direction === 'up' && nonDefaultIndex > 0) {
    // 上移：与前一个交换order
    const temp = nonDefaultCategories[nonDefaultIndex].order;
    nonDefaultCategories[nonDefaultIndex].order = nonDefaultCategories[nonDefaultIndex - 1].order;
    nonDefaultCategories[nonDefaultIndex - 1].order = temp;
  } else if (direction === 'down' && nonDefaultIndex < nonDefaultCategories.length - 1) {
    // 下移：与后一个交换order
    const temp = nonDefaultCategories[nonDefaultIndex].order;
    nonDefaultCategories[nonDefaultIndex].order = nonDefaultCategories[nonDefaultIndex + 1].order;
    nonDefaultCategories[nonDefaultIndex + 1].order = temp;
  }
  
  await DOMAIN_MONITOR.put('categories', JSON.stringify(categories));
  
  return true;
}

// 重新排序分类
async function reorderCategories(newOrder) {
  const categories = await getCategories();
  
  // 更新分类的order值
  newOrder.forEach((item, index) => {
    const category = categories.find(cat => cat.id === item.id);
    if (category) {
      category.order = index;
    }
  });
  
  await DOMAIN_MONITOR.put('categories', JSON.stringify(categories));
  
  return true;
}

// ================================

// 发送Telegram消息
async function sendTelegramMessage(config, message) {
  // 优先级：环境变量 > 传入配置 > 代码常量
  const botToken = TG_TOKEN || config.botToken || DEFAULT_TG_TOKEN;
  const chatId = TG_ID || config.chatId || DEFAULT_TG_ID;
  
  if (!botToken) {
    throw new Error('未配置Telegram机器人Token');
  }
  
  if (!chatId) {
    throw new Error('未配置Telegram聊天ID');
  }
  
  const url = 'https://api.telegram.org/bot' + botToken + '/sendMessage';
  const chunks = splitTelegramMessage(message);
  let lastResult = null;
  
  for (const chunk of chunks) {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        chat_id: chatId,
        text: chunk,
        parse_mode: 'HTML',
      }),
    });
    
    if (!response.ok) {
      let description = '未知错误';
      try {
        const error = await response.json();
        description = error.description || description;
      } catch (parseError) {}
      throw new Error('发送Telegram消息失败: ' + description);
    }
    lastResult = await response.json();
  }
  
  return lastResult;
}

// 分级提醒阈值（从大到小）
const REMINDER_TIERS = [30, 14, 7, 3, 1];

// 设置定时任务，检查即将到期的域名并发送通知
async function getNotifyState(domainId) {
  try {
    const raw = await DOMAIN_MONITOR.get('notify_state:' + domainId);
    if (!raw) return {};
    const state = JSON.parse(raw);
    return state && typeof state === 'object' ? state : {};
  } catch (e) {
    return {};
  }
}

async function checkExpiringDomains() {
  const domains = await getDomains();
  const now = new Date();
  
  const telegramConfig = await getTelegramConfigWithToken();
  const globalNotifyDays = telegramConfig.enabled ? telegramConfig.notifyDays : 30;
  
  // 检查静默时段（按配置时区计算）
  if (telegramConfig.quietHoursEnabled) {
    const parts = getZonedParts(now);
    const currentMin = parts.hour * 60 + parts.minute;
    const [sH, sM] = normalizeTimeString(telegramConfig.quietHoursStart, '23:00').split(':').map(Number);
    const [eH, eM] = normalizeTimeString(telegramConfig.quietHoursEnd, '08:00').split(':').map(Number);
    const startMin = sH * 60 + sM;
    const endMin = eH * 60 + eM;
    let inQuiet = false;
    if (startMin === endMin) {
      inQuiet = false;
    } else if (startMin < endMin) {
      inQuiet = currentMin >= startMin && currentMin < endMin;
    } else {
      inQuiet = currentMin >= startMin || currentMin < endMin;
    }
    if (inQuiet) {
      console.log('当前处于静默时段，等待下一轮定时任务补发');
      await DOMAIN_MONITOR.put('pending_notification', getTodayString(now), { expirationTtl: 86400 * 2 });
      return;
    }
  }
  
  const pendingNotification = await DOMAIN_MONITOR.get('pending_notification');
  if (pendingNotification) {
    console.log('补发静默时段通知:', pendingNotification);
  }
  
  const tieredEnabled = telegramConfig.tieredReminderEnabled !== false;
  const expiringDomains = [];
  const expiredDomains = [];
  const stateUpdates = [];
  const nowMs = Date.now();
  
  for (const domain of domains) {
    const daysLeft = daysUntilDate(domain.expiryDate, now);
    if (!Number.isFinite(daysLeft)) continue;
    
    const notifySettings = normalizeNotifySettings(domain.notifySettings);
    if (!notifySettings.enabled) continue;
    
    const notifyDays = notifySettings.useGlobalSettings ? globalNotifyDays : notifySettings.notifyDays;
    
    if (daysLeft <= 0) {
      const state = await getNotifyState(domain.id);
      if (!state.expiredAt || nowMs - Number(state.expiredAt) >= 7 * 86400000) {
        expiredDomains.push(domain);
        stateUpdates.push({ id: domain.id, state: Object.assign({}, state, { expiredAt: nowMs }) });
      }
    } else if (daysLeft <= notifyDays) {
      const state = await getNotifyState(domain.id);
      if (tieredEnabled) {
        let currentTier = null;
        for (const tier of REMINDER_TIERS) {
          if (daysLeft <= tier) {
            currentTier = tier;
            break;
          }
        }
        if (currentTier === null) continue;
        
        const lastTier = Number.isFinite(Number(state.tier)) ? Number(state.tier) : null;
        if (lastTier === null || currentTier < lastTier) {
          expiringDomains.push(domain);
          stateUpdates.push({
            id: domain.id,
            state: Object.assign({}, state, { tier: lastTier === null ? currentTier : Math.min(lastTier, currentTier) })
          });
        }
      } else if (!state.simpleNotified) {
        expiringDomains.push(domain);
        stateUpdates.push({ id: domain.id, state: Object.assign({}, state, { simpleNotified: true }) });
      }
    }
  }
  
  if (expiringDomains.length === 0 && expiredDomains.length === 0) return;
  
  if (!telegramConfig.enabled || !telegramConfig.botToken || !telegramConfig.chatId) {
    console.log('Telegram通知未启用或未配置，跳过发送');
    return;
  }
  
  try {
    await sendCombinedDomainsNotification(telegramConfig, expiringDomains, expiredDomains);
    // 每个域名只写一个状态 key，降低 KV 写入量
    for (const update of stateUpdates) {
      await DOMAIN_MONITOR.put('notify_state:' + update.id, JSON.stringify(update.state), { expirationTtl: 86400 * 400 });
    }
    await DOMAIN_MONITOR.delete('pending_notification');
  } catch (error) {
    logError('Telegram notification failed', error);
  }
}

// 发送合并的域名通知（即将到期和已过期）- 增强版，按时间段分组
async function sendCombinedDomainsNotification(config, expiringDomains, expiredDomains) {
  if (expiringDomains.length === 0 && expiredDomains.length === 0) return;
  
  let message = '';
  
  // 处理即将到期的域名 - 按时间段分组
  if (expiringDomains.length > 0) {
    const title = '🚨 <b>域名到期提醒</b> 🚨';
    const separator = '===================';
    
    message += title + '\n' + separator + '\n\n';
    
    // 将即将到期的域名按剩余天数分组
    const today = new Date();
    const groups = {
      urgent: [], // 1-3天
      soon: [],   // 4-7天
      near: [],   // 8-15天
      moderate: [], // 16-30天
      later: []   // 30天以上
    };
    
    expiringDomains.forEach(domain => {
      const expiryDate = new Date(domain.expiryDate);
      const daysLeft = daysUntilDate(domain.expiryDate);
      
      if (daysLeft <= 3) {
        groups.urgent.push(domain);
      } else if (daysLeft <= 7) {
        groups.soon.push(domain);
      } else if (daysLeft <= 15) {
        groups.near.push(domain);
      } else if (daysLeft <= 30) {
        groups.moderate.push(domain);
      } else {
        groups.later.push(domain);
      }
    });
    
    // 按优先级输出各组域名
    const groupConfig = [
      { key: 'urgent', title: '🔴 <b>紧急 (1-3天)</b>', icon: '🔴' },
      { key: 'soon', title: '🟠 <b>即将到期 (4-7天)</b>', icon: '🟠' },
      { key: 'near', title: '🟡 <b>临近到期 (8-15天)</b>', icon: '🟡' },
      { key: 'moderate', title: '🟢 <b>需要关注 (16-30天)</b>', icon: '🟢' },
      { key: 'later', title: '🔵 <b>提前提醒 (30天以上)</b>', icon: '🔵' }
    ];
    
    let isFirstGroup = true;
    groupConfig.forEach(groupInfo => {
      const groupDomains = groups[groupInfo.key];
      if (groupDomains.length > 0) {
        if (!isFirstGroup) {
          message += '\n━━━━━━━━━━━━━━━━\n\n';
        }
        isFirstGroup = false;
        
        message += groupInfo.title + ' (' + groupDomains.length + '个域名)\n\n';
        
        groupDomains.forEach((domain, index) => {
          const expiryDate = new Date(domain.expiryDate);
          const daysLeft = daysUntilDate(domain.expiryDate);
          
          if (index > 0) {
            message += '\n';
          }
          
          message += '🌍 域名: ' + escapeTelegramHtml(domain.name) + '\n';
          if (domain.registrar) {
            message += '🏬 注册厂商: ' + escapeTelegramHtml(domain.registrar) + '\n';
          }
          message += '⏳ 剩余时间: ' + daysLeft + ' 天\n';
          message += '📅 到期日期: ' + formatDate(domain.expiryDate) + '\n';
          
          if (domain.renewLink) {
            message += '⚠️ 点击续期: ' + escapeTelegramHtml(domain.renewLink) + '\n';
          } else {
            message += '⚠️ 点击续期: 未设置续期链接\n';
          }
        });
      }
    });
  }
  
  // 如果两种类型的域名都存在，添加分隔线
  if (expiringDomains.length > 0 && expiredDomains.length > 0) {
    message += '\n━━━━━━━━━━━━━━━━\n\n';
  }
  
  // 处理已过期的域名
  if (expiredDomains.length > 0) {
    const title = '🚫 <b>域名已过期提醒</b> 🚫';
    const separator = '=====================';
    
    message += title + '\n' + separator + '\n\n';
    
    expiredDomains.forEach((domain, index) => {
      const expiryDate = new Date(domain.expiryDate);
      const today = new Date();
      const daysLeft = daysUntilDate(domain.expiryDate);
      
      if (index > 0) {
        message += '\n';
      }
      
      message += '🌍 域名: ' + escapeTelegramHtml(domain.name) + '\n';
      if (domain.registrar) {
        message += '🏬 注册厂商: ' + escapeTelegramHtml(domain.registrar) + '\n';
      }
      message += '⏳ 剩余时间: ' + daysLeft + ' 天\n';
      message += '📅 到期日期: ' + formatDate(domain.expiryDate) + '\n';
      
      if (domain.renewLink) {
        message += '⚠️ 点击续期: ' + escapeTelegramHtml(domain.renewLink) + '\n';
      } else {
        message += '⚠️ 点击续期: 未设置续期链接\n';
      }
    });
  }
  
  // 发送消息
  return await sendTelegramMessage(config, message);
}

// 添加测试单个域名通知的后端函数
async function testSingleDomainNotification(id) {
  // 获取域名信息
  const domains = await getDomains();
  const domain = domains.find(d => d.id === id);
  
  if (!domain) {
    throw new Error('域名不存在');
  }
  
  // 获取Telegram配置
  const telegramConfig = await getTelegramConfigWithToken();
  
  if (!telegramConfig.enabled) {
    throw new Error('Telegram通知未启用');
  }
  
  if (!telegramConfig.botToken) {
    throw new Error('未配置Telegram机器人Token');
  }
  
  if (!telegramConfig.chatId) {
    throw new Error('未配置Telegram聊天ID');
  }
  
  // 构建测试消息
  const expiryDate = new Date(domain.expiryDate);
  const today = new Date();
  const daysLeft = daysUntilDate(domain.expiryDate);
  const isExpired = daysLeft <= 0;
  
  let title = isExpired ? 
    '🚫 <b>域名已过期测试通知</b> 🚫' : 
    '🚨 <b>域名到期测试通知</b> 🚨';
  
  // 根据不同通知类型使用不同长度的分隔线
  // 域名到期测试通知使用23个字符，域名已过期测试通知使用25个字符
  const separator = isExpired ? 
    '=========================' : 
        '=======================';
  
  let message = title + '\n' + separator + '\n\n';
  message += '这是一条测试通知，用于预览域名' + (isExpired ? '已过期' : '到期') + '提醒的格式：\n\n';

  message += '🌍 <b>域名:</b> ' + escapeTelegramHtml(domain.name) + '\n';
  if (domain.registrar) {
    message += '🏬 <b>注册厂商:</b> ' + escapeTelegramHtml(domain.registrar) + '\n';
  }
  message += '⏳ <b>剩余时间:</b> ' + daysLeft + ' 天\n';
  message += '📅 <b>到期日期:</b> ' + formatDate(domain.expiryDate) + '\n';
  
  if (domain.renewLink) {
    message += '⚠️ <b>点击续期:</b> ' + escapeTelegramHtml(domain.renewLink) + '\n';
  } else {
    message += '⚠️ <b>点击续期:</b> 未设置续期链接\n';
  }
  
  // 发送测试消息
  const result = await sendTelegramMessage(telegramConfig, message);
  return { success: true, message: '测试通知已发送' };
}

// ================================
// Cloudflare Workers事件处理
// ================================

// 定时任务：每小时检查到期域名；汇总报告按星期/日期判断
// 检查并发送汇总报告
async function checkAndSendSummaryReport() {
  try {
    const tgConfig = await getTelegramConfigWithToken();
    if (!tgConfig.enabled || !tgConfig.summaryReportEnabled) return;
    
    const now = new Date();
    const todayStr = getTodayString(now);
    const todayParts = getZonedParts(now);
    const todayWeekday = new Date(Date.UTC(todayParts.year, todayParts.month - 1, todayParts.day)).getUTCDay();
    const lastReport = await DOMAIN_MONITOR.get('last_summary_report');
    const freq = tgConfig.summaryReportFrequency || 'weekly';
    
    if (lastReport) {
      const lastParts = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(lastReport));
      const lastUtc = lastParts
        ? Date.UTC(Number(lastParts[1]), Number(lastParts[2]) - 1, Number(lastParts[3]))
        : new Date(lastReport).getTime();
      const todayUtc = Date.UTC(todayParts.year, todayParts.month - 1, todayParts.day);
      const daysSince = Math.floor((todayUtc - lastUtc) / 86400000);
      if (freq === 'weekly' && daysSince < 7) return;
      if (freq === 'monthly' && daysSince < 30) return;
    }
    if (freq === 'weekly' && todayWeekday !== 1) return;
    if (freq === 'monthly' && todayParts.day !== 1) return;
    
    const domains = await getDomains();
    let expiredCount = 0, expiringCount = 0;
    let nextMonthExpiring = [];
    const costByCurrency = {};
    
    domains.forEach(domain => {
      const daysLeft = daysUntilDate(domain.expiryDate, now);
      if (daysLeft <= 0) expiredCount++;
      else if (daysLeft <= 30) expiringCount++;
      if (daysLeft > 0 && daysLeft <= 30) nextMonthExpiring.push(domain);
      const priceInfo = getAnnualizedPriceInfo(domain.price);
      if (priceInfo && priceInfo.value > 0) {
        costByCurrency[priceInfo.currency] = (costByCurrency[priceInfo.currency] || 0) + priceInfo.value;
      }
    });
    
    let msg = '\u{1f4cb} <b>\u{57df}\u{540d}\u{76d1}\u{63a7}\u{6c47}\u{603b}\u{62a5}\u{544a}</b> \u{1f4cb}\n';
    msg += '================================\n\n';
    msg += '\u{1f4ca} <b>\u{603b}\u{57df}\u{540d}\u{6570}:</b> ' + domains.length + '\n';
    msg += '\u{1f6ab} <b>\u{5df2}\u{8fc7}\u{671f}:</b> ' + expiredCount + '\n';
    msg += '\u{26a0}\u{fe0f} <b>\u{5373}\u{5c06}\u{5230}\u{671f}(\u{2264}30\u{5929}):</b> ' + expiringCount + '\n';
    msg += '\u{1f4b0} <b>\u{5e74}\u{5ea6}\u{7eed}\u{8d39}\u{6210}\u{672c}:</b> ' + formatCostSummary(costByCurrency) + '\n';
    
    if (nextMonthExpiring.length > 0) {
      msg += '\n\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\u{2501}\n';
      msg += '\u{1f4c5} <b>\u{4e0b}\u{6708}\u{5230}\u{671f}\u{6e05}\u{5355}:</b>\n\n';
      nextMonthExpiring.forEach(d => {
        const dl = daysUntilDate(d.expiryDate, now);
        msg += '\u{2022} ' + escapeTelegramHtml(d.name) + ' (' + dl + '\u{5929}, ' + formatDate(d.expiryDate) + ')\n';
      });
    }
    msg += '\n\u{23f0} \u{62a5}\u{544a}\u{65f6}\u{95f4}: ' + now.toISOString();
    
    await sendTelegramMessage(tgConfig, msg);
    await DOMAIN_MONITOR.put('last_summary_report', todayStr);
    console.log('Summary report sent');
  } catch (error) {
    logError('Summary report failed', error);
  }
}

// ================================
// 辅助函数区域
// ================================

// 页脚功能已移除

// 页脚功能已移除


// 获取配置向导HTML
function getSetupHTML() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>域名监控系统 - 初始化配置</title>
    <link rel="icon" type="image/svg+xml" href="${LOGO_URL || DEFAULT_LOGO}">
    <link rel="stylesheet" href="${ICONFONT_CSS}">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #333;
            line-height: 1.6;
        }
        
        .setup-container {
            background: white;
            border-radius: 16px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.15);
            padding: 40px;
            max-width: 800px;
            width: 90%;
            margin: 20px;
        }
        
        .setup-header {
            text-align: center;
            margin-bottom: 40px;
        }
        
        .setup-header .iconfont {
            font-size: 64px;
            color: #272830;
            margin-bottom: 16px;
            display: block;
        }
        
        .setup-header h1 {
            color: #2c3e50;
            font-size: 28px;
            margin-bottom: 8px;
        }
        
        .setup-header p {
            color: #7f8c8d;
            font-size: 16px;
        }
        
        .step {
            margin-bottom: 30px;
            padding: 24px;
            border: 1px solid #e1e8ed;
            border-radius: 12px;
            background: #f8fafc;
        }
        
        .step-title {
            display: flex;
            align-items: center;
            font-size: 18px;
            font-weight: 600;
            color: #2c3e50;
            margin-bottom: 16px;
        }
        
        .step-number {
            background: #667eea;
            color: white;
            width: 28px;
            height: 28px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 14px;
            font-weight: bold;
            margin-right: 12px;
        }
        
        .step-content {
            color: #555;
            line-height: 1.7;
        }
        
        .code-block {
            background: #2c3e50;
            color: #ecf0f1;
            padding: 16px;
            border-radius: 8px;
            font-family: 'Monaco', 'Menlo', 'Ubuntu Mono', monospace;
            font-size: 14px;
            margin: 12px 0;
            overflow-x: auto;
        }
        
        .config-table {
            width: 100%;
            border-collapse: collapse;
            margin: 16px 0;
        }
        
        .config-table th,
        .config-table td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #e1e8ed;
        }
        
        .config-table th {
            background: #f1f3f4;
            font-weight: 600;
            color: #2c3e50;
        }
        
        .config-table code {
            background: #f1f3f4;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: 'Monaco', 'Menlo', 'Ubuntu Mono', monospace;
            font-size: 13px;
        }
        
        .check-button {
            width: 100%;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            padding: 16px 24px;
            border-radius: 12px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
            margin-top: 30px;
            text-decoration: none;
            display: inline-block;
            text-align: center;
        }
        
        .check-button:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(102, 126, 234, 0.4);
            color: white;
            text-decoration: none;
        }
        
        .check-button:active {
            transform: translateY(0);
        }
        
        .check-button:disabled {
            background: #bdc3c7;
            cursor: not-allowed;
            transform: none;
            box-shadow: none;
        }
        
        .status-message {
            margin-top: 20px;
            padding: 16px;
            border-radius: 8px;
            font-weight: 500;
            display: none;
        }
        
        .status-success {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        
        .status-error {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
        
        .status-loading {
            background: #d1ecf1;
            color: #0c5460;
            border: 1px solid #bee5eb;
        }
        
        .loading-spinner {
      display: inline-block;
            width: 16px;
            height: 16px;
            border: 2px solid #ffffff;
      border-radius: 50%;
            border-top-color: transparent;
            animation: spin 1s ease-in-out infinite;
            margin-right: 8px;
        }
        
        @keyframes spin {
            to { transform: rotate(360deg); }
        }
        
        .iconfont {
            font-size: 20px;
            margin-right: 8px;
        }
        
        @media (max-width: 768px) {
            .setup-container {
                padding: 24px;
                margin: 10px;
            }
            
            .setup-header h1 {
                font-size: 24px;
            }
            
            .code-block {
                font-size: 12px;
                padding: 12px;
            }
    }
  </style>
</head>
<body>
  <div class="setup-container">
        <div class="setup-header">
            <i class="iconfont icon-jiankong-zichanjiankong"></i>
            <h1>欢迎使用域名到期监控系统</h1>
            <p>首次使用需要进行简单配置，请按照以下步骤完成初始化</p>
    </div>
    
    <div class="step">
            <div class="step-title">
                <span class="step-number">1</span>
                <i class="iconfont icon-database"></i>
                绑定 KV 存储空间 (必需)
            </div>
            <div class="step-content">
                <p>在 Cloudflare Workers 控制台中为您的 Worker 绑定 KV 存储空间：</p>
                <ol style="margin: 12px 0 12px 20px;">
                    <li>进入 Cloudflare 控制台 → Workers & Pages</li>
                    <li>找到您的 Worker 项目，点击进入</li>
                    <li>转到 "设置" → "变量"</li>
                    <li>在 "KV 命名空间绑定" 部分点击 "添加绑定"</li>
                    <li>变量名称填写：<code>DOMAIN_MONITOR</code></li>
                    <li>选择或创建一个 KV 命名空间</li>
                    <li>点击 "保存并部署"</li>
      </ol>
            </div>
    </div>
    
    <div class="step">
            <div class="step-title">
                <span class="step-number">2</span>
                <i class="iconfont icon-setting"></i>
                配置环境变量 (TOKEN 必填，其余可选)
            </div>
            <div class="step-content">
                <p>根据需要在 "设置" → "变量" → "环境变量" 中添加以下配置：</p>
                <table class="config-table">
                    <thead>
                        <tr>
                            <th>变量名</th>
                            <th>说明</th>
                            <th>示例</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><code>TOKEN</code></td>
                            <td>登录密码（必填，未设置将禁止登录）</td>
                            <td>your_password</td>
                        </tr>
                        <tr>
                            <td><code>SITE_NAME</code></td>
                            <td>网站标题</td>
                            <td>我的域名监控</td>
                        </tr>
                        <tr>
                            <td><code>TIMEZONE</code></td>
                            <td>时区（用于剩余天数、静默时段和汇总报告）</td>
                            <td>Asia/Shanghai</td>
                        </tr>
                        <tr>
                            <td><code>LOGO_URL</code></td>
                            <td>自定义 Logo 图片 URL</td>
                            <td>https://example.com/logo.png</td>
                        </tr>
                        <tr>
                            <td><code>BACKGROUND_URL</code></td>
                            <td>自定义背景图片 URL</td>
                            <td>https://example.com/bg.jpg</td>
                        </tr>
                        <tr>
                            <td><code>TG_TOKEN</code></td>
                            <td>Telegram Bot Token（用于到期通知）</td>
                            <td>1234567890:ABC...</td>
                        </tr>
                        <tr>
                            <td><code>TG_ID</code></td>
                            <td>Telegram Chat ID</td>
                            <td>123456789</td>
                        </tr>
                    </tbody>
                </table>
                <p><strong>注意：</strong>环境变量配置后需要重新部署 Worker 才能生效。</p>
            </div>
        </div>
        
        <button class="check-button" onclick="checkConfiguration()">
            <i class="iconfont icon-check"></i>
            检测配置并进入系统
        </button>
        
        <div id="statusMessage" class="status-message"></div>
    </div>
    
    <script>
        async function checkConfiguration() {
            const button = document.querySelector('.check-button');
            const statusDiv = document.getElementById('statusMessage');
            
            // 设置加载状态
            button.disabled = true;
            button.innerHTML = '<span class="loading-spinner"></span>检测配置中...';
            
            statusDiv.className = 'status-message status-loading';
            statusDiv.style.display = 'block';
            statusDiv.textContent = '正在检测配置状态...';
            
            try {
                const response = await fetch('/api/check-setup');
                const result = await response.json();
                
                if (result.success && result.nextStep !== 'setToken') {
                    statusDiv.className = 'status-message status-success';
                    statusDiv.textContent = result.message + '，即将跳转...';
                    
                    setTimeout(() => {
                        if (result.nextStep === 'dashboard') {
                            window.location.href = '/dashboard';
                        } else {
                            window.location.href = '/';
                        }
                    }, 1500);
                } else {
                    statusDiv.className = 'status-message status-error';
                    statusDiv.textContent = result.message + (result.details ? ' - ' + result.details : '');
                    button.disabled = false;
                    button.innerHTML = '<i class="iconfont icon-refresh"></i>重新检测';
                }
            } catch (error) {
                statusDiv.className = 'status-message status-error';
                statusDiv.textContent = '检测失败: ' + error.message;
                button.disabled = false;
                button.innerHTML = '<i class="iconfont icon-refresh"></i>重新检测';
            }
        }
    </script>
<div style="position:fixed;bottom:0;right:0;background:rgba(0,0,0,0.7);color:#0f0;padding:2px 8px;font-size:11px;z-index:9999;border-radius:4px 0 0 0;">v20261101f</div>
</body>
</html>`;
}

// ================================
// ES Module 入口
// ================================
export default {
  async fetch(request, env) {
    setupEnv(env);
    try {
      return withSecurityHeaders(await handleRequest(request));
    } catch (error) {
      logError('Unhandled request error', error);
      return withSecurityHeaders(new Response('Internal Server Error', {
        status: 500,
        headers: { 'Content-Type': 'text/plain;charset=UTF-8' }
      }));
    }
  },
  
  async scheduled(event, env, ctx) {
    setupEnv(env);
    ctx.waitUntil(Promise.all([
      checkExpiringDomains().catch(error => logError('Scheduled expiry check failed', error)),
      checkAndSendSummaryReport().catch(error => logError('Scheduled summary report failed', error))
    ]));
  }
};
