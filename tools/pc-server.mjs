import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(PROJECT_ROOT, 'shared-web');
const DATA_DIR = path.join(PROJECT_ROOT, 'data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');
const PORT = Number(process.env.PORT || 8686);

const RSA_PRIVATE_KEY_B64 =
  'MIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQC3Ij9dkS9pmNeORIuDOFavCpO92Ieh/jglB8vAqxe3pA2VakZ' +
  'NNHN7caHvNb4DTCAMlRcFrRVf1K2CGHKdrgiyJGe0kwAnCwUTihCe9jkMzl+ZNKHYtWufUv7ISh+FZXfHi/huyl/MqIPzagIB3g' +
  'lpAJ4T7T7gWGT1+fklekZ8URfMqbTXUa/3QBCmwfKrdv4YiIOuPqpifxYK9BWeNYKUOyWbF+dKVi9Wns9mU55Tvw23yF1/jYpXm' +
  'zv9MTZnybgnIKnXdXmBSyGxxxj9hVqdvQuMyslForGxxHIIDaGS26vZTdqfJGeFoBCHHMXzGaNC/1uF0x87VA7au4jxuBORAgMB' +
  'AAECgf8CgPVc0h9T0kMgLs+5e4uz2PEsJ0mzbUZXO0QN3kj0ucl1wX40kAMELQmJu7JdWS0W/vLRoQwpwz6cCLmIbliwFs9UKK5' +
  'X2k63davEgJlHE4s7DP0peVF/XCMfmePUbw60K7W5zgqBQcyMB2b/n4mBZgDDRPsXFh5LPp+pY4KTMIK2TcWCTOi+7SeoNkKaOX' +
  'wfkprBCYSNdi6OociMVLUaVd16MHofseuaUKPXoTI8vaa7MbT4RGXEPiuXbwfN6G5j9Gi3zN8c+1Im9rLLcXUNnwxJCmt5cIsSd' +
  'KY/BwL5YbfzwWZSSfqnVIZmYZFfCFLy45EfNWf8tJNODy5QlQkCgYEA38XpPi2TPVkCRfOL4pjeWRW4C6fa0ziBgtJtN4Elx7o4' +
  '01BgUNNuOW4/NhTMSlf1Z9qEGi2M2Eyj1xT8ZMlH2+fILAwV+G2sQIY4NY9XMHsPGGCsDOIvYvw76yYXnBOcaOX1+jY+g2ING1Z' +
  'b+P0ymR8lXb/a3Y+gKhfeEYqbA+UCgYEA0YIKzX/pAYWyxJhgr+8ki5DkYCCZGb3H2v0APqb9CNbgFtkEEdgJTdcpRKuEgkmIp+' +
  'iR7i9TiwCy3rwHUn5wodn5cSnGq/nIRRa+YtGJc4qmjEo0TZJNcmx4U4vjKfTDc6wZkaQ9nzGF5Fww3xMh5u+0Rh+IfH74dktMN' +
  '3hxLj0CgYAwpU6SNMgocvwahtpnFUJo7V7IMeJRPpxw+xvBEDNNWv9VeMinaX8xvvTA5f6PPtXbkNZc9oAC2Y5YiHhh1Jvpg1ax' +
  'tKLmEbl7gXIgupuCr43Vh9Z/KoCQrTK9aNeDF4RODYfOsBIg76TXx4tQ8oIYZXvzCG0k8z8nR28AMziFvQKBgQC3YkG8cQruZy3' +
  '8gXiYZxYxCAmuzrnUW1cVq0FMlfSEiTkrJpg2WkiClyQrVIqvVFhGyP77YveYg2sOJb2vCrfiJB8AW9Xn8MLJHshVTR4oQaPYxp' +
  'cTk00xLBsC3j5gGjv/AxR6dC3wK3QMWFn62Q9iykyc2LsqZiVrvisfntBK7QKBgAJu8Z3zUHojUtOTsiziwiApOdNfYhHpkp8fU' +
  'YsskYaxb8DIdthYnZIV1hfh+0Qqly7zv8ykys3q+g0HFiBpd6L9VhE1BTgnvDf1dsag1nk6+/JFWYaOJVD0IGtDT0pRtiEPM9EY' +
  'p6H2gMnN8/CRt6ndUJwqeV9xjw6Sl0ftaKuF';

const AES_IV = Buffer.from('opqrstuvwxyz{|}~', 'ascii');
const PRIVATE_KEY = crypto.createPrivateKey({
  key: Buffer.from(RSA_PRIVATE_KEY_B64, 'base64'),
  format: 'der',
  type: 'pkcs8',
});

export function decryptSecret5(dataStr) {
  return crypto.privateDecrypt(
    { key: PRIVATE_KEY, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(dataStr.slice(6).trim(), 'base64')
  ).toString('utf8');
}

export function deriveAesKey(sessionId, secret5) {
  let key = '';
  const len = sessionId.length;
  let idx = 0;
  const offset = (sessionId.charCodeAt(1) % 3) - 1;
  for (let i = 0; i < 16; i++) {
    if (i === 5 || i === 7 || i === 10 || i === 11 || i === 13) {
      key += String.fromCharCode(secret5.charCodeAt(idx++) + offset);
    } else if (len > i * 4 + 2) {
      key += String.fromCharCode(sessionId.charCodeAt(len - 2 - i * 4) - 1);
    } else {
      key += String.fromCharCode(sessionId.charCodeAt(i * 4 - 31) + 1);
    }
  }
  return key;
}

export function encryptPayload(sessionId, secret5, jsonStr, prefix = null) {
  const chars = '0123456789abcdefghijklmnopqrstuvwxyz';
  const pfx = prefix || Array.from({ length: 6 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
  const keyStr = deriveAesKey(sessionId, secret5);
  const cipher = crypto.createCipheriv('aes-128-cbc', Buffer.from(keyStr, 'ascii'), AES_IV);
  const enc = Buffer.concat([cipher.update(jsonStr, 'utf8'), cipher.final()]);
  return { keyStr, body: pfx + enc.toString('hex') };
}

export function decryptPayload(keyStr, respText) {
  const hex = respText.trim().slice(6).trim();
  const decipher = crypto.createDecipheriv('aes-128-cbc', Buffer.from(keyStr, 'ascii'), AES_IV);
  return Buffer.concat([decipher.update(Buffer.from(hex, 'hex')), decipher.final()]).toString('utf8');
}

export function parseXmlNodeJs(jsSource) {
  const map = {};
  for (const rawLine of String(jsSource || '').split(/\r?\n|;/)) {
    const line = rawLine.trim();
    const match = line.match(/^(?:var\s+)?([A-Za-z0-9_]+)\s*=\s*(.+)$/);
    if (!match) continue;
    const [, name, rhs] = match;
    const parts = rhs.split('+').map((p) => p.trim());
    let val = '';
    let ok = true;
    for (const p of parts) {
      const sm = p.match(/^["'](.*)["']$/);
      if (sm) val += sm[1];
      else if (Object.prototype.hasOwnProperty.call(map, p)) val += map[p];
      else { ok = false; break; }
    }
    if (ok) map[name] = val;
  }
  return map;
}

export function reconcileWindow({ pendingRawTx, pendingRawRx, officialDTx, officialDRx }) {
  const rawTxSum = Object.values(pendingRawTx).reduce((a, b) => a + b, 0);
  const rawRxSum = Object.values(pendingRawRx).reduce((a, b) => a + b, 0);
  const macs = Array.from(new Set([...Object.keys(pendingRawTx), ...Object.keys(pendingRawRx)]));
  const allocated = [];
  let allocTx = 0;
  let allocRx = 0;
  let topTxIdx = -1;
  let topTxRaw = -1;
  let topRxIdx = -1;
  let topRxRaw = -1;
  for (const mac of macs) {
    const rTx = pendingRawTx[mac] || 0;
    const rRx = pendingRawRx[mac] || 0;
    const fTx = officialDTx > 0 && rawTxSum > 0 ? Math.round((rTx / rawTxSum) * officialDTx) : 0;
    const fRx = officialDRx > 0 && rawRxSum > 0 ? Math.round((rRx / rawRxSum) * officialDRx) : 0;
    const idx = allocated.length;
    allocated.push({ mac, txBytes: fTx, rxBytes: fRx, rawTx: Math.round(rTx), rawRx: Math.round(rRx) });
    allocTx += fTx;
    allocRx += fRx;
    if (rTx > topTxRaw) { topTxRaw = rTx; topTxIdx = idx; }
    if (rRx > topRxRaw) { topRxRaw = rRx; topRxIdx = idx; }
  }
  let unattributedTx = officialDTx - allocTx;
  if (unattributedTx !== 0 && rawTxSum > 0 && topTxIdx >= 0) {
    allocated[topTxIdx].txBytes = Math.max(0, allocated[topTxIdx].txBytes + unattributedTx);
    unattributedTx = 0;
  }
  let unattributedRx = officialDRx - allocRx;
  if (unattributedRx !== 0 && rawRxSum > 0 && topRxIdx >= 0) {
    allocated[topRxIdx].rxBytes = Math.max(0, allocated[topRxIdx].rxBytes + unattributedRx);
    unattributedRx = 0;
  }
  return {
    allocated,
    unattributedTx: Math.max(0, unattributedTx),
    unattributedRx: Math.max(0, unattributedRx),
  };
}

function getLocalLanIp() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const i of list || []) {
      if (i.family === 'IPv4' && !i.internal && (i.address.startsWith('192.168.') || i.address.startsWith('10.') || i.address.startsWith('172.'))) {
        return i.address;
      }
    }
  }
  return '127.0.0.1';
}

function todayStr(date = new Date()) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function loadStore() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(STORE_PATH)) {
    try { return JSON.parse(fs.readFileSync(STORE_PATH, 'utf8')); } catch {}
  }
  return {
    settings: {
      cpeHost: process.env.CPE_HOST || 'http://192.168.8.1',
      cpeUser: process.env.CPE_USER || 'admin',
      cpePass: process.env.CPE_PASS || '',
      pollIntervalSec: 2,
      standbyIntervalSec: 60,
      billingStartDay: 1,
      alertDayGb: 0,
      alertMonthGb: 0,
      alertDeviceDayGb: 0,
      sourceMode: 'cpe_api',
      probeToken: crypto.randomBytes(16).toString('hex'),
    },
    devices: {},
    daily: {}, // daily[day][mac] = { txBytes, rxBytes, source }
    hourly: {}, // hourly[day][mac][hour] = { txBytes, rxBytes }
    seconds: [], // [{ tsSec, mac, txBytes, rxBytes, source }]
    flows: {}, // flows[hourTs][key] = { mac, domain, dstIp, dstPort, proto, appName, isProxy, txBytes, rxBytes, hits, lastSeen }
    ipCache: {}, // ipCache[ip] = { ip, country, countryCode, region, city, isp, org, asn, reverse, updatedAt }
    events: [],
    signalHistory: [],
  };
}

const store = loadStore();
if (process.env.CPE_HOST) store.settings.cpeHost = process.env.CPE_HOST;
if (process.env.CPE_USER) store.settings.cpeUser = process.env.CPE_USER;
if (process.env.CPE_PASS) store.settings.cpePass = process.env.CPE_PASS;

let saveTimer = null;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), 'utf8');
  }, 1500);
}

class FiberHomeClient {
  constructor() {
    this.secret5 = '';
    this.loggedIn = false;
    this.xmlNodes = {};
    this.queue = Promise.resolve();
  }

  get baseUrl() { return (store.settings.cpeHost || 'http://192.168.8.1').replace(/\/+$/, ''); }

  headers() {
    return {
      'User-Agent': 'Mozilla/5.0 FiberHomeCPECenter/1.0',
      'X-Requested-With': 'XMLHttpRequest',
      'Accept': 'application/json, text/javascript, */*; q=0.01',
      'Content-Type': 'application/json; charset=utf-8',
      'Origin': this.baseUrl,
      'Referer': `${this.baseUrl}/${this.loggedIn ? 'main.html' : 'login.html'}`,
    };
  }

  runLocked(fn) {
    const p = this.queue.then(fn, fn);
    this.queue = p.catch(() => {});
    return p;
  }

  x(name) { return this.xmlNodes[name] || ''; }

  async httpGet(p) {
    const r = await fetch(this.baseUrl + p, { headers: this.headers(), signal: AbortSignal.timeout(12000) });
    if (r.status === 418 || r.status === 403) {
      this.loggedIn = false;
      const err = new Error(`Session expired HTTP ${r.status}`);
      err.status = r.status;
      throw err;
    }
    if (!r.ok) throw new Error(`GET ${p} HTTP ${r.status}`);
    return r.text();
  }

  async ensureSecret5() {
    if (this.secret5.length === 5) return;
    const j = JSON.parse(await this.httpGet('/fh_api/tmp/FHNCAPIS?ajaxmethod=is_encrypt'));
    this.secret5 = decryptSecret5(j.data);
  }

  async getSessionId() {
    for (let i = 0; i < 2; i++) {
      const t = await this.httpGet('/fh_api/tmp/FHNCAPIS?ajaxmethod=get_refresh_sessionid');
      if (t && t.trim()) {
        const sid = JSON.parse(t).sessionid;
        if (sid) return sid;
      }
    }
    throw new Error('Empty get_refresh_sessionid');
  }

  async postRaw(method, dataObj = null, check = true, isSign = false) {
    await this.ensureSecret5();
    const sessionid = await this.getSessionId();
    const { keyStr, body } = encryptPayload(sessionid, this.secret5, JSON.stringify({ dataObj, ajaxmethod: method, sessionid }));
    const pathUrl = isSign
      ? `/fh_api/sign/${method}?_${Math.random()}`
      : `/fh_api/tmp/${check ? 'FHAPIS' : 'FHNCAPIS'}?_${Math.random()}`;
    const r = await fetch(this.baseUrl + pathUrl, {
      method: 'POST',
      headers: this.headers(),
      body,
      signal: AbortSignal.timeout(15000),
    });
    const text = await r.text();
    if (r.status === 418 || r.status === 403) {
      this.loggedIn = false;
      const err = new Error(`Session expired HTTP ${r.status}`);
      err.status = r.status;
      err.kicked = text.trim() === '-1';
      throw err;
    }
    if (!r.ok) throw new Error(`POST ${method} HTTP ${r.status}`);
    if (isSign) {
      try { return JSON.parse(text); } catch { return { raw: text.trim() }; }
    }
    return JSON.parse(decryptPayload(keyStr, text));
  }

  async ensureLoggedIn(force = false) {
    return this.runLocked(async () => {
      if (this.loggedIn && !force) return;
      if (!store.settings.cpePass) throw new Error('Missing CPE password');
      this.secret5 = '';
      await this.ensureSecret5();
      const xmlRes = await this.postRaw('get_xmlnode_js_file', null, false, false);
      this.xmlNodes = parseXmlNodeJs(xmlRes.xml || '');
      const res = await this.postRaw('DO_WEB_LOGIN', { username: store.settings.cpeUser, password: store.settings.cpePass }, true, true);
      if (Number(res?.result) !== 0) throw new Error(`DO_WEB_LOGIN failed result=${res?.result}`);
      this.loggedIn = true;
      await this.httpGet('/fh_api/tmp/FHAPIS?ajaxmethod=set_developer_mode').catch(() => {});
    });
  }

  async call(method, dataObj = null) {
    await this.ensureLoggedIn();
    try {
      return await this.runLocked(() => this.postRaw(method, dataObj, true, false));
    } catch (e) {
      if ((e.status === 418 || e.status === 403) && !e.kicked) {
        await this.ensureLoggedIn(true);
        return this.runLocked(() => this.postRaw(method, dataObj, true, false));
      }
      throw e;
    }
  }

  async logout() {
    if (!this.loggedIn) return;
    try {
      await this.runLocked(() => this.postRaw('DO_WEB_LOGOUT', null, true, true));
    } catch {}
    this.loggedIn = false;
  }
}

const client = new FiberHomeClient();
const UNATTR = '__UNATTRIBUTED__';
const SPEED_FACTOR_BYTES_PER_SEC = 128.0;

const runtime = {
  state: 'CONNECTING',
  lastSampleTs: 0,
  lastProbeTs: 0,
  probePackets: 0,
  lastFlowTs: 0,
  liveFlows: [],
  unreadSms: 0,
  model: 'LG6151M',
  firmware: '',
  tempC: 0,
  uptime: '-',
  wanIp: '',
  networkMode: '',
  liveTxBps: 0,
  liveRxBps: 0,
  todayLimitBytes: 0,
  monthLimitBytes: 0,
  cpeTotals: {},
  lastSignal: {},
  liveDevices: new Map(),
  speedHistory: [],
  prevSampleMs: 0,
  prevHostUp: {},
  prevHostDn: {},
  pendingRawTx: {},
  pendingRawRx: {},
  prevOfficialTx: -1,
  prevOfficialRx: -1,
  prevDay: todayStr(),
  prevOwTx: {},
  prevOwRx: {},
  errCount: 0,
  lastSlowMs: 0,
};

function addEvent(eventType, message) {
  store.events.unshift({ ts: Date.now(), eventType, message });
  if (store.events.length > 100) store.events.length = 100;
  scheduleSave();
}

const PROXY_PORTS = new Set([7890, 7891, 8388, 8443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 51820, 1194, 4500, 1080, 10808, 10809, 9443, 4433]);
const PROXY_KEYWORDS = ['airport', 'proxy', 'v2ray', 'trojan', 'clash', 'ss-', 'vmess', 'vless', 'hysteria', 'tuic', 'vpn', 'shadowsocks', 'wireguard', 'sing-box', 'subconverter'];
const FLOW_DOMAIN_RULES = [
  [['mesu.apple.com', 'appldnld.apple.com', 'swcdn.apple.com', 'updates.cdn-apple.com', 'updates-http.cdn-apple.com', 'gdmf.apple.com', 'mesu-cdn.origin-apple.com.akadns.net'], 'Apple 系统更新 / OTA'],
  [['icloud-content.com', 'icloud.com', 'gateway.icloud.com', 'icloud-content.com.', 'icloud.com.'], 'Apple iCloud 同步/备份'],
  [['mzstatic.com', 'itunes.apple.com', 'apps.apple.com', 'iosapps.itunes.apple.com'], 'Apple App Store'],
  [['cdn-apple.com', 'aaplimg.com', 'apple.com', 'apple-dns.cn', 'apple-dns.net', 'apple-relay', '.apple.com.', '-apple.com.'], 'Apple 系统服务'],
  [['weixin', 'wechat', 'wx.qq.com', 'qpic.cn', 'qlogo.cn'], '微信'],
  [['v.qq.com', 'video.qq.com'], '腾讯视频'],
  [['qq.com', 'gtimg.com', 'gtimg.cn', 'myqcloud.com', 'tencent.com'], 'QQ / 腾讯系'],
  [['douyinvod', 'douyin', 'iesdouyin', 'bytedance', 'byteimg', 'bytetos', 'zjcdn', 'snssdk', 'toutiao', 'amemv', 'pstatp'], '抖音 / 字节跳动'],
  [['bilivideo', 'bilibili', 'hdslb', 'biliapi', 'acgvideo', 'bilicdn', 'biliimg'], '哔哩哔哩'],
  [['xiaohongshu', 'xhscdn'], '小红书'],
  [['kuaishou', 'kwimgs', 'gifshow', 'yximgs'], '快手'],
  [['weibo', 'sinaimg', 'sinajs'], '微博'],
  [['aliyundrive', 'alipan'], '阿里云盘'],
  [['quark.cn'], '夸克网盘/浏览器'],
  [['youku'], '优酷视频'],
  [['taobao', 'tmall', 'alicdn', 'alipay', 'alibaba'], '淘宝 / 阿里系'],
  [['baidupcs', 'pan.baidu.com'], '百度网盘'],
  [['baidu.com', 'bdstatic', 'bcebos', 'shifen.com'], '百度系'],
  [['iqiyi', 'qy.net', '71.am'], '爱奇艺'],
  [['music.163.com', 'music.126.net', 'netease', '163.com'], '网易云 / 网易'],
  [['jd.com', '360buyimg'], '京东'],
  [['pinduoduo', 'yangkeduo', 'pddpic'], '拼多多'],
  [['meituan', 'dpfile'], '美团'],
  [['zhihu', 'zhimg'], '知乎'],
  [['xunlei', 'sandai', 'onethingpcs', 'xycdn', 'pcdn'], '迅雷 / PCDN'],
  [['landrop.app'], 'LANDrop 局域网传输'],
  [['alidns.com', 'doh.pub', 'dns.google', 'cloudflare-dns.com', 'dns.quad9.net'], '加密 DNS (DoH/DoT)'],
  [['googlevideo', 'youtube', 'ytimg'], 'YouTube'],
  [['googleapis', 'google.com', 'gstatic', 'gvt1.com', 'gvt2.com'], 'Google 服务'],
  [['githubusercontent', 'github.com', 'githubassets'], 'GitHub'],
  [['steamcontent', 'steampowered', 'steamstatic', 'steamcommunity', 'steamserver.net'], 'Steam'],
  [['nflxvideo', 'netflix'], 'Netflix'],
  [['telegram', 't.me'], 'Telegram'],
  [['twimg', 'twitter', 'x.com'], 'X / Twitter'],
  [['cdninstagram', 'instagram', 'fbcdn', 'facebook'], 'Meta / Instagram'],
  [['tiktokcdn', 'tiktok'], 'TikTok'],
  [['onedrive', 'windowsupdate', 'microsoft', 'office.com', 'live.com', 'msedge', 'azure'], 'Microsoft / OneDrive'],
  [['ks-cdn.com', 'ksyuncdn.com', 'ksyungslb.com'], '金山云 CDN'],
  [['wscdns.com', 'wscloudcdn.com', 'ourdvs.com', 'lxdns.com'], '网宿 CDN'],
  [['fastly.net', 'fastly-edge.com'], 'Fastly CDN'],
  [['cloudflare'], 'Cloudflare'],
  [['amazonaws'], 'AWS'],
  [['akamai'], 'Akamai CDN'],
];

function ipv4ToUint32(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function makeCidr(spec, label) {
  const [ipStr, bitsStr] = spec.split('/');
  const bits = Number(bitsStr);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { network: ((ipv4ToUint32(ipStr) || 0) & mask) >>> 0, mask, label };
}

const FLOW_CIDR_RULES = [
  makeCidr('17.0.0.0/8', 'Apple 服务 (IP 直连)'),
  makeCidr('223.5.5.5/32', '阿里加密 DNS (DoH/DoT)'),
  makeCidr('223.6.6.6/32', '阿里加密 DNS (DoH/DoT)'),
  makeCidr('119.29.29.29/32', '腾讯加密 DNS (DoH/DoT)'),
  makeCidr('1.12.12.12/32', '腾讯加密 DNS (DoH/DoT)'),
  makeCidr('120.53.53.53/32', '腾讯加密 DNS (DoH/DoT)'),
  makeCidr('114.114.114.114/32', '114 DNS'),
  makeCidr('114.114.115.115/32', '114 DNS'),
  makeCidr('1.1.1.1/32', 'Cloudflare (CDN/代理常用)'),
  makeCidr('1.0.0.1/32', 'Cloudflare (CDN/代理常用)'),
  makeCidr('104.16.0.0/12', 'Cloudflare (CDN/代理常用)'),
  makeCidr('172.64.0.0/13', 'Cloudflare (CDN/代理常用)'),
  makeCidr('162.158.0.0/15', 'Cloudflare (CDN/代理常用)'),
  makeCidr('188.114.96.0/20', 'Cloudflare (CDN/代理常用)'),
  makeCidr('8.8.8.8/32', 'Google 服务 (IP 直连)'),
  makeCidr('8.8.4.4/32', 'Google 服务 (IP 直连)'),
  makeCidr('142.250.0.0/15', 'Google 服务 (IP 直连)'),
  makeCidr('172.217.0.0/16', 'Google 服务 (IP 直连)'),
  makeCidr('216.58.192.0/19', 'Google 服务 (IP 直连)'),
  makeCidr('149.154.160.0/20', 'Telegram (IP 直连)'),
  makeCidr('91.108.4.0/22', 'Telegram (IP 直连)'),
  makeCidr('91.108.8.0/22', 'Telegram (IP 直连)'),
  makeCidr('91.108.12.0/22', 'Telegram (IP 直连)'),
  makeCidr('91.108.16.0/22', 'Telegram (IP 直连)'),
  makeCidr('91.108.56.0/22', 'Telegram (IP 直连)'),
  makeCidr('140.82.112.0/20', 'GitHub (IP 直连)'),
  makeCidr('103.28.54.0/24', 'Steam (IP 直连)'),
  makeCidr('155.133.224.0/19', 'Steam (IP 直连)'),
  makeCidr('162.254.192.0/21', 'Steam (IP 直连)'),
];

const FLOW_ORG_RULES = [
  [['apple'], 'Apple 服务 (IP 归属)'],
  [['tencent', '腾讯'], '腾讯系 (IP 归属)'],
  [['alibaba', 'aliyun', '阿里'], '阿里系 (IP 归属)'],
  [['bytedance', 'douyin', '字节'], '抖音 / 字节跳动 (IP 归属)'],
  [['bilibili', '哔哩哔哩'], '哔哩哔哩 (IP 归属)'],
  [['baidu', '百度'], '百度系 (IP 归属)'],
  [['kingsoft', 'ksyun', '金山'], '金山云 CDN (IP 归属)'],
  [['wangsu', 'chinanetcenter', '网宿'], '网宿 CDN (IP 归属)'],
  [['cloudflare'], 'Cloudflare (IP 归属)'],
  [['google'], 'Google 服务 (IP 归属)'],
  [['amazon', 'amazon web services'], 'AWS (IP 归属)'],
  [['microsoft', 'azure'], 'Microsoft (IP 归属)'],
  [['fastly'], 'Fastly CDN (IP 归属)'],
  [['akamai'], 'Akamai CDN (IP 归属)'],
  [['valve', 'steam'], 'Steam (IP 归属)'],
  [['telegram'], 'Telegram (IP 归属)'],
  [['huawei', '华为'], '华为云 (IP 归属)'],
  [['netease', '网易'], '网易系 (IP 归属)'],
  [['jd.com', 'jingdong', '京东'], '京东 (IP 归属)'],
];

const VPS_KEYWORDS = ['vultr', 'choopa', 'digitalocean', 'linode', 'hetzner', 'ovh', 'dmit', 'it7', 'bandwagon', 'leaseweb', 'contabo', 'racknerd', 'misaka', 'xtom', 'clawcloud', 'oracle', 'zenlayer', 'gcore', 'm247', 'datacamp', 'cdn77'];

function isPublicFlowIp(ip) {
  const s = String(ip || '').trim().toLowerCase();
  if (!s) return false;
  if (s.includes(':')) {
    return !(s.startsWith('fe80:') || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('ff') || s === '::1' || s === '0000:0000:0000:0000:0000:0000:0000:0001' || s === '0000:0000:0000:0000:0000:0000:0000:0000');
  }
  const parts = s.split('.');
  if (parts.length !== 4) return false;
  const a = Number(parts[0]), b = Number(parts[1]);
  if (!Number.isInteger(a) || !Number.isInteger(b)) return false;
  if (a === 10 || a === 127 || a === 0 || a >= 224) return false;
  if (a === 192 && b === 168) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  return true;
}

function classifyByCidr(ip) {
  const v = ipv4ToUint32(ip);
  if (v === null) return null;
  for (const r of FLOW_CIDR_RULES) {
    if (((v & r.mask) >>> 0) === r.network) return r.label;
  }
  return null;
}

function formatIpMetaSummary(m) {
  if (!m) return '';
  const loc = Array.from(new Set([m.country, m.region, m.city].map((s) => String(s || '').trim()).filter(Boolean))).join(' ');
  const asnShort = String(m.asn || '').trim().split(/\s+/)[0];
  const asn = /^AS\d+$/i.test(asnShort) ? asnShort : '';
  const prov = String(m.org || m.isp || '').trim();
  const provWithAsn = prov && asn ? `${prov} (${asn})` : (prov || asn);
  return [loc, provWithAsn].filter(Boolean).join(' · ');
}

function matchesFlowRule(domain, needle) {
  if (needle.startsWith('.') || needle.startsWith('-') || needle.endsWith('.')) return domain.includes(needle);
  if (needle.includes('.')) return domain === needle || domain.endsWith(`.${needle}`);
  return domain.includes(needle);
}

function classifyByIpMeta(meta) {
  if (!meta) return null;
  const rev = String(meta.reverse || '').trim().toLowerCase();
  if (rev) {
    for (const [needles, label] of FLOW_DOMAIN_RULES) {
      if (needles.some((k) => matchesFlowRule(rev, k))) return { label, isVps: false };
    }
  }
  const hay = `${meta.org || ''} ${meta.isp || ''} ${meta.asn || ''}`.toLowerCase();
  if (hay.trim()) {
    for (const [needles, label] of FLOW_ORG_RULES) {
      if (needles.some((k) => hay.includes(k))) return { label, isVps: false };
    }
    if (VPS_KEYWORDS.some((k) => hay.includes(k))) {
      return { label: `海外 VPS/节点 (${meta.country || meta.countryCode || '未知地区'})`, isVps: true };
    }
  }
  return null;
}

function classifyFlow(domain, dstIp, dstPort, proto, ipMeta = null) {
  const d = String(domain || '').trim().toLowerCase();
  const port = Number(dstPort) || 0;
  const hasProxyWord = d.length > 0 && PROXY_KEYWORDS.some((k) => d.includes(k));
  const isProxyPort = PROXY_PORTS.has(port);
  const isStdPort = port === 80 || port === 443 || port === 53 || port === 123;
  if (d) {
    for (const [needles, label] of FLOW_DOMAIN_RULES) {
      if (needles.some((k) => matchesFlowRule(d, k))) return { appName: label, isProxySuspect: isProxyPort, kind: isProxyPort ? 'proxy' : 'normal' };
    }
    if (hasProxyWord || isProxyPort) return { appName: '代理/VPN 隧道', isProxySuspect: true, kind: 'proxy' };
    const parts = d.split('.').filter(Boolean);
    return { appName: parts.length >= 2 ? parts.slice(-2).join('.') : d, isProxySuspect: false, kind: 'normal' };
  }
  const cidrLabel = classifyByCidr(dstIp);
  if (cidrLabel) return { appName: cidrLabel, isProxySuspect: isProxyPort, kind: isProxyPort ? 'proxy' : 'normal' };
  if (ipMeta) {
    const mm = classifyByIpMeta(ipMeta);
    if (mm) {
      if (mm.isVps || isProxyPort) return { appName: mm.label, isProxySuspect: true, kind: 'proxy' };
      return { appName: mm.label, isProxySuspect: false, kind: isStdPort ? 'normal' : 'high_port' };
    }
  }
  if (isProxyPort) return { appName: '代理/VPN 隧道', isProxySuspect: true, kind: 'proxy' };
  if (!isStdPort) {
    if (ipMeta && ipMeta.countryCode && ipMeta.countryCode !== 'CN') {
      return { appName: '海外高端口直连 (疑似代理)', isProxySuspect: true, kind: 'proxy' };
    }
    return { appName: '高端口直连 (代理/P2P/PCDN)', isProxySuspect: true, kind: 'high_port' };
  }
  const appName = port === 443 ? '未解析 HTTPS/QUIC IP' : port === 80 ? '未解析 HTTP IP' : `直连 IP (:${port})`;
  return { appName, isProxySuspect: false, kind: 'normal' };
}

const ipInFlight = new Set();
let lastIpBatchMs = 0;

async function resolveIpBatchNow(ips, limit = 40, manual = false) {
  if (!store.ipCache || typeof store.ipCache !== 'object') store.ipCache = {};
  const now = Date.now();
  const cutoff = now - 7 * 86400000;
  const candidates = Array.from(new Set(ips.map((s) => String(s || '').trim().toLowerCase())))
    .filter((ip) => isPublicFlowIp(ip) && !classifyByCidr(ip) && (!store.ipCache[ip] || (store.ipCache[ip].updatedAt || 0) < cutoff))
    .slice(0, limit);
  if (!candidates.length) return 0;
  const clean = candidates.filter((ip) => !ipInFlight.has(ip));
  if (!clean.length) {
    if (!manual) return 0;
    let tries = 0;
    while (tries < 4 && candidates.some((ip) => ipInFlight.has(ip))) {
      await new Promise((r) => setTimeout(r, 800));
      tries++;
    }
    return candidates.filter((ip) => {
      const m = store.ipCache[ip];
      return m && (m.country || m.org || m.isp || m.reverse);
    }).length;
  }
  const earlyWait = 4500 - (Date.now() - lastIpBatchMs);
  if (!manual && lastIpBatchMs > 0 && earlyWait > 0) return 0;
  for (const ip of clean) ipInFlight.add(ip);
  try {
    const waitMs = 4500 - (Date.now() - lastIpBatchMs);
    if (lastIpBatchMs > 0 && waitMs > 0) {
      await new Promise((r) => setTimeout(r, waitMs));
    }
    lastIpBatchMs = Date.now();
    const r = await fetch('http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,isp,org,as,reverse', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(clean.map((query) => ({ query }))),
      signal: AbortSignal.timeout(7000),
    });
    if (!r.ok) return 0;
    const arr = await r.json();
    let added = 0;
    let dirty = false;
    const ts = Date.now();
    for (let i = 0; i < (Array.isArray(arr) ? arr.length : 0); i++) {
      const o = arr[i];
      // Index-map back to exact requested IP so uncompressed IPv6 matches stored dstIp
      const reqIp = clean[i] || String(o?.query || '').trim().toLowerCase();
      if (!reqIp) continue;
      if (o?.status !== 'success') {
        store.ipCache[reqIp] = { ip: reqIp, updatedAt: ts };
        dirty = true;
        continue;
      }
      store.ipCache[reqIp] = {
        ip: reqIp, country: o.country || '', countryCode: o.countryCode || '',
        region: o.regionName || '', city: o.city || '', isp: o.isp || '',
        org: o.org || '', asn: o.as || '', reverse: o.reverse || '', updatedAt: ts,
      };
      added++;
      dirty = true;
    }
    if (dirty) scheduleSave();
    return added;
  } catch {
    return 0;
  } finally {
    for (const ip of clean) ipInFlight.delete(ip);
  }
}

function addDaily(day, mac, tx, rx, source) {
  if (tx <= 0 && rx <= 0) return;
  if (!store.daily[day]) store.daily[day] = {};
  if (!store.daily[day][mac]) store.daily[day][mac] = { txBytes: 0, rxBytes: 0, source };
  store.daily[day][mac].txBytes += Math.round(tx);
  store.daily[day][mac].rxBytes += Math.round(rx);
  store.daily[day][mac].source = source;
  const hr = String(new Date().getHours()).padStart(2, '0') + ':00';
  if (!store.hourly) store.hourly = {};
  if (!store.hourly[day]) store.hourly[day] = {};
  if (!store.hourly[day][mac]) store.hourly[day][mac] = {};
  if (!store.hourly[day][mac][hr]) store.hourly[day][mac][hr] = { txBytes: 0, rxBytes: 0 };
  store.hourly[day][mac][hr].txBytes += Math.round(tx);
  store.hourly[day][mac][hr].rxBytes += Math.round(rx);
  if (!Array.isArray(store.seconds)) store.seconds = [];
  const tsSec = Math.floor(Date.now() / 1000);
  const rTx = Math.round(tx);
  const rRx = Math.round(rx);
  const last = store.seconds[store.seconds.length - 1];
  if (last && last.tsSec === tsSec && last.mac === mac) {
    last.txBytes += rTx;
    last.rxBytes += rRx;
  } else {
    store.seconds.push({ tsSec, mac, txBytes: rTx, rxBytes: rRx, source });
  }
  if (store.seconds.length > 150000) {
    const cutoffSec = tsSec - 48 * 3600;
    store.seconds = store.seconds.filter((s) => s.tsSec >= cutoffSec);
  }
  scheduleSave();
}

async function fetchOnlineDevices() {
  const res = await client.call('get_xml_childnode_value', {
    url: client.x('x_Hosts_Host_obj'),
    node: {
      HostName: client.x('x_Host_HostName'),
      DevName: client.x('x_Host_DevName'),
      MACAddress: client.x('x_Host_MacAddress'),
      IPAddress: client.x('x_Host_IPAddress'),
      IPv6Address: client.x('x_Host_IPv6Address'),
      Active: client.x('x_Host_Active'),
      UpSpeed: client.x('x_Host_UpSpeed'),
      DownSpeed: client.x('x_Host_DownSpeed'),
      MaxUSBandwidth: client.x('x_Host_MaxUSBandwidth'),
      MaxDSBandwidth: client.x('x_Host_MaxDSBandwidth'),
      InternetAccess: client.x('x_Host_InternetAccess'),
      ConnectionType: client.x('x_Host_ConnectionType'),
      OnlineTime: client.x('x_Host_OnlineTime'),
    },
  });
  return (res.data || []).filter((d) => String(d.Active) === '1').map((d) => {
    const mac = String(d.MACAddress || '').toUpperCase();
    const upRaw = Number(d.UpSpeed) || 0;
    const dnRaw = Number(d.DownSpeed) || 0;
    return {
      mac,
      alias: store.devices[mac]?.alias || '',
      hostName: d.HostName || '',
      devName: d.DevName || '',
      ip: d.IPAddress || '',
      ipv6: d.IPv6Address || '',
      connectionType: String(d.ConnectionType ?? ''),
      onlineTime: Number(d.OnlineTime) || 0,
      upRaw,
      downRaw: dnRaw,
      upBps: Math.round(upRaw * 1024),
      downBps: Math.round(dnRaw * 1024),
      maxUsKbps: Number(d.MaxUSBandwidth) || 0,
      maxDsKbps: Number(d.MaxDSBandwidth) || 0,
      internetAccess: String(d.InternetAccess ?? '2'),
      childNodeIdx: String(d.child_node_idx ?? ''),
    };
  });
}

async function fetchTrafficStats() {
  const ts = client.x('x_TrafficStats_obj');
  return client.call('get_value_by_xmlnode', {
    SpeedTxBytes: ts + client.x('x_SpeedTxBytes'),
    SpeedRxBytes: ts + client.x('x_SpeedRxBytes'),
    TodayTotalTxBytes: ts + client.x('x_TodayTotalTxBytes'),
    TodayTotalRxBytes: ts + client.x('x_TodayTotalRxBytes'),
    TodayTotalBytes: ts + client.x('x_TodayTotalBytes'),
    MonthTxBytes: ts + client.x('x_MonthTxBytes'),
    MonthRxBytes: ts + client.x('x_MonthRxBytes'),
    MonthTotalBytes: ts + client.x('x_MonthTotalBytes'),
    DayTrafficSwitch: ts + client.x('x_TodayThresholdSwitch'),
    MonthTrafficSwitch: ts + client.x('x_MonthThresholdSwitch'),
    DayTrafficInput: ts + client.x('x_TodayThresholdBytes'),
    MonthTrafficInput: ts + client.x('x_MonthThresholdBytes'),
    MonthStartDay: ts + client.x('x_MonthStartDay'),
  });
}

async function fetchRfSignal() {
  const r = client.x('x_RadioSignalParameter_obj');
  const raw = await client.call('get_value_by_xmlnode', {
    WorkMode: r + client.x('x_RadioSignal_WorkMode'),
    NR_Band: r + client.x('x_RadioSignal_NR_Band'),
    NR_PCI: r + client.x('x_RadioSignal_NR_PCI'),
    NR_Power: r + client.x('x_RadioSignal_NR_Power'),
    NR_CQI: r + client.x('x_RadioSignal_NR_CQI'),
    NR_QCI: r + client.x('x_RadioSignal_NR_QCI'),
    SSB_RSRP: r + client.x('x_RadioSignal_SSB_RSRP'),
    SSB_RSRQ: r + client.x('x_RadioSignal_SSB_RSRQ'),
    SSB_SINR: r + client.x('x_RadioSignal_SSB_SINR'),
    SSB_RSSI: r + client.x('x_RadioSignal_SSB_RSSI'),
    NCGI: r + client.x('x_RadioSignal_NCGI'),
    TAC: r + client.x('x_RadioSignal_TAC'),
    DL_AMBR: r + client.x('x_RadioSignal_DL_AMBR'),
    UL_AMBR: r + client.x('x_RadioSignal_UL_AMBR'),
  });
  return {
    workMode: raw.WorkMode || '',
    band: raw.NR_Band || '',
    pci: raw.NR_PCI || '',
    rsrp: raw.SSB_RSRP || '',
    rsrq: raw.SSB_RSRQ || '',
    sinr: raw.SSB_SINR || '',
    rssi: raw.SSB_RSSI || '',
    cqi: raw.NR_CQI || '',
    qci: raw.NR_QCI || '',
    txPower: raw.NR_Power || '',
    cellId: raw.NCGI || '',
    tac: raw.TAC || '',
    dlAmbr: raw.DL_AMBR || '',
    ulAmbr: raw.UL_AMBR || '',
  };
}

async function fetchSimInfo() {
  const s = client.x('x_SIM_1_obj');
  const raw = await client.call('get_value_by_xmlnode', {
    SIMStatus: s + client.x('x_SIM_1_SIMStatus'),
    IMEI: s + client.x('x_SIM_1_IMEI'),
    IMSI: s + client.x('x_SIM_1_IMSI'),
    ICCID: s + client.x('x_SIM_1_ICCID'),
    NetworkMode: s + client.x('x_SIM_1_NetworkMode'),
    CarrierName: s + client.x('x_SIM_1_CarrierName'),
    RegisterStatus: s + client.x('x_SIM_1_RegisterStatus'),
    PLMN: s + client.x('x_SIM_1_plmn'),
  });
  const modeMap = { 1: '3G', 2: '4G', 3: '5G', 4: '4G+', 5: '5G+', 6: '5GA' };
  const stMap = { '-1': '未知', 0: '正常', 1: '异常' };
  const regMap = { '-1': '未知', 0: '已注册', 1: '被拒绝' };
  return {
    carrierName: raw.CarrierName || '',
    networkModeLabel: modeMap[raw.NetworkMode] || raw.NetworkMode || '',
    simStatusLabel: stMap[raw.SIMStatus] || '未插卡',
    registerStatusLabel: regMap[raw.RegisterStatus] || '未注册',
    imei: raw.IMEI || '',
    imsi: raw.IMSI || '',
    iccid: raw.ICCID || '',
    plmn: raw.PLMN || '',
  };
}

async function fetchSmsInbox() {
  const raw = await client.call('get_sms_data', null);
  const threads = [];
  let unread = 0;
  for (const [k, s] of Object.entries(raw || {})) {
    if (!s || typeof s !== 'object') continue;
    const msgs = [];
    let tu = 0;
    let latest = '';
    for (const [mk, m] of Object.entries(s)) {
      if (!mk.startsWith('message_item') || !m || typeof m !== 'object') continue;
      if (m.rcvorsend === 'recv' && String(m.isOpened) === '0') { tu++; unread++; }
      latest = m.msg_content || '';
      msgs.push({ id: m.childnode, direction: m.rcvorsend || 'recv', content: m.msg_content || '', time: m.time || '', isOpened: String(m.isOpened ?? '1') });
    }
    threads.push({ phone: s.session_phone || k, unread: tu, latestText: latest, messages: msgs });
  }
  runtime.unreadSms = unread;
  return { smsEnabled: true, unread, threads };
}

export function formatUptime(raw) {
  if (raw === null || raw === undefined || raw === '' || raw === '-') return '-';
  const num = Number(raw);
  if (!Number.isFinite(num) || num < 0) return String(raw);
  const sec = Math.floor(num);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}天 ${h}小时 ${m}分`;
  if (h > 0) return `${h}小时 ${m}分`;
  return `${m}分 ${sec % 60}秒`;
}

export function buildCsv(rows) {
  const escCsv = (v) => String(v ?? '').replace(/[\r\n,]/g, ' ');
  const lines = ['\uFEFFMAC,备注/名称,主机名,最后IP,上传字节,下载字节,总字节,数据来源'];
  for (const d of rows || []) {
    const name = d.alias || d.devName || d.hostName || '';
    lines.push(`${escCsv(d.mac)},${escCsv(name)},${escCsv(d.hostName)},${escCsv(d.ip)},${Number(d.txBytes) || 0},${Number(d.rxBytes) || 0},${Number(d.totalBytes) || 0},${escCsv(d.source)}`);
  }
  return lines.join('\n') + '\n';
}

async function fetchDeviceInfo() {
  const d = client.x('x_DeviceInfo_obj');
  const raw = await client.call('get_value_by_xmlnode', {
    ModelName: d + client.x('x_DeviceInfo_ModelName'),
    SoftwareVersion: d + client.x('x_DeviceInfo_SoftwareVersion'),
    HardwareVersion: d + client.x('x_DeviceInfo_HardwareVersion'),
    SerialNumber: d + client.x('x_DeviceInfo_SerialNumber'),
    LedSwitch: d + client.x('x_DeviceInfo_LedSwitch'),
    Temp: client.x('x_Temperature_obj') + client.x('x_Modem5GTemperature'),
    FanMode: client.x('x_FH_MobileNetwork_obj') + client.x('x_fan_mode'),
  });
  let uptimeRaw = runtime.uptime;
  try {
    const up = await client.call('get_cmd_result_web', { key: 'UPTIME' });
    if (up?.result !== undefined) uptimeRaw = up.result;
  } catch {}
  const t = Number(raw.Temp) || 0;
  const formatted = formatUptime(uptimeRaw);
  runtime.uptime = formatted;
  return {
    model: raw.ModelName || 'LG6151M',
    softwareVersion: raw.SoftwareVersion || '',
    hardwareVersion: raw.HardwareVersion || '',
    serialNumber: raw.SerialNumber || '',
    ledSwitch: raw.LedSwitch || '1',
    fanMode: raw.FanMode || '1',
    tempC: t > 1000 ? t / 1000 : t,
    uptime: formatted,
  };
}

async function fetchNetworkInfo() {
  const res = await client.call('get_xml_childnode_value', {
    url: `${client.x('x_WANDevice_1_obj')}${client.x('x_WANConnectionDevice')}1.${client.x('x_WANIPConnection')}`,
    node: {
      Name: client.x('x_wan_Name'),
      Status: client.x('x_wan_ConnectionStatus'),
      IPv4: client.x('x_wan_ExternalIPAddress'),
      Mask: client.x('x_wan_SubnetMask'),
      Gateway: client.x('x_wan_DefaultGateway'),
      DNS: client.x('x_wan_DNSServers'),
      IPv6: client.x('x_wan_IPv6IPAddress'),
      IPv6DNS: client.x('x_wan_IPv6DNSServers'),
    },
  });
  return (res.data || []).map((w) => ({
    name: w.Name || 'WAN', status: w.Status || '', ipv4: w.IPv4 || '', mask: w.Mask || '',
    gateway: w.Gateway || '', dns: w.DNS || '', ipv6: w.IPv6 || '', ipv6Dns: w.IPv6DNS || '',
  }));
}

async function fetchCarrierAggregation() {
  const carriers = [];
  try {
    const p = client.x('x_PCCInfo_obj');
    const pcc = await client.call('get_value_by_xmlnode', {
      Type: p + client.x('x_PCCInfo_Type'), Band: p + client.x('x_PCCInfo_Band'),
      DlBandWidth: p + client.x('x_PCCInfo_DlBandWidth'), UlBandWidth: p + client.x('x_PCCInfo_UlBandWidth'),
    });
    if (pcc.Type && pcc.Type !== '-') {
      carriers.push({ name: pcc.Type, state: 'activated', band: pcc.Band || '', dlBandwidth: pcc.DlBandWidth || '', ulBandwidth: pcc.UlBandWidth || '' });
    }
  } catch {}
  try {
    const scc = await client.call('get_xml_childnode_value', {
      url: client.x('x_SCCInfo_obj'), num: 4,
      node: {
        Type: client.x('x_SCCInfo_Type'), State: client.x('x_SCCInfo_State'),
        Band: client.x('x_SCCInfo_Band'), DlBandWidth: client.x('x_SCCInfo_DlBandWidth'), UlBandWidth: client.x('x_SCCInfo_UlBandWidth'),
      },
    });
    for (const c of scc.data || []) {
      const type = String(c.Type || '').replace(/"/g, '');
      if (!type || type === '-') continue;
      carriers.push({ name: type, state: c.State || '', band: c.Band || '', dlBandwidth: c.DlBandWidth || '', ulBandwidth: c.UlBandWidth || '' });
    }
  } catch {}
  return carriers;
}

async function fetchWifiPacketStats() {
  const res = await client.call('get_xml_childnode_value', {
    url: client.x('x_wifi_SSID_obj'),
    node: {
      Enable: client.x('x_wifi_Enable'), SSID: client.x('x_wifi_SSID'),
      TotalBytesReceived: client.x('x_wifi_BytesReceived'), TotalBytesSent: client.x('x_wifi_BytesSent'),
    },
  });
  return (res.data || []).map((d) => ({
    ssid: d.SSID || '', enable: String(d.Enable ?? '0'),
    rxBytes: Number(d.TotalBytesReceived) || 0, txBytes: Number(d.TotalBytesSent) || 0,
  }));
}

async function fetchWifiAll() {
  const ssidBase = client.x('x_wifi_SSID_obj');
  const apBase = client.x('x_wifi_AccessPoint_obj');
  const rBase = client.x('x_wifi_Radio_obj');
  let idx5 = '5';
  try { idx5 = (await client.call('get_value_by_xmlnode', { idx: client.x('x_MainSSIDIndex_58G_obj') })).idx || '5'; } catch {}
  const raw = await client.call('get_value_by_xmlnode', {
    r24: `${rBase}1.${client.x('x_wifi_Enable')}`, s24: `${ssidBase}1.${client.x('x_wifi_SSID')}`,
    p24: `${apBase}1.${client.x('x_wifi_PreSharedKey')}`, h24: `${apBase}1.${client.x('x_wifi_SSIDAdvertisementEnabled')}`,
    r5: `${rBase}2.${client.x('x_wifi_Enable')}`, s5: `${ssidBase}${idx5}.${client.x('x_wifi_SSID')}`,
    p5: `${apBase}${idx5}.${client.x('x_wifi_PreSharedKey')}`, h5: `${apBase}${idx5}.${client.x('x_wifi_SSIDAdvertisementEnabled')}`,
    bs: client.x('x_wifi_WifiBandSteering_obj') + client.x('x_wifi_Enable'),
    ge: `${ssidBase}3.${client.x('x_wifi_Enable')}`, gs: `${ssidBase}3.${client.x('x_wifi_SSID')}`, gp: `${apBase}3.${client.x('x_wifi_PreSharedKey')}`,
    me: `${client.x('x_wifi_MultiLinkGroup_obj')}1.${client.x('x_wifi_Enable')}`, ms: `${client.x('x_wifi_MultiLinkGroup_obj')}1.${client.x('x_wifi_SSID')}`, mp: `${client.x('x_wifi_MultiLinkGroup_obj')}1.${client.x('x_wifi_PreSharedKey')}`,
  });
  return {
    idx5g: idx5,
    wifi24: { radioEnable: raw.r24 ?? '1', ssid: raw.s24 || '', password: raw.p24 || '', hide: raw.h24 ?? '1' },
    wifi5: { radioEnable: raw.r5 ?? '1', ssid: raw.s5 || '', password: raw.p5 || '', hide: raw.h5 ?? '1' },
    bandSteering: raw.bs ?? '0',
    guest: { enable: raw.ge ?? '0', ssid: raw.gs || '', password: raw.gp || '' },
    mlo: { enable: raw.me ?? '0', ssid: raw.ms || '', password: raw.mp || '' },
  };
}

async function pollOnce() {
  if (!store.settings.cpePass) { runtime.state = 'AUTH_ERROR'; return; }
  const now = Date.now();
  const day = todayStr();
  if (day !== runtime.prevDay) {
    runtime.prevDay = day;
    runtime.prevOfficialTx = -1;
    runtime.prevOfficialRx = -1;
    runtime.pendingRawTx = {};
    runtime.pendingRawRx = {};
    if (store.hourly) {
      const cutoff = todayStr(new Date(Date.now() - 30 * 86400000));
      for (const k of Object.keys(store.hourly)) {
        if (k < cutoff) delete store.hourly[k];
      }
    }
    if (Array.isArray(store.seconds)) {
      const cutoffSec = Math.floor(Date.now() / 1000) - 48 * 3600;
      store.seconds = store.seconds.filter((s) => s.tsSec >= cutoffSec);
    }
    if (store.flows && typeof store.flows === 'object') {
      const flowCutoff = Date.now() - 7 * 86400000;
      for (const hk of Object.keys(store.flows)) {
        if (Number(hk) < flowCutoff) delete store.flows[hk];
      }
    }
    if (store.ipCache && typeof store.ipCache === 'object') {
      const whoisCutoff = Date.now() - 30 * 86400000;
      for (const ipk of Object.keys(store.ipCache)) {
        if ((Number(store.ipCache[ipk]?.updatedAt) || 0) < whoisCutoff) delete store.ipCache[ipk];
      }
    }
  }

  const ts = await fetchTrafficStats();
  const hosts = await fetchOnlineDevices();

  const cpeTodayTx = Number(ts.TodayTotalTxBytes) || 0;
  const cpeTodayRx = Number(ts.TodayTotalRxBytes) || 0;
  const cpeMonthTx = Number(ts.MonthTxBytes) || 0;
  const cpeMonthRx = Number(ts.MonthRxBytes) || 0;
  runtime.liveTxBps = (Number(ts.SpeedTxBytes) || 0) * 8;
  runtime.liveRxBps = (Number(ts.SpeedRxBytes) || 0) * 8;
  runtime.todayLimitBytes = ts.DayTrafficSwitch === '1' ? (Number(ts.DayTrafficInput) || 0) : 0;
  runtime.monthLimitBytes = ts.MonthTrafficSwitch === '1' ? (Number(ts.MonthTrafficInput) || 0) : 0;
  runtime.cpeTotals = {
    todayTx: cpeTodayTx,
    todayRx: cpeTodayRx,
    todayTotal: Number(ts.TodayTotalBytes) || cpeTodayTx + cpeTodayRx,
    monthTx: cpeMonthTx,
    monthRx: cpeMonthRx,
    monthTotal: Number(ts.MonthTotalBytes) || cpeMonthTx + cpeMonthRx,
    monthStartDay: Number(ts.MonthStartDay) || 1,
  };
  runtime.speedHistory.push({ ts: now, txBps: runtime.liveTxBps, rxBps: runtime.liveRxBps });
  if (runtime.speedHistory.length > 40) runtime.speedHistory.shift();

  const activeMacs = new Set();
  for (const d of hosts) {
    activeMacs.add(d.mac);
    runtime.liveDevices.set(d.mac, d);
    store.devices[d.mac] = {
      ...(store.devices[d.mac] || {}),
      mac: d.mac,
      hostName: d.hostName,
      devName: d.devName,
      ip: d.ip,
      ipv6: d.ipv6,
      lastSeen: now,
    };
  }
  for (const k of runtime.liveDevices.keys()) {
    if (!activeMacs.has(k)) runtime.liveDevices.delete(k);
  }

  const openwrtActive = runtime.lastProbeTs > 0 && (now - runtime.lastProbeTs) <= 60000;
  const useCpeIntegration = store.settings.sourceMode === 'cpe_api' || (store.settings.sourceMode === 'hybrid' && !openwrtActive);
  if (useCpeIntegration) {
    if (runtime.prevSampleMs > 0) {
      const dt = Math.min(15, Math.max(0.5, (now - runtime.prevSampleMs) / 1000));
      for (const d of hosts) {
        const up = d.upRaw * SPEED_FACTOR_BYTES_PER_SEC;
        const dn = d.downRaw * SPEED_FACTOR_BYTES_PER_SEC;
        const pUp = runtime.prevHostUp[d.mac] ?? up;
        const pDn = runtime.prevHostDn[d.mac] ?? dn;
        runtime.pendingRawTx[d.mac] = (runtime.pendingRawTx[d.mac] || 0) + ((pUp + up) * 0.5 * dt);
        runtime.pendingRawRx[d.mac] = (runtime.pendingRawRx[d.mac] || 0) + ((pDn + dn) * 0.5 * dt);
        runtime.prevHostUp[d.mac] = up;
        runtime.prevHostDn[d.mac] = dn;
      }
    } else {
      for (const d of hosts) {
        runtime.prevHostUp[d.mac] = d.upRaw * SPEED_FACTOR_BYTES_PER_SEC;
        runtime.prevHostDn[d.mac] = d.downRaw * SPEED_FACTOR_BYTES_PER_SEC;
      }
    }
    runtime.prevSampleMs = now;

    if (runtime.prevOfficialTx >= 0 && runtime.prevOfficialRx >= 0) {
      const dTx = cpeTodayTx >= runtime.prevOfficialTx ? cpeTodayTx - runtime.prevOfficialTx : 0;
      const dRx = cpeTodayRx >= runtime.prevOfficialRx ? cpeTodayRx - runtime.prevOfficialRx : 0;
      const maxReasonableJump = 2 * 1024 * 1024 * 1024; // 2 GB sanity cap per single poll window
      if ((dTx + dRx) > maxReasonableJump || (runtime.prevOfficialTx === 0 && runtime.prevOfficialRx === 0 && (dTx + dRx) > 50 * 1024 * 1024)) {
        // First real counter after login/boot — re-sync baseline without fabricating a huge spike
        runtime.pendingRawTx = {};
        runtime.pendingRawRx = {};
        runtime.prevOfficialTx = cpeTodayTx;
        runtime.prevOfficialRx = cpeTodayRx;
      } else if (dTx > 0 || dRx > 0) {
        const r = reconcileWindow({ pendingRawTx: runtime.pendingRawTx, pendingRawRx: runtime.pendingRawRx, officialDTx: dTx, officialDRx: dRx });
        for (const a of r.allocated) addDaily(day, a.mac, a.txBytes, a.rxBytes, 'cpe_api');
        if (r.unattributedTx > 0 || r.unattributedRx > 0) addDaily(day, UNATTR, r.unattributedTx, r.unattributedRx, 'cpe_api');
        runtime.pendingRawTx = {};
        runtime.pendingRawRx = {};
        runtime.prevOfficialTx = cpeTodayTx;
        runtime.prevOfficialRx = cpeTodayRx;
      }
    } else if (cpeTodayTx > 0 || cpeTodayRx > 0) {
      runtime.prevOfficialTx = cpeTodayTx;
      runtime.prevOfficialRx = cpeTodayRx;
    }
  } else {
    runtime.pendingRawTx = {};
    runtime.pendingRawRx = {};
    runtime.prevOfficialTx = cpeTodayTx;
    runtime.prevOfficialRx = cpeTodayRx;
  }

  runtime.lastSampleTs = now;
  if (now - runtime.lastSlowMs > 60000) {
    runtime.lastSlowMs = now;
    try {
      const dev = await fetchDeviceInfo();
      runtime.model = dev.model;
      runtime.firmware = dev.softwareVersion;
      runtime.tempC = dev.tempC;
      const rf = await fetchRfSignal();
      runtime.lastSignal = rf;
      store.signalHistory.push({ ts: now, rsrp: Number(rf.rsrp) || 0, sinr: Number(rf.sinr) || 0 });
      if (store.signalHistory.length > 120) store.signalHistory.shift();
      const sim = await fetchSimInfo();
      runtime.networkMode = sim.networkModeLabel;
      const wans = await fetchNetworkInfo().catch(() => []);
      if (wans.length > 0 && wans[0].ipv4) runtime.wanIp = wans[0].ipv4;
      await fetchSmsInbox().catch(() => {});
      scheduleSave();
    } catch {}
  }
}

let loopTimer = null;
async function runLoop() {
  loopTimer = null;
  try {
    await pollOnce();
    if (runtime.state === 'AUTH_ERROR' && !store.settings.cpePass) {
      // Remain AUTH_ERROR cleanly until user sets password
    } else {
      if (runtime.state === 'STANDBY_POWER_OFF') addEvent('POWER_ON', 'LG6151M 已恢复连线，继续采集');
      runtime.state = 'ONLINE';
      runtime.errCount = 0;
    }
  } catch (e) {
    runtime.errCount++;
    runtime.prevSampleMs = 0;
    if (runtime.errCount >= 3 && runtime.state !== 'STANDBY_POWER_OFF') {
      runtime.state = 'STANDBY_POWER_OFF';
      addEvent('POWER_OFF', `连接失败: ${e.message}`);
    }
  }
  const waitMs = (runtime.state === 'STANDBY_POWER_OFF' ? store.settings.standbyIntervalSec : store.settings.pollIntervalSec) * 1000;
  loopTimer = setTimeout(runLoop, Math.max(1000, waitMs));
}

function triggerImmediatePoll() {
  if (loopTimer) clearTimeout(loopTimer);
  runtime.errCount = 0;
  runtime.state = 'CONNECTING';
  loopTimer = setTimeout(runLoop, 50);
}

function queryDevicesRange(range, startParam, endParam) {
  const now = new Date();
  let startDay = todayStr(now);
  let endDay = startDay;
  if (range === 'yesterday') {
    const y = new Date(now.getTime() - 86400000);
    startDay = endDay = todayStr(y);
  } else if (range === '7d') {
    startDay = todayStr(new Date(now.getTime() - 6 * 86400000));
  } else if (range === 'month') {
    const bd = Math.min(28, Math.max(1, Number(store.settings.billingStartDay) || 1));
    const s = new Date(now.getFullYear(), now.getDate() >= bd ? now.getMonth() : now.getMonth() - 1, bd);
    startDay = todayStr(s);
  } else if (range === 'custom' && startParam && endParam) {
    startDay = startParam; endDay = endParam;
  }
  const agg = {};
  for (const [day, macMap] of Object.entries(store.daily)) {
    if (day < startDay || day > endDay) continue;
    for (const [mac, v] of Object.entries(macMap)) {
      if (!agg[mac]) agg[mac] = { txBytes: 0, rxBytes: 0, source: v.source };
      agg[mac].txBytes += v.txBytes;
      agg[mac].rxBytes += v.rxBytes;
      agg[mac].source = v.source;
    }
  }
  let attrTx = 0, attrRx = 0, unattrTx = 0, unattrRx = 0;
  const devices = Object.entries(agg).map(([mac, v]) => {
    const isUnattr = mac === UNATTR;
    if (isUnattr) { unattrTx += v.txBytes; unattrRx += v.rxBytes; }
    else { attrTx += v.txBytes; attrRx += v.rxBytes; }
    const meta = store.devices[mac] || {};
    const live = runtime.liveDevices.get(mac);
    return {
      mac,
      isUnattributed: isUnattr,
      alias: meta.alias || '',
      hostName: meta.hostName || '',
      devName: meta.devName || '',
      ip: live?.ip || meta.ip || '',
      online: Boolean(live),
      upBps: live?.upBps || 0,
      downBps: live?.downBps || 0,
      txBytes: v.txBytes,
      rxBytes: v.rxBytes,
      totalBytes: v.txBytes + v.rxBytes,
      source: v.source,
    };
  }).sort((a, b) => b.totalBytes - a.totalBytes);
  return {
    startDay, endDay, devices,
    totals: {
      attributedTx: attrTx, attributedRx: attrRx, attributedTotal: attrTx + attrRx,
      unattributedTx: unattrTx, unattributedRx: unattrRx,
      officialTx: attrTx + unattrTx, officialRx: attrRx + unattrRx, officialTotal: attrTx + attrRx + unattrTx + unattrRx,
    },
  };
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { resolve({}); }
    });
  });
}

function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
  res.end(JSON.stringify(obj));
}

function lanUrl() { return `http://${getLocalLanIp()}:${PORT}`; }

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const p = u.pathname;
  if (req.method === 'OPTIONS') {
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, X-Probe-Token', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' });
    return res.end();
  }
  try {
    if (p === '/api/status') {
      return sendJson(res, 200, {
        state: runtime.state, sourceMode: store.settings.sourceMode, lastSampleTs: runtime.lastSampleTs,
        unreadSms: runtime.unreadSms, model: runtime.model, firmware: runtime.firmware, lanUrl: lanUrl(),
      });
    }
    if (p === '/api/traffic/summary') {
      return sendJson(res, 200, {
        cpe: runtime.cpeTotals, todayLimitBytes: runtime.todayLimitBytes, monthLimitBytes: runtime.monthLimitBytes,
        liveTxBps: runtime.liveTxBps, liveRxBps: runtime.liveRxBps, onlineCount: runtime.liveDevices.size,
        wanIp: runtime.wanIp, networkMode: runtime.networkMode, tempC: runtime.tempC, uptime: runtime.uptime,
        signal: runtime.lastSignal, speedHistory: runtime.speedHistory,
        activeDevices: Array.from(runtime.liveDevices.values()).sort((a, b) => (b.upBps + b.downBps) - (a.upBps + a.downBps)),
        events: store.events.slice(0, 20),
      });
    }
    if (p === '/api/traffic/devices') {
      return sendJson(res, 200, {
        ...queryDevicesRange(u.searchParams.get('range') || 'today', u.searchParams.get('start'), u.searchParams.get('end')),
        cpeOfficial: runtime.cpeTotals,
      });
    }
    if (p === '/api/traffic/export.csv') {
      const q = queryDevicesRange(u.searchParams.get('range') || 'month', u.searchParams.get('start'), u.searchParams.get('end'));
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="cpe-traffic-${q.startDay}-${q.endDay}.csv"`,
      });
      return res.end(buildCsv(q.devices));
    }
    if (p === '/api/traffic/wifi-stats') return sendJson(res, 200, { ssids: await fetchWifiPacketStats() });
    if (p === '/api/traffic/cpe-settings' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const ts = client.x('x_TrafficStats_obj');
      await client.call('set_value_by_xmlnode', {
        url: {
          DayTrafficSwitch: ts + client.x('x_TodayThresholdSwitch'), DayTrafficInput: ts + client.x('x_TodayThresholdBytes'),
          MonthTrafficSwitch: ts + client.x('x_MonthThresholdSwitch'), MonthTrafficInput: ts + client.x('x_MonthThresholdBytes'),
          MonthStartDay: ts + client.x('x_MonthStartDay'),
        },
        value: {
          DayTrafficSwitch: String(b.daySwitch ?? '0'), DayTrafficInput: String((Number(b.dayLimitMb) || 0) * 1048576),
          MonthTrafficSwitch: String(b.monthSwitch ?? '0'), MonthTrafficInput: String((Number(b.monthLimitGb) || 0) * 1073741824),
          MonthStartDay: String(Math.min(28, Math.max(1, Number(b.monthStartDay) || 1))),
        },
      });
      await client.call('do_cmd_web', { key: 'RECORD_MESSAGE_WEB' });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/traffic/calibrate' && req.method === 'POST') {
      const b = await readJsonBody(req);
      await client.call('traffic_clear_calibration', { action: 'calibration', calibrationVal: String(Math.round((Number(b.gb) || 0) * 1073741824)) });
      await client.call('do_cmd_web', { key: 'RECORD_MESSAGE_WEB' });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/traffic/clear' && req.method === 'POST') {
      await client.call('traffic_clear_calibration', { action: 'clear' });
      await client.call('do_cmd_web', { key: 'RECORD_MESSAGE_WEB' });
      return sendJson(res, 200, { ok: true });
    }
    if (p.startsWith('/api/traffic/device/')) {
      const mac = decodeURIComponent(p.slice('/api/traffic/device/'.length)).toUpperCase();
      const meta = store.devices[mac] || {};
      const live = runtime.liveDevices.get(mac);
      let monthTx = 0, monthRx = 0, todayTx = 0, todayRx = 0;
      const nowD = new Date();
      const t = todayStr(nowD);
      const bd = Math.min(28, Math.max(1, Number(store.settings.billingStartDay) || 1));
      const monthStart = todayStr(new Date(nowD.getFullYear(), nowD.getDate() >= bd ? nowD.getMonth() : nowD.getMonth() - 1, bd));
      const sortedDays = Object.keys(store.daily).sort();
      for (const day of sortedDays) {
        const v = store.daily[day][mac];
        if (!v) continue;
        if (day >= monthStart && day <= t) {
          monthTx += v.txBytes;
          monthRx += v.rxBytes;
        }
        if (day === t) { todayTx = v.txBytes; todayRx = v.rxBytes; }
      }
      const hist = [];
      for (const day of sortedDays.slice(-14)) {
        const v = store.daily[day][mac];
        if (!v) continue;
        hist.push({ label: day.slice(5), txBytes: v.txBytes, rxBytes: v.rxBytes });
      }
      return sendJson(res, 200, { mac, ...meta, ip: live?.ip || meta.ip || '', childNodeIdx: live?.childNodeIdx || '', maxUsKbps: live?.maxUsKbps || 0, maxDsKbps: live?.maxDsKbps || 0, internetAccess: live?.internetAccess || '2', monthTxBytes: monthTx, monthRxBytes: monthRx, todayTxBytes: todayTx, todayRxBytes: todayRx, history: hist });
    }
    if (p === '/api/traffic/daily') {
      const days = Object.keys(store.daily).sort().slice(-14).map((day) => {
        let tx = 0, rx = 0;
        for (const v of Object.values(store.daily[day])) { tx += v.txBytes; rx += v.rxBytes; }
        return { day, txBytes: tx, rxBytes: rx, totalBytes: tx + rx };
      });
      return sendJson(res, 200, { days });
    }
    if (p === '/api/traffic/hourly') {
      const rawDay = u.searchParams.get('day') || '';
      const day = /^\d{4}-\d{2}-\d{2}$/.test(rawDay) ? rawDay : todayStr();
      const mac = (u.searchParams.get('mac') || '').trim().toUpperCase();
      const dayBucket = store.hourly?.[day] || {};
      if (mac) {
        const devHours = dayBucket[mac] || {};
        const hours = Array.from({ length: 24 }, (_, h) => {
          const label = `${String(h).padStart(2, '0')}:00`;
          const v = devHours[label] || { txBytes: 0, rxBytes: 0 };
          const txBytes = Number(v.txBytes) || 0;
          const rxBytes = Number(v.rxBytes) || 0;
          return { hour: h, label, txBytes, rxBytes, totalBytes: txBytes + rxBytes };
        });
        return sendJson(res, 200, { day, mac, hours });
      }
      const hours = Array.from({ length: 24 }, (_, h) => {
        const label = `${String(h).padStart(2, '0')}:00`;
        let txSum = 0;
        let rxSum = 0;
        const devices = [];
        for (const [devMac, devHours] of Object.entries(dayBucket)) {
          const v = devHours?.[label];
          if (!v) continue;
          const txBytes = Number(v.txBytes) || 0;
          const rxBytes = Number(v.rxBytes) || 0;
          const totalBytes = txBytes + rxBytes;
          if (totalBytes <= 0) continue;
          txSum += txBytes;
          rxSum += rxBytes;
          const meta = store.devices[devMac] || {};
          devices.push({
            mac: devMac,
            alias: meta.alias || '',
            hostName: meta.hostName || '',
            devName: meta.devName || '',
            ip: meta.ip || '',
            txBytes,
            rxBytes,
            totalBytes,
            isUnattributed: devMac === UNATTR,
          });
        }
        devices.sort((a, b) => {
          if (a.isUnattributed !== b.isUnattributed) return a.isUnattributed ? 1 : -1;
          return b.totalBytes - a.totalBytes;
        });
        return { hour: h, label, txBytes: txSum, rxBytes: rxSum, totalBytes: txSum + rxSum, devices };
      });
      return sendJson(res, 200, { day, hours });
    }
    if (p === '/api/traffic/range') {
      const startMs = Number(u.searchParams.get('startMs'));
      const endMs = Number(u.searchParams.get('endMs'));
      if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) {
        return sendJson(res, 400, { error: '缺少有效的 startMs / endMs 参数' });
      }
      if (endMs < startMs) return sendJson(res, 400, { error: '结束时间不能早于开始时间' });
      if (endMs - startMs > 31 * 86400000) return sendJson(res, 400, { error: '单次查询跨度不能超过 31 天' });
      const startSec = Math.floor(startMs / 1000);
      const endSec = Math.max(startSec, Math.floor(endMs / 1000));
      const spanSec = Math.max(1, endSec - startSec);
      const secs = Array.isArray(store.seconds) ? store.seconds : [];
      const minSecAvailable = secs.length ? secs.reduce((m, s) => Math.min(m, s.tsSec), Infinity) : null;
      const splitHourSec = minSecAvailable !== null ? (Math.floor(minSecAvailable / 3600) + 1) * 3600 : Infinity;
      const precision = minSecAvailable !== null && startSec >= minSecAvailable
        ? 'second'
        : (minSecAvailable === null || endSec < splitHourSec ? 'hour' : 'hybrid');

      let bucketSec = spanSec <= 40 ? 2 : spanSec <= 60 ? 5 : spanSec <= 300 ? 10 : spanSec <= 900 ? 30 : spanSec <= 3600 ? 120 : spanSec <= 14400 ? 600 : spanSec <= 86400 ? 1800 : 3600;
      if (precision === 'hour' && bucketSec < 3600) bucketSec = 3600;
      while (Math.floor(endSec / bucketSec) - Math.floor(startSec / bucketSec) >= 60) bucketSec *= 2;

      const devMap = new Map();
      const seriesMap = new Map();
      const acc = (tsSec, mac, txBytes, rxBytes, source) => {
        if (txBytes <= 0 && rxBytes <= 0) return;
        const d = devMap.get(mac) || { tx: 0, rx: 0, source: source || 'cpe_api' };
        d.tx += txBytes; d.rx += rxBytes; if (source) d.source = source;
        devMap.set(mac, d);
        const bk = Math.floor(tsSec / bucketSec) * bucketSec;
        const sv = seriesMap.get(bk) || { tx: 0, rx: 0 };
        sv.tx += txBytes; sv.rx += rxBytes;
        seriesMap.set(bk, sv);
      };

      const addHourlyRange = (fromSec, toSec) => {
        const startHourSec = Math.floor(fromSec / 3600) * 3600;
        for (let t = startHourSec; t <= toSec; t += 3600) {
          const dt = new Date(t * 1000);
          const dk = todayStr(dt);
          const hk = `${String(dt.getHours()).padStart(2, '0')}:00`;
          const dbkt = store.hourly?.[dk];
          if (!dbkt) continue;
          for (const [mac, hrs] of Object.entries(dbkt)) {
            const hv = hrs?.[hk];
            if (hv) acc(t, mac, Number(hv.txBytes) || 0, Number(hv.rxBytes) || 0, 'cpe_api');
          }
        }
      };

      if (precision === 'second') {
        for (const s of secs) if (s.tsSec >= startSec && s.tsSec <= endSec) acc(s.tsSec, s.mac, Number(s.txBytes) || 0, Number(s.rxBytes) || 0, s.source);
      } else if (precision === 'hour') {
        addHourlyRange(startSec, endSec);
      } else {
        if (startSec < splitHourSec) addHourlyRange(startSec, splitHourSec - 1);
        for (const s of secs) if (s.tsSec >= Math.max(startSec, splitHourSec) && s.tsSec <= endSec) acc(s.tsSec, s.mac, Number(s.txBytes) || 0, Number(s.rxBytes) || 0, s.source);
      }

      let attributedTx = 0, attributedRx = 0, unattributedTx = 0, unattributedRx = 0;
      const devices = [];
      for (const [mac, v] of devMap.entries()) {
        const isUnattr = mac === UNATTR;
        if (isUnattr) { unattributedTx += v.tx; unattributedRx += v.rx; }
        else { attributedTx += v.tx; attributedRx += v.rx; }
        const meta = store.devices[mac] || {};
        const live = runtime.liveDevices.get(mac);
        devices.push({
          mac, alias: meta.alias || live?.alias || '', hostName: meta.hostName || live?.hostName || '',
          devName: meta.devName || live?.devName || '', ip: live?.ip || meta.ip || '',
          txBytes: v.tx, rxBytes: v.rx, totalBytes: v.tx + v.rx, source: v.source,
          isUnattributed: isUnattr, online: Boolean(live), upBps: live?.upBps || 0, downBps: live?.downBps || 0,
        });
      }
      devices.sort((a, b) => (a.isUnattributed !== b.isUnattributed ? (a.isUnattributed ? 1 : -1) : b.totalBytes - a.totalBytes));

      const series = [];
      const firstBucket = Math.floor(startSec / bucketSec) * bucketSec;
      const lastBucket = Math.floor(endSec / bucketSec) * bucketSec;
      for (let cur = firstBucket; cur <= lastBucket; cur += bucketSec) {
        const sv = seriesMap.get(cur) || { tx: 0, rx: 0 };
        const dt = new Date(cur * 1000);
        const hh = String(dt.getHours()).padStart(2, '0');
        const mm = String(dt.getMinutes()).padStart(2, '0');
        const ss = String(dt.getSeconds()).padStart(2, '0');
        const label = spanSec > 86400
          ? `${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')} ${hh}:${mm}`
          : bucketSec < 60 ? `${hh}:${mm}:${ss}` : `${hh}:${mm}`;
        series.push({ tsSec: cur, label, txBytes: sv.tx, rxBytes: sv.rx });
      }
      return sendJson(res, 200, {
        startMs, endMs, precision, bucketSec,
        secondDataSinceMs: minSecAvailable !== null ? minSecAvailable * 1000 : 0,
        totals: { attributedTx, attributedRx, attributedTotal: attributedTx + attributedRx, unattributedTx, unattributedRx, grandTotal: attributedTx + attributedRx + unattributedTx + unattributedRx },
        devices, series,
      });
    }
    if (p === '/api/traffic/flows/enrich' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const mac = String(b.mac || '').trim().toUpperCase();
      const range = String(b.range || 'today');
      const now = Date.now();
      const d0 = new Date();
      const sMs = range === '1h' ? now - 3600000 : range === '24h' ? now - 86400000 : range === '7d' ? now - 7 * 86400000 : new Date(d0.getFullYear(), d0.getMonth(), d0.getDate(), 0, 0, 0).getTime();
      const startHour = Math.floor(sMs / 3600000) * 3600000;
      const totByIp = new Map();
      for (const [hk, bucket] of Object.entries(store.flows || {})) {
        const hTs = Number(hk);
        if (!Number.isFinite(hTs) || hTs < startHour) continue;
        for (const r of Object.values(bucket || {})) {
          if (mac && r.mac !== mac) continue;
          if (r.domain) continue;
          const ip = String(r.dstIp || '').trim().toLowerCase();
          if (!isPublicFlowIp(ip) || classifyByCidr(ip)) continue;
          totByIp.set(ip, (totByIp.get(ip) || 0) + (Number(r.txBytes) || 0) + (Number(r.rxBytes) || 0));
        }
      }
      const ranked = Array.from(totByIp.entries()).sort((a, b2) => b2[1] - a[1]).map(([ip]) => ip);
      const resolved = await resolveIpBatchNow(ranked, 80, true);
      const cutoff = Date.now() - 7 * 86400000;
      const remaining = ranked.filter((ip) => !store.ipCache?.[ip] || (store.ipCache[ip].updatedAt || 0) < cutoff).length;
      return sendJson(res, 200, { ok: true, resolved, remaining });
    }
    if (p === '/api/traffic/flows') {
      const mac = (u.searchParams.get('mac') || '').trim().toUpperCase();
      const range = u.searchParams.get('range') || 'today';
      const rawGroup = u.searchParams.get('groupBy') || 'domain';
      const groupBy = (rawGroup === 'app' || rawGroup === 'endpoint' || rawGroup === 'domain') ? rawGroup : 'domain';
      const q = (u.searchParams.get('q') || '').trim().toLowerCase();
      const now = Date.now();
      let sMs, eMs = now;
      if (range === '1h') sMs = now - 3600000;
      else if (range === '24h') sMs = now - 86400000;
      else if (range === '7d') sMs = now - 7 * 86400000;
      else if (range === 'custom') {
        sMs = Number(u.searchParams.get('startMs')) || (now - 86400000);
        eMs = Number(u.searchParams.get('endMs')) || now;
      } else {
        const d0 = new Date();
        sMs = new Date(d0.getFullYear(), d0.getMonth(), d0.getDate(), 0, 0, 0).getTime();
      }
      const startHour = Math.floor(Math.min(sMs, eMs) / 3600000) * 3600000;
      const endHour = Math.floor(Math.max(sMs, eMs) / 3600000) * 3600000;
      const ipCache = store.ipCache && typeof store.ipCache === 'object' ? store.ipCache : {};

      const devTotals = new Map();
      const rawRows = [];
      const highPortGenericIps = new Set();
      const unresolvedIps = new Set();
      let maxLastSeen = 0;

      for (const [hk, bucket] of Object.entries(store.flows || {})) {
        const hTs = Number(hk);
        const inRange = Number.isFinite(hTs) && hTs >= startHour && hTs <= endHour;
        for (const r of Object.values(bucket || {})) {
          const rSeen = Number(r.lastSeen) || 0;
          if (rSeen > maxLastSeen) maxLastSeen = rSeen;
          if (!inRange) continue;
          const tx = Number(r.txBytes) || 0;
          const rx = Number(r.rxBytes) || 0;
          const tot = tx + rx;
          if (tot <= 0) continue;
          devTotals.set(r.mac, (devTotals.get(r.mac) || 0) + tot);
          if (mac && r.mac !== mac) continue;
          const dstIp = String(r.dstIp || '').trim().toLowerCase();
          const dom = String(r.domain || '').trim().toLowerCase();
          const meta = ipCache[dstIp] || null;
          const metaCutoff = now - 7 * 86400000;
          if (!dom && (!meta || (meta.updatedAt || 0) < metaCutoff) && isPublicFlowIp(dstIp) && !classifyByCidr(dstIp)) unresolvedIps.add(dstIp);
          const cls = classifyFlow(dom, dstIp, r.dstPort, r.proto, meta);
          if (cls.kind === 'high_port' && cls.appName === '高端口直连 (代理/P2P/PCDN)') highPortGenericIps.add(dstIp);
          rawRows.push({ r, dstIp, dom, tx, rx, meta, cls });
        }
      }
      if (unresolvedIps.size > 0) {
        void resolveIpBatchNow(Array.from(unresolvedIps), 20);
      }
      const isP2pSwarm = highPortGenericIps.size >= 12;

      const appMap = new Map();
      const groupMap = new Map();
      let grandTx = 0, grandRx = 0, proxyTx = 0, proxyRx = 0, p2pTx = 0, p2pRx = 0;

      for (const { r, dstIp, dom, tx, rx, meta, cls } of rawRows) {
        const isSwarm = isP2pSwarm && cls.kind === 'high_port' && cls.appName === '高端口直连 (代理/P2P/PCDN)';
        const appKey = isSwarm ? '多IP高端口 (疑似 P2P / PCDN)' : cls.appName;
        const isProxy = isSwarm ? false : cls.isProxySuspect;
        const isP2p = isSwarm;
        const ipInfo = formatIpMetaSummary(meta);
        if (q && !`${appKey} ${dom} ${dstIp} ${r.dstPort} ${r.proto} ${ipInfo}`.toLowerCase().includes(q)) continue;
        grandTx += tx; grandRx += rx;
        if (isProxy) { proxyTx += tx; proxyRx += rx; }
        if (isP2p) { p2pTx += tx; p2pRx += rx; }
        const a = appMap.get(appKey) || { appName: appKey, tx: 0, rx: 0, isProxy: false, isP2p: false, domains: new Set(), endpoints: new Set() };
        a.tx += tx; a.rx += rx; if (isProxy) a.isProxy = true; if (isP2p) a.isP2p = true;
        if (dom) a.domains.add(dom);
        a.endpoints.add(`${dstIp}:${r.dstPort}`);
        appMap.set(appKey, a);

        const gKey = groupBy === 'app' ? appKey
          : groupBy === 'endpoint' ? `${r.mac}|${dstIp}|${r.dstPort}|${r.proto}`
          : dom ? `D|${dom}|${appKey}` : `I|${dstIp}|${r.dstPort}|${r.proto}|${appKey}`;
        const g = groupMap.get(gKey) || { appName: appKey, domain: dom, dstIp, dstPort: r.dstPort, proto: r.proto, mac: r.mac, ipInfo, tx: 0, rx: 0, hits: 0, lastSeen: 0, isProxy: false, isP2p: false, domains: new Set(), endpoints: new Set() };
        g.tx += tx; g.rx += rx; g.hits += Number(r.hits) || 1;
        if ((Number(r.lastSeen) || 0) > g.lastSeen) g.lastSeen = Number(r.lastSeen) || 0;
        if (isProxy) g.isProxy = true;
        if (isP2p) g.isP2p = true;
        if (!g.ipInfo && ipInfo) g.ipInfo = ipInfo;
        if (groupBy === 'endpoint' && !g.domain && dom) {
          g.domain = dom;
          g.appName = appKey;
        }
        if (dom) g.domains.add(dom);
        g.endpoints.add(`${dstIp}:${r.dstPort}`);
        groupMap.set(gKey, g);
      }

      const devices = Array.from(devTotals.entries()).map(([m, totalBytes]) => {
        const meta = store.devices[m] || {};
        return { mac: m, alias: meta.alias || '', hostName: meta.hostName || '', devName: meta.devName || '', ip: meta.ip || '', totalBytes };
      }).sort((a, b) => b.totalBytes - a.totalBytes);

      const apps = Array.from(appMap.values()).sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx)).slice(0, 20).map((a) => ({
        appName: a.appName, txBytes: a.tx, rxBytes: a.rx, totalBytes: a.tx + a.rx,
        isProxySuspect: a.isProxy, isP2pSuspect: a.isP2p, domainsCount: a.domains.size, endpointsCount: a.endpoints.size, topDomains: Array.from(a.domains).slice(0, 4),
      }));

      const items = Array.from(groupMap.values()).sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx)).slice(0, 120).map((g) => ({
        appName: g.appName,
        domain: groupBy === 'app' ? Array.from(g.domains).slice(0, 3).join(', ') : g.domain,
        dstIp: (groupBy === 'app' && g.endpoints.size > 1) ? `${g.endpoints.size} 个目标` : g.dstIp,
        dstPort: (groupBy === 'app' && g.endpoints.size > 1) ? 0 : g.dstPort,
        proto: groupBy === 'app' ? '' : g.proto,
        mac: groupBy === 'endpoint' ? g.mac : '',
        ipInfo: (groupBy === 'app' && g.endpoints.size > 1) ? '' : g.ipInfo,
        isProxySuspect: g.isProxy, isP2pSuspect: g.isP2p, txBytes: g.tx, rxBytes: g.rx, totalBytes: g.tx + g.rx,
        hits: g.hits, domainsCount: g.domains.size, endpointsCount: g.endpoints.size, lastSeen: g.lastSeen,
      }));

      const liveFlows = (runtime.liveFlows || []).filter((f) => (now - f.ts <= 60000) && (!mac || f.mac === mac));
      return sendJson(res, 200, {
        hasFlowData: runtime.lastFlowTs > 0 || maxLastSeen > 0 || Object.keys(store.flows || {}).length > 0,
        lastFlowTs: runtime.lastFlowTs || maxLastSeen, groupBy, mac,
        totalTxBytes: grandTx, totalRxBytes: grandRx, totalBytes: grandTx + grandRx,
        proxyTxBytes: proxyTx, proxyRxBytes: proxyRx, proxyTotalBytes: proxyTx + proxyRx,
        p2pTxBytes: p2pTx, p2pRxBytes: p2pRx, p2pTotalBytes: p2pTx + p2pRx,
        unresolvedIpCount: unresolvedIps.size,
        devices, apps, items, liveFlows,
      });
    }
    if (p === '/api/traffic/cpe-settings' && req.method === 'GET') {
      const ts = await fetchTrafficStats();
      return sendJson(res, 200, { ...ts, dayLimitMb: Math.round((Number(ts.DayTrafficInput) || 0) / 1048576), monthLimitGb: Math.round((Number(ts.MonthTrafficInput) || 0) / 1073741824) });
    }
    if (p === '/api/devices/online') {
      return sendJson(res, 200, { devices: Array.from(runtime.liveDevices.values()) });
    }
    if (p === '/api/devices/offline') {
      const raw = await client.call('get_lan_device_info_all', null);
      const list = (raw.data || []).filter((d) => String(d.Active) !== '1').map((d) => ({
        mac: String(d.MACAddress || '').toUpperCase(), hostName: d.HostName || '', devName: d.DevName || '',
        ip: d.IPAddress || '', connectionType: String(d.ConnectionType ?? ''), index: String(d.index ?? ''),
      }));
      return sendJson(res, 200, { devices: list });
    }
    if (p === '/api/devices/offline/delete' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const arr = (b.indexes || []).slice(0, 70).map((index) => ({ index: String(index) }));
      if (arr.length) await client.call('set_attr_hide', arr);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/devices/alias' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const mac = String(b.mac || '').toUpperCase();
      const alias = String(b.alias || '');
      store.devices[mac] = { ...(store.devices[mac] || {}), mac, alias };
      if (runtime.liveDevices.has(mac)) runtime.liveDevices.get(mac).alias = alias;
      scheduleSave();
      if (b.syncCpe) {
        const idx = runtime.liveDevices.get(mac)?.childNodeIdx;
        if (idx) await client.call('set_single_by_xmlnode', { url: `${client.x('x_Hosts_Host_obj')}${idx}.${client.x('x_Host_DevName')}`, value: String(b.alias || '') }).catch(() => {});
      }
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/devices/limit' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const idx = runtime.liveDevices.get(String(b.mac || '').toUpperCase())?.childNodeIdx;
      if (!idx) return sendJson(res, 400, { error: '设备当前不在线' });
      const base = `${client.x('x_Hosts_Host_obj')}${idx}.`;
      await client.call('set_value_by_xmlnode', {
        url: { MaxUSBandwidth: base + client.x('x_Host_MaxUSBandwidth'), MaxDSBandwidth: base + client.x('x_Host_MaxDSBandwidth') },
        value: { MaxUSBandwidth: Number(b.upMbps) > 0 ? String(Number(b.upMbps) * 1024) : '0', MaxDSBandwidth: Number(b.downMbps) > 0 ? String(Number(b.downMbps) * 1024) : '0' },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/devices/blacklist' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const idx = runtime.liveDevices.get(String(b.mac || '').toUpperCase())?.childNodeIdx;
      if (!idx) return sendJson(res, 400, { error: '设备当前不在线' });
      await client.call('set_single_by_xmlnode', { url: `${client.x('x_Hosts_Host_obj')}${idx}.${client.x('x_Host_InternetAccess')}`, value: b.block ? '1' : '2' });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/devices/dhcp' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const mac = String(b.mac || '').toUpperCase();
      const ip = String(b.ip || '');
      const bind = b.bind !== false;
      const base = client.x('x_LANHostConfigManagement_obj') + client.x('x_StaticDhcp');
      const cur = await client.call('get_xml_childnode_value', { url: base, node: { MAC: client.x('x_Host_MacAddress'), IP: client.x('x_Host_IPAddress') } });
      const found = (cur.data || []).find((r) => String(r.MAC || '').toUpperCase() === mac);
      if (bind) {
        if (found && found.IP === ip) return sendJson(res, 200, { ok: true });
        if (found) await client.call('del_xmlnode', { url: base, index: String(found.child_node_idx) });
        await client.call('add_set_xmlnode', {
          url: base,
          setNode: { url: { MAC: client.x('x_Host_MacAddress'), IP: client.x('x_Host_IPAddress') }, value: { MAC: mac, IP: ip } },
        });
      } else if (found) {
        await client.call('del_xmlnode', { url: base, index: String(found.child_node_idx) });
      }
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/signal') {
      const cur = await fetchRfSignal().catch(() => runtime.lastSignal);
      return sendJson(res, 200, { current: cur, history: store.signalHistory });
    }
    if (p === '/api/ca') return sendJson(res, 200, { carriers: await fetchCarrierAggregation() });
    if (p === '/api/sim') return sendJson(res, 200, await fetchSimInfo());
    if (p === '/api/network') return sendJson(res, 200, { wans: await fetchNetworkInfo() });
    if (p === '/api/sms/inbox') return sendJson(res, 200, await fetchSmsInbox());
    if (p === '/api/sms/send' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const content = String(b.content || '');
      const hasUni = [...content].some((ch) => ch.charCodeAt(0) >= 1000);
      const smsRes = await client.call('send_msg', { recv_number: String(b.phone || ''), encode_schema: hasUni ? 'GSM_UCS2' : 'GSM_8BIT', content });
      if (smsRes && smsRes.result !== undefined && String(smsRes.result) !== '' && String(smsRes.result) !== '0') {
        return sendJson(res, 500, { error: `短信发送失败 (result=${smsRes.result})` });
      }
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/sms/mark-read' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const url = {}, value = {};
      for (const id of (b.ids || []).slice(0, 70)) { url[`sms${id}`] = `${client.x('x_SMS_recv_obj')}${id}.${client.x('x_SMS_recv_isOpened_obj')}`; value[`sms${id}`] = '1'; }
      if (Object.keys(url).length) await client.call('set_value_by_xmlnode', { url, value });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/sms/delete' && req.method === 'POST') {
      const b = await readJsonBody(req);
      await client.call('del_xmlnode', { url: b.direction === 'send' ? client.x('x_SMS_send_obj') : client.x('x_SMS_recv_obj'), index: String(b.id) });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/sms/delete-session' && req.method === 'POST') {
      await client.call('sms_del_session', { del_phone: String((await readJsonBody(req)).phone || '') });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/sms/switch' && req.method === 'POST') {
      const b = await readJsonBody(req);
      await client.call('set_single_by_xmlnode', { url: client.x('x_NetworkSettings_obj') + client.x('x_NetworkSet_SMSDisable'), value: b.enable ? '0' : '1' });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/control/mobile' && req.method === 'GET') {
      const ns = client.x('x_NetworkSettings_obj');
      const raw = await client.call('get_value_by_xmlnode', {
        NetworkMode: ns + client.x('x_NetworkSet_NetworkMode'), ENDC: ns + client.x('x_NetworkSet_ENDC'),
        RoamingEnable: ns + client.x('x_NetworkSet_RoamingEnable'), AirplaneEnable: ns + client.x('x_NetworkSet_AirplaneEnable'),
        CaEnable: client.x('x_FH_MobileNetwork_obj') + client.x('x_NetworkSet_CaEnable'),
        DataEnable: `${client.x('x_WANDevice_1_obj')}${client.x('x_WANConnectionDevice')}1.${client.x('x_WANIPConnection')}1.${client.x('x_wan_Enable')}`,
      });
      return sendJson(res, 200, { networkMode: raw.NetworkMode ?? '3', endc: raw.ENDC ?? '3', roamingEnable: raw.RoamingEnable ?? '0', airplaneEnable: raw.AirplaneEnable ?? '0', caEnable: raw.CaEnable ?? '1', dataEnable: raw.DataEnable ?? '1' });
    }
    if (p === '/api/control/mobile' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const ns = client.x('x_NetworkSettings_obj');
      await client.call('set_value_by_xmlnode', {
        url: {
          NetworkMode: ns + client.x('x_NetworkSet_NetworkMode'), ENDC: ns + client.x('x_NetworkSet_ENDC'),
          RoamingEnable: ns + client.x('x_NetworkSet_RoamingEnable'), AirplaneEnable: ns + client.x('x_NetworkSet_AirplaneEnable'),
          CaEnable: client.x('x_FH_MobileNetwork_obj') + client.x('x_NetworkSet_CaEnable'),
          DataEnable: `${client.x('x_WANDevice_1_obj')}${client.x('x_WANConnectionDevice')}1.${client.x('x_WANIPConnection')}1.${client.x('x_wan_Enable')}`,
        },
        value: {
          NetworkMode: String(b.networkMode ?? '3'), ENDC: String(b.endc ?? '3'),
          RoamingEnable: String(b.roamingEnable ?? '0'), AirplaneEnable: String(b.airplaneEnable ?? '0'),
          CaEnable: String(b.caEnable ?? '1'), DataEnable: String(b.dataEnable ?? '1'),
        },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/control/apn') {
      const resApn = await client.call('get_xml_childnode_value', {
        url: client.x('x_Configuration_Management_obj'),
        node: { ProfileName: client.x('x_Management_ProfileName'), Enable: client.x('x_Management_Enable'), APN: client.x('x_Management_APN') },
      });
      return sendJson(res, 200, { list: (resApn.data || []).map((a) => ({ index: String(a.child_node_idx), profileName: a.ProfileName || '', apn: a.APN || '', enable: String(a.Enable ?? '0') })) });
    }
    if (p === '/api/control/apn/add' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const base = client.x('x_Configuration_Management_obj');
      const addRes = await client.call('add_xmlnode', { Management: base });
      const idx = addRes.Management;
      if (idx) {
        const pre = `${base}${idx}.`;
        await client.call('set_value_by_xmlnode', {
          url: { ProfileName: pre + client.x('x_Management_ProfileName'), APN: pre + client.x('x_Management_APN'), UserName: pre + client.x('x_Management_UserName'), Password: pre + client.x('x_Management_Password'), Enable: pre + client.x('x_Management_Enable') },
          value: { ProfileName: String(b.profileName || ''), APN: String(b.apn || ''), UserName: String(b.username || ''), Password: String(b.password || ''), Enable: '1' },
        });
      }
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/control/apn/delete' && req.method === 'POST') {
      await client.call('del_xmlnode', { url: client.x('x_Configuration_Management_obj'), index: String((await readJsonBody(req)).index) });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/control/apn/restore' && req.method === 'POST') {
      await client.call('set_single_by_xmlnode', { url: `${client.x('x_Configuration_Management_obj')}1.${client.x('x_Management_Enable')}`, value: '1' });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/developer/bands' && req.method === 'GET') {
      const ns = client.x('x_NetworkSettings_obj');
      return sendJson(res, 200, await client.call('get_value_by_xmlnode', { enable: ns + client.x('x_NetworkSet_LockBandEnable'), lteBands: ns + client.x('x_NetworkSet_LTELockBAND'), nrBands: ns + client.x('x_NetworkSet_NRLockBAND') }));
    }
    if (p === '/api/developer/bands' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const ns = client.x('x_NetworkSettings_obj');
      await client.call('set_value_by_xmlnode', {
        url: { enable: ns + client.x('x_NetworkSet_LockBandEnable'), band4: ns + client.x('x_NetworkSet_LTELockBAND'), band5: ns + client.x('x_NetworkSet_NRLockBAND') },
        value: { enable: String(b.enable ?? '0'), band4: String(b.lteBands || ''), band5: String(b.nrBands || '') },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/developer/cells') {
      const base = client.x('x_LockCellList_obj');
      const en = await client.call('get_value_by_xmlnode', { enable: base + client.x('x_LockCellList_LockEnable') });
      const listRes = await client.call('get_xml_childnode_value', { url: base + client.x('x_LockCellList_LockCell'), node: { act: client.x('x_LockCellList_act'), arfcn: client.x('x_LockCellList_arfcn'), pci: client.x('x_LockCellList_pci') } });
      return sendJson(res, 200, { enable: en.enable ?? '0', list: (listRes.data || []).map((c) => ({ index: String(c.child_node_idx), act: String(c.act), arfcn: String(c.arfcn), pci: String(c.pci) })) });
    }
    if (p === '/api/developer/cells/toggle' && req.method === 'POST') {
      await client.call('set_single_by_xmlnode', { url: client.x('x_LockCellList_obj') + client.x('x_LockCellList_LockEnable'), value: String((await readJsonBody(req)).enable ?? '0') });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/developer/cells/add' && req.method === 'POST') {
      const b = await readJsonBody(req);
      await client.call('add_set_xmlnode', {
        url: client.x('x_LockCellList_obj') + client.x('x_LockCellList_LockCell'),
        setNode: { url: { act: client.x('x_LockCellList_act'), arfcn: client.x('x_LockCellList_arfcn'), pci: client.x('x_LockCellList_pci') }, value: { act: String(b.act || '2'), arfcn: String(b.arfcn || ''), pci: String(b.pci || '') } },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/developer/cells/delete' && req.method === 'POST') {
      await client.call('del_xmlnode', { url: client.x('x_LockCellList_obj') + client.x('x_LockCellList_LockCell'), index: String((await readJsonBody(req)).index) });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/developer/wifi-area' && req.method === 'GET') {
      return sendJson(res, 200, await client.call('get_value_by_xmlnode', { code: `${client.x('x_wifi_Radio_obj')}1.${client.x('x_wifi_RegulatoryDomain')}` }));
    }
    if (p === '/api/developer/wifi-area' && req.method === 'POST') {
      const code = String((await readJsonBody(req)).code || 'CN');
      const r = client.x('x_wifi_Radio_obj'), rd = client.x('x_wifi_RegulatoryDomain');
      await client.call('set_value_by_xmlnode', { url: { r2: `${r}1.${rd}`, r5: `${r}2.${rd}` }, value: { r2: code, r5: code } });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/wifi/all') return sendJson(res, 200, await fetchWifiAll());
    if (p === '/api/wifi/basic' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const radioIdx = b.is5g ? '2' : '1';
      let ssidIdx = '1';
      if (b.is5g) { try { ssidIdx = (await client.call('get_value_by_xmlnode', { idx: client.x('x_MainSSIDIndex_58G_obj') })).idx || '5'; } catch { ssidIdx = '5'; } }
      const url = { radio: `${client.x('x_wifi_Radio_obj')}${radioIdx}.${client.x('x_wifi_Enable')}`, ssid: `${client.x('x_wifi_SSID_obj')}${ssidIdx}.${client.x('x_wifi_SSID')}`, hide: `${client.x('x_wifi_AccessPoint_obj')}${ssidIdx}.${client.x('x_wifi_SSIDAdvertisementEnabled')}` };
      const value = { radio: String(b.radioEnable ?? '1'), ssid: String(b.ssid || ''), hide: String(b.hide ?? '1') };
      if (b.password) { url.pwd = `${client.x('x_wifi_AccessPoint_obj')}${ssidIdx}.${client.x('x_wifi_PreSharedKey')}`; value.pwd = String(b.password); }
      await client.call('set_value_by_xmlnode', { url, value });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/wifi/band-steering' && req.method === 'POST') {
      const enable = String((await readJsonBody(req)).enable ?? '0');
      const wifi = await fetchWifiAll();
      const idx5 = wifi.idx5g || '5';
      const ssid24 = wifi.wifi24?.ssid || '';
      const ssidBase = client.x('x_wifi_SSID_obj');
      const rBase = client.x('x_wifi_Radio_obj');
      const url = { bs: client.x('x_wifi_WifiBandSteering_obj') + client.x('x_wifi_Enable') };
      const value = { bs: enable };
      if (ssid24) {
        url.SSID5g = `${ssidBase}${idx5}.${client.x('x_wifi_SSID')}`;
        value.SSID5g = enable === '1' ? ssid24 : (ssid24.endsWith('-5G') ? ssid24 : `${ssid24}-5G`);
      }
      if (enable === '1') {
        url.r24 = `${rBase}1.${client.x('x_wifi_Enable')}`; url.r5 = `${rBase}2.${client.x('x_wifi_Enable')}`;
        url.e24 = `${ssidBase}1.${client.x('x_wifi_Enable')}`; url.e5 = `${ssidBase}${idx5}.${client.x('x_wifi_Enable')}`;
        value.r24 = '1'; value.r5 = '1'; value.e24 = '1'; value.e5 = '1';
      }
      await client.call('set_value_by_xmlnode', { url, value });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/wifi/guest' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const en = String(b.enable ?? '0');
      const url = { en: `${client.x('x_wifi_SSID_obj')}3.${client.x('x_wifi_Enable')}`, ssid: `${client.x('x_wifi_SSID_obj')}3.${client.x('x_wifi_SSID')}` };
      const value = { en, ssid: String(b.ssid || '') };
      if (en === '1') { url.iso = `${client.x('x_wifi_AccessPoint_obj')}3.${client.x('x_wifi_IsolationEnable')}`; value.iso = '1'; }
      if (b.password) { url.pwd = `${client.x('x_wifi_AccessPoint_obj')}3.${client.x('x_wifi_PreSharedKey')}`; value.pwd = String(b.password); }
      await client.call('set_value_by_xmlnode', { url, value });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/wifi/mlo' && req.method === 'POST') {
      const b = await readJsonBody(req);
      let idx5 = '5';
      try { idx5 = (await client.call('get_value_by_xmlnode', { idx: client.x('x_MainSSIDIndex_58G_obj') })).idx || '5'; } catch {}
      const base = `${client.x('x_wifi_MultiLinkGroup_obj')}1.`;
      const url = { en: base + client.x('x_wifi_Enable'), ssid: base + client.x('x_wifi_SSID'), idx: base + client.x('x_wifi_SSIDIndex') };
      const value = { en: String(b.enable ?? '0'), ssid: String(b.ssid || ''), idx: `1,${idx5}` };
      if (b.password) { url.pwd = base + client.x('x_wifi_PreSharedKey'); value.pwd = String(b.password); }
      await client.call('set_value_by_xmlnode', { url, value });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/info') {
      const info = await fetchDeviceInfo();
      const allDays = 'Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday';
      try {
        const tb = client.x('x_TimedReboot_obj');
        const tr = await client.call('get_value_by_xmlnode', {
          enable: tb + client.x('x_TimedReboot_enable'),
          time: tb + client.x('x_TimedReboot_time'),
          repeatDays: tb + client.x('x_TimedReboot_repeatdays'),
        });
        if (!tr.repeatDays) tr.repeatDays = allDays;
        info.timedReboot = tr;
      } catch { info.timedReboot = { enable: '0', time: '', repeatDays: allDays }; }
      return sendJson(res, 200, info);
    }
    if (p === '/api/system/led' && req.method === 'POST') {
      await client.call('set_single_by_xmlnode', { url: client.x('x_DeviceInfo_obj') + client.x('x_DeviceInfo_LedSwitch'), value: String((await readJsonBody(req)).enable ?? '1') });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/fan' && req.method === 'POST') {
      await client.call('set_value_by_xmlnode', { url: { mode: client.x('x_FH_MobileNetwork_obj') + client.x('x_fan_mode') }, value: { mode: String((await readJsonBody(req)).mode ?? '1') } });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/timed-reboot' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const tb = client.x('x_TimedReboot_obj');
      const allDays = 'Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday';
      await client.call('set_value_by_xmlnode', {
        url: { en: tb + client.x('x_TimedReboot_enable'), tm: tb + client.x('x_TimedReboot_time'), days: tb + client.x('x_TimedReboot_repeatdays') },
        value: { en: String(b.enable ?? '0'), tm: String(b.time || '04:00'), days: String(b.repeatDays || allDays) },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/reboot' && req.method === 'POST') {
      await client.call('do_cmd_web', { key: 'RECORD_MESSAGE_WEB' });
      await client.call('do_cmd_web', { key: 'REBOOT_WEB' });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/ping' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const pg = client.x('x_PING_obj');
      await client.call('set_value_by_xmlnode', {
        url: { Host: pg + client.x('x_PING_host'), Count: pg + client.x('x_PING_count'), Timeout: pg + client.x('x_PING_Timeout'), Size: pg + client.x('x_PING_DataBlockSize'), State: pg + client.x('x_PING_DiagnosticsState'), Owner: pg + client.x('x_PING_FH_Owner') },
        value: { Host: String(b.host || '223.5.5.5'), Count: '4', Timeout: '20', Size: '56', State: 'Requested', Owner: 'web' },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/ping/result') {
      const pg = client.x('x_PING_obj');
      const raw = await client.call('get_value_by_xmlnode', {
        State: pg + client.x('x_PING_DiagnosticsState'), Success: pg + client.x('x_PING_SuccessCount'), Failure: pg + client.x('x_PING_FailureCount'),
        Avg: pg + client.x('x_PING_AverageResponseTime'), Min: pg + client.x('x_PING_MinimumResponseTime'), Max: pg + client.x('x_PING_MaximumResponseTime'),
      });
      return sendJson(res, 200, { done: raw.State !== 'Requested', output: `状态: ${raw.State}\n成功: ${raw.Success} / 失败: ${raw.Failure}\n延迟(ms): 最小 ${raw.Min} / 平均 ${raw.Avg} / 最大 ${raw.Max}` });
    }
    if (p === '/api/system/traceroute' && req.method === 'POST') {
      const b = await readJsonBody(req);
      const tr = client.x('x_TRACE_obj');
      await client.call('set_value_by_xmlnode', {
        url: { Host: tr + client.x('x_TRACE_host'), Tries: tr + client.x('x_TRACE_NumberOfTries'), Timeout: tr + client.x('x_TRACE_Timeout'), Size: tr + client.x('x_TRACE_DataBlockSize'), MaxHop: tr + client.x('x_TRACE_MaxHopCount'), State: tr + client.x('x_TRACE_DiagnosticsState'), Owner: tr + client.x('x_TRACE_FH_Owner') },
        value: { Host: String(b.host || '223.5.5.5'), Tries: '3', Timeout: '5000', Size: '60', MaxHop: '30', State: 'Requested', Owner: 'web' },
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/system/traceroute/result') {
      const st = await client.call('get_value_by_xmlnode', { State: client.x('x_TRACE_obj') + client.x('x_TRACE_DiagnosticsState') });
      if (st.State === 'Requested') return sendJson(res, 200, { done: false, output: '路由追踪进行中...' });
      const resT = await client.call('get_traceroute_result', null);
      const cnt = Number(resT?.resultcount) || 0;
      let output = '';
      if (cnt > 0) {
        const lines = [];
        for (let i = 1; i <= cnt; i++) {
          if (resT[`DiagnosticsResult${i}`]) lines.push(resT[`DiagnosticsResult${i}`]);
        }
        output = lines.length ? lines.join('\n') : JSON.stringify(resT, null, 2);
      } else {
        output = JSON.stringify(resT, null, 2);
      }
      return sendJson(res, 200, { done: true, output });
    }
    if (p === '/api/settings/test' && req.method === 'POST') {
      await client.ensureLoggedIn(true);
      return sendJson(res, 200, await fetchDeviceInfo());
    }
    if (p === '/api/settings' && req.method === 'GET') {
      const { cpePass: _, ...pub } = store.settings;
      return sendJson(res, 200, { ...pub, lanUrl: lanUrl(), lastProbeTs: runtime.lastProbeTs, probePackets: runtime.probePackets });
    }
    if (p === '/api/settings' && req.method === 'POST') {
      const b = await readJsonBody(req);
      for (const k of ['cpeHost', 'cpeUser', 'pollIntervalSec', 'standbyIntervalSec', 'billingStartDay', 'alertDayGb', 'alertMonthGb', 'alertDeviceDayGb', 'sourceMode']) {
        if (b[k] !== undefined) store.settings[k] = b[k];
      }
      if (b.cpePass) store.settings.cpePass = b.cpePass;
      if (b.regenProbeToken) store.settings.probeToken = crypto.randomBytes(16).toString('hex');
      scheduleSave();
      client.loggedIn = false;
      triggerImmediatePoll();
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/openwrt/ingest' && req.method === 'POST') {
      const tok = req.headers['x-probe-token'] || u.searchParams.get('token') || '';
      if (store.settings.probeToken && tok !== store.settings.probeToken) {
        return sendJson(res, 401, { error: 'Invalid probe token' });
      }
      const b = await readJsonBody(req);
      const day = todayStr();
      let accepted = 0;
      for (const d of b.devices || []) {
        const mac = String(d.mac || '').toUpperCase();
        if (!mac) continue;
        const tx = Number(d.tx_bytes);
        const rx = Number(d.rx_bytes);
        if (!Number.isFinite(tx) || !Number.isFinite(rx)) continue;
        const dTx = runtime.prevOwTx[mac] === undefined ? 0 : (tx >= runtime.prevOwTx[mac] ? tx - runtime.prevOwTx[mac] : tx);
        const dRx = runtime.prevOwRx[mac] === undefined ? 0 : (rx >= runtime.prevOwRx[mac] ? rx - runtime.prevOwRx[mac] : rx);
        runtime.prevOwTx[mac] = tx;
        runtime.prevOwRx[mac] = rx;
        store.devices[mac] = { ...(store.devices[mac] || {}), mac, hostName: d.hostname || store.devices[mac]?.hostName || '', ip: d.ip || store.devices[mac]?.ip || '', lastSeen: Date.now() };
        if (store.settings.sourceMode !== 'cpe_api' && (dTx > 0 || dRx > 0)) addDaily(day, mac, dTx, dRx, 'openwrt');
        accepted++;
      }
      const nowMs = Date.now();
      let flowsAccepted = 0;
      const liveBatch = [];
      if (Array.isArray(b.flows) && b.flows.length > 0) {
        if (!store.flows || typeof store.flows !== 'object') store.flows = {};
        const hourTs = Math.floor(nowMs / 3600000) * 3600000;
        if (!store.flows[hourTs]) store.flows[hourTs] = {};
        const hb = store.flows[hourTs];
        for (const f of b.flows) {
          const mac = String(f.mac || '').toUpperCase();
          const dstIp = String(f.dst_ip || '').trim();
          if (!mac || !dstIp) continue;
          const dstPort = Number(f.dst_port) || 0;
          const proto = String(f.proto || 'tcp').toLowerCase() || 'tcp';
          const domain = String(f.domain || '').trim().toLowerCase();
          const tx = Math.max(0, Number(f.tx_bytes) || 0);
          const rx = Math.max(0, Number(f.rx_bytes) || 0);
          if (tx <= 0 && rx <= 0) continue;
          const meta = store.ipCache?.[dstIp] || null;
          const cls = classifyFlow(domain, dstIp, dstPort, proto, meta);
          const fk = `${mac}|${domain}|${dstIp}|${dstPort}|${proto}`;
          const prev = hb[fk];
          if (!prev) {
            hb[fk] = { mac, domain, dstIp, dstPort, proto, appName: cls.appName, isProxy: cls.isProxySuspect, txBytes: tx, rxBytes: rx, hits: 1, lastSeen: nowMs };
          } else {
            prev.txBytes += tx; prev.rxBytes += rx; prev.hits += 1; prev.appName = cls.appName; prev.isProxy = cls.isProxySuspect; prev.lastSeen = nowMs;
          }
          liveBatch.push({ mac, domain, dstIp, dstPort, proto, appName: cls.appName, isProxySuspect: cls.isProxySuspect, ipInfo: formatIpMetaSummary(meta), txBytes: tx, rxBytes: rx, totalBytes: tx + rx, ts: nowMs });
          flowsAccepted++;
        }
        if (flowsAccepted > 0) {
          runtime.lastFlowTs = nowMs;
          runtime.liveFlows = liveBatch.sort((a, b2) => b2.totalBytes - a.totalBytes).slice(0, 40);
          scheduleSave();
          const unres = liveBatch.filter((x) => !x.domain && !x.ipInfo && isPublicFlowIp(x.dstIp) && !classifyByCidr(x.dstIp)).map((x) => x.dstIp);
          if (unres.length) void resolveIpBatchNow(unres, 20);
        }
      }
      runtime.lastProbeTs = nowMs;
      runtime.probePackets++;
      return sendJson(res, 200, { ok: true, accepted, flowsAccepted, ts: runtime.lastProbeTs });
    }
    if (p.startsWith('/api/')) {
      return sendJson(res, 404, { error: `PC companion stub: ${p}` });
    }

    // Static web files
    const rel = p === '/' ? 'index.html' : p.replace(/^\/+/, '');
    const filePath = path.join(WEB_DIR, rel);
    if (!filePath.startsWith(WEB_DIR) || !fs.existsSync(filePath)) {
      res.writeHead(404); return res.end('Not Found');
    }
    const ext = path.extname(filePath);
    const mime = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml' }[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': mime });
    res.end(fs.readFileSync(filePath));
  } catch (e) {
    sendJson(res, 500, { error: e.message });
  }
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[FiberHome CPE Center PC Server] listening at ${lanUrl()} (local: http://127.0.0.1:${PORT})`);
    runLoop();
  });
  process.on('SIGINT', async () => {
    if (loopTimer) clearTimeout(loopTimer);
    await client.logout();
    if (saveTimer) clearTimeout(saveTimer);
    fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), 'utf8');
    process.exit(0);
  });
  process.on('SIGTERM', async () => {
    if (loopTimer) clearTimeout(loopTimer);
    await client.logout();
    process.exit(0);
  });
}
