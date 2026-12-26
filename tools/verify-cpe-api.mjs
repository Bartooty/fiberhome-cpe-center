import crypto from 'node:crypto';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

const CPE_HOST = process.env.CPE_HOST || 'http://192.168.8.1';
const CPE_USER = process.env.CPE_USER || 'admin';
const CPE_PASS = process.env.CPE_PASS || '';

if (!CPE_PASS) {
  console.error('Missing CPE_PASS env var. Usage: CPE_HOST=http://192.168.8.1 CPE_USER=admin CPE_PASS=... node tools/verify-cpe-api.mjs');
  process.exit(1);
}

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

function randomPrefix6() {
  const chars = '0123456789abcdefghijklmnopqrstuvwxyz';
  let out = '';
  for (let i = 0; i < 6; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

function decryptSecret5(dataStr) {
  const b64 = dataStr.slice(6);
  const dec = crypto.privateDecrypt(
    { key: PRIVATE_KEY, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(b64, 'base64')
  );
  return dec.toString('utf8');
}

function deriveAesKey(sessionId, secret5) {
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

function encryptPayload(sessionId, secret5, obj) {
  const keyStr = deriveAesKey(sessionId, secret5);
  const key = Buffer.from(keyStr, 'ascii');
  const cipher = crypto.createCipheriv('aes-128-cbc', key, AES_IV);
  const plain = typeof obj === 'string' ? obj : JSON.stringify(obj);
  const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return { keyStr, body: randomPrefix6() + enc.toString('hex') };
}

function decryptPayload(keyStr, respText) {
  const key = Buffer.from(keyStr, 'ascii');
  const hex = respText.slice(6).trim();
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, AES_IV);
  const dec = Buffer.concat([decipher.update(Buffer.from(hex, 'hex')), decipher.final()]);
  return JSON.parse(dec.toString('utf8'));
}

class ProbeClient {
  constructor(baseUrl) {
    this.baseUrl = new URL(baseUrl);
    this.cookies = new Map();
    this.secret5 = '';
    this.xmlNodes = {};
  }

  cookieHeader() {
    return Array.from(this.cookies.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
  }

  storeCookies(setCookieHeaders) {
    if (!setCookieHeaders) return;
    for (const raw of setCookieHeaders) {
      const part = raw.split(';')[0];
      const eq = part.indexOf('=');
      if (eq > 0) {
        this.cookies.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
      }
    }
  }

  request(method, reqPath, body = null, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const headers = {
        'User-Agent': 'Mozilla/5.0 FiberHomeCPECenter/1.0',
        'X-Requested-With': 'XMLHttpRequest',
        'Accept': 'application/json, text/javascript, */*; q=0.01',
        'Content-Type': 'application/json; charset=utf-8',
        'Origin': this.baseUrl.origin,
        'Referer': `${this.baseUrl.origin}/${this.loggedIn ? 'main.html' : 'login.html'}`,
      };
      const ch = this.cookieHeader();
      if (ch) headers['Cookie'] = ch;
      let payloadBuf = null;
      if (body !== null) {
        payloadBuf = Buffer.from(body, 'utf8');
        headers['Content-Length'] = payloadBuf.length;
      }
      const req = http.request({
        hostname: this.baseUrl.hostname,
        port: this.baseUrl.port || 80,
        path: reqPath,
        method,
        headers,
        timeout: timeoutMs,
      }, (res) => {
        this.storeCookies(res.headers['set-cookie']);
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8'), headers: res.headers });
        });
      });
      req.on('error', reject);
      req.on('timeout', () => { req.destroy(new Error('HTTP timeout')); });
      if (payloadBuf) req.write(payloadBuf);
      req.end();
    });
  }

  async get(method, checkFlag = 'check') {
    let urlPath;
    if (method === 'heartbeat' || method === 'refresh_timeout' || method === 'other_logged') {
      urlPath = `/fh_api/tmp/${method}`;
    } else {
      const api = checkFlag === 'nocheck' ? 'FHNCAPIS' : 'FHAPIS';
      urlPath = `/fh_api/tmp/${api}?ajaxmethod=${encodeURIComponent(method)}`;
    }
    const r = await this.request('GET', urlPath);
    if (r.status >= 400) throw new Error(`GET ${urlPath} failed HTTP ${r.status}: ${r.text.slice(0, 200)}`);
    try { return JSON.parse(r.text); } catch { return r.text; }
  }

  async ensureSecret5() {
    if (this.secret5.length === 5) return;
    const res = await this.get('is_encrypt', 'nocheck');
    if (!res?.data) throw new Error(`Unexpected is_encrypt response: ${JSON.stringify(res)}`);
    this.secret5 = decryptSecret5(res.data);
    console.log(`[OK] is_encrypt decrypted -> secret5 length=${this.secret5.length}`);
  }

  async getSessionId() {
    const res = await this.get('get_refresh_sessionid', 'nocheck');
    if (!res?.sessionid) throw new Error(`Unexpected get_refresh_sessionid: ${JSON.stringify(res)}`);
    return res.sessionid;
  }

  async post(method, dataObj = null, checkFlag = 'check', isSign = false) {
    await this.ensureSecret5();
    const sessionid = await this.getSessionId();
    const payloadObj = { dataObj, ajaxmethod: method, sessionid };
    const { keyStr, body } = encryptPayload(sessionid, this.secret5, payloadObj);
    const rand = Math.random();
    const urlPath = isSign
      ? `/fh_api/sign/${method}?_${rand}`
      : `/fh_api/tmp/${checkFlag === 'nocheck' ? 'FHNCAPIS' : 'FHAPIS'}?_${rand}`;
    const r = await this.request('POST', urlPath, body);
    if (r.status >= 400) throw new Error(`POST ${method} (${urlPath}) failed HTTP ${r.status}: ${r.text.slice(0, 200)}`);
    if (isSign) {
      try { return JSON.parse(r.text); } catch { return { raw: r.text.trim() }; }
    }
    return decryptPayload(keyStr, r.text);
  }

  x(name, fallback = '') {
    return this.xmlNodes[name] ?? fallback;
  }
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

function redact(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  const sensitiveKeys = ['imei', 'imsi', 'iccid', 'phonenumber', 'password', 'presharedkey', 'serialnumber'];
  const out = Array.isArray(obj) ? [] : {};
  for (const [k, v] of Object.entries(obj)) {
    if (sensitiveKeys.some((s) => k.toLowerCase().includes(s)) && typeof v === 'string' && v.length > 0) {
      out[k] = v.length > 4 ? `${v.slice(0, 2)}***${v.slice(-2)}` : '***';
    } else if (v && typeof v === 'object') {
      out[k] = redact(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

async function main() {
  const client = new ProbeClient(CPE_HOST);
  console.log(`Connecting to ${CPE_HOST}...`);

  // 1. Fetch is_encrypt + xmlnode js file (no login required!)
  await client.ensureSecret5();
  const xmlRes = await client.post('get_xmlnode_js_file', null, 'nocheck');
  const rawXmlSource = typeof xmlRes === 'string' ? xmlRes : (xmlRes.xml || JSON.stringify(xmlRes));
  const map = {};
  for (const rawLine of rawXmlSource.split(/\r?\n|;/)) {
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
  client.xmlNodes = map;
  const nodeCount = Object.keys(client.xmlNodes).length;
  console.log(`[OK] get_xmlnode_js_file resolved ${nodeCount} nodes (x_TrafficStats_obj=${client.x('x_TrafficStats_obj')}, x_Hosts_Host_obj=${client.x('x_Hosts_Host_obj')})`);

  if (nodeCount > 0) {
    const docsDir = path.join(PROJECT_ROOT, 'docs');
    fs.mkdirSync(docsDir, { recursive: true });
    fs.writeFileSync(
      path.join(docsDir, 'lg6151m-xmlnodes-reference.json'),
      JSON.stringify(client.xmlNodes, null, 2) + '\n',
      'utf8'
    );
    console.log(`[OK] Saved docs/lg6151m-xmlnodes-reference.json`);
  }

  // 2. Check other_logged & login (use fresh prefix; print prefix only if debugging)
  const loginRes = await client.post('DO_WEB_LOGIN', { username: CPE_USER, password: CPE_PASS }, 'check', true);
  console.log('[OK] DO_WEB_LOGIN:', loginRes);
  if (Number(loginRes?.result) !== 0) {
    throw new Error(`Login failed: ${JSON.stringify(loginRes)}`);
  }
  client.loggedIn = true;

  try {
    const devMode = await client.get('set_developer_mode');
    console.log('[OK] set_developer_mode:', devMode);

    // 3. Read TrafficStats & Hosts twice (5s apart) to calibrate speed units
    const tsReq = {
      SpeedTxBytes: client.x('x_TrafficStats_obj') + client.x('x_SpeedTxBytes'),
      SpeedRxBytes: client.x('x_TrafficStats_obj') + client.x('x_SpeedRxBytes'),
      TodayTotalTxBytes: client.x('x_TrafficStats_obj') + client.x('x_TodayTotalTxBytes'),
      TodayTotalRxBytes: client.x('x_TrafficStats_obj') + client.x('x_TodayTotalRxBytes'),
      TodayTotalBytes: client.x('x_TrafficStats_obj') + client.x('x_TodayTotalBytes'),
      MonthTxBytes: client.x('x_TrafficStats_obj') + client.x('x_MonthTxBytes'),
      MonthRxBytes: client.x('x_TrafficStats_obj') + client.x('x_MonthRxBytes'),
      MonthTotalBytes: client.x('x_TrafficStats_obj') + client.x('x_MonthTotalBytes'),
      MonthStartDay: client.x('x_TrafficStats_obj') + client.x('x_MonthStartDay'),
    };
    const hostReq = {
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
        Layer2Interface: client.x('x_Host_Layer2Interface'),
      },
    };

    const t1 = Date.now();
    const ts1 = await client.post('get_value_by_xmlnode', tsReq);
    const hosts1 = await client.post('get_xml_childnode_value', hostReq);
    const online1 = (hosts1?.data || []).filter((h) => String(h.Active) === '1');
    console.log('\n=== Sample 1 ===');
    console.log('TrafficStats:', ts1);
    console.log(`Online devices count=${online1.length}`);
    console.log('Sample online devices:', online1.map((d) => ({
      name: d.DevName || d.HostName,
      mac: d.MACAddress,
      ip: d.IPAddress,
      UpSpeed: d.UpSpeed,
      DownSpeed: d.DownSpeed,
      MaxUSBandwidth: d.MaxUSBandwidth,
      MaxDSBandwidth: d.MaxDSBandwidth,
      InternetAccess: d.InternetAccess,
      ConnectionType: d.ConnectionType,
      idx: d.child_node_idx,
    })));

    await sleep(5000);
    const t2 = Date.now();
    const ts2 = await client.post('get_value_by_xmlnode', tsReq);
    const hosts2 = await client.post('get_xml_childnode_value', hostReq);
    const online2 = (hosts2?.data || []).filter((h) => String(h.Active) === '1');
    const dt = (t2 - t1) / 1000;
    const dTx = Number(ts2.TodayTotalTxBytes) - Number(ts1.TodayTotalTxBytes);
    const dRx = Number(ts2.TodayTotalRxBytes) - Number(ts1.TodayTotalRxBytes);
    const sumUpRaw1 = online1.reduce((s, d) => s + (Number(d.UpSpeed) || 0), 0);
    const sumDownRaw1 = online1.reduce((s, d) => s + (Number(d.DownSpeed) || 0), 0);
    const sumUpRaw2 = online2.reduce((s, d) => s + (Number(d.UpSpeed) || 0), 0);
    const sumDownRaw2 = online2.reduce((s, d) => s + (Number(d.DownSpeed) || 0), 0);
    console.log('\n=== Sample 2 & Unit Calibration ===');
    console.log('TrafficStats:', ts2);
    console.log(`dt=${dt.toFixed(2)}s | official dTx=${dTx} B (${(dTx/dt).toFixed(1)} B/s) | official dRx=${dRx} B (${(dRx/dt).toFixed(1)} B/s)`);
    console.log(`ts2 SpeedTxBytes=${ts2.SpeedTxBytes} B/s | SpeedRxBytes=${ts2.SpeedRxBytes} B/s`);
    console.log(`sum host UpSpeed raw: s1=${sumUpRaw1}, s2=${sumUpRaw2} | sum host DownSpeed raw: s1=${sumDownRaw1}, s2=${sumDownRaw2}`);
    console.log('Online devices s2:', online2.map((d) => ({
      name: d.DevName || d.HostName,
      ip: d.IPAddress,
      UpSpeed: d.UpSpeed,
      DownSpeed: d.DownSpeed,
    })));
    if ((sumUpRaw1 + sumUpRaw2) > 0) {
      console.log(`Empirical ratio (dTx/dt) / avg(UpSpeed raw) = ${((dTx / dt) / ((sumUpRaw1 + sumUpRaw2) / 2)).toFixed(2)}`);
    }
    if ((sumDownRaw1 + sumDownRaw2) > 0) {
      console.log(`Empirical ratio (dRx/dt) / avg(DownSpeed raw) = ${((dRx / dt) / ((sumDownRaw1 + sumDownRaw2) / 2)).toFixed(2)}`);
    }

    // 4. DeviceInfo, RF Signal, CA, SIM, SMS, LED, Fan
    const devInfo = await client.post('get_value_by_xmlnode', {
      ModelName: client.x('x_DeviceInfo_obj') + client.x('x_DeviceInfo_ModelName'),
      SoftwareVersion: client.x('x_DeviceInfo_obj') + client.x('x_DeviceInfo_SoftwareVersion'),
      HardwareVersion: client.x('x_DeviceInfo_obj') + client.x('x_DeviceInfo_HardwareVersion'),
      SerialNumber: client.x('x_DeviceInfo_obj') + client.x('x_DeviceInfo_SerialNumber'),
      Modem5GTemperature: client.x('x_Temperature_obj') + client.x('x_Modem5GTemperature'),
    });
    const rfInfo = await client.post('get_value_by_xmlnode', {
      WorkMode: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_WorkMode'),
      NR_Band: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_NR_Band'),
      NR_PCI: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_NR_PCI'),
      SSB_RSRP: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_SSB_RSRP'),
      SSB_RSRQ: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_SSB_RSRQ'),
      SSB_SINR: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_SSB_SINR'),
      SSB_RSSI: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_SSB_RSSI'),
      NCGI: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_NCGI'),
      TAC: client.x('x_RadioSignalParameter_obj') + client.x('x_RadioSignal_TAC'),
    });
    const simInfo = await client.post('get_value_by_xmlnode', {
      SIMStatus: client.x('x_SIM_1_obj') + client.x('x_SIM_1_SIMStatus'),
      NetworkMode: client.x('x_SIM_1_obj') + client.x('x_SIM_1_NetworkMode'),
      CarrierName: client.x('x_SIM_1_obj') + client.x('x_SIM_1_CarrierName'),
      RegisterStatus: client.x('x_SIM_1_obj') + client.x('x_SIM_1_RegisterStatus'),
      IMEI: client.x('x_SIM_1_obj') + client.x('x_SIM_1_IMEI'),
      IMSI: client.x('x_SIM_1_obj') + client.x('x_SIM_1_IMSI'),
      ICCID: client.x('x_SIM_1_obj') + client.x('x_SIM_1_ICCID'),
    });
    const ledFan = await client.post('get_value_by_xmlnode', {
      LedSwitch: client.x('x_DeviceInfo_obj') + client.x('x_DeviceInfo_LedSwitch'),
      FanMode: client.x('x_FH_MobileNetwork_obj') + client.x('x_fan_mode'),
    });
    const caScc = await client.post('get_xml_childnode_value', {
      url: client.x('x_SCCInfo_obj'),
      num: 4,
      node: {
        Type: client.x('x_SCCInfo_Type'),
        State: client.x('x_SCCInfo_State'),
        Band: client.x('x_SCCInfo_Band'),
        DlBandWidth: client.x('x_SCCInfo_DlBandWidth'),
        UlBandWidth: client.x('x_SCCInfo_UlBandWidth'),
      },
    });
    const smsRes = await client.post('get_sms_data', null);
    const smsKeys = Object.keys(smsRes || {});
    console.log('\n=== DeviceInfo ===', redact(devInfo));
    console.log('=== RF Signal ===', redact(rfInfo));
    console.log('=== SIM Info ===', redact(simInfo));
    console.log('=== LED / Fan ===', ledFan);
    console.log('=== CA SCC ===', caScc);
    console.log(`=== SMS sessions count=${smsKeys.length} ===`);
  } finally {
    try {
      const logoutRes = await client.post('DO_WEB_LOGOUT', null, 'check', true);
      console.log('\n[OK] DO_WEB_LOGOUT:', logoutRes);
    } catch (e) {
      console.warn('[WARN] logout error:', e.message);
    }
  }
}

main().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});
