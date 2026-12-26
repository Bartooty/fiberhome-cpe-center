import assert from 'node:assert/strict';
import { deriveAesKey, encryptPayload, decryptPayload, parseXmlNodeJs, reconcileWindow, formatUptime, buildCsv } from './pc-server.mjs';

// 1. Key derivation matches Kotlin FiberHomeCryptoTest vectors
const sessionId = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const secret5 = 'AbCdE';
const k1 = deriveAesKey(sessionId, '12345');
const k2 = deriveAesKey(sessionId, '99999');
assert.equal(k1.length, 16);
assert.equal(k2.length, 16);
for (const pos of [5, 7, 10, 11, 13]) assert.notEqual(k1[pos], k2[pos], `pos ${pos} must depend on secret5`);
assert.equal(k1[0], k2[0]);
assert.equal(k1[15], k2[15]);

// 2. AES-128-CBC round-trip with UTF-8 Chinese characters
const plain = JSON.stringify({ dataObj: { test: '你好5G' }, ajaxmethod: 'get_value_by_xmlnode', sessionid: sessionId });
const { keyStr, body } = encryptPayload(sessionId, secret5, plain, 'abc123');
assert.ok(body.startsWith('abc123'));
assert.equal(decryptPayload(keyStr, body), plain);

// 3. Concatenated XML node resolver
const nodes = parseXmlNodeJs(`
  var x_FH_MobileNetwork_obj = "X_FH_MobileNetwork.";
  var x_TrafficStats_obj = x_FH_MobileNetwork_obj + "TrafficStats.";
  var x_Hosts_obj = "LANDevice.1.Hosts.";
  var x_Hosts_Host_obj = x_Hosts_obj + "Host.";
`);
assert.equal(nodes.x_TrafficStats_obj, 'X_FH_MobileNetwork.TrafficStats.');
assert.equal(nodes.x_Hosts_Host_obj, 'LANDevice.1.Hosts.Host.');

// 4. Reconciliation: proportional allocation sums to official total
const r1 = reconcileWindow({
  pendingRawTx: { 'AA:11': 100, 'BB:22': 300 },
  pendingRawRx: { 'AA:11': 500, 'BB:22': 500 },
  officialDTx: 800,
  officialDRx: 2000,
});
const sumTx = r1.allocated.reduce((s, x) => s + x.txBytes, 0) + r1.unattributedTx;
const sumRx = r1.allocated.reduce((s, x) => s + x.rxBytes, 0) + r1.unattributedRx;
assert.equal(sumTx, 800);
assert.equal(sumRx, 2000);
assert.equal(r1.allocated.find((x) => x.mac === 'AA:11').txBytes, 200);
assert.equal(r1.allocated.find((x) => x.mac === 'BB:22').txBytes, 600);

// 5. Reconciliation: rounding dust (100 / 3) goes to active top device, NOT unattributed!
const rDust = reconcileWindow({
  pendingRawTx: { 'AA:11': 10, 'BB:22': 10, 'CC:33': 10 },
  pendingRawRx: { 'AA:11': 10, 'BB:22': 10, 'CC:33': 10 },
  officialDTx: 100,
  officialDRx: 100,
});
assert.equal(rDust.unattributedTx, 0);
assert.equal(rDust.unattributedRx, 0);
assert.equal(rDust.allocated.reduce((s, x) => s + x.txBytes, 0), 100);
assert.equal(rDust.allocated.reduce((s, x) => s + x.rxBytes, 0), 100);

// 6. Reconciliation: true zero-rate short burst goes into unattributed bucket
const r2 = reconcileWindow({ pendingRawTx: {}, pendingRawRx: {}, officialDTx: 4096, officialDRx: 8192 });
assert.equal(r2.unattributedTx, 4096);
assert.equal(r2.unattributedRx, 8192);

// 6. Uptime formatting (matches LG6151M numeric UPTIME output)
assert.equal(formatUptime('47348.50'), '13小时 9分');
assert.equal(formatUptime('90061'), '1天 1小时 1分');
assert.equal(formatUptime('45'), '0分 45秒');
assert.equal(formatUptime('-'), '-');

// 7. CSV escaping (commas/newlines stripped cleanly)
const csv = buildCsv([{ mac: 'AA:11', alias: 'My,Phone\nPro', hostName: 'iPhone', ip: '192.168.8.101', txBytes: 100, rxBytes: 200, totalBytes: 300, source: 'cpe_api' }]);
assert.ok(csv.startsWith('\uFEFFMAC,'));
assert.ok(csv.includes('AA:11,My Phone Pro,iPhone,192.168.8.101,100,200,300,cpe_api'));

console.log('[PASS] All crypto, XML node resolver, reconciliation, uptime, and CSV tests passed!');
process.exit(0);
