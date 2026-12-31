import assert from 'node:assert/strict';
import test from 'node:test';
import { classifyFlow, ipList, parseUniFi } from '../unifi.mjs';

const options = {
  excluded: ipList('8.8.4.0/24'),
  destinations: ipList('9.9.9.9,2606:4700::/32'),
  wanInterfaces: new Set(['eth8']),
};
const cef = 'router CEF:0|Ubiquiti|UniFi Network|10.0|203|Blocked by Firewall|4|';
test('parses a CEF firewall message with the addresses in the prose', () => {
  assert.deepEqual(parseUniFi(cef + 'msg=8.8.8.8 was blocked from accessing 192.168.1.1 by Default Policy.', options), {
    source: '8.8.8.8', destination: '192.168.1.1', kind: 'firewall', port: null,
    peer: '8.8.8.8', direction: 'inbound', action: 'blocked',
    protocol: null, label: 'Default Policy',
  });
});
test('parses a CEF firewall message from newer releases with the client address in its own field', () => {
  const line = 'CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|UNIFIcategory=Security ' +
    'UNIFIhost=UCG Fiber dst=8.8.8.8 UNIFIsrcClientAlias=Laptop UNIFIsrcClientIp=192.168.1.23 ' +
    'UNIFIfirewallPolicy=Block DNS UNIFIutcTime=2026-12-05T07:37:12.750Z ' +
    'msg=Laptop was blocked from accessing 8.8.8.8 by the Block DNS Firewall Policy.';
  assert.deepEqual(parseUniFi(line, options), {
    source: '192.168.1.23', destination: '8.8.8.8', kind: 'firewall', port: null,
    peer: '8.8.8.8', direction: 'outbound', action: 'blocked', protocol: null, label: 'Block DNS', device: 'Laptop',
  });
  const allowed = 'CEF:0|Ubiquiti|UniFi Network|10.6.106|204|Allowed by Firewall|1|UNIFIcategory=Security ' +
    'src=1.1.1.1 dpt=443 msg=1.1.1.1 was allowed to access 192.168.1.5 by the Allow HTTPS Firewall Policy.';
  const result = parseUniFi(allowed, options);
  assert.equal(result.action, 'allowed');
  assert.equal(result.destination, '192.168.1.5');
  assert.equal(result.direction, 'inbound');
  assert.equal(result.label, 'Allow HTTPS');
});
test('parses an IDS alert from UniFi Network 11 that let the traffic through', () => {
  const line = 'Dec 06 00:40:48 Forsberg CEF:0|Ubiquiti|UniFi Network|11.0.104|200|Threat Detected|7|' +
    'UNIFIcategory=Security UNIFIhost=Forsberg proto=TCP spt=38496 dpt=80 act=allowed app=HTTP UNIFIrisk=medium ' +
    'UNIFIpolicyName=Scanning Activity UNIFIpolicyType=IDS/IPS UNIFIdirection=incoming deviceOutboundInterface=Lab-Server ' +
    'UNIFIdeviceModel=UCG-Fiber UNIFIdeviceIp=192.168.1.1 src=85.217.140.40 dst=192.168.50.9 UNIFIsrcRegion=FR ' +
    'UNIFIdstZone=Internal UNIFIflowStartTime=Dec 6, 2026 at 12:40:46.932 AM ' +
    'UNIFIipsSignature=ET SCAN Suspicious User-Agent Containing Web Scan/er Likely Web Scanner UNIFIipsSignatureId=2010088 ' +
    'UNIFIutcTime=2026-12-05T23:40:48.465Z msg=A network intrusion attempt from 85.217.140.40 to 192.168.50.9 has been detected.';
  assert.deepEqual(parseUniFi(line, options), {
    source: '85.217.140.40', destination: '192.168.50.9', peer: '85.217.140.40', direction: 'inbound',
    action: 'allowed', kind: 'ips', protocol: 'TCP', port: 80,
    label: 'ET SCAN Suspicious User-Agent Containing Web Scan/er Likely Web Scanner',
  });
  assert.equal(parseUniFi(line.replace('|Threat Detected|', '|Threat Detected and Blocked|').replace('act=allowed', 'act=blocked'),
    options).action, 'blocked');
});
test('parses a blocked CEF IPS event and a configured public IPv6 destination', () => {
  const result = parseUniFi(
    'CEF:0|Ubiquiti|UniFi Network|10|201|Threat Detected and Blocked|7|' +
    'proto=tcp src=2001:4860::1 dst=2606:4700::1 dpt=443 UNIFIipsSignature=Example signature msg=example', options);
  assert.equal(result.kind, 'ips');
  assert.equal(result.protocol, 'TCP');
  assert.equal(result.port, 443);
  assert.equal(result.label, 'Example signature');
});
test('recognizes WAN rules and explicit incoming interfaces for netfilter', () => {
  const packet = ' OUT= SRC=8.8.8.8 DST=94.1.2.3 PROTO=UDP DPT=53';
  assert.equal(parseUniFi('router kernel: [WAN_LOCAL-D-50] IN=eth7' + packet, options).port, 53);
  assert.equal(parseUniFi('router kernel: [Internet_to_Router-50-D]IN=eth7' + packet, options).kind, 'firewall');
  assert.equal(parseUniFi('router kernel: [UNSPECIFIED-R-50] IN=eth8' + packet, options).kind, 'firewall');
  assert.equal(parseUniFi('router kernel: [WAN_LOCAL-A-50] IN=eth8' + packet, options).action, 'allowed');
  assert.equal(parseUniFi('router kernel: [WAN_LOCAL] Block All Traffic IN=eth8' + packet, options).action, 'blocked');
  const outbound = parseUniFi('router kernel: [LAN_WAN-A-50] IN=br0' +
    ' OUT=eth8 SRC=192.168.1.3 DST=8.8.8.8 PROTO=TCP DPT=443', options);
  assert.equal(outbound.direction, 'outbound');
  assert.equal(outbound.peer, '8.8.8.8');
});
test('skips unrelated traffic, local or excluded sources, and unknown destinations', () => {
  assert.equal(parseUniFi(cef + 'src=8.8.4.4 dst=192.168.1.1', options), null);
  assert.equal(parseUniFi(cef + 'src=192.168.1.2 dst=9.9.9.9', options), null);
  assert.equal(parseUniFi(cef + 'src=100.64.1.2 dst=192.168.1.1', options), null);
  assert.equal(parseUniFi(cef + 'src=2001:db8::1 dst=192.168.1.1', options), null);
  assert.equal(parseUniFi(cef + 'src=8.8.8.8 dst=94.1.2.3', options), null);
  assert.equal(parseUniFi(cef + 'msg=Something was blocked.', options), null);
  assert.equal(parseUniFi(cef.replace('Blocked by Firewall', 'Admin Accessed UniFi Network') +
    'src=8.8.8.8 dst=192.168.1.1', options), null);
});

test('a late reply from a web server is no attack, but anything that could be one still is', () => {
  const action = change => classifyFlow({ source: '142.251.150.7', destination: '192.168.1.1', protocol: 'TCP', sourcePort: 443, port: 51234,
    kind: 'firewall', action: 'blocked', directionHint: 'inbound', ...change }, options).action;
  assert.equal(action({}), 'reply');
  assert.equal(action({ protocol: 'UDP', port: 32768 }), 'reply');
  assert.equal(action({ port: 22 }), 'blocked', 'source port 443 does not hide a scan of real services');
  assert.equal(action({ port: 8443 }), 'blocked');
  assert.equal(action({ sourcePort: 51000 }), 'blocked');
  assert.equal(action({ sourcePort: null }), 'blocked');
  assert.equal(action({ port: null }), 'blocked');
  assert.equal(action({ kind: 'ips' }), 'blocked', 'IPS alerts always count');
  assert.equal(action({ action: 'allowed' }), 'allowed');
  assert.equal(action({ source: '192.168.1.1', destination: '142.251.150.7', directionHint: 'outbound' }), 'blocked');
});

test('reads the source port from both syslog formats', () => {
  const cef = 'CEF:0|Ubiquiti|UniFi Network|11|203|Blocked by Firewall|4|proto=TCP src=142.251.150.7 spt=443 dst=192.168.1.1 dpt=51234';
  assert.equal(parseUniFi(cef, options).action, 'reply');
  assert.equal(parseUniFi(cef.replace('spt=443', 'spt=50123'), options).action, 'blocked');
  const packet = '[WAN_LOCAL-D-4001] DESCR="Block" IN=eth4 OUT= SRC=142.251.150.7 DST=192.168.1.1 PROTO=TCP SPT=443 DPT=51234';
  assert.equal(parseUniFi(packet, options).action, 'reply');
  assert.equal(parseUniFi(packet.replace('DPT=51234', 'DPT=23'), options).action, 'blocked');
});
