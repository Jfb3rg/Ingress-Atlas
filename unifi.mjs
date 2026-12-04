import { BlockList, isIP } from 'node:net';

const nonPublic = new BlockList();
for (const [ip, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 3],
]) nonPublic.addSubnet(ip, bits);
const globalIPv6 = new BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');
nonPublic.addSubnet('2001:db8::', 32, 'ipv6');
nonPublic.addSubnet('3fff::', 20, 'ipv6');

export function publicIP(ip) {
  const family = isIP(ip ?? '');
  if (family === 4) return !nonPublic.check(ip);
  if (family === 6) return globalIPv6.check(ip, 'ipv6') && !nonPublic.check(ip, 'ipv6');
  return false;
}

export function ipList(value = '') {
  const list = new BlockList();
  for (const entry of value.split(',').map(part => part.trim()).filter(Boolean)) {
    const [ip, prefix, extra] = entry.split('/');
    const family = isIP(ip);
    if (!family || extra !== undefined || (prefix !== undefined && !/^\d+$/.test(prefix))) {
      throw new Error('Ogiltig adress eller nätmask i konfigurationen: ' + entry);
    }
    const type = family === 4 ? 'ipv4' : 'ipv6';
    if (prefix === undefined) list.addAddress(ip, type);
    else list.addSubnet(ip, Number(prefix), type);
  }
  return ip => {
    const family = isIP(ip ?? '');
    return family !== 0 && list.check(ip, family === 4 ? 'ipv4' : 'ipv6');
  };
}

function port(value) {
  return /^\d{1,5}$/.test(value ?? '') && Number(value) <= 65535 ? Number(value) : null;
}

function readCef(line) {
  const header = line.match(/CEF:\d+\|Ubiquiti\|UniFi Network(?: Application)?\|(?:\\.|[^|\\])*\|(?:\\.|[^|\\])*\|([^|]+)\|\d+\|(.*)$/i);
  if (!header) return null;
  const [, name, extension] = header;
  const ips = /^Threat Detected and Blocked$/i.test(name);
  if (!ips && !/^Blocked by Firewall$/i.test(name)) return null;

  const pairs = [...extension.matchAll(/(?:^| )([A-Za-z][A-Za-z0-9_.]*)=/g)];
  const fields = Object.fromEntries(pairs.map((pair, i) => [
    pair[1], extension.slice(pair.index + pair[0].length, pairs[i + 1]?.index).trim(),
  ]));
  const sentence = fields.msg?.match(/^([\da-f:.]+) was blocked from accessing ([\da-f:.]+)\s+by\s+(.+?)\.?$/i);
  const intrusion = fields.msg?.match(/attempt from ([\da-f:.]+) to ([\da-f:.]+) has been detected and blocked/i);
  return {
    source: fields.src ?? sentence?.[1] ?? intrusion?.[1],
    destination: fields.dst ?? sentence?.[2] ?? intrusion?.[2],
    protocol: fields.proto,
    port: port(fields.dpt),
    kind: ips ? 'ips' : 'firewall',
    label: ips ? fields.UNIFIipsSignature : sentence?.[3],
    interface: fields.deviceInboundInterface,
    cef: true,
  };
}

function readPacket(line) {
  const rule = line.match(/(?:^|[\s[\]\\])((?:WAN_(?:IN|LOCAL|LAN|DMZ|VPN|HOTSPOT|GUEST|INTERNAL|EXTERNAL|GATEWAY)|Internet_to_[\w-]+|[A-Za-z][\w-]*)-[DR]-\d+|Internet_to_[\w-]+-\d+-[DR])(?=[\s[\]\\]|$)/i);
  if (!rule) return null;
  const fields = Object.fromEntries([...line.matchAll(/\b(IN|SRC|DST|PROTO|DPT)=([^\s]*)/g)].map(([, key, value]) => [key, value]));
  return {
    source: fields.SRC,
    destination: fields.DST,
    protocol: fields.PROTO,
    port: port(fields.DPT),
    kind: 'firewall',
    label: line.match(/\bDESCR="([^"]*)"/)?.[1] ?? rule[1],
    interface: fields.IN,
    wanRule: /^(WAN_(?!OUT)|Internet_to_)/i.test(rule[1]),
  };
}

export function parseUniFi(line, { excluded, destinations, wanInterfaces }) {
  const event = readCef(line) ?? readPacket(line);
  if (!event || !publicIP(event.source) || excluded(event.source) || !isIP(event.destination ?? '')) {
    return null;
  }

  const inbound = event.wanRule || wanInterfaces.has(event.interface) ||
    destinations(event.destination) || (event.cef && !publicIP(event.destination));
  if (!inbound) return null;
  return {
    source: event.source,
    destination: event.destination,
    protocol: event.protocol?.slice(0, 12).toUpperCase() ?? null,
    port: event.port,
    kind: event.kind,
    label: event.label?.slice(0, 180) ?? null,
  };
}
