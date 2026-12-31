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
  // IPS events are "Threat Detected" (IDS, traffic let through) or "Threat Detected and Blocked".
  const ips = /^Threat Detected(?: and Blocked)?$/i.test(name);
  if (!ips && !/^(?:Allowed|Blocked) by Firewall$/i.test(name)) return null;

  const pairs = [...extension.matchAll(/(?:^| )([A-Za-z][A-Za-z0-9_.]*)=/g)];
  const fields = Object.fromEntries(pairs.map((pair, i) => [
    pair[1], extension.slice(pair.index + pair[0].length, pairs[i + 1]?.index).trim(),
  ]));
  const act = fields.act?.match(/^(allow|accept|pass|block|drop|deny|reject)/i)?.[1];
  const allow = act ? /^(allow|accept|pass)/i.test(act) :
    /^Allowed by Firewall$/i.test(name) || /^Threat Detected$/i.test(name);
  // Newer releases name the client in the prose and put its address in UNIFIsrcClientIp.
  const sentence = fields.msg?.match(/^(.+?) was (?:blocked from accessing|allowed to access) (\S+?)\s+by\s+(?:the\s+)?(.+?)\.?$/i);
  const intrusion = fields.msg?.match(/attempt from ([\da-f:.]+) to ([\da-f:.]+) has been detected and blocked/i);
  const address = (...values) => values.find(value => isIP(value ?? ''));
  const named = value => value && !isIP(value) ? value : undefined;
  const policy = fields.UNIFIfirewallPolicy ?? fields.UNIFIpolicyName ?? sentence?.[3]?.replace(/\s+Firewall Policy$/i, '');
  return {
    source: address(fields.src, fields.UNIFIsrcIp, fields.UNIFIsrcClientIp, sentence?.[1], intrusion?.[1]),
    destination: address(fields.dst, fields.UNIFIdstIp, fields.UNIFIdstClientIp, sentence?.[2], intrusion?.[2]),
    protocol: fields.proto,
    port: port(fields.dpt),
    sourcePort: port(fields.spt),
    kind: ips ? 'ips' : 'firewall',
    action: allow ? 'allowed' : 'blocked',
    label: ips ? fields.UNIFIipsSignature : policy,
    directionHint: /^incoming$/i.test(fields.UNIFIdirection ?? '') ? 'inbound' :
      /^outgoing$/i.test(fields.UNIFIdirection ?? '') ? 'outbound' : null,
    interface: fields.deviceInboundInterface,
    // UniFi names known clients; the prose uses the name instead of the address when it has one.
    sourceName: fields.UNIFIsrcClientAlias ?? fields.UNIFIsrcClientHostname ?? named(sentence?.[1]) ??
      (fields.UNIFIclientIp && fields.UNIFIclientIp === fields.src ? fields.UNIFIclientAlias ?? fields.UNIFIclientHostname : undefined),
    destinationName: fields.UNIFIdstClientAlias ?? fields.UNIFIdstClientHostname ?? named(sentence?.[2]) ??
      (fields.UNIFIclientIp && fields.UNIFIclientIp === fields.dst ? fields.UNIFIclientAlias ?? fields.UNIFIclientHostname : undefined),
    cef: true,
  };
}

function readPacket(line) {
  const rule = line.match(/(?:^|[\s[\]\\])([A-Za-z][\w-]*?)(?:-([ADR])-\d+|-\d+-([ADR]))(?=[\s[\]\\]|$)/i);
  const packet = line.match(/(?:^|[\s\\])\[([A-Za-z][\w-]*)\\?\]\s+(Block|Drop|Deny|Reject|Allow|Accept)\b([^\r\n]*?)\s+IN=/i);
  if (!rule && !packet) return null;
  const fields = Object.fromEntries([...line.matchAll(/\b(IN|SRC|DST|PROTO|SPT|DPT)=([^\s]*)/gi)].map(([, key, value]) => [key.toUpperCase(), value]));
  const zone = rule?.[1] ?? packet[1];
  const allow = rule ? (rule[2] ?? rule[3]).toUpperCase() === 'A' : /^(allow|accept)$/i.test(packet[2]);
  const directionHint = /^(WAN_(?:IN|LOCAL|LAN|DMZ|VPN|HOTSPOT|GUEST|INTERNAL|GATEWAY)|Internet_to_|EXTERNAL_)/i.test(zone) ? 'inbound' :
    /^(WAN_OUT\b|\w+_WAN\b|\w+_to_Internet\b|\w+_EXTERNAL\b)/i.test(zone) ? 'outbound' : null;
  return {
    source: fields.SRC,
    destination: fields.DST,
    protocol: fields.PROTO,
    port: port(fields.DPT),
    sourcePort: port(fields.SPT),
    kind: 'firewall',
    action: allow ? 'allowed' : 'blocked',
    label: line.match(/\bDESCR="([^"]*)"/)?.[1] ?? (rule ? rule[0].trim().replace(/^\[/, '') : packet[2] + packet[3]),
    interface: fields.IN,
    directionHint,
  };
}

const localAddress = ipList('10.0.0.0/8,100.64.0.0/10,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10');

// A web server answers from its own port (443, for example) to the temporary port the home device used. When the
// answer comes after the connection was closed, the gateway blocks it, but it is no attack. Both ends must fit: an
// attacker can pick any source port, yet nothing at home normally listens on the temporary ports (32768 and up).
// IPS alerts always count.
function lateReply(event, inbound) {
  return inbound && event.action === 'blocked' && event.kind !== 'ips' &&
    event.sourcePort > 0 && event.sourcePort < 1024 && event.port >= 32768;
}

export function classifyFlow(event, { excluded, destinations, wanInterfaces }) {
  if (!isIP(event.source ?? '') || !isIP(event.destination ?? '')) return null;
  const sourcePublic = publicIP(event.source);
  const destinationPublic = publicIP(event.destination);
  if (!sourcePublic && !destinationPublic) return null;
  const incoming = wanInterfaces.has(event.interface) || event.directionHint === 'inbound';
  const outgoing = event.directionHint === 'outbound';
  const sourceLocal = localAddress(event.source) || destinations(event.source);
  const destinationLocal = localAddress(event.destination) || destinations(event.destination);
  const hasFlowContext = event.cef || event.kind === 'flow' || incoming || outgoing ||
    destinations(event.source) || destinations(event.destination);
  if (!hasFlowContext) return null;

  // Known WAN prefixes and NAT context help when an exported flow has two public addresses.
  const inbound = sourcePublic && (incoming || destinationLocal || localAddress(event.natDestination));
  const outbound = destinationPublic && (outgoing || sourceLocal || localAddress(event.natSource));
  if (inbound === outbound) return null;
  const peer = inbound ? event.source : event.destination;
  const deviceName = (inbound ? event.destinationName : event.sourceName)?.trim();
  if (excluded(peer) || destinations(peer)) return null;
  return {
    source: event.source,
    destination: event.destination,
    peer,
    direction: inbound ? 'inbound' : 'outbound',
    // Everything that counts attacks looks for 'blocked', so an action of its own keeps late replies out.
    action: lateReply(event, inbound) ? 'reply' : event.action,
    protocol: event.protocol?.slice(0, 12).toUpperCase() ?? null,
    port: event.port,
    kind: event.kind,
    label: event.label?.slice(0, 180) ?? null,
    ...(deviceName ? { device: deviceName.slice(0, 80) } : {}),
    ...volume(event, inbound),
  };
}

// Bytes seen from the home device: upload is what it sent out, download what it received.
// An exported flow counts the bytes from source to destination; a bidirectional flow also counts the answer.
function volume(event, inbound) {
  const forward = event.bytes ?? null;
  const reverse = event.reverseBytes ?? null;
  if (forward === null && reverse === null) return {};
  return inbound ? { upload: reverse ?? 0, download: forward ?? 0 } : { upload: forward ?? 0, download: reverse ?? 0 };
}

export function parseUniFi(line, options) {
  const event = readCef(line) ?? readPacket(line);
  return event ? classifyFlow(event, options) : null;
}
