import { isIP } from 'node:net';

// 1 = octetDeltaCount, the bytes the flow carried since its last export.
const fieldsOfInterest = new Set([1, 4, 8, 11, 12, 27, 28, 89, 225, 226, 233, 281, 282]);
// Bidirectional flows (RFC 5103) send the bytes of the answer as octetDeltaCount under enterprise number 29305.
const reverseEnterprise = 29305;
const reverseOctets = 'reverse:1';
const protocols = new Map([[1, 'ICMP'], [6, 'TCP'], [17, 'UDP'], [47, 'GRE'], [50, 'ESP'], [58, 'ICMPv6'], [132, 'SCTP']]);

function ip(bytes) {
  if (bytes?.length === 4) return Array.from(bytes).join('.');
  if (bytes?.length !== 16) return null;
  const groups = Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(i * 2).toString(16));
  return new URL('http://[' + groups.join(':') + ']').hostname.slice(1, -1);
}

function number(bytes) {
  return bytes?.length >= 1 && bytes.length <= 4 ? bytes.readUIntBE(0, bytes.length) : null;
}

// Byte counters are usually 8 bytes long. Numbers stay exact up to 2^53 bytes, far beyond any single flow.
function counter(bytes) {
  if (!bytes?.length || bytes.length > 8) return null;
  let value = 0;
  for (const byte of bytes) value = value * 256 + byte;
  return Number.isSafeInteger(value) ? value : null;
}

function readFlow(values) {
  const source = ip(values.get(8)) ?? ip(values.get(27));
  const destination = ip(values.get(12)) ?? ip(values.get(28));
  if (!isIP(source ?? '') || !isIP(destination ?? '')) return null;
  const forwarding = number(values.get(89));
  const firewall = number(values.get(233));
  const status = forwarding !== null && forwarding <= 255 ? forwarding >>> 6 : null;
  const action = firewall === 3 || status === 2 ? 'blocked' : status === 1 ? 'allowed' : 'unknown';
  const protocol = number(values.get(4));
  const port = number(values.get(11));
  return {
    source, destination, action, kind: 'flow',
    protocol: protocols.get(protocol) ?? (protocol === null ? null : String(protocol)),
    port: port > 0 && port <= 65535 ? port : null,
    natSource: ip(values.get(225)) ?? ip(values.get(281)),
    natDestination: ip(values.get(226)) ?? ip(values.get(282)),
    label: null,
    bytes: counter(values.get(1)),
    reverseBytes: counter(values.get(reverseOctets)),
  };
}

function readTemplates(set, session, templates) {
  for (let offset = 0; offset + 4 <= set.length;) {
    const id = set.readUInt16BE(offset);
    const count = set.readUInt16BE(offset + 2);
    offset += 4;
    if (id < 256 || count > 192) return;
    const key = session + ':' + id;
    if (count === 0) {
      templates.delete(key);
      continue;
    }
    const fields = [];
    let minimum = 0;
    for (let i = 0; i < count; i++) {
      if (offset + 4 > set.length) return;
      const type = set.readUInt16BE(offset);
      const length = set.readUInt16BE(offset + 2);
      const enterprise = (type & 0x8000) !== 0;
      if (enterprise && offset + 8 > set.length) return;
      const reverse = enterprise && set.readUInt32BE(offset + 4) === reverseEnterprise && (type & 0x7fff) === 1;
      offset += enterprise ? 8 : 4;
      if (!length || offset > set.length) return;
      const key = reverse ? reverseOctets : type;
      fields.push({ type: key, length, keep: reverse || (!enterprise && fieldsOfInterest.has(type)) });
      minimum += length === 65535 ? 1 : length;
    }
    templates.delete(key);
    templates.set(key, { fields, minimum });
    if (templates.size > 256) templates.delete(templates.keys().next().value);
  }
}

function readRecords(data, template, events) {
  const { fields, minimum } = template;
  for (let offset = 0; offset + minimum <= data.length && events.length < 512;) {
    const values = new Map();
    for (const { type, length, keep } of fields) {
      let size = length;
      if (size === 65535) {
        if (offset >= data.length) return;
        size = data[offset++];
        if (size === 255) {
          if (offset + 2 > data.length) return;
          size = data.readUInt16BE(offset);
          offset += 2;
        }
      }
      if (offset + size > data.length) return;
      if (keep) values.set(type, data.subarray(offset, offset + size));
      offset += size;
    }
    const event = readFlow(values);
    if (event) events.push(event);
  }
}

// The UDP sender is checked by the collector before a message can add templates.
export function ipfixDecoder() {
  const templates = new Map();
  return (packet, exporterPort) => {
    if (packet.length < 16 || packet.readUInt16BE(0) !== 10 || packet.readUInt16BE(2) !== packet.length) return [];
    const scope = exporterPort + ':' + packet.readUInt32BE(12);
    const events = [];
    for (let offset = 16; offset + 4 <= packet.length && events.length < 512;) {
      const id = packet.readUInt16BE(offset);
      const length = packet.readUInt16BE(offset + 2);
      if (length < 4 || offset + length > packet.length) break;
      const data = packet.subarray(offset + 4, offset + length);
      if (id === 2) readTemplates(data, scope, templates);
      else if (id >= 256) {
        const template = templates.get(scope + ':' + id);
        if (template) readRecords(data, template, events);
      }
      offset += length;
    }
    return events;
  };
}
