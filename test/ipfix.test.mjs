import assert from 'node:assert/strict';
import test from 'node:test';
import { ipfixDecoder } from '../ipfix.mjs';
import { classifyFlow, ipList } from '../unifi.mjs';

const options = { excluded: ipList(''), destinations: ipList(''), wanInterfaces: new Set() };
const words = (...values) => Buffer.from(values.flatMap(value => [value >> 8, value & 255]));
const set = (id, payload) => Buffer.concat([words(id, payload.length + 4), payload]);
function message(...sets) {
  const size = sets.reduce((length, part) => length + part.length, 16);
  return Buffer.concat([words(10, size, 0, 0, 0, 0, 0, 7), ...sets]);
}

test('decodes an IPFIX template and its data, skipping enterprise variable-length values', () => {
  const decode = ipfixDecoder();
  const template = set(2, words(256, 6, 8, 4, 12, 4, 4, 1, 11, 2, 89, 4, 0x8004, 65535, 0, 42));
  const packet = set(256, Buffer.from([192,168,50,5, 8,8,8,8, 6, 1,187, 0,0,0,64, 3, 1,2,3]));
  const [event] = decode(message(template, packet), 8123);
  assert.deepEqual(classifyFlow(event, options), {
    source: '192.168.50.5', destination: '8.8.8.8', peer: '8.8.8.8',
    direction: 'outbound', action: 'allowed', kind: 'flow', protocol: 'TCP', port: 443, label: null,
  });
  assert.equal(decode(message(packet), 8123).length, 1);
  assert.equal(decode(message(packet), 8124).length, 0);
});

test('keeps an exported flow without a treatment code unclassified and skips internal addresses', () => {
  const decode = ipfixDecoder();
  const template = set(2, words(260, 2, 8, 4, 12, 4));
  const body = set(260, Buffer.from([8,8,8,8,192,168,1,1, 192,168,1,1,192,168,1,2]));
  const [inbound, local] = decode(message(template, body), 8123);
  assert.equal(classifyFlow(inbound, options).action, 'unknown');
  assert.equal(classifyFlow(inbound, options).direction, 'inbound');
  assert.equal(classifyFlow(local, options), null);
  assert.deepEqual(decode(message(body).subarray(0, 21), 8123), []);
});
