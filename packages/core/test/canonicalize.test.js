// RFC 8785 (JCS) test vectors, taken from the RFC text:
// https://www.rfc-editor.org/rfc/rfc8785 sections 3.2.2, 3.2.3, 3.2.4 and Appendix B.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, canonicalizeToBytes } from '../src/canonicalize.js';

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

// Backslash-u escapes are written as "~u" here and expanded at runtime, so the
// test source stays pure ASCII and the vectors match the RFC text exactly.
const BS = String.fromCharCode(92);
const raw = (s) => s.replaceAll('~', BS);
const U = (hex) => String.fromCharCode(parseInt(hex, 16));

// Section 3.2.2 sample input, as JSON text.
const SAMPLE = raw(`{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "~u20ac$~u000F~u000aA'~u0042~u0022~u005c~~~"~/",
  "literals": [null, true, false]
}`);

test('RFC 8785 3.2.3: canonical form of the 3.2.2 sample', () => {
  const expected =
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"' +
    U('20ac') + raw(`$~u000f~nA'B~"~~~~~"/"}`);
  assert.equal(canonicalize(JSON.parse(SAMPLE)), expected);
});

test('RFC 8785 3.2.4: UTF-8 bytes of the sample', () => {
  const hex = `
    7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72
    75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a
    5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31
    65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37
    5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30
    30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d`.replace(/\s+/g, '');
  assert.equal(toHex(canonicalizeToBytes(JSON.parse(SAMPLE))), hex);
});

test('RFC 8785 3.2.3: property sorting by UTF-16 code units', () => {
  const input = JSON.parse(raw(`{
    "~u20ac": "Euro Sign",
    "~r": "Carriage Return",
    "~ufb33": "Hebrew Letter Dalet With Dagesh",
    "1": "One",
    "~ud83d~ude00": "Emoji: Grinning Face",
    "~u0080": "Control",
    "~u00f6": "Latin Small Letter O With Diaeresis"
  }`));
  const out = canonicalize(input);
  // Read values in serialized order (Object.values would reorder the "1" key).
  const order = [...out.matchAll(/:"([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(order, [
    'Carriage Return',
    'One',
    'Control',
    'Latin Small Letter O With Diaeresis',
    'Euro Sign',
    'Emoji: Grinning Face',
    'Hebrew Letter Dalet With Dagesh',
  ]);
  // U+1F600 (surrogates D83D DE00) sorts before U+FB33 in UTF-16, unlike UTF-8/UTF-32.
  assert.ok(out.indexOf(U('d83d') + U('de00')) < out.indexOf(U('fb33')));
});

test('RFC 8785 3.2.3: plain-English order "", a, aa, ab and recursive sorting', () => {
  assert.equal(canonicalize({ ab: 1, aa: 2, a: 3, '': 4 }), '{"":4,"a":3,"aa":2,"ab":1}');
  assert.equal(
    canonicalize([{ b: [{ d: 1, c: 2 }], a: null }]),
    '[{"a":null,"b":[{"c":2,"d":1}]}]'
  );
});

// Appendix B, Table 1: IEEE 754 hex -> JSON representation.
const APPENDIX_B = [
  ['0000000000000000', '0'],
  ['8000000000000000', '0'],
  ['0000000000000001', '5e-324'],
  ['8000000000000001', '-5e-324'],
  ['7fefffffffffffff', '1.7976931348623157e+308'],
  ['ffefffffffffffff', '-1.7976931348623157e+308'],
  ['4340000000000000', '9007199254740992'],
  ['c340000000000000', '-9007199254740992'],
  ['4430000000000000', '295147905179352830000'],
  ['44b52d02c7e14af5', '9.999999999999997e+22'],
  ['44b52d02c7e14af6', '1e+23'],
  ['44b52d02c7e14af7', '1.0000000000000001e+23'],
  ['444b1ae4d6e2ef4e', '999999999999999700000'],
  ['444b1ae4d6e2ef4f', '999999999999999900000'],
  ['444b1ae4d6e2ef50', '1e+21'],
  ['3eb0c6f7a0b5ed8c', '9.999999999999997e-7'],
  ['3eb0c6f7a0b5ed8d', '0.000001'],
  ['41b3de4355555553', '333333333.3333332'],
  ['41b3de4355555554', '333333333.33333325'],
  ['41b3de4355555555', '333333333.3333333'],
  ['41b3de4355555556', '333333333.3333334'],
  ['41b3de4355555557', '333333333.33333343'],
  ['becbf647612f3696', '-0.0000033333333333333333'],
  ['43143ff3c1cb0959', '1424953923781206.2'],
];

function fromIeeeHex(hex) {
  const dv = new DataView(new ArrayBuffer(8));
  dv.setBigUint64(0, BigInt('0x' + hex));
  return dv.getFloat64(0);
}

for (const [hex, json] of APPENDIX_B) {
  test(`RFC 8785 Appendix B: ${hex} -> ${json}`, () => {
    assert.equal(canonicalize(fromIeeeHex(hex)), json);
  });
}

test('RFC 8785 Appendix B: NaN and Infinity are errors', () => {
  assert.throws(() => canonicalize(fromIeeeHex('7fffffffffffffff')), /not a valid JSON number/);
  assert.throws(() => canonicalize(fromIeeeHex('7ff0000000000000')), /not a valid JSON number/);
  assert.throws(() => canonicalize({ x: -Infinity }), /not a valid JSON number/);
});

test('RFC 8785 3.2.2.2: lone surrogates are errors', () => {
  assert.throws(() => canonicalize(U('dead')), /lone low surrogate/);
  assert.throws(() => canonicalize('a' + U('d83d')), /lone high surrogate/);
  assert.throws(() => canonicalize({ [U('d83d')]: 1 }), /lone high surrogate/);
  assert.throws(() => canonicalize(U('de00') + U('d83d')), /lone low surrogate/);
  const grin = U('d83d') + U('de00');
  assert.equal(canonicalize(grin), '"' + grin + '"');
});

test('RFC 8785 3.2.2.2: control characters and escapes', () => {
  let s = '';
  for (let c = 0; c < 0x20; c++) s += String.fromCharCode(c);
  const tail = '"' + BS + '/' + U('7f') + U('2028');
  const out = canonicalize(s + tail);
  assert.equal(
    out,
    raw(
      '"~u0000~u0001~u0002~u0003~u0004~u0005~u0006~u0007~b~t~n~u000b~f~r~u000e~u000f' +
        '~u0010~u0011~u0012~u0013~u0014~u0015~u0016~u0017~u0018~u0019~u001a~u001b~u001c~u001d~u001e~u001f' +
        '~"~~/'
    ) + U('7f') + U('2028') + '"'
  );
  // Matches ECMAScript JSON.stringify for well-formed strings.
  assert.equal(out, JSON.stringify(s + tail));
});

test('non-JSON values are rejected; undefined object members are dropped', () => {
  assert.throws(() => canonicalize(undefined));
  assert.throws(() => canonicalize([undefined]), /undefined at array index/);
  assert.throws(() => canonicalize({ a: 1n }), /bigint/);
  assert.throws(() => canonicalize({ a: () => 1 }), /function/);
  assert.throws(() => canonicalize(new Date(0)), /unsupported object type/);
  assert.throws(() => canonicalize(new Map()), /unsupported object type/);
  const circ = {};
  circ.self = circ;
  assert.throws(() => canonicalize(circ), /circular/);
  assert.equal(canonicalize({ b: undefined, a: 1 }), '{"a":1}');
  assert.equal(canonicalize(Object.assign(Object.create(null), { z: 1, y: 2 })), '{"y":2,"z":1}');
});

test('same data, different key order and number spelling -> same canonical bytes', () => {
  const a = JSON.parse('{"x":1.0,"y":{"b":[1E2,true],"a":"\\u0041"}}');
  const b = JSON.parse('{"y":{"a":"A","b":[100,true]},"x":1}');
  assert.equal(canonicalize(a), canonicalize(b));
  assert.equal(canonicalize(a), '{"x":1,"y":{"a":"A","b":[100,true]}}');
});
