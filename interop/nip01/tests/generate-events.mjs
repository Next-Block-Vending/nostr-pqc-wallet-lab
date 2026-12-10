import { writeFileSync } from 'node:fs';
import { finalizeEvent, generateSecretKey, serializeEvent, verifyEvent } from 'nostr-tools';

// Only public fields from a disposable local signer are written. No relay connection.
const scalar = generateSecretKey();
const controls = Array.from({length: 32}, (_, n) => String.fromCharCode(n)).join('');
const examples = [
  ['empty', 0, 0, [], ''],
  ['all JSON controls', 1, 1, [['alt', controls]], controls + '"\\/'],
  ['literal escapes and separators', 123, 1, [['t', '\\u2028'], ['t', '\u2028']], '\\n \\t \\u2029 / <>&\u2028\u2029\u0085'],
  ['precomposed', 123, 1, [], 'café'],
  ['decomposed', 123, 1, [], 'cafe\u0301'],
  ['Unicode scalars', 456, 1, [['t', '天文'], ['t', '天文'], ['custom'], ['emoji', '👩🏽‍🔬', '☕️', '']], '🌵\u200f\uE000\u{10FFFF}'],
  ['NIP-01 tag shapes', 9007199254740991, 65535, [
    ['e', 'a'.repeat(64), 'wss://example.invalid', 'b'.repeat(64)],
    ['p', 'b'.repeat(64), 'wss://example.invalid'],
    ['a', '30023:' + 'b'.repeat(64) + ':local', 'wss://example.invalid'], ['alt', 'descriptor'],
  ], 'local example'],
];
try {
  const rows = examples.map(([name, created_at, kind, tags, content]) => {
    const event = finalizeEvent({ created_at, kind, tags, content }, scalar);
    if (!verifyEvent(JSON.parse(JSON.stringify(event)))) throw Error('Reference signer failed');
    return { name, preimage: serializeEvent(event), event };
  });
  writeFileSync(new URL('./nostr-events.json', import.meta.url), JSON.stringify(rows, null, 2) + '\n');
} finally { scalar.fill(0); }
