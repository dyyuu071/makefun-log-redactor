// Fastest Log Secret Redactor: mask API keys, emails, card numbers.
//
// Semantics required (in this exact order, each pass over the whole text):
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                  -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g  -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                      -> [CARD]
// Byte-for-byte otherwise. Input: the only file in /input (<id>.in),
// output: /output/<id>.out.
//
// Why latin1: the input is valid UTF-8 and every character the patterns
// name is ASCII; non-ASCII characters never occur inside a match and are
// non-word characters for \b. Reading/writing as latin1 maps each byte to
// the char with that code, so ASCII bytes keep their identity, bytes
// >= 0x80 stay non-word/non-class, and the output bytes are exactly the
// input bytes outside matches -- with no UTF-8 decode/encode cost.
//
// Why not three replace() calls: the email pattern is the bottleneck.
// Irregexp tries it at (almost) every local-part character and backtracks
// over the domain, which costs ~10x the other two passes combined on the
// practice log. Instead, keys and emails are found with native indexOf
// jumps to the next trigger ('k_' / '@') plus short manual scans that
// reproduce the regexes' leftmost-greedy semantics exactly:
//   - Key: every match ends its prefix in "k_"; the earliest "k_" with an
//     s/p/mf before it and >= 12 key chars after it is the leftmost match,
//     and the key chars are taken maximally (greedy {12,}).
//   - Email: a match's '@' is in the text; the local part is the maximal
//     run of local chars ending at that '@' (clamped to where the regex
//     search resumes), and the domain part is fixed by the rightmost dot
//     that has >= 2 letters after it (the greedy domain class giving back
//     characters), extending through the maximal letter run after it.
//
// Keys and emails are emitted in one build: after key replacement the
// text is original gaps separated by [KEY] tokens, and no email can
// include a token ('[' and ']' are in neither email class), so emails
// are searched within each gap, bounded by the next key match. That is
// exactly the second pass's input, without materialising it. The card
// pattern is then left to the regex engine on the joined text, whose
// \b\d prefilter scans faster than a hand-written digit-run loop in JS.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character-class flags for byte values 0-255.
const T = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  if (alpha) T[c] |= 1 | 2 | 4 | 8; // local, domain, letter, key
  if (digit) T[c] |= 1 | 2 | 8;
  if (c === 46) T[c] |= 1 | 2; // .
  if (c === 95) T[c] |= 1 | 8; // _
  if (c === 37 || c === 43) T[c] |= 1; // % +
  if (c === 45) T[c] |= 1 | 2 | 8; // -
}
const LOCAL = 1, DOMAIN = 2, LETTER = 4, KEYCH = 8;

function redactKeysAndEmails(s) {
  const n = s.length;
  let parts = null; // output pieces, created at the first replacement
  let last = 0; // start of the not-yet-emitted original text
  let segStart = 0; // start of the current gap (end of previous key)
  let pos = 0; // key search position
  for (;;) {
    // Find the next key match [ks, ke), or ks = -1 if there is none.
    let ks = -1, ke = -1;
    for (;;) {
      const i = s.indexOf('k_', pos);
      if (i < 0) break;
      let st = -1;
      const p = i > 0 ? s.charCodeAt(i - 1) : 0;
      if (p === 115 || p === 112) st = i - 1; // sk_ / pk_
      else if (p === 102 && i > 1 && s.charCodeAt(i - 2) === 109) st = i - 2; // mfk_
      if (st < segStart) { pos = i + 2; continue; }
      let e = i + 2;
      while (e < n && (T[s.charCodeAt(e)] & KEYCH)) e++;
      if (e - i - 2 < 12) { pos = i + 2; continue; }
      ks = st; ke = e;
      break;
    }
    // Emails in the gap [segStart, segEnd) before that key (or the end).
    const segEnd = ks < 0 ? n : ks;
    let ep = segStart;
    for (;;) {
      const at = s.indexOf('@', ep);
      if (at < 0 || at >= segEnd) break;
      let st = at;
      while (st > last && (T[s.charCodeAt(st - 1)] & LOCAL)) st--;
      if (st === at) { ep = at + 1; continue; }
      let de = at + 1;
      while (de < segEnd && (T[s.charCodeAt(de)] & DOMAIN)) de++;
      let end = -1;
      for (let d = de - 1; d >= at + 2; d--) {
        if (s.charCodeAt(d) === 46) {
          let le = d + 1;
          while (le < segEnd && (T[s.charCodeAt(le)] & LETTER)) le++;
          if (le - d - 1 >= 2) { end = le; break; }
        }
      }
      if (end < 0) { ep = at + 1; continue; }
      if (!parts) parts = [];
      parts.push(s.slice(last, st), '[EMAIL]');
      last = end; ep = end;
    }
    if (ks < 0) break;
    if (!parts) parts = [];
    parts.push(s.slice(last, ks), '[KEY]');
    last = ke; segStart = ke; pos = ke;
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const name = readdirSync('/input')[0];
const text = readFileSync('/input/' + name, 'latin1');
const out = redactKeysAndEmails(text)
  .replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
writeFileSync('/output/' + name.slice(0, -3) + '.out', out, 'latin1');
