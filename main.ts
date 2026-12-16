import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Log secret redactor: mask API keys, then emails, then card numbers, in
// that order, leaving every other byte untouched.
//
// The text is handled as a latin1 string (one char per byte). Every
// character the three patterns name is ASCII, and a byte >= 0x80 is a
// non-word character exactly like the non-ASCII character it belongs to,
// so matches on latin1 are the same as matches on the decoded UTF-8 text,
// the string stays one-byte for fast scans, and untouched bytes round-trip
// exactly.
//
// Keys and cards use the brief's regular expressions (the key pattern is
// written (?:[sp]k|mfk)_ which matches the same sk_/pk_/mfk_ prefixes).
// The email pattern is the expensive one as a regex: at every word
// character the engine consumes a local part and backtracks looking for
// '@'. Instead this scans for '@' directly and reproduces the regex's
// leftmost, greedy semantics by hand:
//   - the local part is the maximal run of local characters ending at '@'
//     (clipped at the resume point after a previous match);
//   - the domain is the maximal run of domain characters after '@', and
//     the regex's greedy backtracking picks the rightmost dot in that run
//     that still leaves at least two letters after it (with at least one
//     domain character before the dot), then takes all the letters;
//   - if an '@' yields no match, no start position up to and including it
//     can match either (a local part cannot cross '@'), so the scan
//     resumes right after it.
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-')
  LOCAL[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-')
  DOMAIN[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
  LETTER[c.charCodeAt(0)] = 1;

function maskEmails(s: string): string {
  const pieces: string[] = [];
  const n = s.length;
  let pos = 0; // earliest start position not yet ruled out
  let last = 0; // output copied up to here
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1;
      continue;
    }
    let end = at + 1;
    while (end < n && DOMAIN[s.charCodeAt(end)]) end++;
    let dot = -1;
    for (let i = at + 2; i + 2 < end; i++) {
      if (
        s.charCodeAt(i) === 46 && // '.'
        LETTER[s.charCodeAt(i + 1)] &&
        LETTER[s.charCodeAt(i + 2)]
      )
        dot = i;
    }
    if (dot < 0) {
      pos = at + 1;
      continue;
    }
    let stop = dot + 1;
    while (stop < n && LETTER[s.charCodeAt(stop)]) stop++;
    pieces.push(s.slice(last, start), '[EMAIL]');
    last = stop;
    pos = stop;
  }
  pieces.push(s.slice(last));
  return pieces.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');
const out = maskEmails(
  text.replace(/(?:[sp]k|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
writeFileSync(outDir + '/' + name.replace(/\.in$/, '.out'), out, 'latin1');
