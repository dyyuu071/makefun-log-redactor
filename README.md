# Log Secret Redactor

make.fun free sprint: "Fastest Log Secret Redactor: Mask PII & Keys"
(Node 22, entry file `main.ts`, run as `node main.ts`).

Reads the only file in `/input` (`<id>.in`) and writes `/output/<id>.out`,
replacing, in this exact order and byte-for-byte otherwise:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

## Approach

- **latin1 byte string**: input is valid UTF-8, all pattern characters are
  ASCII, and non-ASCII bytes are non-word characters for `\b` either way.
  Reading/writing latin1 preserves every non-matched byte exactly and
  skips UTF-8 decode/encode.
- **Keys and emails by `indexOf` + manual scan**: the email regex is the
  bottleneck (tried at nearly every local-part character, backtracking
  over the domain). Jumping natively to the next `k_` / `@` and scanning
  only the candidate reproduces the regexes' leftmost-greedy semantics:
  maximal local-part run before `@`, rightmost domain dot with ≥2 letters
  after it, maximal key-char run after the prefix. Key and email
  replacements are emitted in a single build over the gaps between key
  matches, which is exactly the text the email pass would see after key
  replacement (a `[KEY]` token can be part of no email).
- **Cards by regex** on the joined text; the engine's `\b\d`
  prefilter beats a hand-written digit-run loop.

Verified byte-for-byte against all public examples (including the
1.8 MB practice log) and against the three-`replace` reference on
randomized tricky inputs.

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) [![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/dyyuu071/makefun-log-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) [![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/dyyuu071/makefun-log-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
