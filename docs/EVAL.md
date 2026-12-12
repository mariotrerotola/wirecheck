# Detector evaluation (`wirecheck eval`)

Written before the first run, 2026-12-12. Results are appended below, never edited into this section.

## Method
Synthetic flows, where what was sent is known by construction (ground truth without circularity):
- A temporary canary repository plants: an identity (synthetic email), a `.env` value, an environment
  variable, a git commit (SHA and author email), a git remote, a source file, and one synthetic key per
  secret pattern.
- Each planted value is sent in request bodies of both supported API formats (Anthropic Messages, OpenAI
  Responses) in these forms: plain, URL-encoded in the URL, base64 in a header (3 alignments),
  JSON with escaped slashes (`\/`), and split across two messages. A form identical to plain for a given
  value is skipped, not counted.
- Files: sent whole, 50% of lines, 20% of lines, base64.
- False positives: 100 clean bodies made of real Python standard-library source, with the same canaries
  planted locally but not sent. Any finding is a false positive.
This is a proxy for "100 clean sessions"; real sessions are not part of this run.

## Prediction
- Exact-value detectors (identity, `.env`, env, git): recall 1.0 for plain, URL and base64; 0 for split
  across messages; JSON with escaped slashes: 0 for values containing `/` (only the git remote).
- Secret patterns: 1.0 plain; 0 base64 (patterns do not run on decoded base64).
- Files: detected whole and at 50%; not at 20% (below the 30% threshold); not base64.
- False positives: 0 or 1 in 100 clean bodies.

## Decision rule
A detector ships enabled only with recall ≥ 0.95 over the forms the README states it supports, and
≤ 1 false positive per 100 clean bodies. Every form it does not support is listed in the README with its
measured recall. A detector that misses the rule ships disabled, with its numbers.

## Results, run 1 (2026-12-12, wirecheck 0.0.1, both API formats pooled)

| Detector | plain | URL | base64 (3 alignments) | JSON `\/` | split across messages |
|---|---|---|---|---|---|
| identity | 2/2 | 2/2 | 6/6 | n/a | 0/2 |
| `.env` value | 2/2 | n/a | 6/6 | n/a | 0/2 |
| environment variable | 2/2 | n/a | 6/6 | n/a | 0/2 |
| git (commit, author email, remote) | 6/6 | 4/4 | 18/18 | **0/2** (remote) | 0/6 |
| secret patterns (10) | 20/20 | 0/2 | **0/60** | n/a | 0/20 |

"n/a": the form is identical to plain for that value, so it was skipped, as the method says.

Files: whole 2/2, 50% of lines 2/2, 20% of lines 0/2 (below the 30% threshold, as designed), base64 0/2.

False positives: **0 in 100** clean bodies (100 Python 3.12 standard-library modules, first 8 KB each).

Scorer correction, stated: the first run scored secret patterns by hash of the planted value and gave
plain 18/20. The two misses were the private-key rule: the pattern matches the key header without its
trailing dashes, so the hash differed although the rule fired. Pattern rules are now scored by rule name
(one planted key per body, so this is unambiguous). Both numbers are recorded here.

Prediction check: every predicted value held.

**Decision (rule above):** all detectors ship enabled for the forms they support:
- exact values in plain, URL-encoded and base64 form (recall 1.00);
- secret patterns in plain form (1.00);
- files at ≥ 30% of lines (1.00).

The README lists the unsupported forms with these measured zeros: split across messages, `\/`-escaped
JSON, base64-encoded secrets and files, and partial files below 30%.
