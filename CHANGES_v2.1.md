# Prahari v2.1: false-positive reduction

## What changed
1. **Request model retrained** with 98 extra realistic benign examples (`scripts/training_data.py`, `BENIGN_V21`): names with apostrophes, prose with SQL words, maths with `<`/`>`, text mentioning HTML tags, paths, JSON. Training rows: 100 → 198. Model version `request-experimental-0.2`.
2. **Training parser fix** (`scripts/train_request.py`): plain prose and bare form/JSON rows are no longer parsed as HTTP shorthand (a `?` in a sentence used to produce an empty sample).
3. **Policy** (`prahari/policy.py`, version `hybrid-1.1`): weak ML scores alone no longer trigger Review. Review now needs one of these:
   - a rule match,
   - a request-model attack score of 50% or more,
   - a phishing score of 30% or more,
   - an ambiguous prediction that still leans towards an attack class.
4. **Path-traversal rule PRH-011 is context-aware**: a single `../` in prose is ignored. It still fires on repeated segments, parameter/path context (`file=../x`) or a sensitive target (`../etc`, `../.env`, `win.ini`, …).
5. **New Review rules**, appended so existing IDs stay stable:
   - PRH-013: percent-encoded traversal (`..%2f`, `%252e%252e%252f`)
   - PRH-014: quoted tautology (`' OR '1'='1`)
   - PRH-015: command substitution or pipe to shell (`$(curl …|sh)`)
6. **Optional phishing block in Protect mode**: URLs scoring ≥ 99% are blocked. Set `PRAHARI_PHISHING_BLOCK` to change the threshold, or `0` to disable it (Review only, as before).
7. The demo board's "Review example" is now a SQL tautology payload, because the old phishing sample is blocked under rule 6.
8. **Tests**: 27 → 31. New `tests/benign_holdout.json` has 20 benign inputs that are not in the training data.

## Results (Protect mode)
| Check | Before (v2.0) | After (v2.1) |
|---|---|---|
| Unit tests | 27/27 | 31/31 |
| Integration check | PASS | PASS |
| Built-in diagnostics: attacks not allowed | 16/16 | 16/16 |
| Built-in diagnostics: benign allowed | 3/10 | 7/10 |
| New benign holdout (20): allowed | 0/6 tested earlier | 20/20 |
| Evasion probes (16 attacks incl. encoded): not allowed | 16/16 | 16/16 |
| High-confidence phishing (3 URLs) | Review | Block |

Three diagnostic benign cases are still flagged by design: `Learn how UNION SELECT works in SQL` (Review), `<script>console.log('hi')</script>` in documentation (Block), and `file=../shared/readme.md` (Block, a traversal pattern in a file parameter). All three would need application context to judge.

## Not done
- `RELEASE_SHA256.json` was not regenerated.
- The Starlette `httpx` test-client deprecation warning is still there.
- Windows `.bat` launchers and Docker were not run. Please test both on Windows.
