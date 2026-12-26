# Tech debt: except/ruff — completion item 4 (2026-12-26)

Tree: `main` `d4e011d` plus this branch. `grep -rn "except Exception" src --include="*.py"`
gave **49** before and **49** after: the count was never the defect; silence was.
Zero bare `except:` before and after. Raw grep: `except-before.txt` / `except-after.txt`.

## Classification of all 49

A = intentional and observable (log/counter/report/re-raise/fail-closed value).
B = best-effort teardown or optional telemetry, commented at the site; failure
    is bounded by TTL/expiry or loses only telemetry.
C = was silent with no log/counter; fixed in this branch with fail-before tests
    (`tests/security/test_silent_except_and_redaction.py`, 5 failed / 4 passed
    before, 9 passed after; log carries exception type only, never its text).

| site | class | handler starts |
|---|---|---|
| `src/uao/adapters/pool.py:119` | C fixed here (was silent; now logged, type only) | `log.warning('connector close failed during eviction (%s)', t` |
| `src/uao/adapters/process.py:154` | C fixed here (was silent; now logged, type only) | `logging.getLogger('uao.process').warning('bwrap usability pr` |
| `src/uao/api/server.py:310` | A intentional, logged/counted | `logging.getLogger('uao.api').exception('audit emit failed fo` |
| `src/uao/api/server.py:388` | A intentional, logged/counted | `logging.getLogger('uao.api').exception('unhandled API handle` |
| `src/uao/core/events.py:134` | C fixed here (was silent; now logged, type only) | `log.warning('event subscriber failed for %s (%s)', ev.type, ` |
| `src/uao/core/orchestrator.py:475` | A intentional, value/report carries the failure (fail-closed or classified) | `ref = new_id('diag_')` |
| `src/uao/core/policy.py:166` | C fixed here (was silent; now logged, type only) | `log.warning('policy rule %s raised (%s); treated as %s', rul` |
| `src/uao/core/store.py:126` | A intentional, re-raises after cleanup | `self._db.execute('ROLLBACK')` |
| `src/uao/distributed/artifacts.py:214` | A intentional, logged/counted | `log.warning('orphan artifact cleanup failed (%s); blob may r` |
| `src/uao/distributed/controlplane.py:100` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/controlplane.py:137` | A intentional, logged/counted | `self.listen_errors += 1` |
| `src/uao/distributed/controlplane.py:174` | A intentional, logged/counted | `self.loop_errors += 1` |
| `src/uao/distributed/db.py:135` | A intentional, re-raises after cleanup | `raise DatabaseUnavailable(f'state store unavailable: {type(e` |
| `src/uao/distributed/db.py:145` | A intentional, value/report carries the failure (fail-closed or classified) | `return False` |
| `src/uao/distributed/db.py:184` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/db.py:194` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/db.py:203` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/db.py:262` | A intentional, re-raises after cleanup | `self._drop_conn()` |
| `src/uao/distributed/db.py:271` | A intentional, re-raises after cleanup | `self._drop_conn()` |
| `src/uao/distributed/db.py:290` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/db.py:318` | A intentional, value/report carries the failure (fail-closed or classified) | `return False` |
| `src/uao/distributed/harness.py:106` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/harness.py:185` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/harness.py:216` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/harness.py:255` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/harness.py:261` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/http.py:134` | A intentional, value/report carries the failure (fail-closed or classified) | `peer = None` |
| `src/uao/distributed/http.py:148` | A intentional, value/report carries the failure (fail-closed or classified) | `if on_error:     status, payload = on_error(e) else:     sta` |
| `src/uao/distributed/http.py:155` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/outbox.py:106` | A intentional, value/report carries the failure (fail-closed or classified) | `ok, err = (False, type(exc).__name__)` |
| `src/uao/distributed/partitions.py:167` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/secret_provider.py:293` | A intentional, value/report carries the failure (fail-closed or classified) | `return ('[unserializable omitted]', 0)` |
| `src/uao/distributed/secrets.py:66` | A intentional, value/report carries the failure (fail-closed or classified) | `return '[unserializable omitted]'` |
| `src/uao/distributed/service.py:567` | A intentional, logged/counted | `self.metrics['ready_broadcast_errors'] = self.metrics.get('r` |
| `src/uao/distributed/service.py:580` | A intentional, logged/counted | `self.metrics['scheduler_wake_errors'] = self.metrics.get('sc` |
| `src/uao/distributed/service.py:585` | A intentional, logged/counted | `self.metrics['scheduler_broadcast_errors'] = self.metrics.ge` |
| `src/uao/distributed/worker.py:137` | A intentional, logged/counted | `log.warning('buffer prune failed; will retry on a later pass` |
| `src/uao/distributed/worker.py:156` | A intentional, logged/counted | `log.warning('incremental_vacuum after buffer prune failed', ` |
| `src/uao/distributed/worker.py:202` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/worker.py:296` | A intentional, value/report carries the failure (fail-closed or classified) | `kind, payload = ('fail', {'error': {'category': 'permanent',` |
| `src/uao/distributed/worker.py:428` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/distributed/worker.py:442` | B best-effort teardown/optional path, commented in code | `pass` |
| `src/uao/ot/gateway.py:354` | A intentional, value/report carries the failure (fail-closed or classified) | `out[name] = f'error: {type(e).__name__}'` |
| `src/uao/planning/interpreter.py:243` | A intentional, value/report carries the failure (fail-closed or classified) | `it.flags.append(f'model_error:{type(e).__name__}')` |
| `src/uao/testing.py:64` | A intentional, value/report carries the failure (fail-closed or classified) | `rep.failed.append(f'probe {name}: unclassified exception {ty` |
| `src/uao/testing.py:125` | A intentional, value/report carries the failure (fail-closed or classified) | `rep.failed.append(f'connector construction failed: {type(e).` |
| `src/uao/testing.py:170` | A intentional, value/report carries the failure (fail-closed or classified) | `rep.failed.append(f'{label}: unclassified exception {type(e)` |
| `src/uao/testing.py:184` | A intentional, value/report carries the failure (fail-closed or classified) | `rep.failed.append(f'{label}: check raised {type(e).__name__}` |
| `src/uao/testing.py:196` | A intentional, value/report carries the failure (fail-closed or classified) | `rep.failed.append(f'close: {type(e).__name__}')` |

No site remains silent-and-unclassified. `distributed/http.py` peer-certificate
failure keeps `peer = None` (unauthenticated peer, fail closed) and now says so
in a comment; logging it per-request would be noise an attacker can amplify.

## ruff

No ruff configuration existed, so the reviewer number "62" was not reproducible
as stated (no version/rules/scope). This branch declares one in `pyproject.toml`:
ruff **0.17.8** pinned in dev deps, rules `E9,F,W,B` (syntax, pyflakes, whitespace,
bugbear — bug classes, not style churn), scope `src tests tools benchmarks examples`.
Before: 33 errors (`ruff-before.txt`) — 19 B904 raise-without-from (now explicit
`from None`), 5 B905 zip strict= (now `strict=True` where lengths must match:
db/backup row mapping, soak slope, multiprocess statuses), 3 B023 loop-variable
capture (now bound as default args), 3 B007 unused loop variables, 2 B017 blind
`pytest.raises(Exception)` (now the append-only trigger error types per dialect),
1 F401 unused import. After: `All checks passed!` (`ruff-after.txt`).
Rule set **approved by the owner (xuuux-voox) 2026-12-26, decision 7**
(E9,F,W,B); widening to style rules (UP/SIM/I) is deliberately not bundled
with behaviour fixes. The owner pushes workflow changes himself, so no
`.github/workflows` change is in this branch; until his CI job lands, the
gate is the documented local command in `CONTRIBUTING.md`.
