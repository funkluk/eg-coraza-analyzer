# Rule special cases — plan

Working list for rules whose false-positive exception must **not** be
`ctl:ruleRemoveTargetById`. Result of a scan of OWASP CRS `d694d465`
(4.29.0-dev, `~/git/various/coreruleset/coreruleset`) plus coraza's own
`coraza.conf` (`gh-coraza-envoy-go-filter/internal/config/coreruleset/`) against
what `internal/export` currently generates. Work through it rule by rule; tick
the box and note the commit when a rule is done.

## Why these rules are different

CRS 901 initialization sets each policy list **only if it is still unset**
(`SecRule &TX:allowed_methods "@eq 0" … setvar:…`), so an exception may
legitimately pre-set a policy variable *before* `Include @owasp_crs` and CRS
will keep it. Consequences for every policy-widening exception we emit:

- for a variable **901 initializes**, the directive must carry the **full CRS
  default list plus the extra value** — for a matching request CRS never applies
  its own default (911100 already does this),
- for a variable **901 leaves unset** (the numeric limits), there is no default
  to preserve: the directive just sets the higher value,
- it must run in **phase 1**, before the rule that reads the variable, and
  **after the `@crs-setup` include** so a path-scoped raise overrides the
  operator's global limit. That is where the demo already puts our exceptions
  (`k8s-demo-cluster/demo/coraza-waf.yaml`: `@crs-setup`, exceptions,
  `@owasp_crs/*.conf`).

Thirteen rules are driven by such a policy variable. They are the core of this
document; everything else follows in tier 2/3.

| policy variable | rule(s) | 901 default | shape | status |
|-----------------|---------|-------------|-------|--------|
| `tx.allowed_methods` | 911100 | yes | setvar widening | ✅ done |
| `tx.allowed_request_content_type` | 920420 | yes | chain on Content-Type + body picker | ✅ done |
| `tx.restricted_headers_basic` / `_extended` | 920450 / 920451 | yes | chain on `&REQUEST_HEADERS:<hdr>` | ✅ done |
| `tx.restricted_extensions` | **920440** | yes | chain on `REQUEST_BASENAME` | ☐ tier 1 |
| `tx.allowed_request_content_type_charset` | **920480**, 922100 | yes | setvar widening | ☐ tier 1 |
| `tx.allowed_http_versions` | **920430** | yes | setvar widening | ☐ tier 1 |
| `tx.arg_name_length` | **920360** | no | setvar raise (numeric) | ☐ tier 1 |
| `tx.arg_length` | **920370** | no | setvar raise (numeric) | ☐ tier 1 |
| `tx.max_num_args` | **920380** | no | setvar raise (numeric) | ☐ tier 1 |
| `tx.total_arg_length` | **920390** | no | setvar raise (numeric) | ☐ tier 1 |
| `tx.max_file_size` | **920400** | no | setvar raise (numeric) | ☐ tier 1 |
| `tx.combined_file_sizes` | **920410** | no | setvar raise (numeric) | ☐ tier 1 |

The six numeric limits are **not** initialized by 901, so 920360–920410 stay
dormant until the operator configures them — but configuring them is common
practice (`crs-setup.conf.example` suggests `max_num_args=255`,
`arg_name_length=100`, `arg_length=400`, `total_arg_length=64000`,
`max_file_size=1048576`, `combined_file_sizes=1048576`), and a too-tight limit
is exactly the kind of false positive this tool exists to fix. Treat them as
in-scope, just behind the always-active six.

---

## Tier 1 — the generated exception is wrong or a no-op

### ☐ 920440 — URL file extension is restricted by policy

Highest practical value: the default `tx.restricted_extensions` list holds ~100
extensions (`.conf .config .db .sql .log .old .bak .dat .inc .ini .key .pem
.cs .sh .swp …`), so real asset and data paths trip it.

```
SecRule REQUEST_BASENAME "@rx \.([^.]+)$" "id:920440,phase:1,…,setvar:'tx.extension=.%{tx.1}/',chain"
    SecRule TX:EXTENSION "@within %{tx.restricted_extensions}" …
```

- Logged match: `REQUEST_BASENAME`, value = the basename; `data` (logdata
  `%{TX.0}`) = the extension incl. dot, e.g. `.bak`.
- Today we emit `ctl:ruleRemoveTargetById=920440;REQUEST_BASENAME`. That is the
  rule's *only* target, so it disables the rule for the whole path while
  reading like a narrow exclusion.
- Widening the policy var is impractical (100+ item list). Use the 920450
  chain shape:

```
SecRule REQUEST_BASENAME "@endsWith .bak" "id:N,phase:1,pass,t:none,nolog,chain"
    SecRule REQUEST_URI "@beginsWith /path" "t:none,ctl:ruleRemoveById=920440"
```

- Extension source: prefer `Detail` (the `data` field), fall back to the
  suffix of `match.value`. Normalize to lowercase, must start with `.`.
- Simpler alternative to consider: when the marked path already *is* the file
  (`/x/y.bak`), a plain path-scoped `ctl:ruleRemoveById=920440` says the same
  thing with one rule. The chain only earns its keep when the path is a
  directory prefix. Decide before implementing.

### ☐ 920480 — request content type charset not allowed by policy

Allowed list is only `|utf-8| |iso-8859-1| |iso-8859-15| |windows-1252|`, so
`us-ascii`, `utf-16`, `shift_jis` are all false positives waiting to happen.

- Logged match: `REQUEST_HEADERS:Content-Type`, value = the full header. The
  charset must be extracted: `charset\s*=\s*['"]?([^;'"\s]+)`.
- Four-item default list ⇒ 911100-style widening is the clean fix:

```
SecRule REQUEST_URI "@beginsWith /path" "id:N,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type_charset=|utf-8| |iso-8859-1| |iso-8859-15| |windows-1252| |us-ascii|'"
```

- 922100 (multipart global `_charset_`) reads the same policy variable; once
  920480 works, 922100 is the same code path with a different match source
  (`&MULTIPART_PART_HEADERS:_charset_` / `TX:922100_CHARSET`). Low priority.

### ☐ 920430 — HTTP protocol version not allowed by policy

Same setvar shape as 911100. Defaults: `HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0
HTTP/3 HTTP/3.0`; extra version from `match.value` (`REQUEST_PROTOCOL`).
Rare in practice, but it is a few lines on the existing 911100 code path.

### ☐ 921180 — HTTP Parameter Pollution (exclusion must target another rule id)

A genuinely new shape: the exclusion has to name a **different rule**.

```
SecRule ARGS_NAMES "@rx ." "id:921170,phase:2,pass,nolog,setvar:'TX.paramcounter_%{MATCHED_VAR_NAME}=+1'"
SecRule TX:/paramcounter_.*/ "@gt 1" "id:921180,phase:2,block,…"
```

- The logged target is a `TX:paramcounter_*` variable synthesized by 921170,
  so `ctl:ruleRemoveTargetById=921180;TX:…` can never work.
- Correct exclusion, per parameter:
  `ctl:ruleRemoveTargetById=921170;ARGS_NAMES:<param>`
- PL3 rule — does not fire at the demo's `blocking_paranoia_level=2` unless the
  detection PL is raised, so low priority.

### ☐ 920360 / 920370 / 920380 / 920390 / 920400 / 920410 — size and count limits

Every one of these is `&TX:<VAR> "@eq 1"` chained to the real test, so the
logged target is a TX counter and the generated target removal is
engine-dependent nonsense. Correct fix is a per-path raise of the limit:

```
SecRule REQUEST_URI "@beginsWith /path" "id:N,phase:1,pass,t:none,nolog,setvar:'tx.arg_length=4000'"
```

| rule | variable | inner test |
|------|----------|------------|
| 920360 | `tx.arg_name_length` | `ARGS_NAMES @gt` (t:length) |
| 920370 | `tx.arg_length` | `ARGS @gt` (t:length) |
| 920380 | `tx.max_num_args` | `&ARGS @gt` |
| 920390 | `tx.total_arg_length` | `ARGS_COMBINED_SIZE @gt` |
| 920400 | `tx.max_file_size` | `REQBODY_PROCESSOR MULTIPART` → `REQUEST_HEADERS:Content-Length @gt` |
| 920410 | `tx.combined_file_sizes` | `FILES_COMBINED_SIZE @gt` |

Implementation notes:

- Needs a **numeric prompt** in the TUI, on the deferred-mark machinery the
  920420 body picker already uses (`pendingKind` in `internal/tui/tui.go`), and
  a per-path store like `RemediationSet` — keyed by (vhost, path, **rule**),
  since one path can hit several of these limits with different values.
- The prompt cannot pre-fill a suggestion: the rules' `logdata` resolves against
  the TX counter (`%{MATCHED_VAR_NAME}=%{MATCHED_VAR}` → `TX:arg_length=1`), so
  neither the offending length nor the configured limit reaches the log. The
  user has to supply the new value.
- Validate the input as a positive integer and emit it verbatim; no default list
  to merge, since 901 never sets these.
- One directive per (path, variable) — several can share the same generated
  `SecRule REQUEST_URI` line, like the ordinary target removals do.

### ☐ 920240 / 920250 / 920650 — TX or REQBODY_PROCESSOR first target

Same no-op class as above (`REQBODY_PROCESSOR`, `TX:CRS_VALIDATE_UTF8_ENCODING`,
`TX:allow_method_override_parameter`). Each is a single rule, so a path-scoped
`ctl:ruleRemoveById=<id>` is the honest exception. Low priority.

### ✅ Latent bug — empty match name emitted an invalid directive

`directives` emitted `ctl:ruleRemoveTargetById=<id>` with no `;target` (not
valid seclang) whenever Coraza logged no variable name. Now such a violation
emits `ctl:ruleRemoveById=<id>`.

- `"name":"UNKNOWN"` (Coraza's marker for a match it cannot attribute to a
  variable, seen on 980170) counts as "no target" too — `targetCollection()`
  normalizes both.
- A rule removed this way also suppresses its own target-specific directives on
  that path, mirroring the existing broad-target rule.

---

## Non-CRS rules from `coraza.conf` — 200002 / 200003

Source: `gh-coraza-envoy-go-filter/internal/config/coreruleset/coraza.conf`
(coraza's own recommended config, included as `@coraza-setup` before
`@crs-setup`). Not CRS rules, but they reach us: the filter's `errorCallback`
(`internal/config/config.go:157`) is coraza's generic per-matched-rule callback,
so they are logged in the same JSON shape as CRS violations.

What we see:

| field | 200002 | 200003 |
|-------|--------|--------|
| `match.name` / `key` | `REQBODY_ERROR` / — | `MULTIPART_STRICT_ERROR` / — |
| `message` | `Failed to parse request body.` | `Multipart request body failed strict validation.` |
| `data` | resolved `reqbody_error_msg` — **the diagnosis** | empty (no `logdata`) |
| `crs.version`, `tags` | empty ⇒ PL 0 | empty ⇒ PL 0 |
| `category` | `coraza` (derived from the file name) | `coraza` |
| action | `deny status:400`, no anomaly score | `deny status:400`, no anomaly score |

Two consequences beyond the exception shape:

- Both `deny` outright, so a request is blocked with 400 **regardless of the
  anomaly score** — a blocked request with score 0. `Listed()` already keeps it
  visible (it has a violation), but the TUI should not imply the score caused it.
- Today we emit `ctl:ruleRemoveTargetById=200002;REQBODY_ERROR`. That is the
  tier-2 accident (sole target ⇒ disables the rule), but with a sharper edge:
  for these two rules "disable" means *an unparseable body reaches the app
  uninspected*. Not a directive to generate silently.

### ☐ 200002 — failed to parse request body

Diagnose before excluding. `data` (`reqbody_error_msg`) names the cause.

**A body-size limit is not one of the causes.** `REQBODY_ERROR` is set only by
`generateRequestBodyError()` (coraza `internal/corazawaf/transaction.go:1123`,
`:1138`) — an invalid body processor, or the processor's `ProcessRequest`
failing. Exceeding `SecRequestBodyLimit` takes a different path entirely:
`setAndReturnBodyLimitInterruption(tx, 413)` plus `INBOUND_DATA_ERROR=1` under
`Reject`, or silent truncation under `ProcessPartial`. Neither trips 200002 —
see the separate section below.

So the causes are:

1. **Declared type ≠ actual body** — e.g. 200001 engaged the JSON processor via
   `Content-Type: application/json` on a body that is not JSON. Fix is a
   path-scoped processor override, which is exactly the existing 920420 picker:
   `ctl:requestBodyProcessor=URLENCODED|JSON|XML|MULTIPART`.
   Ordering works out: our exceptions are injected after `@coraza-setup`, so a
   phase-1 override beats 200000/200001/200006, and 200002 is phase 2 anyway.
2. **`SecRequestBodyJsonDepthLimit` exceeded** (1024) — the JSON processor
   raises `REQBODY_ERROR` (coraza `internal/seclang/directives.go:289`). There is
   **no `ctl` for the JSON depth limit**, so the only fixes are a global
   `SecRequestBodyJsonDepthLimit` change, a different processor for the path, or
   option 3.
3. **Body genuinely uninspectable and must pass** — `ctl:requestBodyAccess=off`
   for the path. No body is read, so `REQBODY_ERROR` stays 0 and 200002 never
   fires. States the cost instead of hiding it.

```
SecRule REQUEST_URI "@beginsWith /path" "id:N,phase:1,pass,t:none,nolog,ctl:requestBodyProcessor=URLENCODED"
SecRule REQUEST_URI "@beginsWith /path" "id:N,phase:1,pass,t:none,nolog,ctl:requestBodyAccess=off"
```

**Decided:** no bare `ctl:ruleRemoveById=200002` in the picker.
`requestBodyAccess=off` covers the "must pass uninspected" case honestly, while
removing the rule would let the request through with a half-populated `ARGS`,
silently under-inspecting every body-based CRS rule.

### ☐ Request body too large — 413 with no violation logged

Not rule 200002, and today not actionable in the tool at all. Under this
`coraza.conf` (`SecRequestBodyLimit 13107200`, `SecRequestBodyLimitAction
Reject`) an oversized body is an **engine interruption**, not a rule match:
`setAndReturnBodyLimitInterruption` builds it with `RuleID: 0`, `Action: "deny"`,
`Status: 413` (`transaction.go:906`), so no `violated_rule` line is ever logged.

Detection signals, in order of reliability:

- the access log: `response_code: 413` on a request with **no violations** and
  score 0,
- the filter's `Transaction interrupted` line (`filter.go:376`) carrying
  `ruleID=0, action=deny, status=413, phase=RequestBody` — but it is logged at
  **Info** level and appears in neither `testdata/` capture, so it cannot be
  relied on.

`ctl:requestBodyLimit=<bytes>` does exist (coraza
`internal/actions/ctl.go:234`), is phase-1 only
(`LastPhase() <= PhaseRequestHeaders`, which our exceptions satisfy), and sets
`tx.RequestBodyLimit` with **no ceiling check in the action**:

```
SecRule REQUEST_URI "@beginsWith /path" "id:N,phase:1,pass,t:none,nolog,ctl:requestBodyLimit=52428800"
```

But there is a ceiling one layer down, and it decides how we may use this:

- the request body buffer is built per transaction with
  `Limit: w.RequestBodyLimit` — the **global** `SecRequestBodyLimit`
  (`internal/corazawaf/waf.go:242`),
- `BodyBuffer.Write` returns `"limit reached while writing"` past that
  (`internal/corazawaf/body_buffer.go:57`), and
  `transaction.go:963` propagates it as a hard error.

So **lowering** per path works cleanly; **raising above the global
`SecRequestBodyLimit` does not** — the tx-level check passes and the buffer write
then fails. Two usable shapes:

- raise the global `SecRequestBodyLimit` to the largest body any path may send
  (hard cap 1 GiB; keep `SecRequestBodyLimit >= SecRequestBodyInMemoryLimit`, and
  note bodies over the in-memory limit spill to `SecDataDir`), then optionally
  emit a tight `SecAction "phase:1,pass,nolog,ctl:requestBodyLimit=<small>"`
  default with per-path raises up to the global — all values stay under the
  buffer ceiling, so this works,
- or, if the global stays as it is, per-path `ctl:requestBodyLimit` can only
  tighten, which is a hardening tool rather than a false-positive fix.

Since the first shape changes global posture, the tool must not emit it silently:
report the 413s and the needed size, and let the operator decide the global
value. Prerequisite for any of this: the analyzer has to surface
"blocked, 413, no violation" requests, which it currently cannot distinguish
from any other blocked request.

### ☐ 200003 — multipart body failed strict validation

`MULTIPART_STRICT_ERROR` is a composite flag over several sub-checks, and coraza
exposes no `ctl` to relax an individual one, so the only mechanisms are:

- `ctl:ruleRemoveById=200003` scoped to the path — the scoped analogue of
  coraza.conf's own advice ("if too strict consider changing it to
  detection-only. Do NOT remove it"), defensible when the offending client is
  known,
- `ctl:requestBodyAccess=off` scoped to the path — no multipart parsing, so no
  strict error, at the cost of no body inspection.

The real cause is usually a sloppy client (LF-only line endings, missing
`Content-Disposition`, unmatched boundary), and fixing the client beats any
exception. We cannot narrow it down from the log: the individual `MULTIPART_*`
flags are never logged, only the composite, and 200003 carries no `logdata`.
So the TUI can only report "strict validation failed" and let the user choose.

Out of scope: 200004 (`MULTIPART_UNMATCHED_BOUNDARY`) and 200005 (`TX:/^COR_/`)
are commented out in this `coraza.conf`, and 200000 / 200001 / 200006 are
`pass,nolog` processor selectors that never surface as violations.

---

## Tier 2 — works by accident; `ruleRemoveById` would be honest

Single-target request/response-metadata rules. Removing the sole target *is*
disabling the rule, and for counted targets (`&REQUEST_HEADERS:X`) it is not
even certain Coraza's `ruleRemoveTargetById` matches the variable at all.

920100, 920160, 920170, 920171, 920180, 920181, 920190, 920200, 920201, 920202,
920210, 920280, 920290, 920300, 920310, 920311, 920320, 920330, 920340, 920350,
920470, 920490, 920500, 920510, 920520, 920521, 920530, 920600, 920610, 920620,
920640, 920660, 921230, 941010, 950100.

Two matter for the logs we actually see:

- **920350** — Host header is a numeric IP: classic health-check / internal
  probe false positive.
- **950100** — application returned 5xx: already present in `testdata/`.

This is one behavioural switch (emit `ctl:ruleRemoveById` instead of a
target removal for a known id set) rather than per-rule work. Decide as a
group, after tier 1.

## Tier 3 — no change needed

The whole 913/921/93x/94x/95x signature body (~250 rules on `ARGS`,
`ARGS_NAMES`, `REQUEST_COOKIES`, `XML`, `REQUEST_HEADERS:<name>`,
`REQUEST_FILENAME`, `FILES`) is correctly served by the current
`ctl:ruleRemoveTargetById=<id>;<collection>:<key>` logic, including the
broad-target de-duplication.

---

## Reproducing the scan

Rules parsed with continuation lines joined, then classified by the first
`SecRule` variable of each (possibly chained) rule:

```sh
cd ~/git/various/coreruleset/coreruleset/rules
python3 - <<'EOF'
import re, glob
for f in sorted(glob.glob('REQUEST-9*.conf')) + sorted(glob.glob('RESPONSE-9*.conf')):
    txt = re.sub(r'\\\n\s*', ' ', open(f).read())
    for b in (l for l in txt.split('\n') if l.startswith('SecRule')):
        m = re.search(r'\bid:(\d+)', b)
        if m:
            print(m.group(1), b.split(None, 1)[1].split(' "')[0], sep='\t')
EOF
```

Policy defaults live in `rules/REQUEST-901-INITIALIZATION.conf` (ids
901160–901171), the operator-facing versions in `crs-setup.conf.example`.
