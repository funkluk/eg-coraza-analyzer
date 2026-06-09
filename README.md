# eg-coraza-analyzer

Interactive TUI for analyzing Envoy + Coraza (OWASP CRS) WAF logs and generating
seclang rule exceptions.

It correlates each Envoy access-log line with the Coraza rule-trigger lines that
share its request id (order-independent), lets you browse violations by vhost,
URI path, or anomaly score, mark false positives, and generate copy-pasteable
`SecRule ... ctl:ruleRemoveTargetById=...` exceptions per vhost.

CRS aggregation rules (`949*`, `959*`, `980*`) are hidden from the violation
lists but their score is shown.

## Build & run

```sh
go build -o eg-coraza-analyzer .
./eg-coraza-analyzer ../k8s-demo-cluster/eg-coraza.log     # or any Envoy/Coraza log
./eg-coraza-analyzer --start-id 2000 mylog.log             # first generated SecRule id
```

With no argument it reads `eg-coraza.log` in the current directory.

## Navigation

| Screen   | Keys                                                                    |
|----------|-------------------------------------------------------------------------|
| All      | `↑/↓` `j/k` move · `enter` open · `esc`/`←` back · `g` export · `q` quit |
| Vhosts   | total / violated / clean request counts per vhost                        |
| Sections | `s` toggle **by path** ⇄ **by anomaly score**                            |
| Details  | `f` mark focused violation · `F` mark whole request · `A` mark all on path |
| Export   | `↑/↓` scroll · `esc` back · `q` quit                                     |

False-positive marks are **in-memory only** — generate the export (`g`) before
quitting. On exit, the generated exceptions are also printed to stdout so they
land in your terminal scrollback for copy-paste.

## Layout

- `internal/parse` — log → correlated `[]Request`
- `internal/model` — domain types, vhost/path aggregation, FP mark set
- `internal/export` — false-positive marks → seclang exceptions
- `internal/tui` — Bubble Tea screens & key handling

The export directive de-duplication mirrors the logic in
`../k8s-demo-cluster/waf-analyze2.py`.
