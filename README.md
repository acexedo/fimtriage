# fimtriage: a semantic-delta triage layer for Tripwire

Tripwire answers *"did the bytes change?"* `fimtriage` answers *"did the **meaning** change, and does it matter for security?"*
It sits behind a host-based FIM, takes the list of changed files from a real Tripwire report, and routes each file to one of four tiers:

| tier | meaning | what happens |
|---|---|---|
| `suppress` | cosmetic (comments, whitespace, reformat, package-verified) | logged, baseline auto-updated |
| `digest` | real but low-risk change (e.g. `ClientAliveInterval`) | goes into a daily digest |
| `alert` | security-relevant or cannot be classified | analyst alert |
| `critical` | high-confidence attack indicator / FIM tampering | analyst alert (optionally self-heal) |

## Pipeline

1. **Tier 0 – provenance.** New bytes match the package database (`dpkg` md5sums/conffiles, `rpm -V`, or a signed manifest) -> accept.
2. **Tier 1 – canonicalization.** File-type parsers (sshd_config, sysctl, sudoers, passwd/group/shadow, crontab, authorized_keys, PAM, hosts-style files, Python via `ast`, shell via an own scanner) reduce old and new versions to canonical records. Identical canonical form -> suppress.
3. **Tier 2 – semantic risk scoring.** Typed changes (`added/removed/changed/reordered/ast_changed/dangerous_construct/...`) are matched against `rules.yaml` (tagged with MITRE ATT&CK and PCI DSS).

**Fail-closed by design:** parse errors, unknown types, oversized files, binaries without provenance, control/zero-width/bidi/non-ASCII characters, symlinks, type changes, reordering of order-sensitive files, and changes to protected paths are never suppressed. If the layer's own code, rules or snapshot index fail their HMAC check, every event is `critical`.

## Install and run

```bash
pip install pyyaml
python -m fimtriage keygen --key /etc/fimtriage/hmac.key        # copy this key OFF the host
python -m fimtriage init   --store /var/lib/fimtriage --key /etc/fimtriage/hmac.key --rules rules.yaml /etc /opt/app
tripwire --check -r /tmp/run.twr                                 # your normal Tripwire check
python -m fimtriage triage --store /var/lib/fimtriage --key /etc/fimtriage/hmac.key --rules rules.yaml --twr /tmp/run.twr
python -m fimtriage digest --store /var/lib/fimtriage            # daily low-priority digest
python -m fimtriage accept PATH ...                              # human accepts a reviewed change as the new baseline
python -m fimtriage verify-self ...                              # check layer + rules + snapshot integrity
```
`--scan` runs without Tripwire (compares directly to the signed snapshot). `--heal` restores CRITICAL files from the snapshot and quarantines the attacker version (off by default).

Note: the layer does not run `tripwire --update`; Tripwire's own database still needs its normal passphrase-protected update after review.

## Reproduce the experiments

```bash
python -m unittest discover -s tests -v                          # 18 invariant tests
cd experiments
python run_scenarios.py        # needs root + `apt install tripwire`; 86 scenarios, real Tripwire reports
python fuzz.py 300             # 2 x 300 mutants per file type
python resources.py            # CPU/RAM/storage vs Tripwire
python analyze.py              # tables used in the report
```

## Layout
`fimtriage/` code · `rules.yaml` · `tests/` · `experiments/` (fixtures, scenarios, runners, `results/`).

## Known limits
See the report. Short version: rules are hand-written; the workload is synthetic; md5 provenance on Debian is weak; TOCTOU between Tripwire's scan and our read is only partly mitigated; kernel-level compromise is out of scope; RPM provenance is implemented but untested; no process attribution (that is the Method-2 extension).
