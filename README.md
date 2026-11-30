# YARA rules

Hand-written YARA detection rules for commodity malware families, shared for
anyone doing detection engineering, triage or threat hunting.

**20 rules across 8 files.** All compile cleanly against YARA 4.x
(`yara -w <file> <target>`).

| File | Family | Rules |
|---|---|---|
| `trickbot.yara` | TrickBot / TrickLoader (TA505) | 4 |
| `Nanocore.yara` | NanoCore RAT | 6 |
| `Valak.yara` | Valak loader | 3 |
| `ursnif.yara` | Gozi / Ursnif, packed and unpacked | 2 |
| `iceid.yara` | IcedID | 2 |
| `XAgentOSX.yara` | XAgentOSX (macOS) | 1 |
| `carberp.yara` | Carberp | 1 |
| `pushdo_cutwail.yara` | Pushdo / Cutwail | 1 |

Rules carry `meta` with the authoring date, sample hashes where available, and
MITRE ATT&CK technique IDs.

## Using them

```bash
# single family against a file or directory
yara -w trickbot.yara /path/to/sample

# everything at once
cat *.yara > /tmp/all.yar && yara -w -r /tmp/all.yar /path/to/dir
```

Several rules target *unpacked* payloads (named `unpacked*`, `*_unpacked`) and
will not fire on a packed sample — unpack first, or scan process memory.

## Status and caveats

These were written against samples from 2019–2020. Treat them as a starting
point, not current production detections:

- Byte-pattern rules are tied to specific builds and will drift as families
  are recompiled.
- Rules have not been tuned against a broad goodware corpus, so **test for
  false positives on your own data before deploying**.
- Thresholds are deliberately loose in places to favour recall over precision.

Corrections and PRs welcome — especially false-positive reports with the
matching sample hash.

## License

Apache License 2.0 — see [LICENSE](LICENSE). Use them, ship them, fold them
into your own rule sets; attribution appreciated.
