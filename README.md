<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DNS SECURITY CHECKER v4.0.4

```
              .--------.
             /  _  _   \
            |  ( \/ )   |
            |   \  /    |
             \   \/    /
              '--------'
          SPF  ·  DKIM  ·  DMARC
    ____  _   _______
   / __ \/ | / / ___/
  / / / /  |/ /\__ \
 / /_/ / /|  /___/ /
/_____/_/ |_//____/
```

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Website](https://img.shields.io/badge/Website-darkibrahim193--tech.github.io-blue)](https://darkibrahim193-tech.github.io/)
[![Telegram](https://img.shields.io/badge/Telegram-%40Hunter__1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech/dark-dns-security-checker
Website   : https://darkibrahim193-tech.github.io/
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

**DNS SECURITY CHECKER** checks a domain's email-security DNS records — SPF, DKIM and DMARC —
and scores them **0–100 (grade A+ to F)** with a colourful report. One command shows whether
anyone can send mail pretending to be you, and exactly what to fix.

## Features

| Area | What it does |
|------|--------------|
| SPF | TXT at the domain: syntax, `-all` (best) vs `~all` vs `+all` (worst), the 10-DNS-lookup limit, deprecated `ptr`, `redirect` |
| DKIM | TXT at `<selector>._domainkey.<domain>` — tries `default, google, mail, s1, k1, selector1, selector2, dkim` in order and reports which selector worked; checks key type (rsa) and real key size from the public key (2048 good, 1024 weak), `t=y` testing flag |
| DMARC | TXT at `_dmarc.<domain>`: policy `reject` (best) / `quarantine` / `none` (weak), `rua` reporting address, `pct`, `adkim`/`aspf` alignment |
| Scoring | Overall 0–100 + grade A+ to F, per-section scores (SPF 35% · DKIM 35% · DMARC 30%), findings with severity OK / LOW / MEDIUM / HIGH / CRITICAL, one-line verdict |
| Design | Colourful rich output — green/red/amber/yellow per severity, coloured grades, narrow-screen friendly tables |
| Output | Colour console report, JSON report, JSON file output |
| Validation | Strict domain check — rejects URLs, IPs, ports, paths and underscores |
| Exit codes | `0` success — `1` DNS/file failure — `2` invalid input |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-dns-security-checker.git
cd dark-dns-security-checker
pip install -r requirements.txt
```

Requires Python 3.9 or newer. Works on Linux (Kali Linux, Kali NetHunter, Arch Linux), macOS and Windows.

## Usage

```bash
# Interactive menu
python3 main.py

# Check one domain
python3 main.py example.com

# JSON report to stdout
python3 main.py example.com --json

# Save the JSON report to a file
python3 main.py example.com --output report.json

# Several domains from a file (one per line)
python3 main.py --file domains.txt
```

| Option | Description |
|--------|-------------|
| `DOMAIN` | Domain to check (example.com) |
| `--json` | Print the JSON report to stdout |
| `--output FILE` | Save the JSON report to a file |
| `--file FILE` | File with one domain per line |
| `--version` | Print the version (4.0.4) |
| `--help` | Show all options |

### Sample output

```text
╭─────────────────── DNS SECURITY — RESULT ───────────────────╮
│ Domain: example.com                                         │
│ Score: 100/100   Grade A+                                   │
│ Verdict: EXCELLENT — email authentication is strong         │
╰─────────────────────────────────────────────────────────────╯
┏━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┓
┃ Check  ┃ Score  ┃ Status  ┃
┡━━━━━━━━╇━━━━━━━━╇━━━━━━━━━┩
│ SPF    │ 100/100│ Strong  │
│ DKIM   │ 100/100│ Strong  │
│ DMARC  │ 100/100│ Strong  │
└────────┴────────┴─────────┘
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Finding                                   ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ OK       │ [SPF] Ends with -all (hard fail) ...      │
│ OK       │ [DKIM] Key is 2048 bits (rsa) — strong.   │
│ OK       │ [DMARC] Policy p=reject ...               │
└──────────┴───────────────────────────────────────────┘
```

```json
{
  "tool": "DARK IBRAHIM DNS SECURITY CHECKER",
  "version": "4.0.4",
  "domain": "example.com",
  "score": 100,
  "grade": "A+",
  "verdict": "EXCELLENT — email authentication is strong",
  "sections": {
    "spf": {"score": 100, "record": "v=spf1 include:_spf.google.com -all", "lookups": 1},
    "dkim": {"score": 100, "record": "v=DKIM1; k=rsa; p=...", "selector": "default", "key_bits": 2048},
    "dmarc": {"score": 100, "record": "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100", "policy": "reject"}
  },
  "findings": []
}
```

## How it works

1. The tool asks the DNS resolver for the domain's TXT record (SPF).
2. It tries the common DKIM selectors one by one at `<selector>._domainkey.<domain>`
   and reads the first real DKIM record — then decodes the public key and measures
   its true RSA size from the key itself.
3. It reads the DMARC record at `_dmarc.<domain>` and parses its policy tags.
4. Each section is scored from its findings (CRITICAL = 0, HIGH −40, MEDIUM −20,
   LOW −10) and combined into the overall score: SPF 35% + DKIM 35% + DMARC 30%.

Only the user's own domain is queried — no websites are probed, no port scans,
no brute-forcing. DNS queries use a short 5-second timeout.

## Limitations

- DKIM is only found when the selector is one of the common ones tried
  (`default, google, mail, s1, k1, selector1, selector2, dkim`). A custom
  selector name will not be found.
- DNS answers are cached by resolvers, so a record you just changed may take
  a while to show up here.
- Results depend on DNS being reachable; the tool cannot work offline.

## License and disclaimer

Released under the [MIT License](LICENSE).

**Only check domains that you own or are explicitly authorised to test.** This tool is
strictly for educational purposes and authorized penetration testing only. DARK IBRAHIM is
not responsible for any misuse.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech/dark-dns-security-checker) - [Website](https://darkibrahim193-tech.github.io/) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
