#!/usr/bin/env python3
"""
DARK IBRAHIM DNS SECURITY CHECKER v4.0.4
=========================================
Checks a domain's email-security DNS records — SPF, DKIM and
DMARC — and scores them 0-100 (grade A+ to F).

SPF   : TXT at the domain. Syntax, -all vs ~all vs +all,
        10-lookup limit, deprecated ptr, redirect.
DKIM  : TXT at <selector>._domainkey.<domain>. Common selectors
        are tried in order. Key type and key size are checked.
DMARC : TXT at _dmarc.<domain>. Policy (reject/quarantine/none),
        rua reporting address, pct, alignment.

Real DNS queries with dnspython (short timeout). No probing of
websites, no port scanning — only the user's domain is queried.
Only check domains you own or are authorized to test.

Usage:
    python3 main.py                        # interactive menu
    python3 main.py example.com            # check one domain
    python3 main.py example.com --json     # JSON report to stdout
    python3 main.py example.com --output report.json
    python3 main.py --file domains.txt     # one domain per line
    python3 main.py --version              # print 4.0.4
"""

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"

import argparse
import base64
import ipaddress
import json
import re
import sys

import dns.resolver
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from pyfiglet import figlet_format

console = Console()

TIMEOUT = 5
DKIM_SELECTORS = (
    "default", "google", "mail", "s1", "k1",
    "selector1", "selector2", "dkim",
)

# A small DNS shield — drawn above the big title (max ~69 cols).
DNS_SHIELD = r"""
              .--------.
             /  _  _   \
            |  ( \/ )   |
            |   \  /    |
             \   \/    /
              '--------'
          SPF  ·  DKIM  ·  DMARC
"""


def show_banner():
    """Beautiful ASCII banner: DNS shield + big slant title."""
    console.print(f"[bold amber]{DNS_SHIELD}[/bold amber]")
    console.print(f"[bold cyan]{figlet_format('DNS', font='slant')}[/bold cyan]")
    console.print("[bold white]  [ DNS SECURITY CHECKER ][/bold white]")
    console.print("[cyan]  SPF · DKIM · DMARC — email authentication, scored[/cyan]")
    console.print(f"[dim]  v{__version__} by DARK IBRAHIM[/dim]\n")


# ---------------------------------------------------------------- validation

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^[a-z]{2,}$")


def validate_domain(raw):
    """Strict domain check. Returns the normalized domain.

    Rejects schemes, paths, ports, userinfo, spaces, underscores,
    empty input and bare IP addresses.
    """
    if raw is None:
        raise ValueError("Domain must not be empty.")
    domain = raw.strip().lower()
    if not domain:
        raise ValueError("Domain must not be empty.")
    if "://" in domain:
        raise ValueError(
            "Give a bare domain (example.com), not a URL — no scheme like http://."
        )
    if "/" in domain or "?" in domain or "#" in domain:
        raise ValueError("Give a bare domain (example.com) — no path or query.")
    if "@" in domain:
        raise ValueError("Give a bare domain (example.com) — no userinfo.")
    if ":" in domain:
        raise ValueError("Give a bare domain (example.com) — no port.")
    if " " in domain or "\t" in domain:
        raise ValueError("Domain must not contain spaces.")
    if "_" in domain:
        raise ValueError("Domain must not contain underscores.")
    # A trailing dot is a valid FQDN root marker — drop it.
    if domain.endswith("."):
        domain = domain[:-1]
    if not domain:
        raise ValueError("Domain must not be empty.")
    if len(domain) > 253:
        raise ValueError("Domain is too long (max 253 characters).")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError(
            "Give a domain name (example.com), not a bare IP address."
        )
    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError(
            "Give a full domain with a TLD (example.com), not a bare name."
        )
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValueError(
                f"Invalid domain label {label!r} — use letters, digits "
                "and hyphens only, not starting or ending with a hyphen."
            )
    if not _TLD_RE.match(labels[-1]):
        raise ValueError(
            "Invalid TLD — it must be at least 2 letters (e.g. .com)."
        )
    return domain


# ---------------------------------------------------------------- DNS

class DnsQueryError(Exception):
    """The DNS query itself failed (timeout / nameserver down)."""


def _clean_txt(rdata_text):
    """Strip the quotes dnspython puts around TXT strings."""
    text = rdata_text.strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    return text


def fetch_txt(name, resolver=None):
    """Fetch all TXT strings for a name.

    Returns a list of strings, or None when the name has no TXT
    record (NXDOMAIN / NoAnswer). Raises DnsQueryError when the
    query itself fails (timeout, nameserver error).
    """
    resolve = resolver or dns.resolver.resolve
    try:
        answers = resolve(name, "TXT", lifetime=TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except (dns.resolver.Timeout, dns.resolver.NoNameservers,
            dns.exception.DNSException) as exc:
        raise DnsQueryError(f"DNS query for {name} failed: {exc}")
    records = []
    for rdata in answers:
        records.append(_clean_txt(rdata.to_text()))
    return records


# ---------------------------------------------------------------- grading

SEVERITY_STYLE = {
    "OK": "green",
    "LOW": "yellow",
    "MEDIUM": "amber",
    "HIGH": "red",
    "CRITICAL": "bold red",
}


def grade(score):
    """Score 0-100 -> letter grade A+ to F."""
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def grade_style(score):
    """Colour for a grade: green for A-range, amber mid, red low."""
    if score >= 80:
        return "bold green"
    if score >= 60:
        return "bold yellow"
    return "bold red"


def verdict(score):
    """One-line verdict for the overall score."""
    if score >= 90:
        return "EXCELLENT — email authentication is strong"
    if score >= 70:
        return "GOOD — only minor gaps left"
    if score >= 50:
        return "AT RISK — important records are missing or weak"
    return "CRITICAL — email spoofing is easy for this domain"


def apply_deductions(findings):
    """A section score from its findings: 100 minus deductions."""
    score = 100
    for finding in findings:
        severity = finding["severity"]
        if severity == "CRITICAL":
            score = 0
            break
        if severity == "HIGH":
            score -= 40
        elif severity == "MEDIUM":
            score -= 20
        elif severity == "LOW":
            score -= 10
    return max(0, score)


def add_finding(findings, section, severity, message):
    findings.append(
        {"section": section, "severity": severity, "message": message}
    )

# ---------------------------------------------------------------- SPF

# Mechanisms that cost one DNS lookup each (RFC 7208, max 10).
_LOOKUP_MECHANISMS = ("include:", "a", "mx", "ptr", "exists:")
_SPF_TOKEN_RE = re.compile(r"^([+\-~?])?(include|a|mx|ptr|exists|ip4|ip6|all|redirect|exp)([:=].*)?$")


def parse_spf(record):
    """Parse an SPF record string into its parts.

    Returns a dict: {mechanisms, all_qualifier, lookup_count,
    has_ptr, redirect, valid}. Never raises on bad input.
    """
    parts = record.split()
    result = {
        "mechanisms": [],
        "all_qualifier": None,
        "lookup_count": 0,
        "has_ptr": False,
        "redirect": None,
        "valid": False,
    }
    if not parts or parts[0].lower() != "v=spf1":
        return result
    result["valid"] = True
    for token in parts[1:]:
        match = _SPF_TOKEN_RE.match(token.lower())
        if not match:
            continue
        qualifier, name, value = match.groups()
        qualifier = qualifier or "+"
        result["mechanisms"].append((qualifier, name, value))
        if name == "all":
            result["all_qualifier"] = qualifier
        if name == "ptr":
            result["has_ptr"] = True
        if name == "redirect":
            result["redirect"] = (value or "").lstrip("=")
        if name in ("include", "a", "mx", "ptr", "exists"):
            result["lookup_count"] += 1
        if name == "redirect":
            result["lookup_count"] += 1
    return result


def check_spf(domain, resolver=None):
    """Check the domain's SPF record. Returns a section dict."""
    findings = []
    records = fetch_txt(domain, resolver=resolver)
    spf_records = [r for r in (records or []) if r.lower().startswith("v=spf1")]
    if not records or not spf_records:
        add_finding(findings, "SPF", "CRITICAL",
                    "No SPF record found — anyone can spoof this domain.")
        return {"score": 0, "record": None, "findings": findings}
    record = spf_records[0]
    if len(spf_records) > 1:
        add_finding(findings, "SPF", "HIGH",
                    f"{len(spf_records)} SPF records found — only one is "
                    "allowed (multiple records = permanent error).")
    parsed = parse_spf(record)
    if not parsed["valid"]:
        add_finding(findings, "SPF", "HIGH",
                    "SPF record does not start with v=spf1 — invalid syntax.")
        return {"score": 20, "record": record, "findings": findings}
    qualifier = parsed["all_qualifier"]
    if qualifier == "-":
        add_finding(findings, "SPF", "OK",
                    "Ends with -all (hard fail) — unauthorised mail is rejected.")
    elif qualifier == "~":
        add_finding(findings, "SPF", "MEDIUM",
                    "Ends with ~all (soft fail) — spoofed mail is only marked, "
                    "not rejected. Use -all.")
    elif qualifier == "?":
        add_finding(findings, "SPF", "MEDIUM",
                    "Ends with ?all (neutral) — no real protection. Use -all.")
    elif qualifier == "+":
        add_finding(findings, "SPF", "CRITICAL",
                    "Ends with +all — EVERYONE is allowed to send as this "
                    "domain. Remove it at once.")
    else:
        add_finding(findings, "SPF", "HIGH",
                    "No 'all' mechanism — receivers cannot tell what to do "
                    "with unauthorised mail. Add -all.")
    if parsed["lookup_count"] > 10:
        add_finding(findings, "SPF", "HIGH",
                    f"{parsed['lookup_count']} DNS lookups — over the limit "
                    "of 10, so receivers may fail the check. Flatten includes.")
    elif parsed["lookup_count"] >= 8:
        add_finding(findings, "SPF", "LOW",
                    f"{parsed['lookup_count']} DNS lookups — close to the "
                    "limit of 10.")
    if parsed["has_ptr"]:
        add_finding(findings, "SPF", "MEDIUM",
                    "Uses the deprecated ptr mechanism — slow and unreliable. "
                    "Remove it.")
    if parsed["redirect"]:
        add_finding(findings, "SPF", "LOW",
                    f"Redirects to {parsed['redirect']} — the target's policy "
                    "applies instead.")
    if not findings:
        add_finding(findings, "SPF", "OK", "SPF record looks good.")
    return {
        "score": apply_deductions(findings),
        "record": record,
        "lookups": parsed["lookup_count"],
        "findings": findings,
    }


# ---------------------------------------------------------------- DKIM

def _der_read_tlv(data, pos):
    """Read one DER tag-length-value. Returns (tag, value, next_pos)."""
    if pos >= len(data):
        raise ValueError("truncated DER")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("truncated DER length")
    length = data[pos]
    pos += 1
    if length & 0x80:
        num_bytes = length & 0x7F
        if num_bytes == 0 or num_bytes > 4 or pos + num_bytes > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos:pos + num_bytes], "big")
        pos += num_bytes
    if pos + length > len(data):
        raise ValueError("DER value overruns buffer")
    return tag, data[pos:pos + length], pos + length


def rsa_key_bits(spki_der):
    """Modulus size in bits of an RSA SubjectPublicKeyInfo DER blob.

    Pure-stdlib DER walk: SEQUENCE { SEQUENCE { OID, NULL },
    BIT STRING { SEQUENCE { INTEGER modulus, INTEGER exponent } } }.
    Returns None when the blob cannot be parsed.
    """
    try:
        tag, outer, _ = _der_read_tlv(spki_der, 0)
        if tag != 0x30:
            return None
        _, _alg, pos = _der_read_tlv(outer, 0)
        tag, bitstring, _ = _der_read_tlv(outer, pos)
        if tag != 0x03 or not bitstring or bitstring[0] != 0x00:
            return None
        tag, inner, _ = _der_read_tlv(bitstring, 1)
        if tag != 0x30:
            return None
        tag, modulus, _ = _der_read_tlv(inner, 0)
        if tag != 0x02 or not modulus:
            return None
        modulus = modulus.lstrip(b"\x00")
        if not modulus:
            return None
        return (len(modulus) - 1) * 8 + modulus[0].bit_length()
    except (ValueError, IndexError):
        return None


def parse_dkim_record(record):
    """Parse a DKIM TXT record. Returns a dict or None if not DKIM."""
    tags = {}
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    if tags.get("v", "").upper() != "DKIM1":
        return None
    return tags


def check_dkim(domain, resolver=None):
    """Try the common DKIM selectors in order. Returns a section dict."""
    findings = []
    for selector in DKIM_SELECTORS:
        name = f"{selector}._domainkey.{domain}"
        records = fetch_txt(name, resolver=resolver)
        dkim = None
        record = None
        for candidate in (records or []):
            parsed = parse_dkim_record(candidate)
            if parsed is not None:
                dkim = parsed
                record = candidate
                break
        if dkim is None:
            continue
        # A DKIM record was found with this selector.
        key_type = dkim.get("k", "rsa").lower()
        public_key = dkim.get("p", "")
        bits = None
        if public_key:
            try:
                der = base64.b64decode(public_key, validate=False)
                bits = rsa_key_bits(der)
            except Exception:
                bits = None
        if dkim.get("t", "").lower() == "y":
            add_finding(findings, "DKIM", "MEDIUM",
                        "Testing mode (t=y) is on — receivers treat this "
                        "domain as if it had no DKIM. Remove t=y.")
        if not public_key:
            add_finding(findings, "DKIM", "CRITICAL",
                        "Public key is empty (p=) — the key is revoked, "
                        "so this DKIM record protects nothing.")
        elif key_type != "rsa":
            add_finding(findings, "DKIM", "HIGH",
                        f"Key type is {key_type!r} — only rsa is widely "
                        "supported.")
        elif bits is None:
            add_finding(findings, "DKIM", "LOW",
                        "Public key found but its size could not be read.")
        elif bits < 1024:
            add_finding(findings, "DKIM", "HIGH",
                        f"Key is only {bits} bits — too weak, use 2048.")
        elif bits < 2048:
            add_finding(findings, "DKIM", "MEDIUM",
                        f"Key is {bits} bits — weak by today's standard, "
                        "upgrade to 2048.")
        else:
            add_finding(findings, "DKIM", "OK",
                        f"Key is {bits} bits ({key_type}) — strong.")
        add_finding(findings, "DKIM", "OK",
                    f"DKIM record found with selector '{selector}'.")
        return {
            "score": apply_deductions(findings),
            "record": record,
            "selector": selector,
            "key_bits": bits,
            "findings": findings,
        }
    add_finding(findings, "DKIM", "CRITICAL",
                "No DKIM record found for any common selector "
                f"({', '.join(DKIM_SELECTORS)}) — mail is unsigned.")
    return {"score": 0, "record": None, "selector": None,
            "key_bits": None, "findings": findings}


# ---------------------------------------------------------------- DMARC

def parse_dmarc_record(record):
    """Parse a DMARC TXT record into tag dict, or None if not DMARC."""
    tags = {}
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    if tags.get("v", "").upper() != "DMARC1":
        return None
    return tags


def check_dmarc(domain, resolver=None):
    """Check the domain's DMARC record. Returns a section dict."""
    findings = []
    records = fetch_txt(f"_dmarc.{domain}", resolver=resolver)
    dmarc = None
    record = None
    for candidate in (records or []):
        parsed = parse_dmarc_record(candidate)
        if parsed is not None:
            dmarc = parsed
            record = candidate
            break
    if dmarc is None:
        add_finding(findings, "DMARC", "CRITICAL",
                    "No DMARC record found — receivers have no policy for "
                    "mail that fails SPF/DKIM.")
        return {"score": 0, "record": None, "findings": findings}
    policy = dmarc.get("p", "").lower()
    if policy == "reject":
        add_finding(findings, "DMARC", "OK",
                    "Policy p=reject — failing mail is rejected. Best setting.")
    elif policy == "quarantine":
        add_finding(findings, "DMARC", "LOW",
                    "Policy p=quarantine — failing mail goes to spam. "
                    "Consider p=reject once testing is done.")
    elif policy == "none":
        add_finding(findings, "DMARC", "HIGH",
                    "Policy p=none — failing mail is still delivered, only "
                    "monitored. Move to quarantine, then reject.")
    else:
        add_finding(findings, "DMARC", "HIGH",
                    "No valid p= policy in the DMARC record.")
    rua = dmarc.get("rua", "")
    if rua:
        add_finding(findings, "DMARC", "OK",
                    f"Aggregate reports go to {rua}.")
    else:
        add_finding(findings, "DMARC", "MEDIUM",
                    "No rua= reporting address — you get no reports about "
                    "who is spoofing you.")
    pct = dmarc.get("pct")
    if pct is not None:
        try:
            pct_value = int(pct)
        except ValueError:
            pct_value = 100
        if pct_value < 100:
            add_finding(findings, "DMARC", "LOW",
                        f"pct={pct_value} — the policy only applies to "
                        f"{pct_value}% of failing mail.")
    sub_policy = dmarc.get("sp")
    if sub_policy and sub_policy.lower() != policy:
        add_finding(findings, "DMARC", "LOW",
                    f"Subdomain policy sp={sub_policy} differs from p={policy}.")
    return {
        "score": apply_deductions(findings),
        "record": record,
        "policy": policy or None,
        "findings": findings,
    }

# ---------------------------------------------------------------- reporting

def check_domain(domain, resolver=None):
    """Full pipeline for one domain. Returns the report dict."""
    domain = validate_domain(domain)
    spf = check_spf(domain, resolver=resolver)
    dkim = check_dkim(domain, resolver=resolver)
    dmarc = check_dmarc(domain, resolver=resolver)
    score = round(0.35 * spf["score"] + 0.35 * dkim["score"]
                  + 0.30 * dmarc["score"])
    findings = spf["findings"] + dkim["findings"] + dmarc["findings"]
    return {
        "tool": "DARK IBRAHIM DNS SECURITY CHECKER",
        "version": __version__,
        "domain": domain,
        "score": score,
        "grade": grade(score),
        "verdict": verdict(score),
        "sections": {
            "spf": {k: v for k, v in spf.items() if k != "findings"},
            "dkim": {k: v for k, v in dkim.items() if k != "findings"},
            "dmarc": {k: v for k, v in dmarc.items() if k != "findings"},
        },
        "findings": findings,
    }


def print_report(report):
    """Colourful human-readable rich report (narrow-friendly)."""
    domain = report["domain"]
    score = report["score"]
    grade_text = report["grade"]
    style = grade_style(score)
    console.print(
        Panel(
            f"Domain: [bold white]{domain}[/bold white]\n"
            f"Score: [{style}]{score}/100   Grade {grade_text}[/{style}]\n"
            f"Verdict: [bold white]{report['verdict']}[/bold white]",
            title="DNS SECURITY — RESULT",
            border_style="cyan",
        )
    )
    summary = Table(show_header=True, header_style="bold cyan")
    summary.add_column("Check", style="white", width=6)
    summary.add_column("Score", style="white", width=6)
    summary.add_column("Status", style="white")
    for name, section in (
        ("SPF", report["sections"]["spf"]),
        ("DKIM", report["sections"]["dkim"]),
        ("DMARC", report["sections"]["dmarc"]),
    ):
        section_score = section["score"]
        if section_score >= 80:
            status = "[green]Strong[/green]"
        elif section_score >= 50:
            status = "[yellow]Weak[/yellow]"
        elif section_score > 0:
            status = "[red]Poor[/red]"
        else:
            status = "[bold red]Missing[/bold red]"
        summary.add_row(name, f"{section_score}/100", status)
    console.print(summary)
    findings = Table(show_header=True, header_style="bold cyan")
    findings.add_column("Severity", style="white", width=8)
    findings.add_column("Finding", style="white")
    for finding in report["findings"]:
        severity = finding["severity"]
        findings.add_row(
            f"[{SEVERITY_STYLE[severity]}]{severity}[/{SEVERITY_STYLE[severity]}]",
            f"[{finding['section']}] {finding['message']}",
        )
    console.print(findings)


def save_report(report, path):
    """Write the JSON report to a file."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


# ---------------------------------------------------------------- CLI

def build_parser():
    parser = argparse.ArgumentParser(
        prog="main.py",
        add_help=False,
        description=(
            "DARK IBRAHIM DNS SECURITY CHECKER v4.0.4 — check a domain's "
            "SPF, DKIM and DMARC records and score them 0-100."
        ),
    )
    parser.add_argument("domain", nargs="?",
                        help="Domain to check (example.com)")
    parser.add_argument("--json", action="store_true",
                        help="Print the JSON report to stdout")
    parser.add_argument("--output", metavar="FILE",
                        help="Save the JSON report to a file")
    parser.add_argument("--file", metavar="FILE",
                        help="File with one domain per line")
    parser.add_argument("--version", action="store_true",
                        help="Print the version (4.0.4)")
    parser.add_argument("-h", "--help", action="store_true",
                        help="Show all options")
    return parser


def run_one(domain, args, json_mode=False):
    """Check one domain and print/save the result. Returns exit code."""
    try:
        domain = validate_domain(domain)
    except ValueError as exc:
        console.print(f"[bold red]Invalid domain:[/bold red] {exc}")
        return 2
    try:
        report = check_domain(domain)
    except DnsQueryError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1
    if args.output:
        try:
            save_report(report, args.output)
        except OSError as exc:
            console.print(f"[bold red]Error:[/bold red] cannot write "
                          f"{args.output}: {exc}")
            return 1
        console.print(f"[green]Saved JSON report to {args.output}[/green]")
    if json_mode or args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 0


def run_file(path, args):
    """Check every domain in a file. Returns exit code."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [line.strip() for line in fh if line.strip()]
    except OSError as exc:
        console.print(f"[bold red]Error:[/bold red] cannot read {path}: {exc}")
        return 1
    if not lines:
        console.print("[yellow]The file has no domains in it.[/yellow]")
        return 0
    reports = []
    code = 0
    for raw in lines:
        console.print(f"\n[bold cyan]=== {raw} ===[/bold cyan]")
        try:
            domain = validate_domain(raw)
        except ValueError as exc:
            console.print(f"[bold red]Invalid domain:[/bold red] {exc}")
            code = 2
            continue
        try:
            report = check_domain(domain)
        except DnsQueryError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            code = 1
            continue
        reports.append(report)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_report(report)
    if args.output and reports:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(reports, fh, indent=2)
                fh.write("\n")
            console.print(f"[green]Saved {len(reports)} JSON reports "
                          f"to {args.output}[/green]")
        except OSError as exc:
            console.print(f"[bold red]Error:[/bold red] cannot write "
                          f"{args.output}: {exc}")
            return 1
    return code


def show_about():
    console.print(
        Panel(
            f"[bold white]DNS SECURITY CHECKER v{__version__}[/bold white]\n"
            "Checks a domain's SPF, DKIM and DMARC records and scores\n"
            "its email authentication 0-100 (grade A+ to F).\n\n"
            "SPF   — who may send mail as this domain\n"
            "DKIM  — cryptographic signing of outgoing mail\n"
            "DMARC — what receivers do with mail that fails\n\n"
            "By [bold cyan]DARK IBRAHIM[/bold cyan] — Cyber Security Expert & Bug Hunter\n"
            "GitHub : https://github.com/darkibrahim193-tech/dark-dns-security-checker\n"
            "Website: https://darkibrahim193-tech.github.io/\n"
            "Telegram: https://t.me/Hunter_1B4H14\n\n"
            "[dim]Only check domains you own or are authorized to test.[/dim]",
            title="About",
            border_style="cyan",
        )
    )


def interactive_menu():
    """Rich interactive menu — the prompt is the house style."""
    show_banner()
    while True:
        console.print("[bold cyan]═══ MENU ═══[/bold cyan]")
        console.print("[1] Check a domain (SPF · DKIM · DMARC)")
        console.print("[2] Check domains from a file (one per line)")
        console.print("[3] About")
        console.print("[99] Exit")
        choice = console.input(
            "┌─[DARK IBRAHIM@DNS]─[~]\n└──╼ $ "
        ).strip()
        if choice == "1":
            raw = console.input("Enter domain to check: ").strip()
            run_one(raw, argparse.Namespace(json=False, output=None))
            console.input("\nPress Enter to continue...")
        elif choice == "2":
            path = console.input("Enter path to domains file: ").strip()
            run_file(path, argparse.Namespace(json=False, output=None))
            console.input("\nPress Enter to continue...")
        elif choice == "3":
            show_about()
            console.input("\nPress Enter to continue...")
        elif choice in ("99", "0", "exit", "quit"):
            console.print("[cyan]Stay safe. WE DEFEND, NOT DESTROY.[/cyan]")
            return 0
        else:
            console.print("[yellow]Invalid choice — pick 1, 2, 3 or 99.[/yellow]")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.help:
        show_banner()
        parser.print_help()
        return 0
    if args.version:
        print(__version__)
        return 0
    if args.domain and args.file:
        parser.error("give either a domain or --file, not both")
    if args.file:
        return run_file(args.file, args)
    if args.domain:
        return run_one(args.domain, args)
    return interactive_menu()


if __name__ == "__main__":
    sys.exit(main())
