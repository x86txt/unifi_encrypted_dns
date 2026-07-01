#!/usr/bin/env python3
"""Convert a Fanboy Annoyance blocklist (AdBlock Plus or uBlock Origin format)
into a Little Snitch rule group (.lsrules).

Usage:
    ./annoyance_to_littlesnitch.py --source abp -o annoyances-abp.lsrules
    ./annoyance_to_littlesnitch.py --source ubo -o annoyances-ubo.lsrules
    ./annoyance_to_littlesnitch.py --input local-list.txt -o out.lsrules
"""

import argparse
import json
import re
import sys
import urllib.request

SOURCE_URLS = {
    "abp": "https://secure.fanboy.co.nz/fanboy-annoyance.txt",
    "ubo": "https://secure.fanboy.co.nz/fanboy-annoyance_ubo.txt",
}

# ||domain.tld^ with optional path/options after the caret, e.g. ||example.com^$third-party
DOMAIN_RULE_RE = re.compile(
    r"^\|\|([a-z0-9](?:[a-z0-9\-\.]*[a-z0-9])?)(?:\^|\/|\$|$)", re.IGNORECASE
)
VALID_DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9\-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,62}[a-z0-9])?)+$",
    re.IGNORECASE,
)


def fetch_lines(source):
    if re.match(r"^https?://", source):
        with urllib.request.urlopen(source) as resp:
            text = resp.read().decode("utf-8", errors="replace")
    else:
        with open(source, encoding="utf-8", errors="replace") as f:
            text = f.read()
    return text.splitlines()


def parse_domains(lines):
    """Return (denied_domains, allowed_domains) extracted from filter list lines."""
    denied = set()
    allowed = set()

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("!") or line.startswith("["):
            continue  # comment / header
        if "##" in line or "#@#" in line or "#?#" in line or "#$#" in line:
            continue  # cosmetic / scriptlet rule, not a network request block
        if line.startswith("/") and line.endswith("/") and len(line) > 1:
            continue  # raw regex rule, can't map to a hostname reliably

        is_exception = line.startswith("@@")
        if is_exception:
            line = line[2:]

        match = DOMAIN_RULE_RE.match(line)
        if not match:
            continue

        domain = match.group(1).rstrip(".").lower()
        if not VALID_DOMAIN_RE.match(domain):
            continue

        (allowed if is_exception else denied).add(domain)

    # An explicit exception always wins over a block for the same domain.
    denied -= allowed
    return denied, allowed


def to_host_entries(domains, include_subdomains):
    hosts = set()
    for domain in domains:
        hosts.add(domain)
        if include_subdomains:
            hosts.add(f"*.{domain}")
    return sorted(hosts)


def build_rule_group(name, description, denied_domains, allowed_domains, include_subdomains):
    group = {
        "name": name,
        "description": description,
    }
    if denied_domains:
        group["denied-remote-hosts"] = to_host_entries(denied_domains, include_subdomains)
    if allowed_domains:
        group["allowed-remote-hosts"] = to_host_entries(allowed_domains, include_subdomains)
    return group


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", choices=sorted(SOURCE_URLS), default="abp",
                         help="Which Fanboy Annoyance list to fetch (ignored if --input is given)")
    parser.add_argument("--input", help="Local file path or URL to read instead of --source")
    parser.add_argument("-o", "--output", default="annoyances.lsrules", help="Output .lsrules path")
    parser.add_argument("--name", default="Fanboy Annoyance List", help="Name of the Little Snitch rule group")
    parser.add_argument("--no-subdomains", action="store_true",
                         help="Don't add a *.domain wildcard entry alongside each blocked domain")
    parser.add_argument("--no-exceptions", action="store_true",
                         help="Ignore @@ allow-list exceptions instead of emitting allowed-remote-hosts")
    args = parser.parse_args()

    source = args.input or SOURCE_URLS[args.source]
    label = args.input or f"{args.source} ({source})"

    try:
        lines = fetch_lines(source)
    except (OSError, urllib.error.URLError) as exc:
        print(f"error: could not read '{source}': {exc}", file=sys.stderr)
        return 1

    denied_domains, allowed_domains = parse_domains(lines)
    if args.no_exceptions:
        allowed_domains = set()

    if not denied_domains:
        print("warning: no domains extracted from the list", file=sys.stderr)

    group = build_rule_group(
        name=args.name,
        description=f"Generated from {label}",
        denied_domains=denied_domains,
        allowed_domains=allowed_domains,
        include_subdomains=not args.no_subdomains,
    )

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(group, f, indent=2)
        f.write("\n")

    print(
        f"Wrote {len(denied_domains)} blocked domain(s) and "
        f"{len(allowed_domains)} exception(s) to {args.output}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
