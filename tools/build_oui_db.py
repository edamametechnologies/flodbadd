#!/usr/bin/env python3
"""Write src/oui_db.rs from the IEEE Registration Authority's public listings.

Run by update-oui.sh, which downloads the five listings (CSV):

    MA-L  oui/oui.csv      24-bit blocks
    MA-M  oui28/mam.csv    28-bit blocks
    MA-S  oui36/oui36.csv  36-bit blocks
    IAB   iab/iab.csv      36-bit blocks (closed registry, still in use)
    CID   cid/cid.csv      24-bit company identifiers

No third-party vendor list feeds the table, nor does the table it replaces,
which is only read to report what a refresh changes. `UNREGISTERED` adds the
prefixes a program documents as its own and that no registry lists.

Names. `VULNS` (src/vendor_vulns.rs) finds a vendor by its exact spelling, so
the spelling is part of the data. Spaces are normalized, and a name the
registry holds in capitals only is written in title case, the spelling the
published vendor list uses. A block listed for several organizations carries
all of them, sorted, separated by " / ".

Terms of use, as read on 2026-12-24: the registry's pages
(https://standards.ieee.org/products-programs/regauth/) offer the listings for
download and state neither a license nor a restriction on their reuse; IEEE's
general site terms could not be read by a program. Debian distributes the same
listings (package ieee-data) as public domain, and its copyright file says:
"IEEE does not assert any copyright in the OUI Public Listing or attempt to
restrict distribution of the listing in any way."
https://sources.debian.org/data/main/i/ieee-data/20240722/debian/copyright
"""

import argparse
import csv
import html
import re
import sys
from collections import defaultdict
from pathlib import Path

HEADER = ["Registry", "Assignment", "Organization Name", "Organization Address"]

# file -> (registry, prefix bits, fewest rows a complete download holds). The
# registries only grow; the floors are just under the 2026-12-24 counts.
LISTINGS = {
    "oui.csv": ("MA-L", 24, 40000),
    "mam.csv": ("MA-M", 28, 6500),
    "oui36.csv": ("MA-S", 36, 7000),
    "iab.csv": ("IAB", 36, 4500),
    "cid.csv": ("CID", 24, 200),
}

# prefix -> name. QEMU and libvirt give their virtual network cards locally
# administered addresses under 52:54:00
# (https://www.qemu.org/docs/master/system/devices/net.html,
# https://libvirt.org/formatdomain.html).
UNREGISTERED = {"52:54:00": "QEMU"}

# A refresh that drops or renames more of the present table than this is a
# decision, not a refresh (--accept-large-change).
LARGE_CHANGE = 0.05

ROW = re.compile(r"^([0-9A-F]{2}(?::[0-9A-F]{2}){2,5})(?:/(\d+))?\t(.+)$")


class ListingError(Exception):
    """A listing that is not what the registry publishes."""


def vendor_name(raw):
    """The table's spelling of an organization name."""
    # A few names hold an HTML entity (&quot;) or an invisible character (a
    # zero-width space, a soft hyphen).
    raw = re.sub(r"&(?:#\d+|[a-z]+);", lambda entity: html.unescape(entity[0]), raw)
    name = " ".join("".join(c for c in raw if c.isspace() or c.isprintable()).split())
    return name if re.search("[a-z]", name) else name.title()


def read_listing(path, registry, bits, floor):
    """The rows of one listing, as (prefix value, name)."""
    rows = []
    with open(path, encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header != HEADER:
            raise ListingError(f"{path.name}: unexpected columns {header}")
        for number, row in enumerate(reader, 2):
            if len(row) != len(HEADER) or row[0] != registry:
                raise ListingError(f"{path.name}: row {number} is not an {registry} row")
            if not re.fullmatch(f"[0-9A-Fa-f]{{{bits // 4}}}", row[1]):
                raise ListingError(f"{path.name}: row {number} assigns no {bits}-bit prefix")
            name = vendor_name(row[2])
            if '"###' in name:
                raise ListingError(f"{path.name}: row {number} would end the Rust string")
            if name:
                rows.append((int(row[1], 16), name))
    if len(rows) < floor:
        raise ListingError(f"{path.name}: {len(rows)} rows, at least {floor} expected (a partial download?)")
    return rows


def prefix_text(value, bits):
    """`00:00:0C`, or `8C:1F:64:00:00:00/36` for a prefix that ends inside an octet."""
    if bits == 24:
        return ":".join(f"{value:06X}"[i:i + 2] for i in range(0, 6, 2))
    digits = f"{value << (48 - bits):012X}"
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2)) + f"/{bits}"


def build_table(directory):
    """{prefix text: name} in address order, and the rows read per registry."""
    names = defaultdict(set)
    counts = {}
    for file, (registry, bits, floor) in LISTINGS.items():
        rows = read_listing(directory / file, registry, bits, floor)
        counts[registry] = len(rows)
        for value, name in rows:
            names[(value << (48 - bits), bits)].add(name)
    for prefix, name in UNREGISTERED.items():
        names[(int(prefix.replace(":", ""), 16) << 24, 24)] = {name}
    table = {
        prefix_text(address >> (48 - bits), bits): " / ".join(sorted(found))
        for (address, bits), found in sorted(names.items())
    }
    return table, counts


def read_table(path):
    """{prefix text: name} of a table this script wrote (else empty)."""
    if not path.is_file():
        return {}
    rows = (ROW.match(line) for line in path.read_text(encoding="utf-8").splitlines())
    return {(m[1] + (f"/{m[2]}" if m[2] else "")): m[3] for m in rows if m and "\t" not in m[3]}


def render(table, counts, date):
    """The Rust source of the table."""
    listings = ", ".join(f"{registry} {count}" for registry, count in counts.items())
    lines = [
        "// MAC address blocks and the organizations they are assigned to.",
        "//",
        "// Source: the public listings of the IEEE Registration Authority",
        "// (https://standards-oui.ieee.org), and the few prefixes no registry lists",
        "// (UNREGISTERED in tools/build_oui_db.py).",
        f"// Retrieved: {date}. Rows: {listings}.",
        "// Terms of use as read, and how names are spelled: tools/build_oui_db.py.",
        "//",
        "// Written by update-oui.sh: do not edit.",
        'pub static OUI_DB: &str = r###"',
    ]
    lines += [f"{prefix}\t{name}" for prefix, name in table.items()]
    return "\n".join(lines) + '\n"###;\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("listings", type=Path, help="directory holding the five CSV files")
    parser.add_argument("output", type=Path, help="src/oui_db.rs")
    parser.add_argument("--date", required=True, help="the day the listings were downloaded")
    parser.add_argument("--accept-large-change", action="store_true")
    args = parser.parse_args()

    try:
        table, counts = build_table(args.listings)
    except (ListingError, OSError, UnicodeError, csv.Error) as error:
        print(f"ERROR: {error}; {args.output} is unchanged", file=sys.stderr)
        return 1

    before = read_table(args.output)
    gone = [p for p in before if p not in table]
    renamed = [p for p in before if p in table and table[p] != before[p]]
    if before:
        print(f"  {len(table) - len(before) + len(gone)} blocks added, {len(gone)} gone, {len(renamed)} renamed")
        for prefix in renamed[:20]:
            print(f"    {prefix}  {before[prefix]}  ->  {table[prefix]}")
        if len(gone) + len(renamed) > LARGE_CHANGE * len(before) and not args.accept_large_change:
            print("ERROR: too much of the present table would change for a refresh: "
                  "vendor names are matched by their exact spelling (src/vendor_vulns.rs). "
                  "Read the change, then pass --accept-large-change.", file=sys.stderr)
            return 1

    args.output.write_text(render(table, counts, args.date), encoding="utf-8")
    print(f"  {len(table)} blocks written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
