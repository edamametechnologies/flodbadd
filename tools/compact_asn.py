#!/usr/bin/env python3
"""Write an IPtoASN table without what it repeats (update-asn.sh).

    compact_asn.py <ip2asn.tsv> <out.tsv>

The table gives every range the country and the owner of its network, and
lists the ranges nobody announces. This writes the owner and the country on
the first range of each AS number only, and leaves the unannounced ranges out:
`Db::from_tsv` reads the two back the same (its tests compare them at every
bound). A later range whose country or owner is not the first one's keeps its
own.

Refuses a table it does not recognize: a row that is not five fields, a value
that is no address or AS number, or an owner that would end the Rust raw
string the result is embedded in.
"""
import ipaddress
import sys

NOT_HELD = ("Not routed", "None")


def compact(lines):
    first = {}  # AS number -> the country and owner its first range is written with
    for number, line in enumerate(lines, 1):
        fields = line.rstrip("\n").split("\t")
        if len(fields) != 5:
            raise ValueError(f"line {number}: {len(fields)} fields, expected 5")
        start, end, as_number, country, owner = fields
        if ipaddress.ip_address(start).version != ipaddress.ip_address(end).version:
            raise ValueError(f"line {number}: a range of two address families")
        if not as_number.isdecimal():
            raise ValueError(f"line {number}: {as_number!r} is no AS number")
        if '"###' in line or "\r" in line:
            raise ValueError(f"line {number}: cannot be embedded as it is")
        if owner in NOT_HELD:
            continue
        if first.get(as_number) == (country, owner):
            yield f"{start}\t{end}\t{as_number}\n"
        else:
            first.setdefault(as_number, (country, owner))
            yield f"{start}\t{end}\t{as_number}\t{country}\t{owner}\n"


def main(argv):
    if len(argv) != 3:
        sys.exit("usage: compact_asn.py <ip2asn.tsv> <out.tsv>")
    with open(argv[1], encoding="utf-8", newline="\n") as source:
        rows = list(compact(source))
    if not rows:
        sys.exit("compact_asn.py: no announced range in the table")
    with open(argv[2], "w", encoding="utf-8", newline="\n") as target:
        target.writelines(rows)


if __name__ == "__main__":
    main(sys.argv)
