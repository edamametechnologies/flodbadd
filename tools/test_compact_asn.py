"""Tests of compact_asn.py: python3 -m unittest discover -s tools -p 'test_compact_asn.py'"""

import unittest

import compact_asn


def written_out(rows):
    """The announced ranges of a compact table with the names on every row."""
    first = {}
    for row in rows:
        start, end, number, *names = row.rstrip("\n").split("\t")
        names = first.setdefault(number, names) if not names else (first.setdefault(number, names) and names)
        yield "\t".join([start, end, number, *names]) + "\n"


TABLE = [
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n",
    "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n",
    "1.0.4.0\t1.0.7.255\t38803\tAU\tGTELECOM-AS-AP - Gtelecom Pty Ltd\n",
    "1.1.1.0\t1.1.1.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n",
    "1.1.2.0\t1.1.2.255\t13335\tGB\tCLOUDFLARENET - Cloudflare, Inc.\n",
    '1.1.3.0\t1.1.3.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n',
    '1.2.0.0\t1.2.0.255\t64500\tLT\t"Example" UAB\n',
]


class CompactAsn(unittest.TestCase):
    def test_nothing_announced_is_lost(self):
        rows = list(compact_asn.compact(TABLE))
        self.assertEqual(list(written_out(rows)), [row for row in TABLE if "Not routed" not in row])
        self.assertEqual(rows[2], "1.1.1.0\t1.1.1.255\t13335\n")
        # A range held under another country keeps its own names.
        self.assertIn("\tGB\t", rows[3])
        self.assertEqual(rows[4], "1.1.3.0\t1.1.3.255\t13335\n")

    def test_a_table_it_does_not_recognize_is_refused(self):
        for row in (
            "1.0.0.0\t1.0.0.255\t13335\tUS\n",
            "1.0.0.0\t1.0.0.255\tAS13335\tUS\tCLOUDFLARENET\n",
            "1.0.0.0\t2001:db8::1\t13335\tUS\tCLOUDFLARENET\n",
            "<html>\tb\tc\td\te\n",
            '1.0.0.0\t1.0.0.255\t13335\tUS\tA"###B\n',
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                list(compact_asn.compact([row]))


if __name__ == "__main__":
    unittest.main()
