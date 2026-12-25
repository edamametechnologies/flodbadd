"""Tests of build_oui_db.py: python3 -m unittest discover -s tools -p 'test_build_oui_db.py'"""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import build_oui_db

HEADER = "Registry,Assignment,Organization Name,Organization Address\r\n"
LISTINGS = {
    "oui.csv": 'MA-L,8C1F64,IEEE Registration Authority,x\r\nMA-L,00000C,"Cisco Systems, Inc",x\r\n'
               "MA-L,080030,ROYAL INST,x\r\nMA-L,080030,CERN,x\r\n",
    "mam.csv": "MA-M,8C1F64A,ACME  SENSORS\u00a0LTD ,x\r\n",
    "oui36.csv": "MA-S,8C1F64ABC,\u200bTiny Works,x\r\n",
    "iab.csv": "IAB,0050C2001,Old Block,x\r\n",
    "cid.csv": "CID,0A0017,Company Only,x\r\n",
}


class BuildOuiDb(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name)
        self.output = self.dir / "oui_db.rs"
        for file, rows in LISTINGS.items():
            self.write(file, HEADER + rows)
        floors = {f: (registry, bits, 1) for f, (registry, bits, _) in build_oui_db.LISTINGS.items()}
        patch = mock.patch.object(build_oui_db, "LISTINGS", floors)
        patch.start()
        self.addCleanup(patch.stop)

    def write(self, file, text):
        (self.dir / file).write_bytes(text.encode())

    def run_main(self, *options):
        argv = ["build_oui_db.py", str(self.dir), str(self.output), "--date", "2026-01-02", *options]
        with mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            return build_oui_db.main(), err.getvalue()

    def test_every_listing_feeds_the_table_in_address_order(self):
        table, counts = build_oui_db.build_table(self.dir)
        self.assertEqual(list(table.items()), [
            ("00:00:0C", "Cisco Systems, Inc"),
            ("00:50:C2:00:10:00/36", "Old Block"),
            ("08:00:30", "Cern / Royal Inst"),
            ("0A:00:17", "Company Only"),
            ("52:54:00", "QEMU"),
            ("8C:1F:64", "IEEE Registration Authority"),
            ("8C:1F:64:A0:00:00/28", "Acme Sensors Ltd"),
            ("8C:1F:64:AB:C0:00/36", "Tiny Works"),
        ])
        self.assertEqual(counts, {"MA-L": 4, "MA-M": 1, "MA-S": 1, "IAB": 1, "CID": 1})

    def test_only_a_name_in_capitals_changes_case(self):
        self.assertEqual(build_oui_db.vendor_name("HUAWEI TECHNOLOGIES CO.,LTD"), "Huawei Technologies Co.,Ltd")
        self.assertEqual(build_oui_db.vendor_name("zte corporation"), "zte corporation")
        self.assertEqual(build_oui_db.vendor_name("ZAO &quot;RADIUS Avtomatika&quot; R&D"), 'ZAO "RADIUS Avtomatika" R&D')
        self.assertEqual(build_oui_db.vendor_name("IEEE Registration Authority"), "IEEE Registration Authority")

    def test_the_written_table_reads_back(self):
        self.assertEqual(self.run_main(), (0, ""))
        table, _ = build_oui_db.build_table(self.dir)
        self.assertEqual(build_oui_db.read_table(self.output), table)
        self.assertIn("Retrieved: 2026-01-02. Rows: MA-L 4, MA-M 1,", self.output.read_text())

    def test_a_listing_that_is_not_one_leaves_the_table_alone(self):
        self.output.write_text("kept")
        for text in (
            "<html>error</html>",
            HEADER,
            HEADER + "MA-M,8C1F64A,Wrong registry,x\r\n",
            HEADER + "MA-L,8C1F6,Short prefix,x\r\n",
            HEADER + 'MA-L,8C1F64,Ends"### the string,x\r\n',
        ):
            with self.subTest(text=text):
                self.write("oui.csv", text)
                status, error = self.run_main()
                self.assertEqual(status, 1)
                self.assertIn("oui.csv", error)
                self.assertEqual(self.output.read_text(), "kept")

    def test_a_large_change_needs_to_be_accepted(self):
        self.run_main()
        before = self.output.read_text()
        self.write("oui36.csv", HEADER + "MA-S,8C1F64ABC,Renamed Works,x\r\n")
        self.assertEqual(self.run_main()[0], 1)
        self.assertEqual(self.output.read_text(), before)
        self.assertEqual(self.run_main("--accept-large-change")[0], 0)
        self.assertIn("Renamed Works", self.output.read_text())


if __name__ == "__main__":
    unittest.main()
