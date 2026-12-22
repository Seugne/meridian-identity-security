import json
import re
import unittest
from pathlib import Path
from build import render

class Portfolio(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path("cases.json").read_text())
        self.page = Path("index.html").read_text()

    def test_artifact(self):
        self.assertEqual(self.page, render())

    def test_cases(self):
        self.assertEqual(len(self.data["cases"]), 6)
        for row in self.data["cases"]:
            self.assertEqual(len(row), 4)
            self.assertTrue(all(row))

    def test_docs(self):
        paths = re.findall(r'\((docs/[^)]+\.md)\)', Path("README.md").read_text())
        self.assertEqual(len(set(paths)), 6)
        for f, row in zip(paths, self.data["cases"]):
            self.assertTrue(all(v in Path(f).read_text() for v in row))

    def test_offsets(self):
        ms = self.data["offsets"]
        self.assertEqual(len(ms), 6)
        self.assertEqual(sorted(set(ms)), ms)
        self.assertEqual(ms[0], 0)
        self.assertAlmostEqual(ms[-1], 578.729)

    def test_offline(self):
        self.assertNotRegex(self.page, r'https?://|fetch\(|XMLHttpRequest|<iframe')

    def test_data_minimization(self):
        self.assertNotRegex(self.page, r'(?i)clientaccount|full_log|172\.18\.|/home/|BEGIN PRIVATE KEY|@meridian\.local')

    def test_image_scope(self):
        lines = Path("Dockerfile").read_text().splitlines()
        self.assertEqual([x for x in lines if x.startswith(("ADD","COPY"))], ["COPY index.html ./index.html"])
        self.assertIn("USER 65534:65534", lines)
