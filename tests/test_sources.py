"""Contrôles statiques des copies publiées, sans exécuter les scripts IAM."""
import ast
from pathlib import Path
import unittest
from xml.etree import ElementTree as ET

from tools.import_sources import FILES, IGA, clean_commands, needs_review, xml_issue


class IdentitySources(unittest.TestCase):
    def setUp(self):
        self.files = {p: (Path("sources") / p).read_text(encoding="utf-8")
                      for p in FILES}

    def test_inventory_and_syntax(self):
        self.assertEqual(len(self.files), 7)
        for name, data in self.files.items():
            with self.subTest(path=name):
                self.assertTrue(data.strip())
                if name.endswith(".py"):
                    ast.parse(data)
                if name.endswith(".xml"):
                    self.assertIsNone(xml_issue(data))

    def test_credentials(self):
        for name, data in self.files.items():
            for n, line in enumerate(data.splitlines(), 1):
                if needs_review(line, name == IGA):
                    self.fail(f"Contenu à vérifier dans {name}, ligne {n}")
        code = self.files[IGA]
        self.assertTrue(clean_commands(code) == code, "Paramètres sensibles à retirer")
        self.assertEqual(code.count("/run/secrets/meridian_ldap"), 2)
        self.assertIn("--random-password", code)

    def test_erp_policy(self):
        before = self.files["openbao/erp-initial.hcl"]
        after = self.files["openbao/erp-corrected.hcl"]
        self.assertIn('path "meridian-ad/data/*"', before)
        self.assertEqual(" ".join(after.split()),
                         'path "database/creds/svc-erp-role" { capabilities = ["read"] }')

    def test_wazuh_configuration(self):
        rules = ET.fromstring(self.files["wazuh/local_rules.xml"])
        decoder = ET.fromstring(self.files["wazuh/local_decoder.xml"])
        self.assertEqual(decoder.get("name"), "samba-json")
        self.assertEqual(rules.findtext("rule[@id='100100']/match"), "DA_GROUP_CHANGE")
        self.assertEqual(rules.findtext("rule[@id='100101']/decoded_as"), decoder.get("name"))
        correlation = rules.find("rule[@id='100102']")
        self.assertIsNotNone(correlation)
        self.assertEqual(correlation.findtext("if_matched_sid"), "100101")
        self.assertEqual(correlation.findtext("same_field"), "Authentication.workstation")
        self.assertEqual((correlation.get("frequency"), correlation.get("timeframe")), ("6", "120"))
