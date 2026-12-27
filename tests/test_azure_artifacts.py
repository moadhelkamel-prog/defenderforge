"""Structural tests for DefenderForge Azure artifacts (stdlib only).

Validates the Sentinel KQL pack, Bicep templates, and Azure Policy
definitions by shape/content. These tests do NOT compile Bicep or run KQL
against a tenant; they guard the repo artifacts against regressions.
"""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "detections"
INFRA = ROOT / "infra"
POLICIES = ROOT / "policies"

EXPECTED_MODULES = [
    "log-analytics.bicep",
    "sentinel.bicep",
    "key-vault.bicep",
    "storage.bicep",
    "nsg.bicep",
    "diagnostics.bicep",
]

EXPECTED_POLICIES = [
    "deny-public-blob-access.json",
    "require-https-storage.json",
    "deny-rdp-from-internet.json",
    "require-diagnostic-settings.json",
]

# Patterns that must never appear in committed infra/detection artifacts.
SECRET_PATTERNS = [
    re.compile(r"(?i)(password|passwd|client[_-]?secret|api[_-]?key|access[_-]?key)\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
    re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"(?i)AccountKey=[A-Za-z0-9+/=]{20,}"),
    re.compile(r"(?i)SharedAccessSignature|sig=[A-Za-z0-9%+/=]{20,}"),
    # A bare GUID assigned to tenant/subscription would be a real ID leak.
    re.compile(
        r"(?i)(tenantId|subscriptionId)\s*[:=]\s*['\"]"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]"
    ),
]


def kql_files():
    return sorted(DETECTIONS.glob("*.kql"))


class TestKqlPack(unittest.TestCase):
    def test_at_least_ten_detections(self):
        self.assertGreaterEqual(len(kql_files()), 10)

    def test_each_detection_has_required_headers(self):
        for path in kql_files():
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                for marker in ("// Name:", "// Description:", "MITRE ATT&CK",
                               "// Severity:", "Required tables",
                               "False positives", "DefenderForge lab"):
                    self.assertIn(marker, text)

    def test_each_detection_has_mitre_technique_id(self):
        for path in kql_files():
            with self.subTest(file=path.name):
                self.assertRegex(path.read_text(encoding="utf-8"), r"T\d{4}(\.\d{3})?")

    def test_each_detection_projects_normalised_columns(self):
        for path in kql_files():
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("TimeGenerated", text)
                self.assertIn("Severity =", text)
                self.assertIn("Description =", text)

    def test_detections_readme_indexes_every_file(self):
        readme = (DETECTIONS / "README.md").read_text(encoding="utf-8")
        for path in kql_files():
            with self.subTest(file=path.name):
                self.assertIn(path.name, readme)

    def test_expected_detection_topics_present(self):
        names = " ".join(p.name for p in kql_files())
        for topic in ("impossible-travel", "mfa-fatigue", "password-spray",
                      "legacy-authentication", "privilege-role-assignment",
                      "keyvault", "nsg", "storage-public-access",
                      "conditional-access"):
            self.assertIn(topic, names)


class TestPolicies(unittest.TestCase):
    def load(self, name):
        return json.loads((POLICIES / name).read_text(encoding="utf-8"))

    def test_expected_policies_exist_and_parse(self):
        for name in EXPECTED_POLICIES:
            with self.subTest(file=name):
                self.assertTrue((POLICIES / name).is_file())
                self.load(name)  # raises if invalid JSON

    def test_policy_shape(self):
        for name in EXPECTED_POLICIES:
            with self.subTest(file=name):
                props = self.load(name)["properties"]
                for key in ("displayName", "description", "policyType",
                            "mode", "metadata", "policyRule"):
                    self.assertIn(key, props)
                self.assertEqual(props["policyType"], "Custom")
                self.assertIn("category", props["metadata"])

    def test_policy_rule_has_if_then_effect(self):
        for name in EXPECTED_POLICIES:
            with self.subTest(file=name):
                rule = self.load(name)["properties"]["policyRule"]
                self.assertIn("if", rule)
                self.assertIn("then", rule)
                self.assertIn("effect", rule["then"])

    def test_policies_readme_mentions_audit_first(self):
        readme = (POLICIES / "README.md").read_text(encoding="utf-8")
        self.assertIn("Audit", readme)
        for name in EXPECTED_POLICIES:
            self.assertIn(name, readme)


class TestBicep(unittest.TestCase):
    def test_main_and_modules_exist(self):
        self.assertTrue((INFRA / "main.bicep").is_file())
        for module in EXPECTED_MODULES:
            with self.subTest(module=module):
                self.assertTrue((INFRA / "modules" / module).is_file())

    def test_main_references_every_module(self):
        main = (INFRA / "main.bicep").read_text(encoding="utf-8")
        for module in EXPECTED_MODULES:
            with self.subTest(module=module):
                self.assertIn(f"modules/{module}", main)

    def test_main_is_resource_group_scope_with_outputs(self):
        main = (INFRA / "main.bicep").read_text(encoding="utf-8")
        self.assertIn("targetScope = 'resourceGroup'", main)
        for output in ("output workspaceName", "output workspaceId",
                       "output keyVaultName", "output storageAccountName"):
            self.assertIn(output, main)

    def test_hardening_settings_present(self):
        storage = (INFRA / "modules/storage.bicep").read_text(encoding="utf-8")
        self.assertIn("allowBlobPublicAccess: false", storage)
        self.assertIn("minimumTlsVersion: 'TLS1_2'", storage)
        self.assertIn("supportsHttpsTrafficOnly: true", storage)
        vault = (INFRA / "modules/key-vault.bicep").read_text(encoding="utf-8")
        self.assertIn("enableRbacAuthorization: true", vault)
        self.assertIn("enablePurgeProtection: true", vault)
        sentinel = (INFRA / "modules/sentinel.bicep").read_text(encoding="utf-8")
        self.assertIn("Microsoft.SecurityInsights/onboardingStates", sentinel)

    def test_parameters_file_parses_with_safe_defaults(self):
        data = json.loads((INFRA / "main.parameters.json").read_text(encoding="utf-8"))
        params = data["parameters"]
        self.assertEqual(params["location"]["value"], "westeurope")
        self.assertEqual(params["namePrefix"]["value"], "defenderforge")
        self.assertEqual(params["retentionInDays"]["value"], 30)
        self.assertEqual(params["logAnalyticsSku"]["value"], "PerGB2018")

    def test_infra_readme_has_cost_warning_and_teardown(self):
        readme = (INFRA / "README.md").read_text(encoding="utf-8")
        self.assertIn("Cost warning", readme)
        self.assertIn("az group delete", readme)
        self.assertIn("az bicep build", readme)


class TestNoSecrets(unittest.TestCase):
    def test_no_hardcoded_secrets_in_azure_artifacts(self):
        candidates = (
            list(DETECTIONS.glob("*")) + list(INFRA.rglob("*")) + list(POLICIES.glob("*"))
        )
        for path in candidates:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern in SECRET_PATTERNS:
                with self.subTest(file=str(path.relative_to(ROOT)), pattern=pattern.pattern):
                    self.assertIsNone(pattern.search(text),
                                      f"possible secret in {path}")


if __name__ == "__main__":
    unittest.main()
