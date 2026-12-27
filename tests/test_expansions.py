"""Tests for DefenderForge expansion artifacts.

Covers sigma/, mitre/, playbooks/, powershell/, scenarios/ and terraform/.
Standard library only; PyYAML is used for Sigma parsing when available and
skipped (in favour of structural text checks) when it is not.
"""

import json
import re
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - depends on environment
    yaml = None


def read(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


def sigma_files():
    return sorted((ROOT / "sigma").glob("*.yml")) + sorted((ROOT / "sigma").glob("*.yaml"))


class SigmaRulesTest(unittest.TestCase):
    def test_at_least_eight_sigma_rules(self):
        self.assertGreaterEqual(len(sigma_files()), 8)

    def test_sigma_required_fields_present(self):
        for path in sigma_files():
            text = path.read_text(encoding="utf-8")
            for field in ("title:", "id:", "status: experimental", "description:",
                          "references:", "author: DefenderForge lab", "date:",
                          "logsource:", "product: azure", "detection:",
                          "condition:", "level:", "tags:"):
                self.assertIn(field, text, f"{path.name} missing {field!r}")

    def test_sigma_ids_are_valid_unique_uuids(self):
        ids = []
        for path in sigma_files():
            match = re.search(r"^id:\s*(\S+)\s*$", path.read_text(encoding="utf-8"), re.M)
            self.assertIsNotNone(match, path.name)
            ids.append(str(uuid.UUID(match.group(1))))  # raises if invalid
        self.assertEqual(len(ids), len(set(ids)), "Sigma rule ids must be unique")

    def test_sigma_logsource_services(self):
        for path in sigma_files():
            text = path.read_text(encoding="utf-8")
            self.assertRegex(text, r"service:\s*(signinlogs|auditlogs)", path.name)

    def test_sigma_tags_have_technique_and_tactic(self):
        tactic_tags = {
            "attack.initial_access", "attack.persistence", "attack.credential_access",
            "attack.defense_evasion", "attack.lateral_movement",
            "attack.privilege_escalation", "attack.collection", "attack.execution",
        }
        for path in sigma_files():
            text = path.read_text(encoding="utf-8")
            self.assertRegex(text, r"attack\.t\d{4}(\.\d{3})?", path.name)
            self.assertTrue(any(t in text for t in tactic_tags),
                            f"{path.name} has no tactic tag")

    def test_sigma_levels_are_valid(self):
        for path in sigma_files():
            match = re.search(r"^level:\s*(\S+)\s*$", path.read_text(encoding="utf-8"), re.M)
            self.assertIsNotNone(match, path.name)
            self.assertIn(match.group(1),
                          {"informational", "low", "medium", "high", "critical"})

    def test_sigma_references_point_to_mitre(self):
        for path in sigma_files():
            self.assertIn("https://attack.mitre.org/techniques/",
                          path.read_text(encoding="utf-8"), path.name)

    def test_sigma_covers_key_detections(self):
        all_text = "\n".join(p.read_text(encoding="utf-8") for p in sigma_files())
        for technique in ("attack.t1621", "attack.t1110.003", "attack.t1110.001",
                          "attack.t1550.001", "attack.t1078.004"):
            self.assertIn(technique, all_text)
        names = " ".join(p.name for p in sigma_files())
        for keyword in ("impossible_travel", "mfa_fatigue", "password_spray",
                        "brute_force", "legacy_authentication", "risky_signin",
                        "token_replay", "privilege_role_assignment"):
            self.assertIn(keyword, names)

    @unittest.skipIf(yaml is None, "PyYAML not available")
    def test_sigma_yaml_parses_with_expected_structure(self):
        for path in sigma_files():
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertIsInstance(doc, dict, path.name)
            self.assertEqual(doc["status"], "experimental", path.name)
            self.assertEqual(doc["author"], "DefenderForge lab", path.name)
            self.assertEqual(doc["logsource"]["product"], "azure", path.name)
            self.assertIn("condition", doc["detection"], path.name)
            self.assertTrue(any(str(t).startswith("attack.t") for t in doc["tags"]),
                            path.name)


class MitreLayerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layer = json.loads(read("mitre", "defenderforge-layer.json"))

    def test_layer_domain_and_versions(self):
        self.assertEqual(self.layer["domain"], "enterprise-attack")
        for key in ("attack", "navigator", "layer"):
            self.assertIn(key, self.layer["versions"])

    def test_layer_techniques_structure(self):
        techniques = self.layer["techniques"]
        self.assertGreaterEqual(len(techniques), 10)
        for tech in techniques:
            self.assertRegex(tech["techniqueID"], r"^T\d{4}(\.\d{3})?$")
            self.assertTrue(tech["tactic"])
            self.assertIsInstance(tech["score"], (int, float))
            self.assertRegex(tech["color"], r"^#[0-9a-fA-F]{6}$")
            self.assertIn("DefenderForge", tech["comment"])
            self.assertTrue(tech["enabled"])

    def test_layer_covers_required_techniques(self):
        ids = {t["techniqueID"] for t in self.layer["techniques"]}
        for required in ("T1078", "T1621", "T1110.003", "T1110.001",
                         "T1550.001", "T1098", "T1078.004"):
            self.assertIn(required, ids)

    def test_layer_is_honestly_labelled_lab(self):
        self.assertIn("lab", self.layer["description"].lower())
        self.assertIn("not", self.layer["description"].lower())

    def test_mitre_readme_explains_navigator_loading(self):
        readme = read("mitre", "README.md")
        self.assertIn("Navigator", readme)
        self.assertIn("defenderforge-layer.json", readme)


class PlaybookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = json.loads(read("playbooks", "incident-response.json"))
        cls.resources = cls.template["resources"]
        cls.workflow = next(r for r in cls.resources
                            if r["type"] == "Microsoft.Logic/workflows")
        cls.definition = cls.workflow["properties"]["definition"]

    def test_arm_template_structure(self):
        self.assertIn("deploymentTemplate", self.template["$schema"])
        types = [r["type"] for r in self.resources]
        self.assertIn("Microsoft.Logic/workflows", types)
        self.assertGreaterEqual(types.count("Microsoft.Web/connections"), 2)

    def test_sentinel_incident_trigger(self):
        triggers = self.definition["triggers"]
        self.assertEqual(len(triggers), 1)
        trigger = next(iter(triggers.values()))
        self.assertEqual(trigger["type"], "ApiConnectionWebhook")
        self.assertIn("incident", trigger["inputs"]["path"])

    def test_notification_and_comment_actions_exist(self):
        actions = self.definition["actions"]
        names = " ".join(actions)
        self.assertIn("Teams", names)
        self.assertIn("Email", names)
        self.assertIn("Comment", names)

    def test_account_disable_is_disabled_by_default(self):
        param = self.template["parameters"]["enableAccountDisable"]
        self.assertEqual(param["type"], "bool")
        self.assertFalse(param["defaultValue"])
        names = " ".join(self.definition["actions"])
        self.assertIn("DISABLED", names)
        blob = json.dumps(self.definition)
        self.assertIn("PLACEHOLDER", blob)
        self.assertIn("REPLACE_ME", blob)

    def test_playbook_has_no_real_guids_or_secrets(self):
        text = read("playbooks", "incident-response.json")
        self.assertIsNone(GUID_RE.search(text), "playbook must not contain real GUIDs")
        self.assertIn("REPLACE_ME", text)
        self.assertIn("contoso.example", text)
        webhook = self.template["parameters"]["teamsWebhookUrl"]
        self.assertEqual(webhook["type"], "securestring")

    def test_playbook_readme_warnings_and_diagram(self):
        readme = read("playbooks", "README.md")
        for needle in ("mermaid", "WARNING", "lab", "destructive",
                       "approval", "DISABLED", "Cost"):
            self.assertIn(needle, readme)


class PowerShellTest(unittest.TestCase):
    SCRIPTS = ("Get-EntraRiskySignIns.ps1", "Get-EntraLegacyAuthSignIns.ps1",
               "Export-EntraSignInDetections.ps1")

    def test_scripts_exist(self):
        for name in self.SCRIPTS:
            self.assertTrue((ROOT / "powershell" / name).is_file(), name)

    def test_scripts_have_comment_based_help_and_params(self):
        for name in self.SCRIPTS:
            text = read("powershell", name)
            for needle in (".SYNOPSIS", ".DESCRIPTION", ".EXAMPLE",
                           "[CmdletBinding()]", "param("):
                self.assertIn(needle, text, f"{name} missing {needle}")

    def test_scripts_use_graph_read_only_scope(self):
        for name in self.SCRIPTS:
            text = read("powershell", name)
            self.assertIn("Connect-MgGraph", text, name)
            self.assertIn("AuditLog.Read.All", text, name)
            self.assertIn("Get-MgAuditLogSignIn", text, name)
            self.assertIn("try", text, name)
            self.assertIn("catch", text, name)

    def test_scripts_are_read_only(self):
        write_cmdlet = re.compile(r"\b(Set|Remove|Update|New)-[A-Z]")
        for name in self.SCRIPTS:
            text = read("powershell", name)
            self.assertIsNone(write_cmdlet.search(text),
                              f"{name} contains a write cmdlet")
            self.assertIn("READ-ONLY", text, name)

    def test_powershell_readme_permissions_and_honesty(self):
        readme = read("powershell", "README.md")
        self.assertIn("AuditLog.Read.All", readme)
        self.assertIn("least privilege", readme.lower())
        self.assertIn("not executed", readme.lower())
        self.assertIn("pwsh", readme)


class ScenariosTest(unittest.TestCase):
    SCENARIOS = ("mfa-fatigue.md", "password-spray.md", "token-theft.md")

    def test_scenarios_and_index_exist(self):
        for name in self.SCENARIOS + ("README.md",):
            self.assertTrue((ROOT / "scenarios" / name).is_file(), name)

    def test_scenario_sections(self):
        for name in self.SCENARIOS:
            text = read("scenarios", name)
            for section in ("## Objective", "## MITRE ATT&CK", "## Prerequisites",
                            "## Step-by-step simulation", "## Expected detections",
                            "## Investigation steps", "## Response / containment",
                            "## Lessons"):
                self.assertIn(section, text, f"{name} missing {section}")

    def test_scenarios_are_synthetic_and_defensive(self):
        for name in self.SCENARIOS:
            text = read("scenarios", name)
            self.assertIn("synthetic", text.lower(), name)
            self.assertIn("contoso.example", text, name)
            self.assertRegex(text, r"(192\.0\.2\.|198\.51\.100\.)", name)
            self.assertIn("Never", text, name)

    def test_scenario_mitre_ids(self):
        self.assertIn("T1621", read("scenarios", "mfa-fatigue.md"))
        self.assertIn("T1110.003", read("scenarios", "password-spray.md"))
        self.assertIn("T1550.001", read("scenarios", "token-theft.md"))


class TerraformTest(unittest.TestCase):
    def test_terraform_files_exist(self):
        for name in ("main.tf", "variables.tf", "outputs.tf", "versions.tf", "README.md"):
            self.assertTrue((ROOT / "terraform" / name).is_file(), name)

    def test_terraform_resources_present(self):
        main = read("terraform", "main.tf")
        for resource in ("azurerm_log_analytics_workspace",
                         "azurerm_sentinel_log_analytics_workspace_onboarding",
                         "azurerm_key_vault", "azurerm_storage_account",
                         'data "azurerm_resource_group"'):
            self.assertIn(resource, main)

    def test_terraform_hardening_settings(self):
        main = read("terraform", "main.tf")
        import re
        for needle in (r"enable_rbac_authorization\s*=\s*true",
                       r"purge_protection_enabled\s*=\s*true",
                       r"allow_nested_items_to_be_public\s*=\s*false",
                       r'min_tls_version\s*=\s*"TLS1_2"',
                       r"https_traffic_only_enabled\s*=\s*true",
                       r"shared_access_key_enabled\s*=\s*false",
                       r"public_network_access_enabled\s*=\s*false"):
            self.assertRegex(main, needle)

    def test_terraform_no_hardcoded_guids(self):
        for name in ("main.tf", "variables.tf", "outputs.tf", "versions.tf"):
            text = read("terraform", name)
            self.assertIsNone(GUID_RE.search(text),
                              f"{name} must not contain hardcoded GUIDs")
            self.assertNotIn("subscription_id =", text.replace(" ", " ").replace(
                "subscription_id=", "subscription_id ="), name)

    def test_terraform_versions_and_provider(self):
        versions = read("terraform", "versions.tf")
        self.assertIn("hashicorp/azurerm", versions)
        self.assertIn("required_version", versions)
        self.assertIn('provider "azurerm"', versions)

    def test_terraform_braces_balanced(self):
        for name in ("main.tf", "variables.tf", "outputs.tf", "versions.tf"):
            text = read("terraform", name)
            self.assertEqual(text.count("{"), text.count("}"), name)

    def test_terraform_readme_warnings(self):
        readme = read("terraform", "README.md")
        for needle in ("terraform plan", "terraform apply", "terraform destroy",
                       "Cost", "State warning", "not been"):
            self.assertIn(needle, readme)


if __name__ == "__main__":
    unittest.main()
