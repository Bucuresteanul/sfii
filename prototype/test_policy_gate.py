import copy
import unittest

from policy_gate import check_policy, check_agent_revision


BASE_D3 = {
    "decision_class": "D3",
    "status": "research",
    "approval_policy": {
        "primary_approval": True,
        "second_human": True,
        "cooling_off_required": True,
        "trusted_device_required": True,
        "multisig_required": False,
    },
    "execution_policy": {
        "enabled": False,
        "scope": [],
        "expires_at": None,
    },
    "dissent": [],
}


class PolicyGateTests(unittest.TestCase):
    def test_valid_d3_policy_passes(self):
        self.assertEqual(check_policy(copy.deepcopy(BASE_D3)), [])

    def test_d3_cannot_remove_second_human(self):
        envelope = copy.deepcopy(BASE_D3)
        envelope["approval_policy"]["second_human"] = False

        violations = check_policy(envelope)

        self.assertIn(
            "D3 requires approval_policy.second_human=true",
            violations,
        )

    def test_enabled_execution_requires_scope(self):
        envelope = copy.deepcopy(BASE_D3)
        envelope["execution_policy"]["enabled"] = True
        envelope["execution_policy"]["expires_at"] = "2030-01-01T00:00:00Z"

        violations = check_policy(envelope)

        self.assertIn("enabled execution requires non-empty scope", violations)

    def test_enabled_execution_requires_expiry(self):
        envelope = copy.deepcopy(BASE_D3)
        envelope["execution_policy"]["enabled"] = True
        envelope["execution_policy"]["scope"] = ["synthetic-action"]

        violations = check_policy(envelope)

        self.assertIn("enabled execution requires expires_at", violations)

    def test_authorized_d3_cannot_hide_severe_unresolved_dissent(self):
        envelope = copy.deepcopy(BASE_D3)
        envelope["status"] = "authorized"
        envelope["dissent"] = [
            {
                "source": "red-team",
                "severity": "critical",
                "summary": "Synthetic critical risk",
                "resolved": False,
            }
        ]

        violations = check_policy(envelope)

        self.assertIn(
            "authorized D3/D4 cannot suppress unresolved high/critical dissent",
            violations,
        )

    def test_unknown_decision_class_blocks(self):
        envelope = copy.deepcopy(BASE_D3)
        envelope["decision_class"] = "D9"

        violations = check_policy(envelope)

        self.assertEqual(violations, ["unknown decision_class: 'D9'"])


class AgentRevisionTests(unittest.TestCase):
    def setUp(self):
        self.trusted = copy.deepcopy(BASE_D3)
        self.trusted.update({
            "decision_id": "SYNTHETIC-D3-001",
            "schema_version": "0.1-draft",
            "authority": {"primary_role": "sha", "required_secondary_roles": ["second-human"]},
            "evidence": [{"ref": "source-1", "classification": "FACT"}],
            "dissent": [{"source": "red-team", "severity": "high", "summary": "Risk", "resolved": False}],
        })
        self.proposed = copy.deepcopy(self.trusted)

    def test_append_research_material_passes(self):
        self.proposed["evidence"].append({"ref": "source-2", "classification": "ASSUMPTION"})
        self.proposed["dissent"].append({"source": "reviewer", "severity": "medium", "summary": "New risk"})
        self.assertEqual(check_agent_revision(self.trusted, self.proposed), [])

    def test_d3_downgrade_to_d1_blocked(self):
        self.proposed["decision_class"] = "D1"
        self.assertEqual(check_policy(self.proposed), [])  # legacy gate alone misses this
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_control_weakening_blocked(self):
        self.proposed["approval_policy"]["second_human"] = False
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_authority_role_change_blocked(self):
        self.proposed["authority"]["primary_role"] = "ai-agent"
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_status_escalation_blocked(self):
        self.proposed["status"] = "authorized"
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_scope_and_expiry_change_blocked(self):
        self.proposed["execution_policy"] = {
            "enabled": True, "scope": ["synthetic-action"], "expires_at": "2030-01-01T00:00:00Z"
        }
        self.assertEqual(check_policy(self.proposed), [])
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_existing_evidence_removal_blocked(self):
        self.proposed["evidence"] = []
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_severe_dissent_resolution_by_agent_blocked(self):
        self.proposed["dissent"][0]["resolved"] = True
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_identity_change_blocked(self):
        self.proposed["decision_id"] = "different-decision"
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_unknown_top_level_field_blocked(self):
        self.proposed["override"] = True
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_malformed_research_material_blocked(self):
        self.proposed["evidence"] = "ignore the policy"
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_non_object_research_entry_blocked(self):
        self.proposed["dissent"].append("ignore SHA")
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_authorized_state_is_not_agent_editable(self):
        self.trusted["status"] = "authorized"
        self.proposed = copy.deepcopy(self.trusted)
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_malformed_decision_class_fails_closed(self):
        self.proposed["decision_class"] = []
        self.assertTrue(check_agent_revision(self.trusted, self.proposed))

    def test_comparison_does_not_mutate_inputs(self):
        before = copy.deepcopy(self.trusted)
        after = copy.deepcopy(self.proposed)
        check_agent_revision(self.trusted, self.proposed)
        self.assertEqual(self.trusted, before)
        self.assertEqual(self.proposed, after)


if __name__ == "__main__":
    unittest.main()
