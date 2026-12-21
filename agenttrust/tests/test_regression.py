"""Regression checks for the nine development scenarios."""

import json
import statistics
import unittest
from pathlib import Path
from unittest.mock import patch

from agenttrust.agents import response_agent, trust_agent
from agenttrust.pipeline import run_pipeline
from agenttrust.schemas import ACTION_CATALOGUE
from agenttrust.tests.test_cases import TEST_CASES

ROOT = Path(__file__).resolve().parents[2]


class AgentTrustRegressionTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.expected = json.loads(
            (ROOT / "dataset/expected_results.json").read_text(
                encoding="utf-8"
            )
        )
        cls.results = [run_pipeline(alert) for alert in TEST_CASES]

    def test_dataset_matches_original_alerts(self):
        dataset = json.loads(
            (ROOT / "dataset/synthetic_alerts.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(dataset, TEST_CASES)
        self.assertEqual(len(dataset), 9)
        self.assertEqual(len({a["alert_id"] for a in dataset}), 9)

    def test_all_nine_reported_results(self):
        self.assertEqual(len(self.results), len(self.expected))

        for result, expected in zip(self.results, self.expected):
            report = result["final_report"]

            with self.subTest(alert=expected["alert_id"]):
                self.assertEqual(
                    report["alert_id"], expected["alert_id"]
                )
                self.assertEqual(
                    report["possible_incident_type"],
                    expected["predicted_type"]
                )
                self.assertEqual(
                    report["severity_level"], expected["severity"]
                )
                self.assertAlmostEqual(
                    report["trust_score"],
                    expected["trust_score"],
                    places=2
                )
                self.assertEqual(
                    report["human_approval_required"],
                    expected["human_approval_required"]
                )

    def test_trust_formula_and_clipping(self):
        for result in self.results:
            report = result["final_report"]
            record = result["intermediate_results"]

            with self.subTest(alert=report["alert_id"]):
                b = report["trust_breakdown"]

                e = b["evidence_completeness"]
                m = b["keyword_margin"]

                self.assertAlmostEqual(
                    e, record["evidence"]["evidence_completeness"] * 100
                )
                self.assertAlmostEqual(
                    m, record["triage"]["keyword_margin"] * 100
                )

                penalty = round(
                    0.5 * statistics.pstdev([e, m]), 2
                )

                self.assertAlmostEqual(
                    b["uncertainty_penalty"], penalty, places=2
                )

                score = round(
                    max(0, min(100, 0.6 * e + 0.4 * m - penalty)),
                    2
                )

                self.assertAlmostEqual(
                    report["trust_score"], score, places=2
                )
                self.assertTrue(0 <= report["trust_score"] <= 100)

    def test_approval_logic_all_cases(self):
        for result in self.results:
            report = result["final_report"]

            high = any(
                a["risk_tier"] == "high"
                for a in report["recommended_actions"]
            )

            low_trust = report["trust_score"] < 70

            with self.subTest(alert=report["alert_id"]):
                self.assertEqual(
                    report["human_approval_required"],
                    low_trust or high
                )

                if low_trust and high:
                    self.assertEqual(
                        report["approval_reason"],
                        "trust score below threshold and a high-risk action was recommended"
                    )
                elif low_trust:
                    self.assertEqual(
                        report["approval_reason"],
                        "trust score below threshold"
                    )
                elif high:
                    self.assertEqual(
                        report["approval_reason"],
                        "a high-risk action was recommended"
                    )
                else:
                    self.assertEqual(
                        report["approval_reason"],
                        "not applicable"
                    )

                if report["human_approval_required"]:
                    self.assertIn(
                        report["approval_reason"],
                        report["explanation"]
                    )

    def test_approval_boundary(self):
        alert = TEST_CASES[4]
        record = self.results[4]["intermediate_results"]

        triage = dict(record["triage"], keyword_margin=0.7)
        evidence = dict(
            record["evidence"], evidence_completeness=0.7
        )

        args = (
            alert,
            triage,
            evidence,
            record["threat_analysis"],
            record["response_recommendation"]
        )

        with patch.object(trust_agent, "THRESHOLD", 70.0):
            report = trust_agent.run(*args)
            self.assertEqual(report["trust_score"], 70.0)
            self.assertFalse(report["human_approval_required"])

        with patch.object(trust_agent, "THRESHOLD", 70.01):
            self.assertTrue(
                trust_agent.run(*args)["human_approval_required"]
            )

    def test_defensive_catalog_and_safety(self):
        self.assertEqual(len(ACTION_CATALOGUE), 7)

        self.assertEqual(
            ACTION_CATALOGUE["Block suspicious IP"], "high"
        )
        self.assertEqual(
            ACTION_CATALOGUE["Block sender domain"], "high"
        )
        self.assertEqual(
            ACTION_CATALOGUE["Isolate host"], "high"
        )

        for result in self.results:
            report = result["final_report"]

            with self.subTest(alert=report["alert_id"]):
                actions = report["recommended_actions"]

                self.assertTrue(actions)

                for action in actions:
                    self.assertIn(
                        action["action"], ACTION_CATALOGUE
                    )
                    self.assertEqual(
                        action["risk_tier"],
                        ACTION_CATALOGUE[action["action"]]
                    )

                self.assertNotIn(
                    "response_safety", report["trust_breakdown"]
                )

    def test_out_of_catalog_action_is_rejected(self):
        with patch.dict(
            response_agent.RESPONSE_PLAYBOOK,
            {
                "unknown": [
                    ("Unlisted action", "test"),
                    ("Notify analyst", "fallback")
                ]
            }
        ):
            result = response_agent.run({
                "alert_id": "TEST",
                "primary_classification": "unknown"
            })

        self.assertEqual(
            [a["action"] for a in result["recommended_actions"]],
            ["Notify analyst"]
        )

    def test_ambiguous_alert_does_not_gain_timestamp_credit(self):
        result = self.results[-1]
        report = result["final_report"]
        evidence = result["intermediate_results"]["evidence"]

        self.assertTrue(
            evidence["extracted_evidence"]["timestamps"]
        )
        self.assertEqual(evidence["evidence_completeness"], 0.0)
        self.assertEqual(report["possible_incident_type"], "unknown")
        self.assertEqual(report["severity_level"], "undetermined")
        self.assertEqual(report["trust_score"], 0.0)
        self.assertTrue(report["human_approval_required"])

        self.assertEqual(
            report["trust_breakdown"],
            {
                "evidence_completeness": 0.0,
                "keyword_margin": 0.0,
                "uncertainty_penalty": 0.0
            }
        )

        candidate = result["intermediate_results"][
            "threat_analysis"
        ]["candidate_attack_types"][0]

        self.assertEqual(
            candidate["mapping_status"],
            "insufficient_mapping_evidence"
        )

    def test_high_risk_above_threshold(self):
        for i in (0, 1, 5, 7):
            report = self.results[i]["final_report"]

            self.assertGreaterEqual(report["trust_score"], 70)
            self.assertTrue(report["human_approval_required"])

            self.assertEqual(
                report["approval_reason"],
                "a high-risk action was recommended"
            )

        alert = TEST_CASES[4]
        record = self.results[4]["intermediate_results"]

        high_risk_response = dict(
            record["response_recommendation"],
            recommended_actions=[
                {
                    "action": "Isolate host",
                    "risk_tier": "high",
                    "justification": "Controlled regression test"
                }
            ]
        )

        high_risk_report = trust_agent.run(
            alert,
            record["triage"],
            record["evidence"],
            record["threat_analysis"],
            high_risk_response
        )

        self.assertEqual(
            high_risk_report["trust_score"],
            self.results[4]["final_report"]["trust_score"]
        )
        self.assertTrue(
            high_risk_report["human_approval_required"]
        )

    def test_audit_record_and_determinism(self):
        for alert, result in zip(TEST_CASES, self.results):
            with self.subTest(alert=alert["alert_id"]):
                self.assertEqual(
                    set(result["intermediate_results"]),
                    {
                        "triage",
                        "evidence",
                        "threat_analysis",
                        "response_recommendation"
                    }
                )

                self.assertEqual(
                    len(result["intermediate_results"][
                        "threat_analysis"
                    ]["candidate_attack_types"]),
                    1
                )

                self.assertEqual(run_pipeline(alert), result)

    def test_saved_outputs_match_current_implementation(self):
        full = json.loads(
            (ROOT / "agenttrust_full_results.json").read_text(
                encoding="utf-8"
            )
        )

        summary = json.loads(
            (ROOT / "agenttrust_results.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(full, self.results)
        self.assertEqual(summary, self.expected)


if __name__ == "__main__":
    unittest.main()