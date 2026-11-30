import unittest
from example import SCENARIOS, evaluate_scenario


class ScenarioRubricTests(unittest.TestCase):

    def get_scenario(self, scenario_id):
        return next(
            scenario for scenario in SCENARIOS
            if scenario["id"] == scenario_id
        )

    def test_complete_scenario_passes(self):
        result = evaluate_scenario(
            self.get_scenario("training-data-tampering")
        )
        self.assertEqual(result["status"], "PASS")

    def test_missing_asset_fails(self):
        result = evaluate_scenario(
            self.get_scenario("test-set-leakage")
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("asset", result["missing_fields"])

    def test_unrelated_control_requires_review(self):
        result = evaluate_scenario(
            self.get_scenario("unsafe-prediction-input")
        )
        self.assertEqual(result["status"], "REVIEW")

    def test_all_required_fields_are_checked(self):
        for field in ("asset", "threat", "control", "residual_risk"):
            scenario = dict(
                self.get_scenario("training-data-tampering")
            )
            scenario[field] = ""
            with self.subTest(field=field):
                self.assertEqual(
                    evaluate_scenario(scenario)["status"], "FAIL"
                )

    def test_matching_control_tag_passes(self):
        scenario = dict(
            self.get_scenario("unsafe-prediction-input")
        )
        scenario["control_tags"] = ["range_check"]
        self.assertEqual(
            evaluate_scenario(scenario)["status"], "PASS"
        )

    def test_unknown_threat_requires_review(self):
        scenario = dict(
            self.get_scenario("training-data-tampering")
        )
        scenario["threat"] = "unknown_threat"
        self.assertEqual(
            evaluate_scenario(scenario)["status"], "REVIEW"
        )

    # Applied question 1: predict the complete scenario's output.
    def test_question_predict_output(self):
        result = evaluate_scenario(
            self.get_scenario("training-data-tampering")
        )
        self.assertEqual(result["status"], "PASS")

    # Applied question 2: diagnose the missing-asset failure.
    def test_question_diagnose_failure(self):
        result = evaluate_scenario(
            self.get_scenario("test-set-leakage")
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_fields"], ["asset"])

    # Applied question 3: choose the boundary policy.
    def test_question_choose_boundary_policy(self):
        result = evaluate_scenario(
            self.get_scenario("unsafe-prediction-input")
        )
        self.assertEqual(result["status"], "REVIEW")


if __name__ == "__main__":
    unittest.main()
