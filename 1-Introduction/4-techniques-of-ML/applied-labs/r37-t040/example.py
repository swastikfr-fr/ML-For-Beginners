import argparse
import json

# Fictional local scenarios. No real ML model or service is used.
SCENARIOS = [
    {
        "id": "training-data-tampering",
        "title": "Training data provenance",
        "lesson_stage": "collect and prepare data",
        "asset": "the training dataset and its labels",
        "threat": "training_data_tampering",
        "control": "verify dataset provenance and file checksums before fitting",
        "control_tags": ["data_provenance", "integrity_check"],
        "residual_risk": "A trusted source may still contain biased or incomplete examples."
    },
    {
        "id": "test-set-leakage",
        "title": "Independent test data",
        "lesson_stage": "split and evaluate the dataset",
        "asset": "",
        "threat": "test_set_leakage",
        "control": "keep test examples separate from training and tuning",
        "control_tags": ["split_isolation"],
        "residual_risk": "A small test set may not represent future inputs."
    },
    {
        "id": "unsafe-prediction-input",
        "title": "Prediction input boundary",
        "lesson_stage": "predict with new inputs",
        "asset": "the prediction input and returned prediction",
        "threat": "prediction_input_out_of_range",
        "control": "restrict write access to the training dataset",
        "control_tags": ["dataset_access"],
        "residual_risk": "Valid-range inputs can still be unusual or outside the training distribution."
    }
]

RELEVANT_CONTROLS = {
    "training_data_tampering": {"data_provenance", "integrity_check"},
    "test_set_leakage": {"split_isolation"},
    "prediction_input_out_of_range": {"input_validation", "range_check"}
}

REQUIRED_FIELDS = ("asset", "threat", "control", "residual_risk")


def evaluate_scenario(scenario):
    missing = [
        field for field in REQUIRED_FIELDS
        if not str(scenario.get(field, "")).strip()
    ]

    if missing:
        return {
            "id": scenario.get("id", "unknown"),
            "status": "FAIL",
            "missing_fields": missing,
            "review_reasons": []
        }

    expected_tags = RELEVANT_CONTROLS.get(scenario["threat"])
    actual_tags = set(scenario.get("control_tags", []))

    if expected_tags is None or not actual_tags.intersection(expected_tags):
        return {
            "id": scenario.get("id", "unknown"),
            "status": "REVIEW",
            "missing_fields": [],
            "review_reasons": [
                "control tags do not match the named threat"
            ]
        }

    return {
        "id": scenario.get("id", "unknown"),
        "status": "PASS",
        "missing_fields": [],
        "review_reasons": []
    }


def main():
    parser = argparse.ArgumentParser(
        description="Check fictional ML risk scenarios."
    )
    parser.add_argument("--scenario", help="Optional scenario ID")
    args = parser.parse_args()

    selected = [
        scenario for scenario in SCENARIOS
        if args.scenario is None or scenario["id"] == args.scenario
    ]

    if args.scenario and not selected:
        parser.error("Unknown scenario: " + args.scenario)

    output = [
        {
            "scenario": scenario,
            "assessment": evaluate_scenario(scenario)
        }
        for scenario in selected
    ]

    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
