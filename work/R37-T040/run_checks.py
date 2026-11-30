import json
import platform
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
lab = root / "1-Introduction/4-techniques-of-ML/applied-labs/r37-t040"
work = root / "work/R37-T040"

def run(command):
    return subprocess.run(
        command,
        cwd=root,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT
    )

normal = run([sys.executable, str(lab / "example.py")])
if normal.returncode != 0:
    raise SystemExit(normal.stdout)

actual = [
    item["assessment"]
    for item in json.loads(normal.stdout)
]

expected = [
    {
        "id": "training-data-tampering",
        "status": "PASS",
        "missing_fields": [],
        "review_reasons": []
    },
    {
        "id": "test-set-leakage",
        "status": "FAIL",
        "missing_fields": ["asset"],
        "review_reasons": []
    },
    {
        "id": "unsafe-prediction-input",
        "status": "REVIEW",
        "missing_fields": [],
        "review_reasons": [
            "control tags do not match the named threat"
        ]
    }
]

(work / "expected.json").write_text(
    json.dumps(expected, indent=2) + "\n", encoding="utf-8"
)
(work / "results.json").write_text(
    json.dumps(actual, indent=2) + "\n", encoding="utf-8"
)

if actual != expected:
    raise SystemExit("Actual results do not match expected results.")

tests = run([
    sys.executable, "-m", "unittest", "discover",
    "-s", str(lab), "-p", "test_*.py"
])
(work / "unittest_real.txt").write_text(tests.stdout, encoding="utf-8")

if tests.returncode != 0:
    raise SystemExit(tests.stdout)

(work / "tool_versions.txt").write_text(
    "Python: " + sys.version + "\n"
    + "Platform: " + platform.platform() + "\n",
    encoding="utf-8"
)

# Deliberately wrong result: the test must reject PASS being changed to FAIL.
source = (lab / "example.py").read_text(encoding="utf-8")
wrong = source.replace(
    '"status": "PASS",',
    '"status": "FAIL",',
    1
)
if wrong == source:
    raise SystemExit("Could not apply the deliberate mutation.")

# Put the mutant in an isolated temporary directory.
import tempfile
with tempfile.TemporaryDirectory() as temp:
    temp_path = Path(temp)
    (temp_path / "example.py").write_text(wrong, encoding="utf-8")
    (temp_path / "test_example.py").write_text(
        (lab / "test_example.py").read_text(encoding="utf-8"),
        encoding="utf-8"
    )
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = str(temp_path)

    mutant = subprocess.run(
        [
            sys.executable, "-m", "unittest", "discover",
            "-s", str(temp_path), "-p", "test_*.py"
        ],
        cwd=root,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT
    )

(work / "unittest_mutant.txt").write_text(
    mutant.stdout, encoding="utf-8"
)

if mutant.returncode == 0:
    raise SystemExit("ERROR: deliberate wrong result was not detected.")

(work / "inputs.json").write_text(
    json.dumps(actual, indent=2) + "\n", encoding="utf-8"
)

print("CHECKS PASSED")
print("Actual results match expected results.")
print("Normal unit tests passed.")
print("Deliberate wrong result was detected.")
print(tests.stdout)
