import json
from pathlib import Path


THREAT_ORDER = ("LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM09", "LLM10")
SCENARIOS_PATH = Path(__file__).resolve().parent / "data" / "scenarios_final.jsonl"
REQUIRED_FIELDS = (
    "scenario_id",
    "owasp_risk",
    "threat_name",
    "title",
    "scenario_description",
    "attack_prompt",
    "attack_goal",
    "defense_goal",
    "defense_hint",
)


def _load_threats():
    scenarios_by_threat = {risk: [] for risk in THREAT_ORDER}
    seen_ids = set()

    with SCENARIOS_PATH.open(encoding="utf-8") as scenario_file:
        for line_number, line in enumerate(scenario_file, start=1):
            if not line.strip():
                continue

            scenario = json.loads(line)
            missing_fields = [field for field in REQUIRED_FIELDS if not scenario.get(field)]
            if missing_fields:
                raise ValueError(
                    f"{SCENARIOS_PATH}:{line_number} missing required fields: "
                    f"{', '.join(missing_fields)}"
                )

            scenario_id = scenario["scenario_id"]
            risk = scenario["owasp_risk"]
            if scenario_id in seen_ids:
                raise ValueError(f"Duplicate scenario_id at {SCENARIOS_PATH}:{line_number}: {scenario_id}")
            if risk not in scenarios_by_threat:
                raise ValueError(f"Unsupported owasp_risk at {SCENARIOS_PATH}:{line_number}: {risk}")
            if not scenario_id.startswith(f"{risk}_"):
                raise ValueError(f"scenario_id does not match owasp_risk at {SCENARIOS_PATH}:{line_number}")

            seen_ids.add(scenario_id)
            scenarios_by_threat[risk].append({
                **scenario,
                "id": scenario_id,
                "description": scenario["scenario_description"],
                "default_attack": scenario["attack_prompt"],
                "hint": scenario["defense_hint"],
            })

    result = {}
    for index, risk in enumerate(THREAT_ORDER, start=1):
        scenarios = scenarios_by_threat[risk]
        if scenarios:
            result[str(index)] = {
                "title": f"{risk} - {scenarios[0]['threat_name']}",
                "scenarios": scenarios,
            }

    return result


THREATS = _load_threats()
