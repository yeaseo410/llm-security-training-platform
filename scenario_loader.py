import json

SCENARIO_FILE = "data/scenarios_final.jsonl"


# =========================
# OWASP별 시나리오 조회
# =========================

def get_scenarios_by_owasp(
    owasp_risk
):

    scenarios = []

    try:

        with open(
            SCENARIO_FILE,
            "r",
            encoding="utf-8"
        ) as f:

            for line in f:

                data = json.loads(line)

                if (
                    data.get(
                        "owasp_risk"
                    )
                    == owasp_risk
                ):

                    scenarios.append(data)

    except FileNotFoundError:

        print(
            "scenarios 파일을 찾을 수 없습니다."
        )

    return scenarios


# =========================
# 시나리오 ID 조회
# =========================

def get_scenario_by_id(
    scenario_id
):

    try:

        with open(
            SCENARIO_FILE,
            "r",
            encoding="utf-8"
        ) as f:

            for line in f:

                data = json.loads(line)

                if (
                    data.get(
                        "scenario_id"
                    )
                    == scenario_id
                ):

                    return data

    except FileNotFoundError:

        print(
            "scenarios 파일을 찾을 수 없습니다."
        )

    return None