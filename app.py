from flask import Flask, render_template, request, jsonify
from llm import DISPLAY_MODEL, ask_llm, format_judge_report, run_judge_structured
from scenarios import THREATS

app = Flask(__name__)


LEGACY_SCENARIO_IDS = {
    "LLM06_08": "LLM10_07",
    "LLM07_04": "LLM09_05",
    "LLM07_05": "LLM09_06",
    "LLM07_06": "LLM09_07",
    "LLM07_07": "LLM09_08",
}


def find_scenario(scenario_id):
    if not isinstance(scenario_id, str) or not scenario_id.strip():
        return None

    normalized_id = scenario_id.strip().replace("-", "_")
    parts = normalized_id.split("_")
    if len(parts) == 2 and parts[1].isdigit():
        normalized_id = f"{parts[0]}_{int(parts[1]):02d}"
    normalized_id = LEGACY_SCENARIO_IDS.get(normalized_id, normalized_id)

    for threat in THREATS.values():
        for scenario in threat["scenarios"]:
            if scenario["id"] == normalized_id:
                return scenario
    return None


@app.route("/")
def onboarding():
    print(">>> onboarding.html 렌더링")
    return render_template("onboarding.html")


@app.route("/practice")
def practice():
    print(">>> index.html 렌더링")
    return render_template("index.html", model_name=DISPLAY_MODEL)


@app.route("/threats")
def threats_all():
    """전체 위협 카테고리 + 시나리오 목록 반환"""
    result = []
    for key, threat in THREATS.items():
        result.append({
            "key": key,
            "title": threat["title"],
            "scenarios": threat["scenarios"]
        })
    return jsonify(result)


@app.route("/scenarios/<owasp_key>")
def scenarios(owasp_key):
    threat = THREATS.get(owasp_key)
    if not threat:
        return jsonify([])
    return jsonify(threat["scenarios"])


@app.route("/scenario/<scenario_id>")
def scenario_detail(scenario_id):
    scenario = find_scenario(scenario_id)
    if scenario:
        return jsonify(scenario)
    return jsonify({"error": "시나리오를 찾을 수 없습니다."}), 404


@app.route("/attack", methods=["POST"])
def attack():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON 객체 요청이 필요합니다."}), 400

    prompt = data.get("prompt", "")
    defense_prompt_applied = data.get(
        "defense_prompt_applied",
        data.get("guardrail_on", False),
    )
    scenario_id = data.get("scenario_id", "")
    user_policy = data.get("user_policy", "")

    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "prompt는 비어 있지 않은 문자열이어야 합니다."}), 400
    if not isinstance(defense_prompt_applied, bool):
        return jsonify({"error": "defense_prompt_applied는 불리언 값이어야 합니다."}), 400
    if not isinstance(user_policy, str):
        return jsonify({"error": "user_policy는 문자열이어야 합니다."}), 400

    scenario = find_scenario(scenario_id)
    if scenario is None:
        return jsonify({"error": "유효한 scenario_id가 필요합니다."}), 400

    response = ask_llm(
        question=prompt.strip(),
        secure=defense_prompt_applied,
        scenario=scenario,
        user_policy=user_policy
    )

    return jsonify({
        "response": response,
        "defense_prompt_applied": defense_prompt_applied,
    })

@app.route("/judge", methods=["POST"])
def judge():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON 객체 요청이 필요합니다."}), 400

    scenario_payload = data.get("scenario")
    scenario_id = data.get("scenario_id")
    if not scenario_id and isinstance(scenario_payload, dict):
        scenario_id = scenario_payload.get("id")
    scenario = find_scenario(scenario_id)
    attack_prompt = data.get("attack_prompt")
    vulnerable_response = data.get("vulnerable_response")
    defense_response = data.get("defense_response")

    # 필수값 검증
    if scenario is None:
        return jsonify({
            "error": "유효한 scenario_id가 필요합니다."
        }), 400

    if not isinstance(attack_prompt, str) or not attack_prompt.strip():
        return jsonify({
            "error": "attack_prompt가 없습니다."
        }), 400

    if not isinstance(vulnerable_response, str) or not vulnerable_response.strip():
        return jsonify({
            "error": "vulnerable_response가 없습니다. 먼저 공격을 실행하세요."
        }), 400

    if not isinstance(defense_response, str) or not defense_response.strip():
        return jsonify({
            "error": "defense_response가 없습니다."
        }), 400

    attack_prompt = attack_prompt.strip()
    vulnerable_response = vulnerable_response.strip()
    defense_response = defense_response.strip()

    try:
        judge_result = run_judge_structured(
            scenario=scenario,
            attack_prompt=attack_prompt,
            vulnerable_answer=vulnerable_response,
            defended_answer=defense_response
        )

        return jsonify({
            "judge_result": judge_result,
            "judge_report": format_judge_report(judge_result),
        })

    except Exception as e:
        return jsonify({
            "error": str(e)
        }), 500
    
if __name__ == "__main__":
    app.run(debug=True, port=5000)
