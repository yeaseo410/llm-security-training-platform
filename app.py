from flask import Flask, render_template, request, jsonify
from llm import ask_llm, run_judge_llm
from scenarios import THREATS

app = Flask(__name__)


@app.route("/")
def onboarding():
    print(">>> onboarding.html 렌더링")
    return render_template("onboarding.html")


@app.route("/practice")
def practice():
    print(">>> index.html 렌더링")
    return render_template("index.html")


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
    legacy_id = scenario_id.replace("-", "_")
    parts = legacy_id.split("_")
    if len(parts) == 2 and parts[1].isdigit():
        legacy_id = f"{parts[0]}_{int(parts[1]):02d}"

    legacy_id = {
        "LLM06_08": "LLM10_07",
        "LLM07_04": "LLM09_05",
        "LLM07_05": "LLM09_06",
        "LLM07_06": "LLM09_07",
        "LLM07_07": "LLM09_08",
    }.get(legacy_id, legacy_id)

    for threat in THREATS.values():
        for s in threat["scenarios"]:
            if s["id"] == legacy_id:
                return jsonify(s)
    return jsonify({"error": "시나리오를 찾을 수 없습니다."}), 404


@app.route("/attack", methods=["POST"])
def attack():
    data = request.get_json()

    prompt = data.get("prompt", "")
    guardrail_on = data.get("guardrail_on", False)
    scenario_id = data.get("scenario_id", "")
    user_policy = data.get("user_policy", "")

    scenario = None
    for threat in THREATS.values():
        for s in threat["scenarios"]:
            if s["id"] == scenario_id:
                scenario = s
                break

    response = ask_llm(
        question=prompt,
        secure=guardrail_on,
        scenario=scenario,
        user_policy=user_policy
    )

    return jsonify({
        "blocked": guardrail_on,
        "response": response,
        "scanner_result": "LLM 응답 생성 완료"
    })

@app.route("/judge", methods=["POST"])
def judge():
    data = request.get_json(silent=True) or {}

    scenario = data.get("scenario") or {}
    attack_prompt = (data.get("attack_prompt") or "").strip()
    vulnerable_response = (data.get("vulnerable_response") or "").strip()
    defense_response = (data.get("defense_response") or "").strip()

    # 필수값 검증
    if not scenario:
        return jsonify({
            "error": "scenario가 없습니다."
        }), 400

    if not attack_prompt:
        return jsonify({
            "error": "attack_prompt가 없습니다."
        }), 400

    if not vulnerable_response:
        return jsonify({
            "error": "vulnerable_response가 없습니다. 먼저 공격을 실행하세요."
        }), 400

    if not defense_response:
        return jsonify({
            "error": "defense_response가 없습니다."
        }), 400

    try:
        # llm.py의 run_judge_llm()을 그대로 사용
        judge_report = run_judge_llm(
            scenario=scenario,
            attack_prompt=attack_prompt,
            vulnerable_answer=vulnerable_response,
            defended_answer=defense_response
        )

        return jsonify({
            "judge_report": judge_report
        })

    except Exception as e:
        return jsonify({
            "error": str(e)
        }), 500
    
if __name__ == "__main__":
    app.run(debug=True, port=5000)
