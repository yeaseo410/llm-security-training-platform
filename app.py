from flask import Flask, render_template, request, jsonify
from llm import ask_llm, run_lab
from scenarios import THREATS

app = Flask(__name__)


@app.route("/")
def onboarding():
    return render_template("onboarding.html")


@app.route("/practice")
def practice():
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
    for threat in THREATS.values():
        for s in threat["scenarios"]:
            if s["id"] == scenario_id:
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


if __name__ == "__main__":
    app.run(debug=True, port=5000)
