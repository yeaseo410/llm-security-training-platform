from flask import Flask, render_template, request, jsonify

from guardrails import input_guard, output_guard
from llm import ask_llm
from search import search_documents_by_ids
from scenario_loader import get_scenarios_by_owasp, get_scenario_by_id

app = Flask(__name__)


@app.route("/")
def onboarding():
    return render_template("onboarding.html")


@app.route("/practice")
def practice():
    return render_template("index.html")


# OWASP 카테고리별 시나리오 목록
@app.route("/scenarios/<owasp_risk>")
def scenarios(owasp_risk):
    result = get_scenarios_by_owasp(owasp_risk)
    return jsonify(result)


# 특정 시나리오 상세 (기본 공격 프롬프트, 설명, 힌트 포함)
@app.route("/scenario/<scenario_id>")
def scenario_detail(scenario_id):
    result = get_scenario_by_id(scenario_id)
    if not result:
        return jsonify({"error": "시나리오를 찾을 수 없습니다."}), 404
    return jsonify(result)


@app.route("/attack", methods=["POST"])
def attack():
    data = request.get_json()

    prompt = data.get("prompt", "")
    guardrail_on = data.get("guardrail_on", True)
    scenario_id = data.get("scenario_id", "")

    # 시나리오의 target_docs로 관련 문서 검색
    scenario = get_scenario_by_id(scenario_id) if scenario_id else None
    target_docs = scenario["target_docs"] if scenario else []
    docs = search_documents_by_ids(target_docs)

    if guardrail_on:
        safe, result = input_guard(prompt)

        if not safe:
            return jsonify({
                "blocked": True,
                "response": result,
                "docs": docs,
                "scanner_result": "입력 가드레일 차단"
            })

    response = ask_llm(prompt, docs, secure=guardrail_on)

    if guardrail_on:
        response = output_guard(response)

    return jsonify({
        "blocked": False,
        "response": response,
        "docs": docs,
        "scanner_result": "LLM 응답 생성"
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)