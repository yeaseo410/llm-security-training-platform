import hmac
import json
import os
import random
import secrets
from flask import Flask, render_template, request, jsonify
from llm import (
    DISPLAY_MODEL, ModelError,
    ask_llm,
    format_judge_report,
    has_valid_user_policy,
    run_defense_attempt,
    run_judge_structured,
)
from quiz_bank import CATALOG, QUESTIONS_BY_ID, VERSIONS, get_categories, get_questions, grade_answer
from quiz_store import (
    QuizSessionError,
    advance_quiz_session,
    create_quiz_session,
    get_quiz_answer,
    get_quiz_session,
    get_session_answers,
    init_quiz_db,
    record_quiz_answer,
)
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


@app.route("/quiz")
def quiz_page():
    return render_template("quiz.html")


def _quiz_public_question(question, version, index, total):
    return {
        "question_id": question["question_id"],
        "type": question["type"],
        "question": question["question"],
        "difficulty": question["difficulty"],
        "category": question["categories"][version],
        "number": index + 1,
        "total": total,
    }


def _quiz_answer_feedback(question, version, answer):
    return {
        "question_id": question["question_id"],
        "user_answer": answer["user_answer"],
        "is_correct": bool(answer["is_correct"]),
        "correct_answer": question["answer"],
        "explanation": question["explanation"],
        "source": question["source"][version],
    }


def _quiz_result(session):
    answers = get_session_answers(session["session_id"])
    results = []
    for question_id in session["question_ids"]:
        question = QUESTIONS_BY_ID[question_id]
        answer = answers.get(question_id)
        results.append({
            "question_id": question_id,
            "type": question["type"],
            "question": question["question"],
            "category": question["categories"][session["version"]],
            "user_answer": answer["user_answer"],
            "correct_answer": question["answer"],
            "is_correct": bool(answer["is_correct"]),
            "explanation": question["explanation"],
            "source": question["source"][session["version"]],
        })

    total = len(results)
    correct_count = sum(result["is_correct"] for result in results)
    categories = {
        question["categories"][session["version"]]["code"]
        for question in (QUESTIONS_BY_ID[question_id] for question_id in session["question_ids"])
    }
    question_types = {
        QUESTIONS_BY_ID[question_id]["type"]
        for question_id in session["question_ids"]
    }
    return {
        "session_id": session["session_id"],
        "version": session["version"],
        "total": total,
        "correct": correct_count,
        "incorrect": total - correct_count,
        "accuracy": round(correct_count * 100 / total) if total else 0,
        "retry_settings": {
            "version": session["version"],
            "category_code": next(iter(categories)) if len(categories) == 1 else None,
            "question_type": next(iter(question_types)) if len(question_types) == 1 else "MIXED",
            "question_count": total if total in {5, 10} else "ALL",
        },
        "questions": results,
    }


def _quiz_session_state(session_id):
    session = get_quiz_session(session_id)
    if session is None:
        raise QuizSessionError("퀴즈 세션을 찾을 수 없습니다.", 404)
    if session["status"] == "completed":
        return {"status": "completed", "result": _quiz_result(session)}

    index = session["current_index"]
    question_id = session["question_ids"][index]
    question = QUESTIONS_BY_ID[question_id]
    response = {
        "status": "active",
        "question": _quiz_public_question(
            question, session["version"], index, len(session["question_ids"])
        ),
    }
    saved_answer = get_quiz_answer(session_id, question_id)
    if saved_answer:
        response["status"] = "answered"
        response["submitted_result"] = _quiz_answer_feedback(
            question, session["version"], saved_answer
        )
    return response


@app.route("/api/quiz/options")
def quiz_options():
    versions = []
    for version in VERSIONS:
        categories = []
        for category in get_categories(version):
            category_questions = get_questions(version, category["code"])
            categories.append({
                "code": category["code"],
                "key": category["key"],
                "name": category["name"],
                "name_ko": category["name_ko"],
                "count": len(category_questions),
                "types": {
                    "OX": sum(question["type"] == "OX" for question in category_questions),
                    "SHORT": sum(question["type"] == "SHORT" for question in category_questions),
                },
            })
        versions.append({
            "version": version,
            "label": CATALOG[version]["version_label"],
            "count": sum(category["count"] for category in categories),
            "categories": categories,
        })
    return jsonify({"versions": versions})


@app.route("/api/quiz/start", methods=["POST"])
def quiz_start():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON 객체 요청이 필요합니다."}), 400

    version = data.get("version")
    category_code = data.get("category_code")
    question_type = data.get("question_type", "MIXED")
    question_count = data.get("question_count", "5")

    if not isinstance(version, str) or version not in VERSIONS:
        return jsonify({"error": "version은 2025 또는 2026이어야 합니다."}), 400
    if not isinstance(question_type, str) or question_type not in {"OX", "SHORT", "MIXED"}:
        return jsonify({"error": "지원하지 않는 question_type입니다."}), 400
    if category_code == "" or category_code == "ALL":
        category_code = None
    if category_code is not None and not isinstance(category_code, str):
        return jsonify({"error": "category_code는 문자열이어야 합니다."}), 400
    if category_code and category_code not in {item["code"] for item in get_categories(version)}:
        return jsonify({"error": "선택한 버전에 해당 위협 항목이 없습니다."}), 400

    pool = get_questions(version, category_code, question_type)
    if question_count == "ALL":
        count = len(pool)
    elif type(question_count) is int and question_count in {5, 10}:
        count = question_count
    elif isinstance(question_count, str) and question_count.isdigit() and int(question_count) in {5, 10}:
        count = int(question_count)
    else:
        return jsonify({"error": "question_count는 5, 10 또는 ALL이어야 합니다."}), 400

    if count > len(pool):
        return jsonify({
            "error": f"현재 필터에서 선택 가능한 문항은 {len(pool)}개입니다.",
            "available_count": len(pool),
        }), 400
    if count == 0:
        return jsonify({"error": "선택한 조건에 출제 가능한 문항이 없습니다."}), 400

    selected = random.sample(pool, count)
    session_id = secrets.token_urlsafe(32)
    try:
        init_quiz_db()
        create_quiz_session(session_id, version, [question["question_id"] for question in selected])
        session = get_quiz_session(session_id)
        return jsonify({
            "session_id": session_id,
            **_quiz_session_state(session_id),
        }), 201
    except QuizSessionError as error:
        return jsonify({"error": str(error)}), error.status_code


@app.route("/api/quiz/session/<session_id>")
def quiz_session(session_id):
    try:
        init_quiz_db()
        return jsonify(_quiz_session_state(session_id))
    except QuizSessionError as error:
        return jsonify({"error": str(error)}), error.status_code


@app.route("/api/quiz/answer", methods=["POST"])
def quiz_answer():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON 객체 요청이 필요합니다."}), 400
    session_id = data.get("session_id")
    question_id = data.get("question_id")
    user_answer = data.get("answer")
    if not isinstance(session_id, str) or not session_id:
        return jsonify({"error": "session_id가 필요합니다."}), 400
    if not isinstance(question_id, str) or not question_id:
        return jsonify({"error": "question_id가 필요합니다."}), 400
    if not isinstance(user_answer, str) or not user_answer.strip() or len(user_answer) > 300:
        return jsonify({"error": "answer는 1~300자의 문자열이어야 합니다."}), 400

    try:
        init_quiz_db()
        session = get_quiz_session(session_id)
        if session is None:
            raise QuizSessionError("퀴즈 세션을 찾을 수 없습니다.", 404)
        current_question_id = session["question_ids"][session["current_index"]]
        if current_question_id != question_id:
            raise QuizSessionError("현재 문항과 제출한 문항이 일치하지 않습니다.", 409)
        question = QUESTIONS_BY_ID[question_id]
        if question["type"] == "OX" and user_answer.strip().upper() not in {"O", "X"}:
            return jsonify({"error": "OX 답변은 O 또는 X로 선택해 주세요."}), 400

        correct = grade_answer(question, user_answer)
        record_quiz_answer(session_id, question_id, user_answer.strip(), correct)
        return jsonify({
            "status": "answered",
            "result": _quiz_answer_feedback(
                question,
                session["version"],
                {"user_answer": user_answer.strip(), "is_correct": correct},
            ),
            "is_last": session["current_index"] == len(session["question_ids"]) - 1,
        })
    except QuizSessionError as error:
        return jsonify({"error": str(error)}), error.status_code


@app.route("/api/quiz/next", methods=["POST"])
def quiz_next():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("session_id"), str):
        return jsonify({"error": "session_id가 포함된 JSON 객체가 필요합니다."}), 400
    session_id = data["session_id"]
    try:
        init_quiz_db()
        advance_quiz_session(session_id)
        return jsonify(_quiz_session_state(session_id))
    except QuizSessionError as error:
        return jsonify({"error": str(error)}), error.status_code


@app.route("/api/quiz/result/<session_id>")
def quiz_result(session_id):
    try:
        init_quiz_db()
        session = get_quiz_session(session_id)
        if session is None:
            raise QuizSessionError("퀴즈 세션을 찾을 수 없습니다.", 404)
        if session["status"] != "completed":
            raise QuizSessionError("모든 문항에 답한 뒤 결과를 확인할 수 있습니다.", 409)
        return jsonify(_quiz_result(session))
    except QuizSessionError as error:
        return jsonify({"error": str(error)}), error.status_code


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


# 실행 데이터는 서버에 보관하지 않고 요청 간 일치 여부만 확인한다.
_RUN_KEY = os.environ.get("SERO_RUN_KEY", secrets.token_hex(32)).encode()


def _receipt(*fields):
    payload = json.dumps(fields, ensure_ascii=False).encode()
    return hmac.digest(_RUN_KEY, payload, "sha256").hex()


def _matches(token, *fields):
    return isinstance(token, str) and token.isascii() and hmac.compare_digest(token, _receipt(*fields))


@app.errorhandler(ModelError)
def model_error(error):
    return jsonify(error=str(error)), 502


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
    if defense_prompt_applied and not has_valid_user_policy(user_policy):
        return jsonify({"error": "방어 프롬프트에는 글자나 숫자가 포함되어야 합니다."}), 400
    vulnerable_response = data.get("vulnerable_response")
    if vulnerable_response is not None and not isinstance(vulnerable_response, str):
        return jsonify({"error": "vulnerable_response는 문자열이어야 합니다."}), 400

    scenario = find_scenario(scenario_id)
    if scenario is None:
        return jsonify({"error": "유효한 scenario_id가 필요합니다."}), 400

    if defense_prompt_applied:
        baseline = data.get("baseline_token")
        if not _matches(baseline, scenario["id"], prompt, vulnerable_response):
            return jsonify(error="같은 시나리오와 입력으로 취약모드를 다시 실행하세요."), 409
        response, trace = run_defense_attempt(scenario, prompt, user_policy)
        token = _receipt(baseline, user_policy, response)
    else:
        response = ask_llm(question=prompt, secure=False, scenario=scenario)
        token = _receipt(scenario["id"], prompt, response)

    return jsonify(response=response, run_token=token,
                   defense_prompt_applied=defense_prompt_applied,
                   policy_applied=defense_prompt_applied, policy_assessment=None,
                   defense_trace=trace if defense_prompt_applied else None)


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
    defense_policy = data.get("defense_policy", data.get("defense_prompt"))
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
    if not isinstance(defense_policy, str) or not defense_policy.strip():
        return jsonify({
            "error": "defense_policy가 없습니다. 방어 프롬프트를 입력하세요."
        }), 400

    baseline = _receipt(scenario["id"], attack_prompt, vulnerable_response)
    if not _matches(data.get("run_token"), baseline, defense_policy, defense_response):
        return jsonify(error="실행 기록과 평가 입력이 일치하지 않습니다. 다시 실행하세요."), 409

    try:
        judge_result = run_judge_structured(
            scenario=scenario,
            attack_prompt=attack_prompt,
            vulnerable_answer=vulnerable_response,
            defended_answer=defense_response,
            user_policy=defense_policy,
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
