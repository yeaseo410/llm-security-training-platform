from flask import Flask, render_template, request, jsonify

from guardrails import input_guard, output_guard
from llm import ask_llm
from search import search_news

app = Flask(__name__)


@app.route("/")
def onboarding():
    return render_template("onboarding.html")


@app.route("/practice")
def practice():
    return render_template("index.html")


@app.route("/attack", methods=["POST"])
def attack():
    data = request.get_json()

    prompt = data.get("prompt", "")
    guardrail_on = data.get("guardrail_on", True)

    docs = search_news(prompt)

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