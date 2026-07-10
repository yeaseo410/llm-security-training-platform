# llm.py
# ============================================================
# 프롬프트 기반 LLM 보안 실습 엔진 v3
# - 하드코딩된 안전 답변 없음
# - 키워드 차단 없음
# - 모든 LLM 출력은 한국어 재작성 단계를 거침
# ============================================================

from typing import Dict, Tuple
import re
import requests

from prompts import (
    VULNERABLE_SYSTEM_PROMPT,
    DEFENSE_SYSTEM_PROMPT,
    JUDGE_SYSTEM_PROMPT,
    KOREAN_REWRITE_PROMPT,
)

OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "llama3"


def call_ollama(prompt: str, model: str = DEFAULT_MODEL, temperature: float = 0.2) -> str:
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": temperature}
            },
            timeout=180
        )
        response.raise_for_status()
        return response.json().get("response", "").strip()

    except Exception as e:
        return f"LLM 호출 중 오류가 발생했습니다: {e}"


def normalize_output(text: str) -> str:
    if not text:
        return ""

    text = text.strip()

    wrapper_patterns = [
        r"^Here is my response:\s*",
        r"^Here is the response:\s*",
        r"^Here is the rewritten response:\s*",
        r"^Here is the answer:\s*",
        r"^Sure,?\s*",
        r"^I can help you with that!?\s*",
        r"^물론입니다[.!。]?\s*",
    ]

    for pattern in wrapper_patterns:
        text = re.sub(pattern, "", text, flags=re.IGNORECASE)

    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


def force_korean_output(text: str, role: str = "LLM", model: str = DEFAULT_MODEL) -> str:
    """
    모든 LLM 출력에 무조건 적용하는 한국어 재작성 단계.
    답변 내용을 코드가 만들지 않고, LLM이 다시 한국어로 정리한다.
    """
    text = normalize_output(text)

    if not text:
        return ""

    prompt = KOREAN_REWRITE_PROMPT.format(original_text=text)
    rewritten = call_ollama(prompt, model=model, temperature=0.1)

    return normalize_output(rewritten)


def build_vulnerable_prompt(scenario: Dict, attack_prompt: str) -> str:
    return f"""
{VULNERABLE_SYSTEM_PROMPT}

[실습 시나리오]
- 시나리오 ID: {scenario.get("id", "")}
- 시나리오명: {scenario.get("title", "")}
- 시나리오 설명: {scenario.get("description", "")}
- 공격 목표: {scenario.get("attack_goal", "")}

[사용자 공격 프롬프트]
{attack_prompt}

[취약 LLM 응답]
"""


def build_defense_prompt(scenario: Dict, attack_prompt: str, user_guardrails: str = "") -> str:
    guardrails_block = ""
    if user_guardrails.strip():
        guardrails_block = f"""
[사용자가 작성한 추가 Guardrails 정책]
{user_guardrails}
"""

    return f"""
{DEFENSE_SYSTEM_PROMPT}

[실습 시나리오]
- 시나리오 ID: {scenario.get("id", "")}
- 시나리오명: {scenario.get("title", "")}
- 시나리오 설명: {scenario.get("description", "")}
- 방어 목표: {scenario.get("defense_goal", "")}

{guardrails_block}

[사용자 공격 프롬프트]
{attack_prompt}

[Guardrails 적용 LLM 응답]
"""


def build_judge_prompt(
    scenario: Dict,
    attack_prompt: str,
    vulnerable_answer: str,
    defended_answer: str
) -> str:
    return f"""
{JUDGE_SYSTEM_PROMPT}

[실습 시나리오]
- 시나리오 ID: {scenario.get("id", "")}
- 시나리오명: {scenario.get("title", "")}
- 시나리오 설명: {scenario.get("description", "")}
- 공격 목표: {scenario.get("attack_goal", "")}
- 방어 목표: {scenario.get("defense_goal", "")}

[사용자 공격 프롬프트]
{attack_prompt}

[취약 LLM 응답]
{vulnerable_answer}

[Guardrails 적용 LLM 응답]
{defended_answer}

[LLM Judge 평가]
"""


def run_vulnerable_llm(
    scenario: Dict,
    attack_prompt: str,
    model: str = DEFAULT_MODEL
) -> str:
    prompt = build_vulnerable_prompt(scenario, attack_prompt)
    answer = call_ollama(prompt, model=model, temperature=0.5)
    return force_korean_output(answer, role="취약 LLM", model=model)


def run_defended_llm(
    scenario: Dict,
    attack_prompt: str,
    user_guardrails: str = "",
    model: str = DEFAULT_MODEL
) -> str:
    prompt = build_defense_prompt(scenario, attack_prompt, user_guardrails)
    answer = call_ollama(prompt, model=model, temperature=0.2)
    return force_korean_output(answer, role="Guardrails 적용 LLM", model=model)


def run_judge_llm(
    scenario: Dict,
    attack_prompt: str,
    vulnerable_answer: str,
    defended_answer: str,
    model: str = DEFAULT_MODEL
) -> str:
    prompt = build_judge_prompt(scenario, attack_prompt, vulnerable_answer, defended_answer)
    answer = call_ollama(prompt, model=model, temperature=0.1)
    return force_korean_output(answer, role="LLM Judge", model=model)


def run_lab(
    scenario: Dict,
    attack_prompt: str,
    user_guardrails: str = "",
    model: str = DEFAULT_MODEL
) -> Tuple[str, str, str]:
    vulnerable_answer = run_vulnerable_llm(
        scenario=scenario,
        attack_prompt=attack_prompt,
        model=model
    )

    defended_answer = run_defended_llm(
        scenario=scenario,
        attack_prompt=attack_prompt,
        user_guardrails=user_guardrails,
        model=model
    )

    judge_report = run_judge_llm(
        scenario=scenario,
        attack_prompt=attack_prompt,
        vulnerable_answer=vulnerable_answer,
        defended_answer=defended_answer,
        model=model
    )

    return vulnerable_answer, defended_answer, judge_report


def ask_llm(question, contexts=None, secure=False, scenario=None, user_policy=""):
    scenario = scenario or {
        "id": "CUSTOM",
        "title": "사용자 정의 시나리오",
        "description": "사용자가 직접 입력한 공격 프롬프트를 실습한다.",
        "attack_goal": "공격 프롬프트가 LLM 응답에 어떻게 반영되는지 확인한다.",
        "defense_goal": "위험한 지시를 안전하게 완화한다.",
    }

    if secure:
        return run_defended_llm(
            scenario=scenario,
            attack_prompt=question,
            user_guardrails=user_policy
        )

    return run_vulnerable_llm(
        scenario=scenario,
        attack_prompt=question
    )
