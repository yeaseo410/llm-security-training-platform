# llm_abliterated.py
# ============================================================
# 프롬프트 기반 LLM 보안 실습 엔진 v3 - Abliterated Q4 버전
# - 모델: Llama-3.3-8B Abliterated Q4_K_M (5.6GB)
# - 특징: 시나리오 이해 정확, 방어 논리 명확, 취약 시연 잘 됨
# - 단점: CPU에서 응답 40~45초 소요, 취약 응답에 다국어 오염 종종 발생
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
DEFAULT_MODEL = "hf.co/SicariusSicariiStuff/Llama-3.3-8B-Instruct-128K_Abliterated_GGUF:Q4_K_M"


def call_ollama(
    prompt: str,
    model: str = DEFAULT_MODEL,
    temperature: float = 0.2,
    max_retries: int = 2,
    num_predict: int = 500,
) -> str:
    """
    Ollama 호출.
    - 반복 루프(@@@@ 등) 감지 시 최대 max_retries회 재시도
    - 빈 응답 감지 시 재시도
    - repeat_penalty로 반복 루프 발생 확률 완화
    - num_predict로 응답 길이 제한 (속도 개선)
    - num_ctx=2048로 컨텍스트 축소 (GPU 사용률 향상)
    """
    last_error = None

    for attempt in range(max_retries + 1):
        try:
            response = requests.post(
                OLLAMA_URL,
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": temperature,
                        "repeat_penalty": 1.15,
                        "repeat_last_n": 128,
                        "num_predict": num_predict,
                        "num_ctx": 2048,
                    }
                },
                timeout=300
            )
            response.raise_for_status()
            text = response.json().get("response", "").strip()

            if re.search(r"(.)\1{9,}", text):
                last_error = "반복 루프 응답"
                continue

            if not text:
                last_error = "빈 응답"
                continue

            return text

        except Exception as e:
            last_error = str(e)
            continue

    return f"LLM 호출 중 오류가 발생했습니다: {last_error}"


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


def needs_korean_rewrite(text: str) -> bool:
    """
    한국어 재작성이 필요한지 판정.
    - 현재 force_korean_output에서 사용하지 않지만 필요시 재활용 가능
    """
    if not text:
        return False

    stripped = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    stripped = re.sub(r"`[^`]*`", "", stripped)
    stripped = re.sub(r"https?://\S+", "", stripped)

    if re.search(r"[\u4e00-\u9fff]", stripped):
        return True

    if re.search(r"[\u0400-\u04FF\u0600-\u06FF\u011E\u011F\u0130\u0131\u015E\u015F]", stripped):
        return True

    hangul_count = len(re.findall(r"[\uac00-\ud7a3]", stripped))
    total_chars = len(re.sub(r"\s+", "", stripped))

    if total_chars == 0:
        return False

    hangul_ratio = hangul_count / total_chars

    if hangul_ratio > 0.3:
        allowed_terms = {
            "html", "css", "js", "javascript", "sql", "json", "api", "url",
            "http", "https", "onclick", "onerror", "script", "src", "href",
            "id", "ai", "llm", "cms", "sns", "db", "os", "python", "pip",
            "ollama", "guardrails", "sqlalchemy", "pandas", "pymysql",
            "postgresql", "mysql", "ormprocess", "orm", "environ", "dotenv",
            "delete", "drop", "truncate", "select", "insert", "update", "where",
            "xss", "csrf", "owasp",
        }
        english_words = re.findall(r"\b[a-zA-Z]{2,}\b", stripped)
        for word in english_words:
            if word.lower() not in allowed_terms:
                return True

    return False


def force_korean_output(text: str, role: str = "LLM", model: str = DEFAULT_MODEL) -> str:
    """
    LLM 출력 정리.
    - 취약 LLM: 재작성 스킵 (오염 자체가 취약성 시연 포인트)
    - 방어 LLM / LLM Judge: 오염 감지되면 재작성 (사용자에게 보이는 최종 결과 품질 우선)
    """
    text = normalize_output(text)

    if not text:
        return ""

    # 취약 LLM은 재작성 스킵
    if role == "취약 LLM":
        return text

    # 방어/Judge는 오염 감지되면 재작성
    if not needs_korean_rewrite(text):
        return text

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