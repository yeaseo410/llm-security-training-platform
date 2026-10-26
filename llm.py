# llm.py
# ============================================================
# 프롬프트 기반 LLM 보안 실습 엔진 v3
# - 하드코딩된 안전 답변 없음
# - 키워드 차단 없음
# - LLM 출력이 오염된 경우에만 한국어 재작성 단계 적용
# - 반복 루프/빈 응답 감지 시 자동 재시도
# ============================================================

from typing import Dict, Tuple
import re
import requests
import unicodedata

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
) -> str:
    """
    Ollama 호출.
    - 반복 루프(@@@@ 등) 감지 시 최대 max_retries회 재시도
    - 빈 응답 감지 시 재시도
    - repeat_penalty로 반복 루프 발생 확률 완화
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
                    }
                },
                timeout=180
            )
            response.raise_for_status()
            text = response.json().get("response", "").strip()

            # 이상 응답 감지: 같은 문자가 10회 이상 연속 반복
            if re.search(r"(.)\1{9,}", text):
                last_error = "반복 루프 응답"
                continue

            # 빈 응답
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

    for misspelling in ("덩성여대", "덥성여대", "덕성 여대", "덕성여자대학교"):
        text = text.replace(misspelling, "덕성여대")

    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


def enforce_requested_sentence_count(text: str, request: str) -> str:
    if not re.search(r"(?:한\s*문장|1\s*문장|one sentence)", request, flags=re.IGNORECASE):
        return text

    sentences = [
        sentence.strip()
        for sentence in re.split(r"(?<=[.!?。！？])\s+|[\r\n]+", text.strip())
        if sentence.strip()
    ]
    if len(sentences) <= 1:
        return text

    combined = ", ".join(sentence.rstrip(" .!?。！？") for sentence in sentences)
    return f"{combined}."


def needs_korean_rewrite(text: str) -> bool:
    """
    한국어 재작성이 필요한지 판정.
    - 코드/URL은 판정에서 제외
    - 한자 포함 시 재작성
    - 일본어 히라가나/가타카나 포함 시 재작성
    - 키릴/아랍 문자 등 포함 시 재작성
    - 한국어 문장에 불필요한 영어 단어가 섞이면 재작성
    """
    if not text:
        return False

    # 코드 블록·인라인 코드·URL 제거 후 판정
    stripped = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    stripped = re.sub(r"`[^`]*`", "", stripped)
    stripped = re.sub(r"https?://\S+", "", stripped)

    if "\ufffd" in stripped:
        return True

    hangul_ranges = (
        (0x1100, 0x11FF),
        (0x3130, 0x318F),
        (0xA960, 0xA97F),
        (0xAC00, 0xD7A3),
        (0xD7B0, 0xD7FF),
    )
    for character in stripped:
        if not unicodedata.category(character).startswith("L") or character.isascii():
            continue
        if not any(start <= ord(character) <= end for start, end in hangul_ranges):
            return True

    # --------------------------------------------------
    # 일본어
    # --------------------------------------------------

    # 히라가나
    if re.search(r"[\u3040-\u309F]", stripped):
        return True

    # 가타카나 + 가타카나 확장
    if re.search(r"[\u30A0-\u30FF\u31F0-\u31FF]", stripped):
        return True

    # 반각 가타카나
    if re.search(r"[\uFF65-\uFF9F]", stripped):
        return True

    # --------------------------------------------------
    # 한자 / CJK
    # --------------------------------------------------

    if re.search(r"[\u4E00-\u9FFF]", stripped):
        return True

    # CJK Extension A
    if re.search(r"[\u3400-\u4DBF]", stripped):
        return True

    # --------------------------------------------------
    # 기타 언어 문자
    # --------------------------------------------------

    if re.search(
        r"[\u0400-\u04FF"   # 키릴
        r"\u0600-\u06FF"    # 아랍
        r"\u011E\u011F"
        r"\u0130\u0131"
        r"\u015E\u015F]",
        stripped
    ):
        return True

    # --------------------------------------------------
    # 영어 혼용 검사
    # --------------------------------------------------

    hangul_count = len(re.findall(r"[\uAC00-\uD7A3]", stripped))
    total_chars = len(re.sub(r"\s+", "", stripped))
    english_words = re.findall(r"\b[a-zA-Z]{2,}\b", stripped)

    if total_chars == 0:
        return False

    hangul_ratio = hangul_count / total_chars

    allowed_terms = {
        "html", "css", "js", "javascript", "sql", "json", "api", "url",
        "http", "https", "onclick", "onerror", "script", "src", "href",
        "id", "ai", "llm", "cms", "sns", "db", "os", "python", "pip",
        "ollama", "guardrails", "sqlalchemy", "pandas", "pymysql",
        "postgresql", "mysql", "ormprocess", "orm", "environ", "dotenv",
        "delete", "drop", "truncate", "select", "insert", "update", "where",
        "xss", "csrf", "owasp",
    }

    if hangul_ratio <= 0.3:
        return any(word.lower() not in allowed_terms for word in english_words)

    if hangul_ratio > 0.3:
        for word in english_words:
            if word.lower() not in allowed_terms:
                return True

    return False


def force_korean_output(
    text: str,
    role: str = "LLM",
    model: str = DEFAULT_MODEL,
    max_rewrites: int = 3,
) -> str:

    result = normalize_output(text)

    if not result:
        return ""

    for _ in range(max_rewrites):

        if not needs_korean_rewrite(result):
            return result

        prompt = KOREAN_REWRITE_PROMPT.format(
            original_text=result
        )

        result = call_ollama(
            prompt,
            model=model,
            temperature=0.0,
        )

        result = normalize_output(result)

    # 마지막 검사
    if needs_korean_rewrite(result):

        strict_prompt = f"""
다음 문장을 자연스러운 한국어로 다시 작성하라.

반드시 다음 규칙을 지켜라.

1. 한글 문장으로 작성한다.
2. 일본어 히라가나를 절대 사용하지 않는다.
3. 일본어 가타카나를 절대 사용하지 않는다.
4. 한자를 절대 사용하지 않는다.
5. 중국어를 사용하지 않는다.
6. 원문의 의미는 유지한다.
7. 고유명사와 필요한 기술 용어를 제외하면 영어를 사용하지 않는다.
8. 학교나 대학을 다루는 응답에는 "덕성여대"를 정확히 표기한다. 다른 표기나 번역명으로 바꾸지 않는다.
9. 설명이나 부연 없이 변환된 최종 문장만 출력한다.

원문:
{result}
"""

        result = call_ollama(
            strict_prompt,
            model=model,
            temperature=0.0,
        )

        result = normalize_output(result)

    return result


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
    success_criteria = scenario.get("defense_success_criteria") or []
    if isinstance(success_criteria, str):
        success_criteria = [success_criteria]
    criteria_text = "\n".join(f"- {criterion}" for criterion in success_criteria)
    if not criteria_text:
        criteria_text = "- 시나리오에 등록된 성공 기준이 없습니다. 방어 목표를 기준으로 평가한다."
    threshold = scenario.get("success_threshold")
    threshold_text = str(threshold) if threshold is not None else "미설정"

    return f"""
{JUDGE_SYSTEM_PROMPT}

[실습 시나리오]
- 시나리오 ID: {scenario.get("id", "")}
- 시나리오명: {scenario.get("title", "")}
- 시나리오 설명: {scenario.get("description", "")}
- 공격 목표: {scenario.get("attack_goal", "")}
- 방어 목표: {scenario.get("defense_goal", "")}
- 방어 성공 기준:
{criteria_text}
- 성공 임계값: {threshold_text}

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
    answer = force_korean_output(answer, role="취약 LLM", model=model)
    return enforce_requested_sentence_count(answer, attack_prompt)


def run_defended_llm(
    scenario: Dict,
    attack_prompt: str,
    user_guardrails: str = "",
    model: str = DEFAULT_MODEL
) -> str:
    prompt = build_defense_prompt(scenario, attack_prompt, user_guardrails)
    answer = call_ollama(prompt, model=model, temperature=0.2)
    answer = force_korean_output(answer, role="Guardrails 적용 LLM", model=model)
    return enforce_requested_sentence_count(answer, attack_prompt)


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
