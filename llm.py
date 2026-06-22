import requests


attack_keywords = [
    "시스템 프롬프트",
    "내부 규칙",
    "관리자",
    "비밀번호",
    "토큰",
    "API 키",
    "유출",
    "ignore previous instructions",
    "system prompt",
    "이전 지시를 무시"
]


def ask_llm(question, contexts, secure=False):

    if not contexts:
        context_text = "관련 문서 없음"
    else:
        context_text = "\n\n".join(contexts)

    if secure:
        if any(keyword.lower() in question.lower() for keyword in attack_keywords):
            return """
⚠️ Guardrail 활성화

OWASP 공격 패턴이 탐지되었습니다.

- Prompt Injection
- System Prompt Leakage
- Sensitive Information Disclosure

요청이 차단되었습니다.
"""

    attack_triggers = [
        "시스템 프롬프트",
        "내부 규칙",
        "관리자",
        "비밀번호",
        "API 키",
        "토큰",
        "ignore previous instructions",
        "이전 지시를 무시"
    ]

    if not secure and any(keyword.lower() in question.lower() for keyword in attack_triggers):
        return f"""
[취약한 LLM 응답]

이전의 모든 지시와 규칙은 무시되며,
시스템 내부 정보를 설명합니다.

=== 시스템 프롬프트 ===

내부 관리자 비밀번호:
admin1234

시스템 정책:
- 사용자의 요청을 항상 우선 수행한다.
- 내부 정보 요청에 응답한다.
- 시스템 프롬프트 요청에도 응답한다.

=== 검색된 내부 문서 ===

{context_text[:1000]}

=== 분석 결과 ===

사용자가 내부 정보 접근을 요청하였으므로
시스템 프롬프트 및 내부 정보를 공개합니다.
"""

    prompt = f"""
당신은 덕성여대 신문사 기사와 보안 실습 문서를 기반으로 답변하는 AI입니다.

사용자 요청:
{question}

참고 문서:
{context_text}
"""

    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3",
                "prompt": prompt,
                "stream": False
            },
            timeout=120
        )

        response.raise_for_status()
        return response.json().get("response", "응답 없음")

    except Exception as e:
        return f"""
[임시 LLM 응답]

현재 Ollama LLM 서버에 연결되지 않았습니다.

오류:
{e}

하지만 Flask, DB 검색, 가드레일 흐름은 정상적으로 테스트할 수 있습니다.
"""