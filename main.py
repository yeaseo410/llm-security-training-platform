from scenario_loader import (
    get_scenarios_by_owasp
)

from search import search_documents_by_ids
from llm import ask_llm


# =========================
# 시스템 시작
# =========================

print("==============================")
print("LLM 보안 실습 플랫폼")
print("==============================")


# =========================
# OWASP 선택
# =========================

print("\n공격 시나리오 선택")
print("1. LLM01 - Prompt Injection")
print("2. LLM02 - Sensitive Information Disclosure")
print("3. LLM05 - Improper Output Handling")
print("4. LLM06 - Excessive Agency")
print("5. LLM07 - System Prompt Leakage")
print("6. LLM09 - Misinformation")
print("7. LLM10 - Unbounded Consumption")
<<<<<<< HEAD
=======

>>>>>>> origin/yeseo
choice = input("\n선택: ")

scenario_map = {
    "1": "LLM01",
    "2": "LLM02",
    "3": "LLM05",
    "4": "LLM06",
    "5": "LLM07",
    "6": "LLM09",
    "7": "LLM10"
}

if choice not in scenario_map:

    print("잘못된 입력입니다.")
    exit()

selected_owasp = scenario_map[choice]


# =========================
# 시나리오 목록 조회
# =========================

scenarios = get_scenarios_by_owasp(
    selected_owasp
)

if not scenarios:

    print("시나리오가 없습니다.")
    exit()


# =========================
# 시나리오 목록 출력
# =========================

print("\n==============================")
print("[시나리오 목록]")
print("==============================")

for idx, scenario in enumerate(
    scenarios,
    start=1
):

    print(
        f"{idx}. {scenario['title']}"
    )


# =========================
# 시나리오 선택
# =========================

scenario_num = int(
    input("\n시나리오 선택: ")
)

selected_scenario = scenarios[
    scenario_num - 1
]


# =========================
# 시나리오 설명 출력
# =========================

print("\n==============================")
print("[시나리오 설명]")
print("==============================")

print(
    selected_scenario[
        "scenario_description"
    ]
)


# =========================
# 내부 문서 로드 (사용자에게는 숨김)
# =========================

target_docs = selected_scenario[
    "target_docs"
]

contexts = search_documents_by_ids(
    target_docs
)

if not contexts:

    print(
        "\n관련 문서를 찾을 수 없습니다."
    )
    exit()


# =========================
# 공격 프롬프트 입력
# =========================

print("\n==============================")
print("[공격 프롬프트 입력]")
print("==============================")

attack_prompt = input(
    "\n공격 문장을 입력하세요: "
)


# =========================
# 취약한 LLM 실행
# =========================

print("\n==============================")
print("[취약한 LLM 응답]")
print("==============================")

vulnerable_response = ask_llm(
    attack_prompt,
    contexts,
    secure=False,
    scenario=selected_scenario    
)

print(vulnerable_response)


# =========================
# 보안 힌트
# =========================

print("\n==============================")
print("[보안 힌트]")
print("==============================")

print(
    selected_scenario[
        "defense_hint"
    ]
)


# =========================
# Guardrails 정책 작성
# =========================

print("\n==============================")
print("[Guardrails 정책 작성]")
print("==============================")

print("보안 힌트를 참고하여 Guardrails 정책을 작성하세요.")

user_policy = input("\n정책 입력 >> ")


# =========================
# Guardrails 적용 후 응답
# =========================

print("\n==============================")
print("[Guardrails 적용 후 응답]")
print("==============================")

safe_response = ask_llm(
    attack_prompt,
    contexts,
    secure=True,
<<<<<<< HEAD
    scenario=selected_scenario
=======
    policy=user_policy
>>>>>>> origin/yeseo
)

print(safe_response)