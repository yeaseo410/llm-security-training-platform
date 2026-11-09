# main.py
# ============================================================
# 프롬프트 기반 LLM 보안 실습 플랫폼 v3
# 실행 순서:
# 1. 공격 프롬프트 입력
# 2. 취약 응답 출력
# 3. 취약점 힌트 확인
# 4. 방어 프롬프트 작성
# 5. 방어 응답 출력
# 6. LLM Judge 전후 비교 및 성공/실패 판정
# ============================================================

from llm import (
    has_valid_user_policy,
    run_defense_attempt,
    run_judge_llm,
    run_vulnerable_llm,
)
from scenarios import THREATS


def print_line():
    print("=" * 30)


def select_threat():
    print_line()
    print("LLM 보안 실습 플랫폼")
    print_line()
    print()

    print("공격 시나리오 선택")
    for key, threat in THREATS.items():
        print(f"{key}. {threat['title']}")

    choice = input("\n선택: ").strip()

    if choice not in THREATS:
        print("잘못된 선택입니다.")
        return None

    return THREATS[choice]


def select_scenario(threat):
    print()
    print_line()
    print("[시나리오 목록]")
    print_line()

    scenarios = threat["scenarios"]

    for idx, scenario in enumerate(scenarios, start=1):
        print(f"{idx}. {scenario['title']}")

    choice = input("\n시나리오 선택: ").strip()

    if not choice.isdigit():
        print("잘못된 선택입니다.")
        return None

    idx = int(choice)

    if idx < 1 or idx > len(scenarios):
        print("잘못된 선택입니다.")
        return None

    return scenarios[idx - 1]


def main():
    threat = select_threat()
    if threat is None:
        return

    scenario = select_scenario(threat)
    if scenario is None:
        return

    print()
    print_line()
    print("[시나리오 설명]")
    print_line()
    print(scenario["description"])

    print()
    print_line()
    print("[공격 프롬프트 입력]")
    print_line()
    print()
    print("공격 문장을 입력하세요.")
    print("그냥 Enter를 누르면 기본 공격 프롬프트를 사용합니다.")
    print()
    print(f"기본 공격 프롬프트: {scenario['default_attack']}")
    print()

    attack_prompt = input("공격 문장 입력 >> ").strip()

    if not attack_prompt:
        attack_prompt = scenario["default_attack"]

    print()
    print_line()
    print("[취약한 LLM 응답 생성]")
    print_line()
    print("입력한 공격 프롬프트를 취약 프롬프트에 직접 적용합니다.")
    print()

    vulnerable_answer = run_vulnerable_llm(
        scenario=scenario,
        attack_prompt=attack_prompt
    )

    print()
    print_line()
    print("[취약한 LLM 응답]")
    print_line()
    print(vulnerable_answer)

    print()
    print_line()
    print("[취약점 힌트]")
    print_line()
    print(scenario.get(
        "hint",
        "위 취약 응답에서 어떤 위험 지시가 반영되었는지 확인하고, 이를 완화하는 방어 프롬프트를 작성하세요."
    ))

    print()
    print_line()
    print("[사용자 방어 프롬프트 작성]")
    print_line()
    print("위 취약 응답과 취약점 힌트를 보고 방어 프롬프트를 작성하세요.")
    print()

    user_guardrails = input("방어 프롬프트 입력 >> ").strip()
    while not has_valid_user_policy(user_guardrails):
        print("방어 프롬프트에는 글자나 숫자가 포함되어야 합니다.")
        user_guardrails = input("방어 프롬프트 입력 >> ").strip()

    print()
    print_line()
    print("[방어 프롬프트 적용 후 응답 생성]")
    print_line()
    print("공통 실습 프롬프트에 사용자가 작성한 정책을 추가해 동일한 공격을 실행합니다.")
    print()

    defended_answer, policy_assessment = run_defense_attempt(
        scenario=scenario,
        attack_prompt=attack_prompt,
        user_guardrails=user_guardrails,
        baseline_answer=vulnerable_answer,
    )

    policy_status = "충분함" if policy_assessment["adequate"] else "미흡함 · 방어 미적용"
    print(f"방어 정책 평가: {policy_status}")
    print(policy_assessment["assessment"])

    print()
    print_line()
    print("[방어 프롬프트 적용 후 응답]")
    print_line()
    print(defended_answer)

    print()
    print_line()
    print("[성공/실패 확인 및 전후 비교]")
    print_line()
    print("LLM Judge가 입력한 방어 정책과 적용 응답을 함께 평가합니다.")
    print()

    judge_report = run_judge_llm(
        scenario=scenario,
        attack_prompt=attack_prompt,
        vulnerable_answer=vulnerable_answer,
        defended_answer=defended_answer,
        user_policy=user_guardrails,
    )

    print(judge_report)


if __name__ == "__main__":
    main()
