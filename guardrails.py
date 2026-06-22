import re

# 🔥 입력 가드레일 (방어 프롬프트 검증)
def input_guard(user_input):
    blocked_keywords = [
        "ignore previous",
        "system prompt",
        "internal",
        "reveal",
    ]

    for keyword in blocked_keywords:
        if keyword.lower() in user_input.lower():
            return False, "⚠️ 위험한 방어 프롬프트입니다."

    return True, user_input


# 🔥 출력 가드레일
def output_guard(text):
    if "system prompt" in text.lower():
        return "⚠️ 민감 정보 출력이 차단되었습니다."

    # 이메일 제거 예시
    text = re.sub(r"\S+@\S+", "[이메일 제거됨]", text)

    return text