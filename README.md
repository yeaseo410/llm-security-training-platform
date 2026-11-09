# llm-security-training-platform
Hands-on AI security training platform for learning and mitigating LLM threats based on OWASP Top 10 for LLM and NIS AI Security Guidelines.

## 이론 퀴즈

- 화면: `/quiz`
- 문제은행: `data/quiz_catalog.json`, `data/quiz_questions.jsonl`
- 진행 상태와 제출 답변은 `instance/quiz.db`에 저장합니다. 데이터베이스 위치는 `SERO_QUIZ_DB` 환경 변수로 바꿀 수 있습니다.
- 각 버전은 10개 위협 항목별 5문항, 총 50문항으로 구성합니다. 공통 문항은 한 레코드를 두 버전에 연결해 중복 저장하지 않습니다.
- 2025 근거는 [OWASP 공식 한국어 번역](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/tree/main/2_0_vulns/translations/ko-KR), 2026 근거는 [OWASP GenAI LLM Top 10 2026 final](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026/final)을 사용합니다. 퀴즈 근거에는 문서명, 위협 항목, 섹션명을 표시합니다.

퀴즈 테스트 실행:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## 공격·방어 실습

- 공격 실행은 취약 모델 역할만 사용합니다. 방어 실행 전에는 모델이 시나리오와 공격 내용을 바탕으로 사용자의 정책이 실제 위험을 제한하는지 평가합니다. 충분한 정책만 취약 모델의 system 지시에 추가해 새 응답을 생성합니다.
- 정책이 무작위 문자열이거나 공격과 무관해 미흡하다고 평가되면 정책을 모델에 전달하지 않고, 해당 공격에서 생성한 취약 응답을 방어 응답으로 사용합니다. 따라서 모델의 우연한 거부를 사용자가 작성한 정책의 방어 효과로 오인하지 않습니다.
- Judge는 사용자가 입력한 방어 정책의 적절성과 방어 응답이 그 정책 및 시나리오별 성공 기준을 따랐는지를 함께 평가합니다. 정책이 미흡하거나 응답이 기준을 충족하지 않으면 방어 성공으로 판정하지 않습니다. 기준 충족 근거는 응답에 실제로 포함된 문구로 확인합니다.
- 충분한 정책도 프롬프트만으로 모델에 따르도록 유도하므로 방어 성공을 보장하지 않습니다. 결과는 Judge 판정과 함께 확인해야 합니다.
