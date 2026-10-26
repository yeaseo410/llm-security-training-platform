# llm-security-training-platform
Hands-on AI security training platform for learning and mitigating LLM threats based on OWASP Top 10 for LLM and NIS AI Security Guidelines.

## 이론 퀴즈

- 화면: `/quiz`
- 문제은행: `data/quiz_catalog.json`, `data/quiz_questions.jsonl`
- 진행 상태와 제출 답변은 `instance/quiz.db`에 저장합니다. 데이터베이스 위치는 `SERO_QUIZ_DB` 환경 변수로 바꿀 수 있습니다.
- 각 버전은 10개 위협 항목별 5문항, 총 50문항으로 구성합니다. 공통 문항은 한 레코드를 두 버전에 연결해 중복 저장하지 않습니다.
- 2025 근거는 [OWASP 공식 한국어 번역](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/tree/main/2_0_vulns/translations/ko-KR), 2026 근거는 [OWASP GenAI LLM Top 10 2026 final](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026/final)을 사용합니다. 링크된 공식 Markdown에는 PDF 쪽수가 없어 문항 출처는 위협 항목과 섹션명으로 기록합니다.

퀴즈 테스트 실행:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```
