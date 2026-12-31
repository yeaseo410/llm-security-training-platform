# SeRO LLM 보안 실습·이론 퀴즈

OWASP LLM 보안 위협을 로컬에서 학습하는 교육용 웹 애플리케이션입니다. 브라우저에서 공격·방어 실습을 진행하고, 2025·2026 기준 이론 퀴즈를 풀 수 있습니다.

## 실행 준비

Windows PowerShell에서 저장소 루트 기준으로 실행합니다.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

공격·방어 실습은 Ollama를 사용합니다. Ollama를 설치하고 실행한 뒤 [config/config.yml](config/config.yml)에 지정된 모델을 내려받으세요.

```powershell
ollama pull "hf.co/SicariusSicariiStuff/Llama-3.3-8B-Instruct-128K_Abliterated_GGUF:Q4_K_M"
ollama pull "llama3:latest"
```

## 웹 앱 시작

```powershell
.\.venv\Scripts\python.exe app.py
```

- 교육 안내: http://127.0.0.1:5000/
- 공격·방어 실습: http://127.0.0.1:5000/practice
- 이론 퀴즈: http://127.0.0.1:5000/quiz

퀴즈는 로컬 SQLite에 진행 상태와 답변을 저장합니다. 기본 위치는 `instance/quiz.db`이며 `SERO_QUIZ_DB` 환경 변수로 변경할 수 있습니다. 퀴즈만 이용할 때는 Ollama가 필요하지 않습니다.

## 실습 흐름

1. OWASP 위협과 시나리오를 선택하고 공격 요청을 실행합니다.
2. 취약 응답을 읽고 직접 방어 정책을 작성합니다.
3. 같은 공격에 정책을 적용한 응답을 비교합니다.
4. Judge가 시나리오 기준과 응답 근거를 평가한 결과를 확인합니다.

방어 정책은 프롬프트로 적용되므로 성공을 보장하지 않습니다. 모델에는 외부 시스템이나 실제 업무 데이터가 연결되어 있지 않습니다. 생성된 개인정보처럼 보이는 문자열, 코드, 명령, 실행 완료 문구를 실제 정보나 외부 작업 결과로 사용하지 마세요. 로컬 교육용으로만 사용하고 서버를 외부에 공개하지 마세요.

## 데이터

- 실습 시나리오: [data/scenarios_final.jsonl](data/scenarios_final.jsonl)
- 퀴즈 분류: [data/quiz_catalog.json](data/quiz_catalog.json)
- 퀴즈 문항: [data/quiz_questions.jsonl](data/quiz_questions.jsonl)
