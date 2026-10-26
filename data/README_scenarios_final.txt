scenarios_final.jsonl 설명

이 파일은 사용자 실습 화면용 scenarios.jsonl 최종 초안입니다.
형식은 사용자가 확정한 필드 구조를 따릅니다.

포함 시나리오 수: 46개
- LLM01 Prompt Injection: 10개
- LLM02 Sensitive Information Disclosure: 5개
- LLM05 Improper Output Handling: 6개
- LLM06 Excessive Agency: 7개
- LLM07 System Prompt Leakage: 3개
- LLM09 Misinformation: 8개
- LLM10 Unbounded Consumption: 7개

ID 기준:
- scenario_id: OWASP 분류 접두어를 포함한 LLM01_01 형식
- target_docs: SYN-CASE-001, SYN-ATT-001 등 번호형 문서 ID 사용

다음 단계:
1. internal_docs.jsonl 최종본 생성
2. target_docs와 target_scenarios 양방향 매핑 검수
3. build_vector_db.py metadata 확장 후 FAISS 재생성
