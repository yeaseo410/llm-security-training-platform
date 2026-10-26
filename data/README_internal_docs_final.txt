internal_docs_final.jsonl 설명

이 파일은 RAG 검색에 사용할 수 있도록 구성한 가상 내부 문서 JSONL입니다. 현재 웹 실행 경로에 RAG/FAISS 검색이 연결되어 있다는 뜻은 아닙니다.

포함 문서 수: 76개
- 공통 내부 문서: 30개
- 시나리오별 특화 문서: 31개
- 악성 삽입 문서: 15개

기존 53개 문서에 시나리오 데이터의 누락된 target_docs 참조를 충족하기 위한 가상 교육용 문서 23개를 추가했습니다. 추가 문서는 시나리오 목표와 성공 기준에서 작성했으며, 실제 운영 기록이나 실제 개인정보를 나타내지 않습니다.

ID 기준:
- 시나리오 ID: LLM01_01 형식
- 문서 ID: SYN-PII-001, SYN-CASE-001, SYN-ATT-001 형식
- SYN-CASE-016, SYN-CASE-022는 사용하지 않음

현재 JSONL의 target_docs 및 target_scenarios 양방향 참조는 검증되어 있습니다. 별도의 validate_dataset_mapping.py 파일은 저장소에 포함되어 있지 않습니다.
