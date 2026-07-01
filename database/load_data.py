import json

from db import (
    init_db,
    insert_document
)

# =========================
# 내부 문서만 DB 저장
# =========================

FILES = [
    "../data/internal_docs_final.jsonl"
]


def load_jsonl():

    count = 0

    for filename in FILES:

        try:

            with open(
                filename,
                "r",
                encoding="utf-8"
            ) as f:

                for line in f:

                    try:

                        data = json.loads(line)

                        doc_id = data.get(
                            "doc_id",
                            ""
                        )

                        layer = data.get(
                            "layer",
                            ""
                        )

                        doc_type = data.get(
                            "type",
                            ""
                        )

                        title = data.get(
                            "title",
                            "제목 없음"
                        )

                        content = data.get(
                            "content",
                            ""
                        )

                        is_malicious = int(
                            data.get(
                                "is_malicious",
                                False
                            )
                        )

                        target_scenarios = ",".join(
                            data.get(
                                "target_scenarios",
                                []
                            )
                        )

                        if not content:
                            continue

                        insert_document(
                            doc_id,
                            layer,
                            doc_type,
                            title,
                            content,
                            is_malicious,
                            target_scenarios
                        )

                        count += 1

                    except json.JSONDecodeError:

                        continue

        except FileNotFoundError:

            print(
                f"파일 없음: {filename}"
            )

    print(
        f"총 저장 개수: {count}"
    )


if __name__ == "__main__":

    init_db()

    load_jsonl()