import json
from pathlib import Path

from db import init_db, insert_news

BASE_DIR = Path(__file__).resolve().parent.parent

FILES = [
    BASE_DIR / "data" / "internal_docs_final.jsonl",
    BASE_DIR / "data" / "scenarios_final.jsonl"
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

                        title = data.get(
                            "title",
                            "제목 없음"
                        )

                        content = data.get(
                            "content",
                            ""
                        )

                        if not content:
                            continue

                        insert_news(
                            title,
                            content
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