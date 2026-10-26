import json
from collections import Counter
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
CATALOG_PATH = BASE_DIR / "data" / "quiz_catalog.json"
QUESTIONS_PATH = BASE_DIR / "data" / "quiz_questions.jsonl"
VERSIONS = ("2025", "2026")
DIFFICULTIES = {"easy", "medium", "hard"}

with CATALOG_PATH.open(encoding="utf-8") as catalog_file:
    CATALOG = json.load(catalog_file)


def _category_index():
    return {
        version: {item["key"]: item for item in CATALOG[version]["categories"]}
        for version in VERSIONS
    }


CATEGORY_INDEX = _category_index()


def _source_url(version, category):
    directory_url = CATALOG[version]["document_url"].replace("/tree/", "/blob/")
    return f"{directory_url}/{category['file']}"


def _load_questions():
    questions = []
    seen_ids = set()

    with QUESTIONS_PATH.open(encoding="utf-8") as question_file:
        for line_number, line in enumerate(question_file, start=1):
            if not line.strip():
                continue
            try:
                question = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{QUESTIONS_PATH}:{line_number} is not valid JSON") from error

            required = (
                "question_id", "type", "question", "answer", "accepted_answers",
                "explanation", "difficulty", "owasp_versions", "categories", "source", "tags",
            )
            missing = [field for field in required if field not in question]
            if missing:
                raise ValueError(f"{QUESTIONS_PATH}:{line_number} missing fields: {', '.join(missing)}")

            question_id = question["question_id"]
            if question_id in seen_ids:
                raise ValueError(f"Duplicate question_id: {question_id}")
            seen_ids.add(question_id)

            versions = question["owasp_versions"]
            if not isinstance(versions, list) or not versions or any(version not in VERSIONS for version in versions):
                raise ValueError(f"Invalid owasp_versions for {question_id}")
            if set(question["categories"]) != set(versions) or set(question["source"]) != set(versions):
                raise ValueError(f"Version metadata mismatch for {question_id}")
            if question["type"] not in {"OX", "SHORT"}:
                raise ValueError(f"Invalid question type for {question_id}")
            if question["type"] == "OX" and question["answer"] not in {"O", "X"}:
                raise ValueError(f"Invalid OX answer for {question_id}")
            if question["type"] == "SHORT" and not question["accepted_answers"]:
                raise ValueError(f"SHORT question has no accepted answers: {question_id}")
            if question["difficulty"] not in DIFFICULTIES:
                raise ValueError(f"Invalid difficulty for {question_id}")

            expanded_categories = {}
            expanded_sources = {}
            for version in versions:
                category_key = question["categories"][version]
                category = CATEGORY_INDEX[version].get(category_key)
                if category is None:
                    raise ValueError(f"Unknown category {version}:{category_key} for {question_id}")
                source_section = question["source"][version].get("section")
                if not isinstance(source_section, str) or not source_section.strip():
                    raise ValueError(f"Missing source section for {question_id} ({version})")
                expanded_categories[version] = {
                    "key": category_key,
                    "code": category["code"],
                    "name": category["name"],
                    "name_ko": category["name_ko"],
                }
                expanded_sources[version] = {
                    "document": CATALOG[version]["document"],
                    "category": category["code"],
                    "section": source_section,
                    "page": CATALOG[version]["page_reference"],
                    "url": _source_url(version, category),
                }

            question["categories"] = expanded_categories
            question["source"] = expanded_sources
            questions.append(question)

    _validate_coverage(questions)
    return questions


def _validate_coverage(questions):
    counts = {version: Counter() for version in VERSIONS}
    types = {version: Counter() for version in VERSIONS}
    for question in questions:
        for version, category in question["categories"].items():
            counts[version][category["key"]] += 1
            types[version][(category["key"], question["type"])] += 1

    for version in VERSIONS:
        expected = set(CATEGORY_INDEX[version])
        if set(counts[version]) != expected:
            raise ValueError(f"{version} quiz bank does not cover every OWASP category")
        wrong_counts = {category: count for category, count in counts[version].items() if count != 5}
        if wrong_counts:
            raise ValueError(f"{version} must have 5 questions per category: {wrong_counts}")
        missing_types = [
            category for category in expected
            if not types[version][(category, "OX")] or not types[version][(category, "SHORT")]
        ]
        if missing_types:
            raise ValueError(f"{version} categories need both OX and SHORT questions: {missing_types}")


QUESTIONS = _load_questions()
QUESTIONS_BY_ID = {question["question_id"]: question for question in QUESTIONS}


def get_categories(version):
    if version not in VERSIONS:
        return []
    return CATALOG[version]["categories"]


def get_questions(version, category_code=None, question_type="MIXED"):
    if version not in VERSIONS:
        return []
    results = []
    for question in QUESTIONS:
        if version not in question["owasp_versions"]:
            continue
        category = question["categories"][version]
        if category_code and category["code"] != category_code:
            continue
        if question_type != "MIXED" and question["type"] != question_type:
            continue
        results.append(question)
    return results


def normalize_short_answer(value):
    return "".join(str(value).split()).casefold()


def grade_answer(question, user_answer):
    if question["type"] == "OX":
        normalized = str(user_answer).strip().upper()
        return normalized in {"O", "X"} and normalized == question["answer"]

    normalized = normalize_short_answer(user_answer)
    accepted = [question["answer"], *question["accepted_answers"]]
    return any(normalized == normalize_short_answer(answer) for answer in accepted)
