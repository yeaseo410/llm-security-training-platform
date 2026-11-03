import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import quiz_store
from app import app
from quiz_bank import (
    CATEGORY_INDEX,
    QUESTIONS,
    QUESTIONS_BY_ID,
    VERSIONS,
    grade_answer,
    normalize_short_answer,
)


class QuizBankTests(unittest.TestCase):
    def test_question_bank_has_five_questions_per_category_and_version(self):
        self.assertEqual(len(QUESTIONS_BY_ID), len(QUESTIONS))
        for version in VERSIONS:
            applicable = [question for question in QUESTIONS if version in question["owasp_versions"]]
            self.assertEqual(len(applicable), 50)
            for category in CATEGORY_INDEX[version]:
                self.assertEqual(
                    sum(question["categories"][version]["key"] == category for question in applicable),
                    5,
                )

    def test_answer_normalization_is_exact_not_substring(self):
        question = next(item for item in QUESTIONS if item["type"] == "SHORT")
        accepted = question["accepted_answers"][0]
        self.assertEqual(normalize_short_answer(f"  {accepted.upper()}  "), normalize_short_answer(accepted))
        self.assertFalse(grade_answer(question, f"prefix{accepted}suffix"))

    def test_ox_accepts_only_o_or_x(self):
        question = next(item for item in QUESTIONS if item["type"] == "OX")
        self.assertTrue(grade_answer(question, question["answer"].lower()))
        wrong = "X" if question["answer"] == "O" else "O"
        self.assertFalse(grade_answer(question, wrong))
        self.assertFalse(grade_answer(question, "참"))


class QuizApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_patcher = patch.object(quiz_store, "QUIZ_DB_PATH", Path(self.temp_dir.name) / "quiz.db")
        self.db_patcher.start()
        quiz_store.init_quiz_db()
        self.client = app.test_client()

    def tearDown(self):
        self.db_patcher.stop()
        self.temp_dir.cleanup()

    def start_quiz(self, **overrides):
        payload = {
            "version": "2025",
            "category_code": "LLM01:2025",
            "question_type": "MIXED",
            "question_count": 5,
        }
        payload.update(overrides)
        return self.client.post("/api/quiz/start", json=payload)

    def test_options_and_page_routes(self):
        options = self.client.get("/api/quiz/options")
        self.assertEqual(options.status_code, 200)
        self.assertEqual([version["count"] for version in options.json["versions"]], [50, 50])
        quiz_page = self.client.get("/quiz")
        self.assertEqual(quiz_page.status_code, 200)
        self.assertIn(b'href="/" aria-label="SeRO \xed\x99\x88">SeRO</a>', quiz_page.data)
        self.assertIn("바로 실습해보기".encode("utf-8"), quiz_page.data)
        self.assertIn("홈으로 돌아가기".encode("utf-8"), quiz_page.data)
        practice_page = self.client.get("/practice")
        self.assertEqual(practice_page.status_code, 200)
        self.assertIn(b'href="/" aria-label="SeRO \xed\x99\x88">SeRO</a>', practice_page.data)
        home_page = self.client.get("/")
        self.assertEqual(home_page.status_code, 200)
        self.assertIn(b'href="/" aria-label="SeRO \xed\x99\x88"', home_page.data)
        onboarding_page = home_page.data
        self.assertLess(
            onboarding_page.index(b"SeRO: Security Role-based Orchestration"),
            onboarding_page.index(b"LEARN. ATTACK. DEFEND."),
        )
        self.assertLess(
            onboarding_page.index("STEP 05 · REVIEW".encode("utf-8")),
            onboarding_page.index(b"HANDS-ON LAB"),
        )
        self.assertLess(
            onboarding_page.index("이론 퀴즈 먼저".encode("utf-8")),
            onboarding_page.index("공격·방어 실습 ↗".encode("utf-8")),
        )
        self.assertIn("이론 퀴즈 풀어보기".encode("utf-8"), onboarding_page)
        self.assertIn(b"SeRO: Security Role-based Orchestration", onboarding_page)
        self.assertIn("바로 실습해보기".encode("utf-8"), onboarding_page)
        concept_button = onboarding_page.index("보안 개념부터 배우기".encode("utf-8"))
        quiz_button = onboarding_page.index("이론 퀴즈 풀어보기".encode("utf-8"))
        practice_button = onboarding_page.index("바로 실습해보기".encode("utf-8"))
        self.assertLess(concept_button, quiz_button)
        self.assertLess(quiz_button, practice_button)
        self.assertLess(
            onboarding_page.index("이론 퀴즈 먼저 ↗".encode("utf-8")),
            onboarding_page.index("실습 안내</a>".encode("utf-8")),
        )

    def test_start_filters_and_hides_answers(self):
        response = self.start_quiz(question_type="SHORT", question_count="ALL")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json["question"]["type"], "SHORT")
        self.assertNotIn("answer", response.json["question"])
        self.assertNotIn("accepted_answers", response.json["question"])
        self.assertNotIn("explanation", response.json["question"])

    def test_rejects_unavailable_count_and_unknown_category(self):
        too_many = self.start_quiz(category_code="LLM01:2025", question_type="OX", question_count=5)
        self.assertEqual(too_many.status_code, 400)
        self.assertEqual(too_many.json["available_count"], 2)
        unknown = self.start_quiz(category_code="LLM99:2025")
        self.assertEqual(unknown.status_code, 400)
        invalid_type = self.start_quiz(question_type=[])
        self.assertEqual(invalid_type.status_code, 400)
        invalid_category = self.start_quiz(category_code=["LLM01:2025"])
        self.assertEqual(invalid_category.status_code, 400)

    def test_answers_are_locked_and_results_include_sources(self):
        started = self.start_quiz()
        session_id = started.json["session_id"]
        first = started.json["question"]
        self.assertEqual(self.client.post("/api/quiz/next", json={"session_id": session_id}).status_code, 409)

        first_question = QUESTIONS_BY_ID[first["question_id"]]
        wrong_answer = "X" if first_question["answer"] == "O" else "O"
        submitted = self.client.post(
            "/api/quiz/answer",
            json={"session_id": session_id, "question_id": first["question_id"], "answer": wrong_answer},
        )
        self.assertEqual(submitted.status_code, 200)
        self.assertFalse(submitted.json["result"]["is_correct"])
        self.assertIn("source", submitted.json["result"])
        self.assertNotIn("page", submitted.json["result"]["source"])
        self.assertEqual(
            self.client.post(
                "/api/quiz/answer",
                json={"session_id": session_id, "question_id": first["question_id"], "answer": first_question["answer"]},
            ).status_code,
            409,
        )

        self.client.post("/api/quiz/next", json={"session_id": session_id})
        for _ in range(4):
            state = self.client.get(f"/api/quiz/session/{session_id}").json
            question = QUESTIONS_BY_ID[state["question"]["question_id"]]
            result = self.client.post(
                "/api/quiz/answer",
                json={"session_id": session_id, "question_id": question["question_id"], "answer": question["answer"]},
            )
            self.assertEqual(result.status_code, 200)
            if not result.json["is_last"]:
                self.client.post("/api/quiz/next", json={"session_id": session_id})

        self.assertEqual(self.client.get(f"/api/quiz/result/{session_id}").status_code, 409)
        completed = self.client.post("/api/quiz/next", json={"session_id": session_id})
        self.assertEqual(completed.json["status"], "completed")
        result = self.client.get(f"/api/quiz/result/{session_id}")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["total"], 5)
        self.assertEqual(result.json["correct"], 4)
        self.assertEqual(result.json["incorrect"], 1)
        self.assertEqual(result.json["accuracy"], 80)
        self.assertEqual(result.json["retry_settings"]["category_code"], "LLM01:2025")
        self.assertEqual(result.json["retry_settings"]["question_type"], "MIXED")
        self.assertEqual(result.json["retry_settings"]["question_count"], 5)
        self.assertTrue(all(item["source"]["url"] for item in result.json["questions"]))
        self.assertTrue(all("page" not in item["source"] for item in result.json["questions"]))

    def test_legacy_practice_api_still_works(self):
        with patch("app.ask_llm", return_value="모의 응답") as model:
            response = self.client.post(
                "/attack",
                json={"prompt": "기본 요청", "scenario_id": "LLM01_01", "guardrail_on": False},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["response"], "모의 응답")
        model.assert_called_once()


if __name__ == "__main__":
    unittest.main()
