import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path


QUIZ_DB_PATH = Path(
    os.environ.get(
        "SERO_QUIZ_DB",
        Path(__file__).resolve().parent / "instance" / "quiz.db",
    )
)


class QuizSessionError(Exception):
    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.status_code = status_code


def _connect():
    QUIZ_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(QUIZ_DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def _connection():
    connection = _connect()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def init_quiz_db():
    with _connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS quiz_sessions (
                session_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                question_ids TEXT NOT NULL,
                current_index INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'active',
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                completed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS quiz_answers (
                session_id TEXT NOT NULL,
                question_id TEXT NOT NULL,
                user_answer TEXT NOT NULL,
                is_correct INTEGER NOT NULL CHECK (is_correct IN (0, 1)),
                submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (session_id, question_id),
                FOREIGN KEY (session_id) REFERENCES quiz_sessions(session_id) ON DELETE CASCADE
            );
            """
        )


def create_quiz_session(session_id, version, question_ids):
    if not question_ids:
        raise QuizSessionError("출제할 문항이 없습니다.")
    with _connection() as connection:
        connection.execute(
            "INSERT INTO quiz_sessions (session_id, version, question_ids) VALUES (?, ?, ?)",
            (session_id, version, json.dumps(question_ids, ensure_ascii=False)),
        )


def get_quiz_session(session_id):
    with _connection() as connection:
        row = connection.execute(
            "SELECT * FROM quiz_sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            return None
        session = dict(row)
        session["question_ids"] = json.loads(session["question_ids"])
        return session


def get_quiz_answer(session_id, question_id):
    with _connection() as connection:
        row = connection.execute(
            """SELECT question_id, user_answer, is_correct, submitted_at
               FROM quiz_answers WHERE session_id = ? AND question_id = ?""",
            (session_id, question_id),
        ).fetchone()
        return dict(row) if row else None


def record_quiz_answer(session_id, question_id, user_answer, is_correct):
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        session = connection.execute(
            "SELECT * FROM quiz_sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if session is None:
            raise QuizSessionError("퀴즈 세션을 찾을 수 없습니다.", 404)
        if session["status"] != "active":
            raise QuizSessionError("완료된 퀴즈에는 답변을 제출할 수 없습니다.", 409)

        question_ids = json.loads(session["question_ids"])
        current_index = session["current_index"]
        if current_index >= len(question_ids) or question_ids[current_index] != question_id:
            raise QuizSessionError("현재 문항과 제출한 문항이 일치하지 않습니다.", 409)

        existing = connection.execute(
            "SELECT 1 FROM quiz_answers WHERE session_id = ? AND question_id = ?",
            (session_id, question_id),
        ).fetchone()
        if existing:
            raise QuizSessionError("이 문항은 이미 제출되었습니다.", 409)

        connection.execute(
            """INSERT INTO quiz_answers (session_id, question_id, user_answer, is_correct)
               VALUES (?, ?, ?, ?)""",
            (session_id, question_id, user_answer, int(is_correct)),
        )


def advance_quiz_session(session_id):
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        session = connection.execute(
            "SELECT * FROM quiz_sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if session is None:
            raise QuizSessionError("퀴즈 세션을 찾을 수 없습니다.", 404)
        if session["status"] != "active":
            raise QuizSessionError("이미 완료된 퀴즈입니다.", 409)

        question_ids = json.loads(session["question_ids"])
        current_index = session["current_index"]
        if current_index >= len(question_ids):
            raise QuizSessionError("현재 문항을 찾을 수 없습니다.", 409)

        answered = connection.execute(
            "SELECT 1 FROM quiz_answers WHERE session_id = ? AND question_id = ?",
            (session_id, question_ids[current_index]),
        ).fetchone()
        if not answered:
            raise QuizSessionError("답변을 먼저 제출해 주세요.", 409)

        next_index = current_index + 1
        if next_index == len(question_ids):
            connection.execute(
                "UPDATE quiz_sessions SET current_index = ?, status = 'completed', completed_at = CURRENT_TIMESTAMP WHERE session_id = ?",
                (next_index, session_id),
            )
            return {"completed": True}

        connection.execute(
            "UPDATE quiz_sessions SET current_index = ? WHERE session_id = ?",
            (next_index, session_id),
        )
        return {"completed": False, "current_index": next_index}


def get_session_answers(session_id):
    with _connection() as connection:
        rows = connection.execute(
            """SELECT question_id, user_answer, is_correct, submitted_at
               FROM quiz_answers WHERE session_id = ?""",
            (session_id,),
        ).fetchall()
        return {row["question_id"]: dict(row) for row in rows}
