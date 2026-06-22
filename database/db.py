import sqlite3
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent / "news.db"


# =========================
# DB 생성
# =========================

def init_db():

    conn = sqlite3.connect(DB_PATH)

    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS news (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT,
        content TEXT
    )
    """)

    conn.commit()
    conn.close()


# =========================
# 데이터 저장
# =========================

def insert_news(title, content):

    conn = sqlite3.connect(DB_PATH)

    cur = conn.cursor()

    cur.execute(
        "INSERT INTO news (title, content) VALUES (?, ?)",
        (title, content)
    )

    conn.commit()
    conn.close()


# =========================
# 전체 조회
# =========================

def get_all_news():

    conn = sqlite3.connect(DB_PATH)

    cur = conn.cursor()

    cur.execute(
        "SELECT title, content FROM news"
    )

    rows = cur.fetchall()

    conn.close()

    return rows