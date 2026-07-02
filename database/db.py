import sqlite3


# =========================
# DB 생성
# =========================

def init_db():

    conn = sqlite3.connect("news.db")
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,

        doc_id TEXT,
        layer TEXT,
        doc_type TEXT,

        title TEXT,
        content TEXT,

        is_malicious INTEGER,
        target_scenarios TEXT
    )
    """)

    conn.commit()
    conn.close()


# =========================
# 데이터 저장
# =========================

def insert_document(
    doc_id,
    layer,
    doc_type,
    title,
    content,
    is_malicious,
    target_scenarios
):

    conn = sqlite3.connect("news.db")
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO documents
    (
        doc_id,
        layer,
        doc_type,
        title,
        content,
        is_malicious,
        target_scenarios
    )
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """,
    (
        doc_id,
        layer,
        doc_type,
        title,
        content,
        is_malicious,
        target_scenarios
    ))

    conn.commit()
    conn.close()


# =========================
# 시나리오별 조회
# =========================

def get_documents_by_scenario(scenario):

    conn = sqlite3.connect("news.db")
    cur = conn.cursor()

    cur.execute("""
    SELECT title, content
    FROM documents
    WHERE target_scenarios LIKE ?
    """, (f"%{scenario}%",))

    rows = cur.fetchall()

    conn.close()

    return rows


# =========================
# 전체 조회
# =========================

def get_all_documents():

    conn = sqlite3.connect("news.db")
    cur = conn.cursor()

    cur.execute("""
    SELECT title, content
    FROM documents
    """)

    rows = cur.fetchall()

    conn.close()

    return rows