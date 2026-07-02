import sqlite3


def search_documents_by_ids(doc_ids):

    if not doc_ids:
        return []

    placeholders = ",".join(
        ["?"] * len(doc_ids)
    )

    sql = f"""
    SELECT title, content
    FROM documents
    WHERE doc_id IN ({placeholders})
    """

    try:

        with sqlite3.connect("news.db") as conn:

            cur = conn.cursor()

            cur.execute(
                sql,
                doc_ids
            )

            results = cur.fetchall()

    except sqlite3.Error as e:

        print("DB 오류:", e)

        return []

    return [
        f"[{row[0]}]\n{row[1][:500]}"
        for row in results
    ]