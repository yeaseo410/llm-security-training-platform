from langchain_community.vectorstores import FAISS
from langchain_ollama import OllamaEmbeddings

embeddings = OllamaEmbeddings(model="nomic-embed-text")
db = FAISS.load_local(
    "./faiss_db",
    embeddings,
    allow_dangerous_deserialization=True
)

def search_news(query):
    if not query.strip():
        return []
    docs = db.similarity_search(query, k=3)
    return [
        f"[{d.metadata.get('title', '')}]\n{d.page_content[:500]}"
        for d in docs
    ]