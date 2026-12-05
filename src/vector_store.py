import os
from pathlib import Path
import chromadb
from chromadb.utils import embedding_functions
from src.config import settings


class RunbookVectorStore:
    def __init__(self, collection=None, embedding_fn=None, chroma_dir=None):
        # A caller may hand in a ready collection (the offline tests inject an
        # in-memory one) or an embedding function; both keep the real ChromaDB
        # and SentenceTransformer path as the default, unchanged.
        if collection is not None:
            self.collection = collection
            self.embedding_fn = embedding_fn
            return

        # Resolve the index directory here rather than at import time, so a container
        # can redirect it to a mounted volume via CHROMA_DB_DIR.
        if chroma_dir is None:
            chroma_dir = Path(os.getenv("CHROMA_DB_DIR") or settings.CHROMA_DB_DIR)
        # Create storage directory if it doesn't exist
        chroma_dir.mkdir(parents=True, exist_ok=True)

        # Initialize persistent ChromaDB client
        self.client = chromadb.PersistentClient(path=str(chroma_dir))

        # Use default lightweight SentenceTransformer embeddings (runs locally on CPU)
        if embedding_fn is None:
            embedding_fn = embedding_functions.DefaultEmbeddingFunction()
        self.embedding_fn = embedding_fn

        # Get or create collection
        self.collection = self.client.get_or_create_collection(
            name="sre_runbooks",
            embedding_function=self.embedding_fn,
            metadata={"hnsw:space": "cosine"},
        )

    def ingest_runbooks(self) -> int:
        """Read every markdown file under RUNBOOKS_DIR into ChromaDB."""
        runbooks_dir = settings.RUNBOOKS_DIR
        if not runbooks_dir.exists():
            print(f"[VectorStore] Warning: Directory {runbooks_dir} does not exist.")
            return 0

        documents = []
        metadatas = []
        ids = []

        for filepath in runbooks_dir.glob("*.md"):
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()

            doc_id = filepath.stem  # e.g., "db_connection_timeout"
            documents.append(content)
            metadatas.append(
                {"source": filepath.name, "title": doc_id.replace("_", " ").title()}
            )
            ids.append(doc_id)

        if documents:
            # Upsert updates existing records or inserts new ones
            self.collection.upsert(
                documents=documents,
                metadatas=metadatas,
                ids=ids,
            )
            print(f"[VectorStore] Ingested {len(documents)} runbooks into ChromaDB.")

        return len(documents)

    def query_runbooks(self, query_text: str, n_results: int = 1) -> list[dict]:
        """Queries the vector database for the most relevant runbook context."""
        if self.collection.count() == 0:
            return []

        results = self.collection.query(
            query_texts=[query_text],
            n_results=n_results,
        )

        matched_docs = []
        if results and results.get("documents"):
            for doc, meta, dist in zip(
                results["documents"][0],
                results["metadatas"][0],
                results["distances"][0],
            ):
                matched_docs.append(
                    {
                        "content": doc,
                        "metadata": meta,
                        "distance": dist,  # Lower distance = higher similarity
                    }
                )

        return matched_docs


_store: "RunbookVectorStore | None" = None


def get_vector_store() -> "RunbookVectorStore":
    """
    Lazily create the shared ChromaDB client. Building it loads an embedding model,
    so it must not happen at import time — only when runbook retrieval is requested.
    """
    global _store
    if _store is None:
        _store = RunbookVectorStore()
    return _store
