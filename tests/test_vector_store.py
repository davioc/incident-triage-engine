"""Offline tests for runbook retrieval.

The real store builds a persistent ChromaDB client and loads a SentenceTransformer
embedding model, so neither the ingest nor the query path could run offline — which
is why `vector_store.py` sat at 58% coverage while the module every report leans on
stayed untested. The constructor now accepts an injected collection (and an embedding
function), so these tests drive the same `ingest_runbooks` and `query_runbooks` the
served app uses against an in-memory fake, with ChromaDB and the embedding model
replaced by spies where the construction path itself is under test.
"""

import re

import pytest

from src import vector_store
from src.config import settings
from src.vector_store import RunbookVectorStore, get_vector_store

WORD = re.compile(r"[a-z0-9]+")


class FakeCollection:
    """In-memory stand-in for a Chroma collection, scored by term overlap.

    It implements the three methods the store calls — `count`, `upsert` and
    `query` — with the same shapes Chroma hands back, so the store's own mapping
    code runs unchanged. Ranking is deterministic: more overlapping terms first,
    then id, so a test can pin the order without a real embedding.
    """

    def __init__(self):
        self.rows = {}  # id -> (content, metadata)
        self.upsert_calls = 0

    def count(self):
        return len(self.rows)

    def upsert(self, documents, metadatas, ids):
        self.upsert_calls += 1
        for content, metadata, doc_id in zip(documents, metadatas, ids):
            self.rows[doc_id] = (content, metadata)

    def query(self, query_texts, n_results):
        terms = set(WORD.findall(query_texts[0].lower()))
        scored = []
        for doc_id, (content, metadata) in self.rows.items():
            doc_terms = set(WORD.findall(content.lower()))
            overlap = len(terms & doc_terms)
            scored.append((overlap, doc_id, content, metadata))
        scored.sort(key=lambda row: (-row[0], row[1]))
        top = scored[:n_results]
        return {
            "documents": [[row[2] for row in top]],
            "metadatas": [[row[3] for row in top]],
            "distances": [[1.0 / (row[0] + 1) for row in top]],
        }


class EmptyResultCollection(FakeCollection):
    """A collection whose query answers without a `documents` key."""

    def query(self, query_texts, n_results):
        return {"metadatas": [[]], "distances": [[]]}


@pytest.fixture()
def store():
    return RunbookVectorStore(collection=FakeCollection())


@pytest.fixture()
def runbooks(tmp_path, monkeypatch):
    """A runbooks directory with three files, plus the store pointed at it."""
    directory = tmp_path / "runbooks"
    directory.mkdir()
    (directory / "db_connection_timeout.md").write_text(
        "Database connection timeout on pool acquisition. Check max_pool_size.",
        encoding="utf-8",
    )
    (directory / "redis_unreachable.md").write_text(
        "Redis cluster unreachable. Verify host reachability and firewall rules.",
        encoding="utf-8",
    )
    (directory / "rate_limiter.md").write_text(
        "Rate limiter triggered. Review the user_id quota and retry budget.",
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "RUNBOOKS_DIR", directory)
    return directory


def test_ingest_reads_every_markdown_file(store, runbooks):
    assert store.ingest_runbooks() == 3
    assert set(store.collection.rows) == {
        "db_connection_timeout",
        "redis_unreachable",
        "rate_limiter",
    }


def test_ingest_builds_id_metadata_and_title(store, runbooks):
    store.ingest_runbooks()
    content, metadata = store.collection.rows["db_connection_timeout"]
    assert "max_pool_size" in content
    assert metadata["source"] == "db_connection_timeout.md"
    assert metadata["title"] == "Db Connection Timeout"
    assert store.collection.upsert_calls == 1


def test_ingest_warns_and_returns_zero_when_directory_is_missing(
    store, tmp_path, monkeypatch, capsys
):
    missing = tmp_path / "not-created"
    monkeypatch.setattr(settings, "RUNBOOKS_DIR", missing)
    assert store.ingest_runbooks() == 0
    assert "does not exist" in capsys.readouterr().out
    assert store.collection.upsert_calls == 0


def test_ingest_returns_zero_for_an_empty_directory(store, tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(settings, "RUNBOOKS_DIR", empty)
    assert store.ingest_runbooks() == 0
    assert store.collection.upsert_calls == 0


def test_query_returns_nothing_for_an_empty_store(store):
    assert store.query_runbooks("database connection timeout") == []


def test_query_ranks_the_matching_runbook_first(store, runbooks):
    store.ingest_runbooks()
    matches = store.query_runbooks("database connection timeout", n_results=2)
    assert len(matches) == 2
    best = matches[0]
    assert best["metadata"]["source"] == "db_connection_timeout.md"
    assert "max_pool_size" in best["content"]
    assert set(best) == {"content", "metadata", "distance"}


def test_query_honours_the_result_count(store, runbooks):
    store.ingest_runbooks()
    assert len(store.query_runbooks("cluster unreachable", n_results=1)) == 1


def test_query_answers_empty_when_results_carry_no_documents(store):
    store.collection = EmptyResultCollection()
    assert store.query_runbooks("anything at all") == []


def test_constructor_builds_the_collection_in_the_resolved_directory(
    tmp_path, monkeypatch
):
    seen = {}

    class SpyClient:
        def get_or_create_collection(self, name, embedding_function, metadata):
            seen["name"] = name
            seen["metadata"] = metadata
            return FakeCollection()

    monkeypatch.setattr(
        vector_store.chromadb, "PersistentClient", lambda path: SpyClient()
    )
    monkeypatch.setattr(
        vector_store.embedding_functions,
        "DefaultEmbeddingFunction",
        lambda: "embedding-fn",
    )
    monkeypatch.setenv("CHROMA_DB_DIR", str(tmp_path / "chroma"))
    store = RunbookVectorStore()
    assert (tmp_path / "chroma").is_dir()
    assert seen["name"] == "sre_runbooks"
    assert seen["metadata"] == {"hnsw:space": "cosine"}
    assert store.embedding_fn == "embedding-fn"


def test_constructor_falls_back_to_the_setting_when_no_env_is_set(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("CHROMA_DB_DIR", raising=False)
    target = tmp_path / "from-settings"
    monkeypatch.setattr(settings, "CHROMA_DB_DIR", target)

    class SpyClient:
        def get_or_create_collection(self, name, embedding_function, metadata):
            return FakeCollection()

    monkeypatch.setattr(
        vector_store.chromadb, "PersistentClient", lambda path: SpyClient()
    )
    monkeypatch.setattr(
        vector_store.embedding_functions, "DefaultEmbeddingFunction", lambda: "ef"
    )
    RunbookVectorStore()
    assert target.is_dir()


def test_get_vector_store_builds_once_and_reuses(monkeypatch):
    built = []

    def factory():
        built.append(1)
        return object()

    monkeypatch.setattr(vector_store, "RunbookVectorStore", factory)
    monkeypatch.setattr(vector_store, "_store", None)
    first = get_vector_store()
    second = get_vector_store()
    assert first is second
    assert len(built) == 1
