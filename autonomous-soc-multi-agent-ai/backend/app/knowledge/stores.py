"""Version-scoped indexes. Only the offline ingestion command can initialize storage."""
import json
import os
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path


class ChromaStore:
    def __init__(self, revision, directory):
        import chromadb
        self.client = chromadb.PersistentClient(path=directory)
        self.name = "soc-" + revision

    def collection(self):
        return self.client.get_collection(self.name, embedding_function=None)

    def initialize(self):
        self.client.get_or_create_collection(self.name, metadata={"hnsw:space": "cosine"}, embedding_function=None)

    def inventory(self):
        data = self.collection().get(include=["metadatas"])
        return {key: row["ingested_at"] for key, row in zip(data["ids"], data["metadatas"])}

    def insert(self, passage, vector, stamp):
        self.collection().add(ids=[passage["id"]], embeddings=[vector],
            metadatas=[{"source": passage["source"], "ingested_at": stamp}])

    def rank(self, vector, limit, source):
        coll = self.collection()
        result = coll.query(query_embeddings=[vector], n_results=min(limit, coll.count()),
            where={"source": source} if source else None, include=["distances"])
        return [(key, 1 - distance) for key, distance in zip(result["ids"][0], result["distances"][0])]


class PostgresStore:
    def __init__(self, revision, dsn):
        self.revision = revision
        self.dsn = dsn

    @contextmanager
    def connection(self):
        import psycopg
        with psycopg.connect(self.dsn, connect_timeout=3, prepare_threshold=None) as db:
            db.execute("SET LOCAL statement_timeout = '3000ms'")
            yield db

    def initialize(self):
        with self.connection() as db:
            db.execute("CREATE EXTENSION IF NOT EXISTS vector")
            db.execute("""CREATE TABLE IF NOT EXISTS soc_knowledge_v1 (
                revision text NOT NULL, passage_id text NOT NULL, source text NOT NULL,
                ingested_at text NOT NULL, embedding vector(384) NOT NULL,
                PRIMARY KEY(revision, passage_id))""")

    def inventory(self):
        with self.connection() as db:
            return dict(db.execute("SELECT passage_id, ingested_at FROM soc_knowledge_v1 WHERE revision=%s",
                (self.revision,)).fetchall())

    def insert(self, passage, vector, stamp):
        with self.connection() as db:
            db.execute("""INSERT INTO soc_knowledge_v1 VALUES (%s,%s,%s,%s,%s::vector)
                ON CONFLICT (revision,passage_id) DO NOTHING""",
                (self.revision, passage["id"], passage["source"], stamp, json.dumps(vector)))

    def rank(self, vector, limit, source):
        sql = "SELECT passage_id, 1-(embedding <=> %s::vector) AS score FROM soc_knowledge_v1 WHERE revision=%s"
        args = [json.dumps(vector), self.revision]
        if source:
            sql += " AND source=%s"
            args.append(source)
        with self.connection() as db:
            return db.execute(sql + " ORDER BY score DESC,passage_id LIMIT %s", (*args,limit)).fetchall()

    def scored_inventory(self, vector):
        with self.connection() as db:
            return db.execute("""SELECT passage_id, ingested_at, 1-(embedding <=> %s::vector)
                FROM soc_knowledge_v1 WHERE revision=%s ORDER BY passage_id""",
                (json.dumps(vector), self.revision)).fetchall()


@lru_cache(maxsize=4)
def store(backend, revision):
    if backend == "chroma":
        return ChromaStore(revision, os.environ["SOC_CHROMA_PATH"])
    if backend == "pgvector":
        if os.getenv("VERCEL_ENV") in {"preview", "production"}:
            from app.db.database import database_url
            return PostgresStore(revision, database_url.replace("postgresql+psycopg://","postgresql://",1))
        return PostgresStore(revision, os.environ["SOC_VECTOR_DSN"])
    raise ValueError("No configured retrieval backend")
