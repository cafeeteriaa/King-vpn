from __future__ import annotations
import json, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from .models import Task, TaskState

class TaskQueue:
    def __init__(self,database):
        self.database=str(database); Path(self.database).parent.mkdir(parents=True,exist_ok=True)
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,task_json TEXT NOT NULL,state TEXT NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0,lease_until REAL,result_json TEXT,error TEXT,updated_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,task_id TEXT NOT NULL,
              event TEXT NOT NULL,detail TEXT NOT NULL,at REAL NOT NULL);
            """)
    @contextmanager
    def _connect(self):
        db=sqlite3.connect(self.database,timeout=15,isolation_level=None)
        try:
            db.row_factory=sqlite3.Row; db.execute("PRAGMA journal_mode=WAL"); db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()
    @staticmethod
    def _event(db,task_id,event,detail):
        db.execute("INSERT INTO events(task_id,event,detail,at) VALUES(?,?,?,?)",
                   (task_id,event,detail[:500],time.time()))
    def enqueue(self,task):
        if task.max_attempts<1: raise ValueError("max_attempts must be positive")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                for dep in task.dependencies:
                    if dep==task.id or not db.execute("SELECT 1 FROM tasks WHERE id=?",(dep,)).fetchone():
                        raise ValueError("dependency must already exist and cannot reference itself: "+dep)
                db.execute("INSERT INTO tasks(id,task_json,state,updated_at) VALUES(?,?,?,?)",
                           (task.id,task.to_json(),TaskState.QUEUED.value,time.time()))
                self._event(db,task.id,"enqueued",task.role); db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK"); raise
    def claim(self,worker,lease_seconds=300):
        if lease_seconds<1: raise ValueError("lease_seconds must be positive")
        now=time.time()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            expired=db.execute("SELECT id,task_json,attempts FROM tasks WHERE state=? AND lease_until<?",
                               (TaskState.RUNNING.value,now)).fetchall()
            for row in expired:
                task=Task.from_json(row["task_json"])
                state=TaskState.QUEUED.value if row["attempts"]<task.max_attempts else TaskState.FAILED.value
                db.execute("UPDATE tasks SET state=?,lease_until=NULL,error=?,updated_at=? WHERE id=?",
                           (state,"worker lease expired",now,row["id"]))
                self._event(db,row["id"],"lease_expired",state)
            rows=db.execute("SELECT id,task_json,attempts FROM tasks WHERE state=? ORDER BY updated_at,id",
                            (TaskState.QUEUED.value,)).fetchall()
            for row in rows:
                task=Task.from_json(row["task_json"])
                states=[db.execute("SELECT state FROM tasks WHERE id=?",(dep,)).fetchone()[0] for dep in task.dependencies]
                if any(s in (TaskState.FAILED.value,TaskState.BLOCKED.value) for s in states):
                    db.execute("UPDATE tasks SET state=?,updated_at=? WHERE id=?",(TaskState.BLOCKED.value,now,task.id))
                    self._event(db,task.id,"blocked","dependency failed"); continue
                if not all(s==TaskState.SUCCEEDED.value for s in states): continue
                if row["attempts"]>=task.max_attempts:
                    db.execute("UPDATE tasks SET state=?,updated_at=? WHERE id=?",(TaskState.FAILED.value,now,task.id)); continue
                db.execute("UPDATE tasks SET state=?,attempts=attempts+1,lease_until=?,updated_at=? WHERE id=?",
                           (TaskState.RUNNING.value,now+lease_seconds,now,task.id))
                self._event(db,task.id,"claimed",worker); db.execute("COMMIT"); return task
            db.execute("COMMIT"); return None
    def finish(self,task_id,result):
        with self._connect() as db:
            cur=db.execute("UPDATE tasks SET state=?,result_json=?,lease_until=NULL,error=NULL,updated_at=? WHERE id=? AND state=?",
                (TaskState.SUCCEEDED.value,json.dumps(result,sort_keys=True),time.time(),task_id,TaskState.RUNNING.value))
            if cur.rowcount!=1: raise ValueError("task is not currently leased")
            self._event(db,task_id,"succeeded","result stored")
    def fail(self,task_id,error):
        with self._connect() as db:
            row=db.execute("SELECT task_json,attempts FROM tasks WHERE id=? AND state=?",
                           (task_id,TaskState.RUNNING.value)).fetchone()
            if not row: raise ValueError("task is not currently leased")
            task=Task.from_json(row["task_json"])
            state=TaskState.QUEUED.value if row["attempts"]<task.max_attempts else TaskState.FAILED.value
            db.execute("UPDATE tasks SET state=?,lease_until=NULL,error=?,updated_at=? WHERE id=?",
                       (state,error[:1000],time.time(),task_id))
            self._event(db,task_id,"failed_attempt",state)
    def status(self):
        with self._connect() as db:
            rows=db.execute("SELECT id,task_json,state,attempts,error FROM tasks ORDER BY updated_at").fetchall()
            return [{"id":r["id"],"title":Task.from_json(r["task_json"]).title,
                     "role":Task.from_json(r["task_json"]).role,"state":r["state"],
                     "attempts":r["attempts"],"error":r["error"]} for r in rows]
