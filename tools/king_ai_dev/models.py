from __future__ import annotations
from dataclasses import dataclass, asdict
from enum import StrEnum
from typing import Any
import json, time

class TaskState(StrEnum):
    QUEUED="queued"; RUNNING="running"; SUCCEEDED="succeeded"; FAILED="failed"; BLOCKED="blocked"

@dataclass(frozen=True)
class Task:
    id: str
    title: str
    role: str
    payload: dict[str, Any]
    dependencies: tuple[str, ...] = ()
    max_attempts: int = 2
    created_at: float = 0.0
    def to_json(self):
        value=asdict(self); value["dependencies"]=list(self.dependencies)
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    @classmethod
    def from_json(cls, raw):
        value=json.loads(raw); value["dependencies"]=tuple(value.get("dependencies",()))
        return cls(**value)

def new_task(task_id, title, role, payload, dependencies=(), max_attempts=2):
    return Task(task_id,title,role,payload,tuple(dependencies),max_attempts,time.time())
