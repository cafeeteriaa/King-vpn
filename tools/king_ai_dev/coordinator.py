from pathlib import Path
from .models import new_task
from .queue import TaskQueue
from .policy import authorize_path, requires_owner_approval

class Coordinator:
    def __init__(self,database): self.queue=TaskQueue(database)
    def plan_engineering_task(self,task_id,title,request):
        stages=[
          ("research","Research and collect upstream evidence",()),
          ("architecture","Design compatible implementation",("research",)),
          ("implementation","Implement in isolated workspace",("architecture",)),
          ("test","Run automated tests and static checks",("implementation",)),
          ("security","Security review",("test",)),
          ("regression","Regression review",("security",)),
          ("integration","Prepare branch and PR evidence",("regression",)),
        ]
        ids={}
        for role,label,deps in stages:
            current=task_id+"."+role
            self.queue.enqueue(new_task(current,label+": "+title,role,{"request":request,"stage":role},
                                        tuple(ids[d] for d in deps)))
            ids[role]=current
        return list(ids.values())
    @staticmethod
    def validate_patch_paths(paths):
        rejected=[p for p in paths if not authorize_path(p)]
        if rejected: raise PermissionError("agent patch contains protected/unsafe paths: "+", ".join(rejected))
    @staticmethod
    def approval_required(action): return requires_owner_approval(action)
