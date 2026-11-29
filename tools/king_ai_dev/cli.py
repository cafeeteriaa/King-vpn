import argparse, json
from pathlib import Path
from .coordinator import Coordinator
from .providers import provider_status

def main():
    parser=argparse.ArgumentParser(description="KING AI free-only development coordinator")
    parser.add_argument("--db",default=".king_ai/queue.sqlite3")
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("providers")
    plan=sub.add_parser("plan"); plan.add_argument("--id",required=True); plan.add_argument("--title",required=True); plan.add_argument("--request",required=True)
    sub.add_parser("status"); args=parser.parse_args()
    if args.command=="providers": print(json.dumps(provider_status(),indent=2)); return 0
    c=Coordinator(Path(args.db))
    if args.command=="plan": print(json.dumps({"task_ids":c.plan_engineering_task(args.id,args.title,args.request)},indent=2))
    else: print(json.dumps(c.queue.status(),indent=2))
    return 0
if __name__=="__main__": raise SystemExit(main())
