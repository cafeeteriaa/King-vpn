from dataclasses import dataclass
REQUIRED_ROLES=frozenset({"architecture","security","regression"})
@dataclass(frozen=True)
class Review:
    reviewer_id: str; role: str; approved: bool; evidence: str

def review_gate(reviews):
    items=list(reviews); errors=[]
    ids=[r.reviewer_id for r in items]; roles=[r.role for r in items]
    if len(ids)!=len(set(ids)): errors.append("reviewers must be distinct")
    if len(roles)!=len(set(roles)): errors.append("review roles must be distinct")
    missing=REQUIRED_ROLES-set(roles)
    if missing: errors.append("missing review roles: "+", ".join(sorted(missing)))
    if any(not r.approved for r in items): errors.append("all required reviews must approve")
    if any(not r.evidence.strip() for r in items): errors.append("every review needs concrete evidence")
    return not errors,errors
