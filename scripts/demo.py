"""Synthetic scenario; all commands execute the real AccessReview CLI."""
import argparse,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("step",choices=["ingest","queue","approve","stale","export","inspect"])
    p.add_argument("--db",default=os.environ.get("DEMO_DB","review.sqlite"))
    p.add_argument("--out",default=os.environ.get("DEMO_OUT","export.json"))
    a=p.parse_args()
    db=Path(a.db).absolute();out=Path(a.out).absolute()
    def call(*args,code=0):
        r=subprocess.run([sys.executable,"-m","accessreview","--db",str(db),*map(str,args)],cwd=ROOT,capture_output=True,text=True)
        if r.returncode!=code:raise SystemExit(r.stderr or "Unexpected CLI result")
        return json.loads(r.stdout) if code==0 else r.stderr.strip()
    if a.step=="ingest":
        r=call("ingest",ROOT/"examples","--as-of","2026-12-30")
        print(f"Snapshot reconciled: {r['employees']} employees | {r['accounts']} accounts | {r['grants']} grants")
        print(f"Findings: {r['findings']} | {r['by_severity']}")
        print("Active time-limited exception grants:",r["active_exception_grants"])
        print("New run:",r["created"],"| Evidence ID:",r["run_id"][:12])
    elif a.step=="queue":
        r=call("list","--status","pending")
        print("Pending review queue (fictional identities)")
        for f in r["findings"]:
            print(f"{f['severity']:8s} {f['code']:25s} {f['employee_id'] or '-':5s} {f['account_id'] or '-'}")
    elif a.step in ("approve","stale"):
        v=call("list");f=next(f for f in v["findings"] if f["code"]=="TERMINATED_ACTIVE_ACCOUNT")
        print("Review:",f["finding_id"],"|",f["detail"])
        args=("decide",f["finding_id"],"--revision","0","--reviewer","REV01","--decision","approve","--reason","Fictional lifecycle record confirms departure")
        if a.step=="approve":
            r=call(*args);print("Saved decision:",r["decision"],"| revision:",r["revision"]);print("Actual account change:",r["action_executed"])
        else:print(call(*args,code=2))
    elif a.step=="export":
        r=call("export","--out",out);print("Approved requests:",r["approved_requests"],"| Audit events:",r["audit_events"]);print("Actual account change:",r["execution_performed"])
    elif a.step=="inspect":
        e=json.loads(out.read_text())
        print("Export: advisory records, not automation instructions.")
        for f in e["approved_requests"]:
            print(f["proposed_action"],f["account_id"],"| reviewer",f["reviewer"],"| request_only",f["request_only"])
        print("Audit revisions:",len(e["audit"]),"| execution_performed:",e["execution_performed"])
        print("Source snapshots remain unchanged.")
if __name__=="__main__":main()
