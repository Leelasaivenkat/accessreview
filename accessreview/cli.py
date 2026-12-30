import argparse,json,sys,sqlite3
from .core import ReviewError,reconcile,ingest,rows,decide,export,write_new
def main(argv=None):
    p=argparse.ArgumentParser(prog="accessreview",description="Local advisory HR access reconciliation; no identity providers or account changes.")
    p.add_argument("--db",default="review.sqlite")
    sub=p.add_subparsers(dest="command",required=True)
    i=sub.add_parser("ingest");i.add_argument("folder");i.add_argument("--as-of",required=True)
    l=sub.add_parser("list");l.add_argument("--run");l.add_argument("--status",choices=["pending","approve","waive","defer"])
    d=sub.add_parser("decide");d.add_argument("finding_id");d.add_argument("--revision",required=True,type=int);d.add_argument("--reviewer",required=True);d.add_argument("--decision",required=True,choices=["approve","waive","defer"]);d.add_argument("--reason",required=True)
    e=sub.add_parser("export");e.add_argument("--run");e.add_argument("--out",required=True)
    s=sub.add_parser("serve");s.add_argument("--port",type=int,default=8765)
    a=p.parse_args(argv)
    try:
        if a.command=="ingest": result=ingest(a.db,reconcile(a.folder,a.as_of))
        elif a.command=="list":result=rows(a.db,a.run,a.status)
        elif a.command=="decide":result=decide(a.db,a.finding_id,a.revision,a.reviewer,a.decision,a.reason)
        elif a.command=="export":
            result=export(a.db,a.run);write_new(a.out,result);result={"approved_requests":len(result["approved_requests"]),"audit_events":len(result["audit"]),"execution_performed":False}
        else:
            from .web import serve
            serve(a.db,a.port);return 0
        print(json.dumps(result,indent=2,sort_keys=True));return 0
    except ReviewError as e:print(f"AccessReview: {e}",file=sys.stderr);return 2
    except (OSError,ValueError,sqlite3.Error) as e:print("AccessReview: local I/O or value error.",file=sys.stderr);return 2
