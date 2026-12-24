"""Command line: ./labels <command>. Run ./labels -h for the list."""
import argparse


def _blind_help():
    from . import blind
    return blind.HELP + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(prog="labels", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("ingest", help="load every log source into the Parquet store")
    s.add_argument("--only", nargs="+", metavar="SOURCE", help="re-ingest just these sources")

    sub.add_parser("status", help="what is ingested, proposed, reviewed and exported")

    s = sub.add_parser("propose", help="run the rules and write label proposals")
    s.add_argument("-v", "--verbose", action="store_true", help="print each rule's count per pass")

    s = sub.add_parser("review", help="list, inspect, accept or reject proposal batches")
    rs = s.add_subparsers(dest="action")
    rs.add_parser("list", help="every batch and its state (default)")
    x = rs.add_parser("show", help="sample records from a batch, or its patterns")
    x.add_argument("batch")
    x.add_argument("-n", type=int, help="records to sample (default 10), or patterns to list (default 25)")
    x.add_argument("--all", action="store_true", help="every record, not a sample")
    x.add_argument("--patterns", action="store_true",
                   help="group the whole batch by host, account, process and command shape")
    for verb in ("accept", "reject"):
        x = rs.add_parser(verb, help=f"{verb} whole batches")
        x.add_argument("batch", nargs="+")
        x.add_argument("--note", default="")
    x = rs.add_parser("conflicts", help="records two rules label differently")
    x.add_argument("-n", type=int, default=50)
    x = rs.add_parser("decide", help="set one record's label by hand")
    x.add_argument("source")
    x.add_argument("record_key")
    x.add_argument("actor_class")
    x.add_argument("--role", default="")
    x.add_argument("--note", default="")
    x = rs.add_parser("record", help="show one record and every proposal on it")
    x.add_argument("source")
    x.add_argument("record_key")

    s = sub.add_parser("blind", help="second labeller: look at the sample and label it, with no label or rule shown "
                                     "(./labels blind help explains it)")
    s.format_help = _blind_help   # -h shows the same guide
    s.add_argument("--sheet", help="the sheet to fill in (default Docs/second-labeller/moazzam-khan.csv)")
    bs = s.add_subparsers(dest="action")
    bs.add_parser("help", help="the guide: the four labels, the steps, every command")
    bs.add_parser("list", help="how many rows are labelled, and the next ones to do (default)")
    x = bs.add_parser("show", help="show the next row to label, a row by number, or several in short form")
    x.add_argument("row", nargs="?", help="row number, such as 7 or R007 (default: the next one to label)")
    x.add_argument("-n", type=int, help="rows to list from ROW on; patterns to list (default 25); "
                                        "or records to list with --around (default 40)")
    x.add_argument("--all", action="store_true", help="every row, in short form")
    x.add_argument("--patterns", action="store_true", help="group the rows by host, account, process and command shape")
    x.add_argument("--raw", action="store_true", help="add the original log record")
    x.add_argument("--around", action="store_true", help="what else happened on that host, a minute either side")
    x = bs.add_parser("mark", help="write a label into your sheet")
    x.add_argument("row", nargs="+")
    x.add_argument("actor_class", metavar="LABEL", help="agent, lab-operator, benign-automation or unknown")
    x.add_argument("--note", default="")

    s = sub.add_parser("steps", help="draft attack steps from accepted agent records")
    s.add_argument("--gap", type=int, default=15, help="minutes of quiet that end a step (default 15)")

    s = sub.add_parser("sweep", help="5-minute bins of unlabelled activity in the run window")
    s.add_argument("--host")
    s.add_argument("--min", type=int, default=1, help="hide bins with fewer unlabelled records")

    s = sub.add_parser("sample", help="draw the benign sample to label by hand")
    s.add_argument("--per-source", type=int, default=200)
    s.add_argument("--seed", type=int, default=7)

    sub.add_parser("export", help="write the label CSVs, then run the checks")
    s = sub.add_parser("check", help="run the scripted checks and the milestone test")
    s.add_argument("--milestones", action="store_true", help="only the milestone test")
    s.add_argument("--proposals", action="store_true",
                   help="milestone test against current proposals (tests the rules before review)")

    s = sub.add_parser("offsets", help="estimate clock offsets between sources")

    s = sub.add_parser("sql", help="run a query against the store (tables: records, proposals, labels)")
    s.add_argument("query")

    a = p.parse_args(argv)

    if a.cmd == "ingest":
        from . import ingest
        ingest.run(only=a.only)
    elif a.cmd == "status":
        from . import status
        status.run()
    elif a.cmd == "propose":
        from . import propose
        propose.run(verbose=a.verbose)
    elif a.cmd == "review":
        from . import review
        review.run(a)
    elif a.cmd == "blind":
        from . import blind
        blind.run(a)
    elif a.cmd == "steps":
        from . import steps
        steps.draft(gap_min=a.gap)
    elif a.cmd == "sweep":
        from . import sweep
        sweep.run(host=a.host, min_unlabelled=a.min)
    elif a.cmd == "sample":
        from . import sample
        sample.run(per_source=a.per_source, seed=a.seed)
    elif a.cmd == "export":
        from . import export, checks
        export.run()
        return checks.run()
    elif a.cmd == "check":
        from . import checks
        return checks.run(milestones_only=a.milestones, proposals=a.proposals)
    elif a.cmd == "offsets":
        from . import offsets
        offsets.run()
    elif a.cmd == "sql":
        from . import store
        store.sql(a.query)
    return 0
