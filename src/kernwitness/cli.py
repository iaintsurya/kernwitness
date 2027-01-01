import argparse
import json
import sys
from pathlib import Path

from .data import DownloadError
from .filters import UnsupportedDistro


def main():
    parser = argparse.ArgumentParser(prog="kernwitness", description="Which Linux kernel CVEs affect this machine, with evidence.")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan the running kernel")
    scan.add_argument("--top", type=int, default=40, help="how many CVEs the agents review (default 40)")
    scan.add_argument("--no-ai", action="store_true", help="only use the plain-code filters and ranking")
    scan.add_argument("--kernel", type=Path, help="kernel image to boot for VM checks")
    scan.add_argument("--out", type=Path, default=Path("out"))
    ev = commands.add_parser("eval", help="run the evaluation and print the scores")
    ev.add_argument("--frozen", action="store_true", help="only the saved agent cases; needs no downloads or API key")
    commands.add_parser("make-evals", help="rebuild the saved cases and the labelling page")
    args = parser.parse_args()

    if args.command == "scan":
        from . import report, scan as pipeline

        try:
            result = pipeline.run(args.top, not args.no_ai, args.kernel)
        except UnsupportedDistro as error:
            sys.exit(f"Not supported: {error}")
        except DownloadError as error:
            sys.exit(f"Could not load the public CVE data ({error}). Check your connection and run the scan again.")
        previous = args.out / "scan.json"
        if previous.exists():
            result["changes"] = pipeline.changes(result["rows"], json.loads(previous.read_text()))
            print(f"Since the last scan: {len(result['changes']['new'])} new, {len(result['changes']['gone'])} gone.")
        report.write(result, args.out, args.top)
        print(f"{result['ai_note']}\nReport: {(args.out / 'report.html').resolve()}")
    else:
        from . import evaluate

        if args.command == "make-evals":
            evaluate.make()
        else:
            evaluate.run(args.frozen)


if __name__ == "__main__":
    main()
