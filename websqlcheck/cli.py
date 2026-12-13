import argparse
import sys
from contextlib import nullcontext
from pathlib import Path
from rich.console import Console
from rich.text import Text
from .engine import Scanner, ScanConfig, MAX_TARGETS
from .http import DEFAULT_MAX_RESPONSE_BYTES
from .request import Target, parse_headers, parse_raw_request
from .report import Reporter, safe_url, clean_text
from .scope import Scope, ScopeError
from .http import valid_destination

console = Console()

LOGO = r"""
██╗    ██╗███████╗██████╗ ███████╗ ██████╗ ██╗     
██║    ██║██╔════╝██╔══██╗██╔════╝██╔═══██╗██║     
██║ █╗ ██║█████╗  ██████╔╝███████╗██║   ██║██║     
██║███╗██║██╔══╝  ██╔══██╗╚════██║██║▄▄ ██║██║     
╚███╔███╔╝███████╗██████╔╝███████║╚██████╔╝███████╗
 ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝ ╚══▀▀═╝ ╚══════╝
"""

def show_banner():
    console.print(Text(LOGO, style="bold white"))
    console.print(Text("Usage: websql_check -f urls.txt [options]", style="dim white"))
    console.print("[dim white]Help: websql_check -h\n[/dim white]")

def build_parser():
    p = argparse.ArgumentParser(prog="websql_check", description="SQL injection detection toolkit")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("-f", "--file")
    source.add_argument("--stdin", action="store_true")
    source.add_argument("--request-file")
    p.add_argument("--base-url")
    p.add_argument("-m", "--method", default="GET")
    p.add_argument("-d", "--data", default="")
    p.add_argument("--content-type", default="application/x-www-form-urlencoded")
    p.add_argument("-w", "--workers", type=int, default=10)
    p.add_argument("-p", "--proxy", default="")
    p.add_argument("-H", "--header", default="")
    p.add_argument("-t", "--timeout", type=int, default=10)
    p.add_argument("--retries", type=int, default=1)
    p.add_argument("--rate", type=float, default=0.0)
    p.add_argument("--delay", type=int, default=4)
    p.add_argument("--baseline", type=int, default=3)
    p.add_argument("--techniques", default="error,boolean,time,union")
    p.add_argument("--scope", action="append", default=[], metavar="HOSTS", help="hosts we may talk to, e.g. example.com, *.example.com, host:8443, 10.0.0.0/24 (comma separated or repeated). Default: only the hosts of the given targets. Redirects to any other host are not followed.")
    p.add_argument("--max-response-bytes", type=int, default=DEFAULT_MAX_RESPONSE_BYTES, help="keep at most this many bytes of each response (default: %(default)s)")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("-o", "--output")
    p.add_argument("--format", choices=["json", "csv", "html"], default="json")
    p.add_argument("--exit-on-find", action="store_true")
    return p

def load_targets(args):
    headers = parse_headers(args.header)
    if args.request_file:
        return [parse_raw_request(args.request_file, args.base_url)], headers
    targets = []
    with (open(args.file, encoding="utf-8") if args.file else nullcontext(sys.stdin)) as source:
        while True:
            line = source.readline(16386)
            if not line:
                break
            if len(line) > 16385:
                raise ValueError("Target URL too long")
            if line.strip():
                if len(targets) >= MAX_TARGETS:
                    raise ValueError("Too many targets")
                targets.append(Target(line.strip(), args.method.upper(), headers, args.data, args.content_type))
    if not targets:
        raise ValueError("No targets supplied")
    return targets, headers


def render_finding(finding) -> Text:
    line = Text()
    line.append(finding.technique.upper(), style="red")
    line.append(" ")
    line.append(clean_text(finding.parameter), style="bold")
    line.append(f" {finding.confidence} {safe_url(finding.url)}")
    return line

def check_output_path(parser, path):
    out = Path(path)
    if not path or out.is_symlink() or out.exists() or not out.parent.is_dir():
        parser.error("Choose a new report file in an existing directory")


def main():
    parser = build_parser()
    show_banner()
    args = parser.parse_args()
    if args.output is not None:
        check_output_path(parser, args.output)
    try:
        scope = Scope.parse(args.scope) if args.scope else None
    except ScopeError:
        parser.error("Invalid scope entry")
    if args.proxy and not valid_destination(args.proxy):
        parser.error("Expected an HTTP(S) proxy without embedded credentials")
    techniques = tuple(x.strip().lower() for x in args.techniques.split(",") if x.strip())
    if not techniques or set(techniques) - {"error", "boolean", "time", "union"}:
        parser.error("Invalid techniques")
    if args.insecure:
        console.print("Warning: TLS certificate verification disabled", style="yellow")
    try:
        config = ScanConfig(method=args.method.upper(), body=args.data, content_type=args.content_type,
                            workers=args.workers, timeout=args.timeout, proxy=args.proxy, retries=args.retries,
                            rate=args.rate, verify_tls=not args.insecure, techniques=techniques, delay=args.delay,
                            baseline_requests=args.baseline, scope=scope, max_response_bytes=args.max_response_bytes)
        targets, headers = load_targets(args)
        findings = Scanner(config, headers).scan(targets)
        if args.output:
            Reporter(findings).write(args.output, args.format)
    except (OSError, UnicodeError):
        parser.error("Unable to read input or create report")
    except ValueError as exc:
        parser.error(str(exc))
    console.print(Text.assemble("\n", ("Findings: ", "bold"), str(len(findings))))
    for finding in findings:
        console.print(render_finding(finding), soft_wrap=True)
    if args.output:
        console.print(Text.assemble(("Report written: ", "green"), clean_text(args.output)))
    if args.exit_on_find and findings:
        raise SystemExit(2)

if __name__ == "__main__":
    main()
