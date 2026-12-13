import csv
import html
import json
import os
import re
from urllib.parse import unquote_plus, urlsplit, urlunsplit


def sensitive(name):
    key = re.sub(r"[^a-z0-9]", "", unquote_plus(str(name)).lower())
    return any(part in key for part in ("password", "passwd", "secret", "token", "authorization",
                                        "cookie", "session", "apikey", "credential", "signature")) or key in {
        "key", "auth", "pwd", "sid", "sig", "code", "accesskey", "bearer"
    }


def clean_text(value):
    return "".join(c for c in str(value) if c.isprintable())


def safe_url(url):
    try:
        parts = urlsplit(url)
        if not parts.hostname or parts.scheme not in ("http", "https"):
            return "[invalid URL]"
        fields = []
        for field in parts.query.split("&"):
            name = field.partition("=")[0]
            fields.append(name + "=[REDACTED]" if sensitive(name) else field)
        return clean_text(urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1],
                                      parts.path, "&".join(fields), "")))
    except ValueError:
        return "[invalid URL]"


def sanitize(value):
    if isinstance(value, dict):
        return {clean_text(k): "[REDACTED]" if sensitive(k) else sanitize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        return safe_url(value) if value.lower().startswith(("http://", "https://")) else clean_text(value)
    return value


def sanitize_csv_cell(value):
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


class Reporter:
    def __init__(self, findings):
        self.findings = findings

    def records(self):
        return [sanitize({"technique": f.technique, "parameter": f.parameter, "payload": f.payload, "url": f.url, "confidence": f.confidence, "score": round(f.score, 4), "evidence": f.evidence}) for f in self.findings]

    def write(self, path: str, fmt: str = "json"):
        fmt = fmt.lower()
        if fmt not in {"json", "csv", "html"}:
            raise ValueError("Unsupported report format")
        rows = self.records()
        with open(path, "x", newline="", encoding="utf-8",
                  opener=lambda name, flags: os.open(name, flags, 0o600)) as output:
            if fmt == "json":
                json.dump(rows, output, indent=2)
                return
            if fmt == "csv":
                writer = csv.DictWriter(output, fieldnames=["technique", "parameter", "payload", "url", "confidence", "score", "evidence"])
                writer.writeheader()
                for row in rows:
                    row["evidence"] = json.dumps(row["evidence"], ensure_ascii=False)
                    writer.writerow({k: sanitize_csv_cell(v) for k, v in row.items()})
                return
            body = "".join(f"<tr><td>{html.escape(str(x['technique']))}</td><td>{html.escape(str(x['parameter']))}</td><td><pre>{html.escape(str(x['payload']))}</pre></td><td>{html.escape(str(x['url']))}</td><td>{html.escape(str(x['confidence']))}</td><td>{x['score']}</td><td><pre>{html.escape(json.dumps(x['evidence'], indent=2))}</pre></td></tr>" for x in rows)
            page = "<!doctype html><html><head><meta charset='utf-8'><title>WebSQL Check Report</title><style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.5rem;text-align:left;vertical-align:top}pre{white-space:pre-wrap}</style></head><body><h1>WebSQL Check Report</h1><table><thead><tr><th>Technique</th><th>Parameter</th><th>Payload</th><th>URL</th><th>Confidence</th><th>Score</th><th>Evidence</th></tr></thead><tbody>" + body + "</tbody></table></body></html>"
            output.write(page)
