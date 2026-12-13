from dataclasses import dataclass
import json
from typing import Dict, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import re
from .http import valid_destination
from .scope import same_origin

MAX_INPUT = 1024 * 1024
MAX_FIELDS = 1024
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def validate_header(name, value):
    if not TOKEN.fullmatch(name) or any(ord(c) < 32 or 127 <= ord(c) < 160 or ord(c) > 255 for c in value):
        raise ValueError("Invalid HTTP header")
    if name.lower() in {"proxy-authorization", "transfer-encoding"}:
        raise ValueError("Unsupported transport header")


@dataclass
class Target:
    url: str
    method: str = "GET"
    headers: Dict[str, str] = None
    body: str = ""
    content_type: str = ""

    def __post_init__(self):
        if not TOKEN.fullmatch(self.method) or len(self.url) > 16384 or not valid_destination(self.url):
            raise ValueError("Invalid method or URL")
        if len(self.body) > MAX_INPUT:
            raise ValueError("Request body too large")
        self.headers = dict(self.headers or {})
        for name, value in self.headers.items():
            validate_header(name, value)
        validate_header("Content-Type", self.content_type)
        if not self.content_type:
            self.content_type = next((v for k, v in self.headers.items() if k.lower() == "content-type"), "")


def parse_headers(value: str) -> Dict[str, str]:
    return _header_lines(re.split(r"\\n|\n", value or ""))


def _header_lines(lines):
    result = {}
    seen = set()
    for item in lines:
        if not item:
            continue
        name, sep, value = item.partition(":")
        if not sep or name.lower() in seen or len(seen) >= 100:
            raise ValueError("Malformed or duplicate header")
        value = value.strip(" ")
        validate_header(name, value)
        seen.add(name.lower())
        if name.lower() not in {"host", "content-length"}:
            result[name] = value
    return result


def parse_raw_request(path: str, base_url: str) -> Target:
    with open(path, "rb") as source:
        raw = source.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("Request file too large")
    text = raw.decode("utf-8")
    sections = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    head, body = sections if len(sections) == 2 else (text, "")
    head = head.replace("\r\n", "\n")
    lines = head.split("\n")
    first = lines[0].split(" ")
    if len(first) not in (2, 3) or (len(first) == 3 and first[2] not in {"HTTP/1.0", "HTTP/1.1", "HTTP/2"}):
        raise ValueError("Invalid request line")
    method, target = first[:2]
    headers = _header_lines(lines[1:])
    if target.startswith("/") and not target.startswith("//"):
        if not valid_destination(base_url) or urlsplit(base_url).query or urlsplit(base_url).fragment:
            raise ValueError("Relative request requires a valid base URL")
        target = base_url.rstrip("/") + target
    elif base_url and not same_origin(base_url, target, False):
        raise ValueError("Request and base URL origins differ")
    return Target(target, method.upper(), headers, body)


def split_target(target: Target) -> List[Tuple[str, str]]:
    parts = urlsplit(target.url)
    return parse_qsl(parts.query, keep_blank_values=True, max_num_fields=MAX_FIELDS)


def mutate_query(url: str, index: int, value: str) -> str:
    parts = urlsplit(url)
    params = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=MAX_FIELDS)
    params[index] = (params[index][0], value)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params, doseq=True), parts.fragment))



def mutate_path(url: str, index: int, value: str) -> str:
    parts = urlsplit(url)
    segments = parts.path.split("/")
    segments[index] = value
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), parts.query, parts.fragment))

def mutate_form(body: str, index: int, value: str) -> str:
    params = parse_qsl(body, keep_blank_values=True, max_num_fields=MAX_FIELDS)
    params[index] = (params[index][0], value)
    return urlencode(params, doseq=True)


def flatten_json(data, path=()):
    if isinstance(data, dict):
        for key, value in data.items():
            yield from flatten_json(value, path + (key,))
    elif isinstance(data, list):
        for i, value in enumerate(data):
            yield from flatten_json(value, path + (i,))
    else:
        yield path, data


def set_json_path(data, path, value):
    current = data
    for item in path[:-1]:
        current = current[item]
    current[path[-1]] = value
    return data


def mutate_json(body: str, path, value: str) -> str:
    data = json.loads(body)
    set_json_path(data, path, value)
    return json.dumps(data, separators=(",", ":"))


def mutate_xml(body: str, token: str, value: str) -> str:
    pattern = r">(\s*)" + re.escape(token) + r"(\s*)<"
    return re.sub(pattern, lambda m: ">" + m.group(1) + value + m.group(2) + "<", body, count=1)
