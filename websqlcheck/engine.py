from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, urlsplit
import threading
import time
from itertools import islice
from .report import safe_url, sensitive
import json
import re
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.console import Console
from rich.text import Text
from .request import MAX_FIELDS, Target, split_target, mutate_query, mutate_form, flatten_json, mutate_json, mutate_path, mutate_xml
from .http import HttpClient, DEFAULT_MAX_RESPONSE_BYTES
from .scope import Scope
from .detectors import ErrorDetector, BooleanDetector, TimeDetector, UnionDetector, DatabaseFingerprint

MAX_TARGETS = 1000
MAX_JOBS = 10000


@dataclass
class ScanConfig:
    method: str = "GET"
    body: str = ""
    content_type: str = ""
    workers: int = 10
    timeout: int = 10
    proxy: str = ""
    retries: int = 1
    rate: float = 0.0
    verify_tls: bool = True
    techniques: tuple = ("error", "boolean", "time", "union")
    delay: int = 4
    baseline_requests: int = 3
    scope: object = None
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES

    def __post_init__(self):
        for value, low, high, name in [
            (self.workers, 1, 32, "workers"), (self.timeout, 1, 120, "timeout"),
            (self.retries, 0, 5, "retries"), (self.delay, 2, 60, "delay"),
            (self.baseline_requests, 1, 20, "baseline"),
            (self.max_response_bytes, 1, 16 * 1024 * 1024, "max-response-bytes"),
        ]:
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"--{name} must be between {low} and {high}")
        if self.rate != 0 and not 0.1 <= self.rate <= 1000:
            raise ValueError("--rate must be zero or between 0.1 and 1000")
        if self.workers * self.max_response_bytes > 128 * 1024 * 1024:
            raise ValueError("Combined worker response limit exceeds 128 MiB")


class Scanner:
    def __init__(self, config: ScanConfig, headers=None):
        self.config = config
        self.headers = headers or {}
        self.console = Console()
        self.findings = []
        self.errors = []
        self.error_detector = ErrorDetector()
        self.boolean_detector = BooleanDetector()
        self.time_detector = TimeDetector()
        self.union_detector = UnionDetector()
        self.fingerprinter = DatabaseFingerprint()
        self.scope = None
        self._warned = set()
        self._warn_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._next_request = 0.0

    def wait_for_slot(self, deadline=None):
        if not self.config.rate:
            return True
        with self._rate_lock:
            now = time.perf_counter()
            slot = max(now, self._next_request)
            if deadline is not None and slot >= deadline:
                return False
            self._next_request = slot + 1 / self.config.rate
        if slot > now:
            time.sleep(slot - now)
        return True

    def resolve_scope(self, targets):
        spec = self.config.scope
        if isinstance(spec, Scope):
            return spec
        if spec:
            return Scope.parse([spec] if isinstance(spec, str) else spec)
        return Scope.from_targets(t.url for t in targets)

    def in_scope(self, url):
        return self.scope is not None and self.scope.allows(url)

    def warn_once(self, key, message):
        with self._warn_lock:
            if key in self._warned:
                return
            self._warned.add(key)
            self.errors.append(key + (message,))
        self.console.print(Text.assemble(("Warning: ", "yellow"), message))

    def build_client(self, target_headers=None, target_url=None):
        merged = dict(self.headers)
        merged.update(target_headers or {})
        scope = self.scope if self.scope is not None else Scope.from_targets([target_url or ""])
        client = HttpClient(self.config.timeout, self.config.proxy or None, merged, self.config.retries, 0, self.config.verify_tls, scope.allows, self.config.max_response_bytes)
        client.wait_for_slot = self.wait_for_slot
        return client

    def parameter_jobs(self, target: Target):
        query = split_target(target)
        for index, (name, value) in enumerate(query):
            yield ("query", name, value, index)
        content = target.content_type.lower()
        if target.body and "application/x-www-form-urlencoded" in content:
            for index, (name, value) in enumerate(parse_qsl(target.body, keep_blank_values=True, max_num_fields=MAX_FIELDS)):
                yield ("form", name, value, index)
        raw_path = urlsplit(target.url).path.split("/")
        for index, value in enumerate(raw_path):
            if value:
                yield ("path", f"path[{index}]", value, index)
        for header_name, header_value in target.headers.items():
            if sensitive(header_name) or header_name.lower() in {"host", "content-length", "user-agent"}:
                continue
            yield ("header", header_name, header_value, header_name)
        if target.body and "application/json" in content:
            try:
                data = json.loads(target.body)
                for path, value in flatten_json(data):
                    if isinstance(value, (str, int, float)):
                        yield ("json", ".".join(map(str, path)), str(value), path)
            except (ValueError, TypeError, RecursionError):
                raise ValueError("Invalid JSON body") from None
        if target.body and ("xml" in content or "application/soap" in content):
            for match in re.finditer(r">([^<>]+)<", target.body):
                value = match.group(1).strip()
                if value:
                    yield ("xml", f"xml[{match.start()}]", value, value)

    def request_fn(self, client, target, kind, name, original, index, payload):
        if kind == "query":
            url = mutate_query(target.url, index, original + payload)
            return client.request(target.method, url, data=target.body if target.body else None)
        if kind == "form":
            body = mutate_form(target.body, index, original + payload)
            return client.request(target.method, target.url, data=body, headers={"Content-Type": target.content_type or "application/x-www-form-urlencoded"})
        if kind == "json":
            body = mutate_json(target.body, index, original + payload)
            return client.request(target.method, target.url, data=body, headers={"Content-Type": target.content_type or "application/json"})
        if kind == "path":
            url = mutate_path(target.url, index, original + payload)
            return client.request(target.method, url, data=target.body or None)
        if kind == "header":
            headers = dict(target.headers)
            headers[index] = original + payload
            return client.request(target.method, target.url, data=target.body or None, headers=headers)
        if kind == "xml":
            body = mutate_xml(target.body, index, original + payload)
            return client.request(target.method, target.url, data=body, headers={"Content-Type": target.content_type or "application/xml"})
        return client.request(target.method, target.url, data=target.body or None)

    def scan_parameter(self, target, job):
        client = self.build_client(target.headers, target.url)
        try:
            return self._scan_parameter(client, target, job)
        finally:
            client.session.close()

    def _scan_parameter(self, client, target, job):
        kind, name, original, index = job
        baseline_samples = []
        baseline_result = None
        for _ in range(max(1, self.config.baseline_requests)):
            result = client.request(target.method, target.url, data=target.body or None)
            if result.error:
                self.warn_once((safe_url(target.url), "baseline"), f"baseline request to {safe_url(target.url)} failed ({result.error}); this target was not tested.")
                return []
            baseline_result = result
            baseline_samples.append(result.elapsed)
        findings = []
        fingerprint = self.fingerprinter.identify(baseline_result.body if baseline_result else "")
        db_hint = fingerprint[0][0] if fingerprint else ""
        baseline_hits = self.error_detector.baseline_hits(baseline_result)
        request_with_payload = lambda payload: self.request_fn(client, target, kind, name, original, index, payload)
        if "error" in self.config.techniques:
            for payload in ["'123", "''123", "`123", '")123', '"))123', "`)123", "`))123", "'))123", "')123\"123", "[]123", '\"\"123', "'\"123", '\"\'123', "\\123"]:
                result = request_with_payload(payload)
                if result.error:
                    continue
                findings.extend(self.error_detector.detect(baseline_hits, result, name, payload))
                if findings:
                    break
        if "boolean" in self.config.techniques:
            findings.extend(self.boolean_detector.detect(client, baseline_result, request_with_payload, name))
        if "time" in self.config.techniques:
            findings.extend(self.time_detector.detect(baseline_samples, request_with_payload, name, self.config.delay, db_hint))
        if "union" in self.config.techniques:
            findings.extend(self.union_detector.detect(baseline_result, request_with_payload, name))
        return findings

    def scan(self, targets):
        jobs = []
        targets = list(islice(targets, MAX_TARGETS + 1))
        if len(targets) > MAX_TARGETS:
            raise ValueError("Too many targets")
        self.findings.clear()
        self.errors.clear()
        self._warned.clear()
        self.scope = self.resolve_scope(targets)
        for target in targets:
            if not self.in_scope(target.url):
                self.warn_once((safe_url(target.url), "scope"), f"{safe_url(target.url)} is outside the scope ({self.scope.describe()}) and was skipped.")
                continue
            for job in self.parameter_jobs(target):
                if len(jobs) >= MAX_JOBS:
                    raise ValueError("Too many parameters across targets")
                jobs.append((target, job))
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn()) as progress:
            task = progress.add_task("Scanning", total=len(jobs))
            with ThreadPoolExecutor(max_workers=max(1, self.config.workers)) as pool:
                futures = {pool.submit(self.scan_parameter, target, job): (target, job) for target, job in jobs}
                for future in as_completed(futures):
                    target, job = futures[future]
                    try:
                        results = future.result()
                    except Exception as exc:
                        results = []
                        self.warn_once((safe_url(target.url), job[0]), f"Request failed on {safe_url(target.url)} ({type(exc).__name__})")
                    self.findings.extend(results)
                    progress.advance(task)
        return self.findings
