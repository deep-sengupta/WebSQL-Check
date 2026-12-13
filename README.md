# WebSQL-Check

> A lightweight Python tool for detecting possible SQL injection vulnerabilities in web requests.

## What it does

WebSQL-Check supports four detection techniques:

* Error-based detection
* Boolean-based detection
* Time-based detection
* Union-based detection

It can check query parameters, form data, JSON, XML, paths, and headers.

## Install

```bash
pip install -r requirements.txt
```

## Quick Start

Scan URLs from a file:

```bash
python websql_check.py -f urls.txt
```

Scan from stdin:

```bash
cat urls.txt | python websql_check.py --stdin
```

Create a report:

```bash
python websql_check.py -f urls.txt -o report.json --format json
```

Supported report formats: `json`, `csv`, `html`

## Security and Scope

* Scans are restricted to the specified target hosts by default.
* Custom scope supports hostnames, wildcards, IP addresses, ports, and CIDR ranges.
* HTTPS to HTTP redirects are blocked.
* Sensitive headers are removed during cross-origin redirects.
* TLS certificate verification is enabled by default.
* Common sensitive values are redacted from reports.
* Existing report files are protected from accidental overwrites.
* Response sizes and worker counts are limited.
* Global request rate limiting is configurable.
* Invalid inputs and malformed requests are rejected.

## Useful Options

```text
--techniques error,boolean,time,union
-m POST
-H "Authorization: Bearer ..."
-p http://127.0.0.1:8080
-w 10
-t 10
--rate 5
--retries 1
--scope "example.com,*.example.com"
--max-response-bytes 2097152
```

For all available options:

```bash
python websql_check.py -h
```

## Example

Create `urls.txt`:

```text
https://example.com/page?id=1
https://example.com/product?id=2
```

Then run:

```bash
python websql_check.py -f urls.txt
```

## Safety

Use WebSQL-Check only on systems you own or have explicit permission to test.

Review findings manually to confirm potential vulnerabilities.
