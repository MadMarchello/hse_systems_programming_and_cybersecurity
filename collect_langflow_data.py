"""Выгрузка NVD, OSV, GitHub Advisory и CISA KEV для исследования Langflow."""

import argparse
import csv
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


DATA_DIR = Path(__file__).resolve().parent / "data"
PACKAGE = "langflow"
NVD_FILE = "raw/nvd-keyword-langflow.json"
TABLE_NAME = "nvd-langflow-cves"
CSV_TABLE = f"{TABLE_NAME}.csv"
JSON_TABLE = f"{TABLE_NAME}.json"
CSV_FIELDS = (
    "id", "published", "gate", "impact", "cwe", "severity", "score",
    "summary", "summary_ru", "note",
)

# Классификация для списка NVD из исходного исследования.
CWE_GROUPS = {
    "Выполнение кода": "94 95 96 78 77 74 917 829",
    "Десериализация": "502",
    "Обход путей": "22 23 35 36 73 61 610",
    "SSRF": "918",
    "Межсайтовый скриптинг": "79",
    "Отказ в обслуживании": "400 770 835 1333",
    "Секреты и раскрытие": "200 209 312 256 311 319 327 326 338 330",
    "Ошибки доступа": (
        "639 284 306 287 862 863 269 285 276 732 668 613 307 290 "
        "346 255 266 520 913 807 522 798 321"
    ),
}
CWE_IMPACT = {
    f"CWE-{number}": impact
    for impact, numbers in CWE_GROUPS.items()
    for number in numbers.split()
}
CODE_EXECUTION_TEXT = re.compile(
    r"\bcode execution\b|arbitrary code|code injection|command injection|"
    r"os command|shell injection|\brce\b|unsafe eval|execute arbitrary",
    re.IGNORECASE,
)
# Эти записи в исходном списке переклассифицировали по описанию NVD.
REVIEWED_CODE_EXECUTION = {
    "CVE-2024-42835", "CVE-2026-7803", "CVE-2026-13448", "CVE-2026-7755",
    "CVE-2026-17630", "CVE-2026-76059", "CVE-2026-93675", "CVE-2026-97673",
    "CVE-2026-97678",
}


def fetch_json(url, *, body=None, headers=None):
    request_headers = {"User-Agent": "aisec-hse-research/1.0"}
    payload = None
    if body is not None:
        request_headers["Content-Type"] = "application/json"
        payload = json.dumps(body).encode()
    request = Request(url, data=payload, headers=request_headers)
    for name, value in (headers or {}).items():
        request.add_unredirected_header(name, value)
    with urlopen(request, timeout=90) as response:
        return json.load(response), response.headers


def fetch_nvd():
    endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    query = {"keywordSearch": PACKAGE, "resultsPerPage": 2000, "startIndex": 0}
    api_key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    first_page, _ = fetch_json(f"{endpoint}?{urlencode(query)}", headers=headers)
    records = first_page["vulnerabilities"]
    while len(records) < first_page["totalResults"]:
        query["startIndex"] = len(records)
        sleep(6)
        page, _ = fetch_json(f"{endpoint}?{urlencode(query)}", headers=headers)
        if page["startIndex"] != query["startIndex"] or not page["vulnerabilities"]:
            raise ValueError("NVD вернула неполную выгрузку.")
        records.extend(page["vulnerabilities"])
    if len({item["cve"]["id"] for item in records}) != first_page["totalResults"]:
        raise ValueError("Число уникальных записей NVD не совпало с totalResults.")
    return {**first_page, "resultsPerPage": len(records)}


def fetch_osv():
    url = "https://api.osv.dev/v1/query"
    body = {"package": {"name": PACKAGE, "ecosystem": "PyPI"}}
    records = []
    while True:
        page, _ = fetch_json(url, body=body)
        records.extend(page.get("vulns", []))
        token = page.get("next_page_token")
        if not token:
            return {"vulns": records}
        body["page_token"] = token


def fetch_ghsa():
    url = f"https://api.github.com/advisories?ecosystem=pip&affects={PACKAGE}&per_page=100"
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    records = []
    while url:
        page, response_headers = fetch_json(url, headers=headers)
        if not isinstance(page, list):
            raise ValueError("GitHub Advisory API вернул неожиданный формат.")
        records.extend(page)
        next_page = re.search(r'<([^>]+)>;\s*rel="next"', response_headers.get("Link", ""))
        url = next_page.group(1) if next_page else None
    return records


def fetch_kev():
    catalog, _ = fetch_json(
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
        "known_exploited_vulnerabilities.json"
    )
    if len(catalog["vulnerabilities"]) != catalog["count"]:
        raise ValueError("Число записей KEV не совпало с count.")
    return catalog


def vulnerable_products(cve):
    products = set()
    nodes = [node for config in cve.get("configurations") or [] for node in config["nodes"]]
    while nodes:
        node = nodes.pop()
        nodes.extend(node.get("children", []))
        for match in node.get("cpeMatch", []):
            parts = re.split(r"(?<!\\):", match["criteria"])
            if match.get("vulnerable", True) and len(parts) >= 5:
                products.add(parts[4].lower())
    return products


def nvd_gate(products, description_lower):
    if PACKAGE in products:
        return "CPE"
    if "langflow_desktop" in products:
        return "исключено"
    if (
        not products
        and re.search(rf"\b{PACKAGE}\b", description_lower)
        and "desktop" not in description_lower
    ):
        return "вручную"
    return "не разобрано"


def get_cwe(cve):
    weaknesses = sorted(
        cve.get("weaknesses") or [], key=lambda item: item.get("source") != "nvd@nist.gov"
    )
    for weakness in weaknesses:
        for description in weakness["description"]:
            if description["value"].startswith("CWE-"):
                return description["value"]
    return "—"


def get_cvss(cve):
    metrics = cve.get("metrics") or {}
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        scores = metrics.get(version, [])
        if scores:
            best = min(scores, key=lambda item: (
                item.get("type") != "Primary", not (item.get("source") or "").startswith("nvd@"),
            ))
            return best["cvssData"].get("baseScore"), best["cvssData"].get("baseSeverity", "")
    return None, ""


def build_nvd_table(nvd):
    included, excluded = [], []
    for item in nvd["vulnerabilities"]:
        cve = item["cve"]
        published = cve["published"][:10]
        if not "2023" <= published[:4] <= "2026":
            continue
        description = next(
            (entry["value"] for entry in cve["descriptions"] if entry["lang"] == "en"), ""
        )
        description_lower = description.lower()
        gate = nvd_gate(vulnerable_products(cve), description_lower)
        cwe = get_cwe(cve)
        score, severity = get_cvss(cve)
        row = {
            "id": cve["id"], "published": published, "year": published[:4],
            "cwe": cwe, "impact": CWE_IMPACT.get(cwe, "Прочее"),
            "score": score, "severity": severity, "summary": " ".join(description.split())[:240],
            "gate": gate,
        }
        if gate in ("CPE", "вручную"):
            row["rce_text"] = bool(CODE_EXECUTION_TEXT.search(row["summary"]))
            if gate == "CPE" and "langflow desktop" in description_lower:
                row["note"] = "текст говорит Desktop, CPE — langflow"
            if row["id"] in REVIEWED_CODE_EXECUTION:
                row.update(impact="Выполнение кода", note=f"класс по тексту NVD, CWE {cwe}")
            included.append(row)
        else:
            if gate == "исключено":
                row["why"] = "CPE langflow:langflow_desktop"
                if cwe not in CWE_IMPACT and "cross-site scripting" in description_lower:
                    row["impact"] = "Межсайтовый скриптинг"
            excluded.append(row)
    return {
        "snapshot": nvd["timestamp"][:10],
        "keyword_total": nvd["totalResults"],
        "included": sorted(included, key=lambda row: (row["published"], row["id"])),
        "excluded": excluded,
    }


def load_translations(output_dir):
    translations = {}
    for directory in dict.fromkeys((DATA_DIR, output_dir)):
        path = directory / CSV_TABLE
        if path.is_file():
            with path.open(encoding="utf-8", newline="") as source:
                for row in csv.DictReader(source):
                    if row.get("summary_ru"):
                        translations[row["id"], row["summary"]] = row["summary_ru"]
    return translations


def save_results(output_dir, raw, table):
    translations = load_translations(output_dir)
    (output_dir / "raw").mkdir(parents=True, exist_ok=True)
    files = {**raw, JSON_TABLE: table}
    # Сначала готовим полный набор файлов, затем заменяем прежние.
    with TemporaryDirectory(dir=output_dir) as directory:
        staging = Path(directory)
        (staging / "raw").mkdir()
        for path, value in files.items():
            (staging / path).write_text(
                json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        with (staging / CSV_TABLE).open("w", encoding="utf-8", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            for row in table["included"]:
                translation = translations.get((row["id"], row["summary"]), "")
                writer.writerow({**row, "summary_ru": translation})
        for path in (*files, CSV_TABLE):
            (staging / path).replace(output_dir / path)


def collect_raw(offline):
    sources = {
        NVD_FILE: fetch_nvd,
        "raw/osv-query.json": fetch_osv,
        "raw/ghsa-langflow.json": fetch_ghsa,
        "raw/kev.json": fetch_kev,
    }
    raw = {}
    for path, fetch in sources.items():
        print(path, flush=True)
        raw[path] = json.loads((DATA_DIR / path).read_text(encoding="utf-8")) if offline else fetch()
    return raw


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="При необходимости задайте NVD_API_KEY или GITHUB_TOKEN."
    )
    parser.add_argument(
        "--offline", action="store_true", help="читать сохранённые ответы из data/raw рядом со скриптом"
    )
    parser.add_argument(
        "--output-dir", type=Path, default=DATA_DIR, help="каталог результатов, по умолчанию data"
    )
    args = parser.parse_args()
    output_dir = args.output_dir.resolve()
    try:
        raw = collect_raw(args.offline)
        table = build_nvd_table(raw[NVD_FILE])
        save_results(output_dir, raw, table)
    except (OSError, ValueError, KeyError) as error:
        message = f"Сбор прерван: {error}"
        if (
            isinstance(error, HTTPError)
            and error.filename.startswith("https://api.github.com/")
            and (error.code == 429 or error.headers.get("X-RateLimit-Remaining") == "0")
        ):
            message += "\nПовторите позже или задайте GITHUB_TOKEN."
        raise SystemExit(message) from error
    print(f"NVD: {len(table['included'])} записей. Результаты в {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
