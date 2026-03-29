import argparse
import json
import re
import os
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup, FeatureNotFound
from tqdm import tqdm

try:
    from Wappalyzer import Wappalyzer, WebPage  # type: ignore

    WAPPALYZER_AVAILABLE = True
except Exception:
    Wappalyzer = None  # type: ignore
    WebPage = None  # type: ignore
    WAPPALYZER_AVAILABLE = False

WAPPALYZER = None
WAPPALYZER_ERROR: str | None = None
WAPPALYZER_LOCK = threading.Lock()


# Headere pentru request-uri, ca sa aratam ca un browser normal
DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def normalize_domain(domain: str) -> str:
    # Normalizeaza domeniul la un URL valid
    domain = domain.strip()
    if not domain:
        return ""
    if domain.startswith("http://") or domain.startswith("https://"):
        return domain
    return f"https://{domain}"


def try_fetch(url: str, timeout: int) -> requests.Response:
    # Un request simplu cu redirect-uri permise
    session = requests.Session()
    return session.get(url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=True)


def fetch_with_fallback(domain: str, timeout: int) -> tuple[str, requests.Response | None, str | None, int]:
    # Incearca https, apoi http daca pica
    url = normalize_domain(domain)
    if not url:
        return "", None, "empty domain", 0
    start = time.time()
    try:
        response = try_fetch(url, timeout)
        elapsed = int((time.time() - start) * 1000)
        return response.url, response, None, elapsed
    except Exception:
        if url.startswith("https://"):
            http_url = "http://" + url[len("https://") :]
            start = time.time()
            try:
                response = try_fetch(http_url, timeout)
                elapsed = int((time.time() - start) * 1000)
                return response.url, response, None, elapsed
            except Exception as exc:
                elapsed = int((time.time() - start) * 1000)
                return http_url, None, str(exc), elapsed
        elapsed = int((time.time() - start) * 1000)
        return url, None, "request failed", elapsed


def extract_html_signals(html: str) -> dict[str, list[str]]:
    # Extrage semnale utile din HTML: script-uri, meta generator, inline JS
    try:
        soup = BeautifulSoup(html, "lxml")
    except FeatureNotFound:
        soup = BeautifulSoup(html, "html.parser")
    scripts = [s.get("src", "") for s in soup.find_all("script") if s.get("src")]
    metas = {
        (m.get("name") or m.get("property") or "").lower(): (m.get("content") or "")
        for m in soup.find_all("meta")
    }
    inline_scripts = " ".join(s.get_text(" ", strip=True) for s in soup.find_all("script") if not s.get("src"))
    return {
        "scripts": scripts,
        "meta_generator": metas.get("generator", ""),
        "inline_scripts": inline_scripts,
        "html": html,
    }


def add_evidence(
    found: dict[str, dict],
    name: str,
    categories: list[str],
    evidence: str,
    source: str,
    version: str | None = None,
) -> None:
    entry = found.setdefault(name, {"name": name, "categories": set(), "evidence": set(), "sources": set(), "version": set()})
    entry["categories"].update(categories)
    entry["evidence"].add(evidence)
    entry["sources"].add(source)
    if version:
        entry["version"].add(version)


def detect_from_headers(headers: dict, found: dict[str, dict]) -> None:
    # Detectii rapide din headers (CDN, proxy, etc.)
    headers_lower = {k.lower(): v for k, v in headers.items()}
    server = headers_lower.get("server", "").lower()
    if "cloudflare" in server or "cf-ray" in headers_lower:
        add_evidence(found, "Cloudflare", ["cdn", "security"], f"header: server={headers_lower.get('server', '')}", "headers")
    if "cloudfront" in headers_lower.get("via", "").lower() or "x-amz-cf-id" in headers_lower:
        add_evidence(found, "Amazon CloudFront", ["cdn"], "header: via contains cloudfront", "headers")
    if "akamai" in server or "akamaighost" in headers_lower.get("x-akamai-transformed", "").lower():
        add_evidence(found, "Akamai", ["cdn"], "header: server indicates akamai", "headers")


def detect_from_cookies(cookies: requests.cookies.RequestsCookieJar, found: dict[str, dict]) -> None:
    # Semnale din cookies (platforme, CMS-uri)
    for cookie in cookies:
        name = cookie.name.lower()
        if "shopify" in name:
            add_evidence(found, "Shopify", ["ecommerce", "platform"], f"cookie: {cookie.name}", "cookies")
        if name.startswith("wp-") or "wordpress" in name:
            add_evidence(found, "WordPress", ["cms"], f"cookie: {cookie.name}", "cookies")


def detect_from_html(signals: dict[str, list[str] | str], found: dict[str, dict]) -> None:
    # Semnale directe din HTML: script src, meta generator, inline JS
    html = signals["html"]
    scripts = signals["scripts"]
    inline_scripts = signals["inline_scripts"]
    meta_generator = signals["meta_generator"]

    def script_contains(value: str) -> bool:
        return any(value in s for s in scripts)

    def inline_contains(value: str) -> bool:
        return value in inline_scripts

    if "wp-content" in html or "wp-includes" in html or "wordpress" in meta_generator.lower():
        add_evidence(found, "WordPress", ["cms"], f"meta: generator={meta_generator}" if meta_generator else "html: wp-content", "html")
    if "woocommerce" in html or script_contains("woocommerce"):
        add_evidence(found, "WooCommerce", ["ecommerce"], "html: woocommerce", "html")

    if "cdn.shopify.com" in html or script_contains("cdn.shopify.com"):
        add_evidence(found, "Shopify", ["ecommerce", "platform"], "script: cdn.shopify.com", "html")
    if "wixstatic.com" in html or script_contains("wixstatic.com"):
        add_evidence(found, "Wix", ["website-builder"], "script: wixstatic.com", "html")
    if "static.squarespace.com" in html or script_contains("squarespace"):
        add_evidence(found, "Squarespace", ["website-builder"], "script: squarespace", "html")
    if "webflow.com" in html or "data-wf-site" in html:
        add_evidence(found, "Webflow", ["website-builder"], "html: data-wf-site or webflow.com", "html")

    if script_contains("googletagmanager.com/gtm.js"):
        add_evidence(found, "Google Tag Manager", ["tag-manager"], "script: googletagmanager.com/gtm.js", "html")
    if script_contains("googletagmanager.com/gtag/js") or script_contains("google-analytics.com/analytics.js") or inline_contains("gtag("):
        add_evidence(found, "Google Analytics", ["analytics"], "script: gtag/analytics.js", "html")
    if script_contains("connect.facebook.net/en_US/fbevents.js") or inline_contains("fbq("):
        add_evidence(found, "Facebook Pixel", ["analytics", "ads"], "script: fbevents.js or fbq()", "html")
    if script_contains("analytics.tiktok.com") or inline_contains("ttq("):
        add_evidence(found, "TikTok Pixel", ["analytics", "ads"], "script: analytics.tiktok.com or ttq()", "html")
    if script_contains("snap.licdn.com/li.lms-analytics/insight.min.js"):
        add_evidence(found, "LinkedIn Insight", ["analytics", "ads"], "script: snap.licdn.com/insight.min.js", "html")
    if script_contains("static.hotjar.com") or inline_contains("hotjar"):
        add_evidence(found, "Hotjar", ["analytics", "session-replay"], "script: static.hotjar.com", "html")
    if script_contains("cdn.segment.com/analytics.js") or inline_contains("analytics.load("):
        add_evidence(found, "Segment", ["analytics", "cdp"], "script: cdn.segment.com/analytics.js", "html")
    if script_contains("cdn.mxpnl.com") or inline_contains("mixpanel.init"):
        add_evidence(found, "Mixpanel", ["analytics"], "script: cdn.mxpnl.com or mixpanel.init", "html")
    if script_contains("js.hs-scripts.com") or script_contains("js.hsforms.net"):
        add_evidence(found, "HubSpot", ["marketing", "crm"], "script: hs-scripts/hsforms", "html")
    if script_contains("widget.intercom.io") or inline_contains("Intercom("):
        add_evidence(found, "Intercom", ["chat", "support"], "script: widget.intercom.io", "html")
    if script_contains("static.zdassets.com"):
        add_evidence(found, "Zendesk", ["support", "chat"], "script: static.zdassets.com", "html")
    if script_contains("js.stripe.com/v3"):
        add_evidence(found, "Stripe", ["payments"], "script: js.stripe.com/v3", "html")
    if script_contains("static.klaviyo.com") or script_contains("klaviyo.com"):
        add_evidence(found, "Klaviyo", ["email-marketing"], "script: klaviyo", "html")
    if script_contains("chimpstatic.com") or script_contains("list-manage.com"):
        add_evidence(found, "Mailchimp", ["email-marketing"], "script: mailchimp assets", "html")
    if script_contains("www.google.com/recaptcha") or "recaptcha" in html.lower():
        add_evidence(found, "reCAPTCHA", ["security"], "script: google.com/recaptcha", "html")
    if script_contains("js.drift.com") or inline_contains("drift.load"):
        add_evidence(found, "Drift", ["chat", "marketing"], "script: js.drift.com or drift.load", "html")
    if script_contains("client.crisp.chat") or inline_contains("crisp.chat"):
        add_evidence(found, "Crisp", ["chat", "support"], "script: client.crisp.chat", "html")
    if script_contains("widget.tawk.to"):
        add_evidence(found, "Tawk.to", ["chat", "support"], "script: widget.tawk.to", "html")
    if script_contains("res.cloudinary.com"):
        add_evidence(found, "Cloudinary", ["media", "cdn"], "script: res.cloudinary.com", "html")


def detect_with_wappalyzer(url: str, found: dict[str, dict]) -> None:
    # Wappalyzer pentru detectie larga (rule set public)
    if not WAPPALYZER_AVAILABLE or WAPPALYZER is None:
        return
    try:
        with WAPPALYZER_LOCK:
            webpage = WebPage.new_from_url(url, verify=False, timeout=12)
            results = WAPPALYZER.analyze_with_versions_and_categories(webpage)
        for tech, info in results.items():
            raw_categories = info.get("categories", [])
            categories = []
            for item in raw_categories:
                if isinstance(item, str):
                    if item:
                        categories.append(item)
                elif isinstance(item, dict):
                    name = item.get("name", "")
                    if name:
                        categories.append(name)
            versions = info.get("versions", [])
            add_evidence(
                found,
                tech,
                categories or ["other"],
                "wappalyzer: detected via HTML/headers",
                "wappalyzer",
                versions[0] if versions else None,
            )
    except Exception as exc:
        if os.environ.get("WAPPALYZER_DEBUG") == "1":
            print(f"[warn] wappalyzer failed for {url}: {exc}")
        return


def analyze_domain(domain: str, timeout: int) -> dict:
    # Pipeline complet: fetch -> detectii -> output structurat
    url, response, error, elapsed = fetch_with_fallback(domain, timeout)
    if response is None:
        return {
            "domain": domain,
            "url": url,
            "status": "error",
            "error": error,
            "response_time_ms": elapsed,
            "technologies": [],
        }

    html = response.text or ""
    found: dict[str, dict] = {}

    detect_from_headers(response.headers, found)
    detect_from_cookies(response.cookies, found)
    signals = extract_html_signals(html)
    detect_from_html(signals, found)
    detect_with_wappalyzer(response.url, found)

    technologies = []
    for item in found.values():
        technologies.append(
            {
                "name": item["name"],
                "categories": sorted(item["categories"]),
                "evidence": sorted(item["evidence"]),
                "sources": sorted(item["sources"]),
                "version": sorted(item["version"])[0] if item["version"] else None,
            }
        )

    technologies.sort(key=lambda t: t["name"].lower())
    return {
        "domain": domain,
        "url": response.url,
        "status": "ok",
        "error": None,
        "response_time_ms": elapsed,
        "technologies": technologies,
    }


def load_domains(path: str) -> list[str]:
    # Citeste lista de domenii, cu fallback de encoding + validare
    encodings = ["utf-8", "cp1252", "latin-1"]
    last_error: Exception | None = None
    domain_re = re.compile(r"^([a-z0-9-]+\.)+[a-z]{2,}$", re.IGNORECASE)
    for encoding in encodings:
        try:
            with open(path, "r", encoding=encoding) as file:
                domains = []
                invalid = 0
                for line in file:
                    value = line.strip()
                    if value and not value.startswith("#"):
                        if "://" in value:
                            parsed = urlparse(value)
                            value = parsed.netloc or value
                        if "/" in value:
                            value = value.split("/")[0]
                        value = value.strip()
                        if domain_re.match(value):
                            domains.append(value)
                        else:
                            invalid += 1
                if domains and len(domains) >= max(5, invalid // 2):
                    return domains
                raise RuntimeError(
                    "Input does not look like a plain domain list. "
                    "Please provide a text file with one domain per line."
                )
        except Exception as exc:
            last_error = exc
            continue
    raise last_error or RuntimeError("Failed to read domain list")


def main() -> None:
    # Entry point: citeste input, ruleaza thread pool, scrie JSONL
    parser = argparse.ArgumentParser(description="Identify website technologies.")
    parser.add_argument("--input", required=True, help="Path to domain list (one per line).")
    parser.add_argument("--output", required=True, help="Output JSONL file.")
    parser.add_argument("--workers", type=int, default=8, help="Parallel workers.")
    parser.add_argument("--timeout", type=int, default=12, help="Request timeout (seconds).")
    args = parser.parse_args()

    global WAPPALYZER, WAPPALYZER_ERROR
    if WAPPALYZER_AVAILABLE:
        try:
            WAPPALYZER = Wappalyzer.latest()
        except Exception as exc:
            WAPPALYZER = None
            WAPPALYZER_ERROR = str(exc)
    if WAPPALYZER_AVAILABLE and WAPPALYZER is None:
        print(f"[warn] Wappalyzer disabled: {WAPPALYZER_ERROR}")

    domains = load_domains(args.input)
    results = []

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(analyze_domain, d, args.timeout): d for d in domains}
        for future in tqdm(as_completed(futures), total=len(futures), desc="Scanning"):
            results.append(future.result())

    with open(args.output, "w", encoding="utf-8") as file:
        for item in results:
            file.write(json.dumps(item, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
