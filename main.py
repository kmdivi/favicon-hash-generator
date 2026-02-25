import argparse
import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import urljoin

import mmh3  # pip install mmh3
import requests  # pip install requests
from bs4 import BeautifulSoup  # pip install beautifulsoup4


def calc_raw_md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def calc_shodan_mmh3(data: bytes) -> int:
    b64 = base64.b64encode(data).decode("utf-8")
    with_newlines = re.sub(r"(.{76}|$)", r"\1\n", b64, 0, re.DOTALL)
    return mmh3.hash(with_newlines)


def calc_fofa_base64_value(data: bytes) -> str:
    mmh3_value = calc_shodan_mmh3(data)
    query = f'icon_hash="{mmh3_value}"'
    qbase64 = base64.b64encode(query.encode("utf-8")).decode("utf-8")
    return qbase64


def read_local_file(file_path: str) -> tuple[bytes, str]:
    p = Path(file_path)
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    return p.read_bytes(), str(p)


def fetch_favicon_from_url(site_url: str) -> tuple[bytes, str]:
    headers = {"User-Agent": "Mozilla/5.0"}

    r = requests.get(site_url, headers=headers, timeout=15)
    r.raise_for_status()

    soup = BeautifulSoup(r.text, "html.parser")
    icon_url = None

    for tag in soup.find_all("link"):
        rel = tag.get("rel")
        href = tag.get("href")
        if not href:
            continue

        rel_text = " ".join(rel).lower() if isinstance(rel, list) else str(rel).lower()
        if any(x in rel_text for x in ["icon", "shortcut icon", "apple-touch-icon"]):
            icon_url = urljoin(r.url, href)
            break

    if not icon_url:
        icon_url = urljoin(r.url, "/favicon.ico")

    fr = requests.get(icon_url, headers=headers, timeout=15)
    fr.raise_for_status()
    return fr.content, icon_url


def main():
    parser = argparse.ArgumentParser(
        description="Calculate favicon raw_md5 and mmh3 hash"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-f", "--file", help="Local favicon file path")
    group.add_argument(
        "-url", "--url", help="Website URL (fetch favicon automatically)"
    )
    args = parser.parse_args()

    try:
        if args.file:
            data, source = read_local_file(args.file)
        else:
            data, source = fetch_favicon_from_url(args.url)

        raw_md5 = calc_raw_md5(data)
        mmh3_hash = calc_shodan_mmh3(data)
        fofa_query_string = calc_fofa_base64_value(data)

        print(f"Source: {source}")
        print(f"raw_md5: {raw_md5}")
        print(f"favicon hash (mmh3): {mmh3_hash}")
        print()
        print(
            f"VT url: https://www.virustotal.com/gui/search/entity:url%20main_icon_md5:{raw_md5}"
        )
        print(
            f"Shodan url: https://www.shodan.io/search?query=http.favicon.hash%3A{mmh3_hash}"
        )
        print(f"FOFA url: https://en.fofa.info/result?qbase64={fofa_query_string}")
        print(
            f"Censys url: https://platform.censys.io/search?q=services.http.response.favicons.md5_hash%3A{raw_md5}"
        )

    except Exception as e:
        print(f"Error: {e}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
