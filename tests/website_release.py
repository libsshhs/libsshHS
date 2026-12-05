"""Check the upload ZIP, its download table and documentation search in a browser."""
import argparse
import hashlib
import json
import mimetypes
import tomllib
from email.parser import Parser
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "Website/libsshHS-website/libsshHS-website"
BUNDLE = ROOT / "Website/libsshHS-website.zip"
HOSTS = {"libsshhs.org": "www", "docs.libsshhs.org": "docs"}
DOWNLOAD = "https://libsshhs.org/download.html"
DOCS = "https://docs.libsshhs.org/"


def member(url):
    parts = urlsplit(url)
    path = parts.path.lstrip("/") or "index.html"
    return f"{SITE.name}/{HOSTS[parts.hostname]}/{path}"


def check_package(archive):
    files = {path.relative_to(SITE.parent).as_posix(): path for path in SITE.rglob("*") if path.is_file()}
    assert sorted(archive.namelist()) == sorted(files) and archive.testzip() is None
    for name, path in files.items():
        assert archive.read(name) == path.read_bytes(), name
    for host in HOSTS:
        manifest = json.loads(archive.read(member(f"https://{host}/site.webmanifest")))
        for icon in manifest["icons"]:
            assert member(f'https://{host}{icon["src"]}') in files, icon
    print(f"ZIP: {len(files)} source files byte-identical, CRCs and both web manifests OK.")


def check_downloads(page, delivery, version):
    prefix = f"sdk/{version}/"
    base = "https://dl.libsshhs.org/debian/" + prefix
    manifest = delivery.read(prefix + "SHA256SUMS").decode("ascii")
    sums = {name: digest for digest, name in (line.split() for line in manifest.splitlines())}
    expected = {base + name for name in (*sums, "SHA256SUMS", "SHA256SUMS.sig")}
    links = page.locator("main a[download]").evaluate_all("(links) => links.map(a => a.href)")
    assert sorted(links) == sorted(expected) and len(sums) == 4, links
    for role in ("client", "server"):
        for platform, label in (("windows-x64", "Windows 11 x64"), ("linux-x64", "Linux x86-64")):
            name = f"libsshhs-{role}-{version}-{platform}.zip"
            row = page.get_by_text(f"{role.capitalize()}, {label}", exact=True).locator("..")
            expect(row.get_by_role("link", name=name, exact=True)).to_have_attribute("href", base + name)
            data = delivery.read(prefix + name)
            digest = hashlib.sha256(data).hexdigest()
            assert digest == sums[name], name
            expect(row).to_contain_text(digest)
            expect(row).to_contain_text(f"{len(data):,} bytes")
    debian = page.locator("section", has=page.locator("#deb")).inner_text()
    for suite in ("trixie", "trixie-preview"):
        dist = "dists/" + suite + "/"
        release = Parser().parsestr(delivery.read(dist + "Release").decode("utf-8"))
        expiry = parsedate_to_datetime(release["Valid-Until"])
        assert str(expiry.day) + expiry.strftime(" %B %Y") in debian, suite
        assert expiry.strftime("%H:%M:%S UTC") in debian, suite
        index = delivery.read(dist + "main/binary-amd64/Packages").decode("utf-8")
        versions = [Parser().parsestr(entry)["Version"] for entry in index.strip().split("\n\n")]
        assert len(versions) == 7 and len(set(versions)) == 1 and versions[0] in debian, suite
    print("Downloads: 4 SDK labels, URLs, byte sizes and SHA-256 values, both manifest links and both APT suites OK.")


def check_browser(archive, delivery, version, channel):
    errors = []
    members = set(archive.namelist())
    mime = {".js": "text/javascript", ".webmanifest": "application/manifest+json"}

    def serve(route):
        url = route.request.url
        if urlsplit(url).hostname in HOSTS:
            name = member(url)
            if name in members:
                content_type = mime.get(Path(name).suffix) or mimetypes.guess_type(name)[0] or "application/octet-stream"
                route.fulfill(body=archive.read(name), content_type=content_type)
                return
        errors.append(url)
        route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel)
        context = browser.new_context(viewport={"width": 1366, "height": 900}, service_workers="block")
        context.route("**/*", serve)
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
        pages = {}
        references = []
        for name in archive.namelist():
            if not name.endswith(".html"):
                continue
            _, section, filename = name.split("/", 2)
            host = next(host for host, folder in HOSTS.items() if folder == section)
            url = f"https://{host}/" + ("" if filename == "index.html" else filename)
            page.goto(url)
            ids = page.locator("[id]").evaluate_all("(els) => els.map(el => el.id)")
            assert len(ids) == len(set(ids)), name
            pages[name] = set(ids)
            references.extend(page.locator("a[href], link[href], [src]").evaluate_all("(els) => els.map(el => el.href || el.src)"))
            if filename in ("index.html", "licenses.html", "download.html"):
                expect(page.locator("main")).to_contain_text(version)
            if filename in ("index.html", "download.html"):
                for selector in ('meta[name="description"]', 'meta[property="og:description"]'):
                    assert version in page.locator(selector).get_attribute("content"), name
            if url == DOWNLOAD:
                check_downloads(page, delivery, version)
        checked = 0
        for url in set(references):
            parts = urlsplit(url)
            if parts.hostname in HOSTS:
                name = member(url)
                assert name in members, url
                assert not parts.fragment or parts.fragment in pages[name], url
                checked += 1
        page.goto("https://libsshhs.org/")
        page.get_by_role("link", name="Download the beta").click()
        expect(page).to_have_url(DOWNLOAD)
        page.get_by_role("navigation", name="Main", exact=True).get_by_text("Documentation").click()
        expect(page).to_have_url(DOCS)
        field = page.get_by_role("combobox")
        field.fill(version)
        expect(page.get_by_role("option").first).to_contain_text(version)
        field.press("Escape")
        for width, term, anchor in ((1366, "Winsock", "forwarding"), (375, "Dropbear", "verification")):
            page.set_viewport_size({"width": width, "height": 820})
            field.fill(term)
            option = page.get_by_role("option").first
            expect(option).to_be_visible()
            assert urlsplit(option.get_attribute("href")).fragment == anchor, term
            field.press("Enter")
            expect(page).to_have_url(DOCS + "#" + anchor)
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (DOCS, width)
            page.reload()
        for url in ("https://libsshhs.org/", DOWNLOAD):
            page.goto(url)
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), url
        assert not errors, errors
        print(f"Browser {browser.version}: {len(pages)} pages, {checked} internal URLs, navigation and 3 search queries OK (1366/375 px).")
        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", help="Installed Chromium browser channel, e.g. msedge")
    args = parser.parse_args()
    with (ROOT / "Cargo.toml").open("rb") as cargo:
        version = tomllib.load(cargo)["workspace"]["package"]["version"]
    upload = ROOT / "docs/debian-13-amd64" / f"libsshHS-{version}-APT-Upload.zip"
    with ZipFile(BUNDLE) as site, ZipFile(upload) as distribution:
        check_package(site)
        check_browser(site, distribution, version, args.channel)
