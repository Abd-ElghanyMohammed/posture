"""Exposed paths and files.

Each probe is a small declaration: a path, the finding it produces if it is
reachable, and a validator that decides from the response whether the path is
really exposed. Validators look at content, not just status codes, and a random
path is fetched first so a catch-all 200 page cannot produce false positives.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Callable

from app.core.errors import FetchFailed, InvalidTarget, UnsafeTarget
from app.core.http import FetchResult
from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext


@dataclass(frozen=True)
class Probe:
    path: str
    title: str
    severity: Severity
    validator: str
    summary: str
    impact: str
    remediation: str
    references: tuple[str, ...] = ()


def _html(response: FetchResult) -> bool:
    return "html" in response.header("content-type")


def _text(response: FetchResult) -> str:
    return response.text[:20_000]


def v_git_head(r: FetchResult) -> bool:
    return r.status == 200 and _text(r).lstrip().startswith("ref:")


def v_git_config(r: FetchResult) -> bool:
    return r.status == 200 and "[core]" in _text(r)


def v_env(r: FetchResult) -> bool:
    return r.status == 200 and not _html(r) and bool(re.search(r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=", _text(r)))


def v_php_source(r: FetchResult) -> bool:
    text = _text(r)
    return r.status == 200 and ("<?php" in text or "DB_PASSWORD" in text or "DB_HOST" in text)


def v_archive(r: FetchResult) -> bool:
    return r.status in (200, 206) and r.body[:2] in (b"PK", b"\x1f\x8b", b"BZ") and len(r.body) > 512


def v_sql_dump(r: FetchResult) -> bool:
    text = _text(r)
    return r.status == 200 and not _html(r) and any(
        marker in text for marker in ("-- MySQL dump", "PostgreSQL database dump", "CREATE TABLE", "INSERT INTO")
    )


def v_svn(r: FetchResult) -> bool:
    text = _text(r).lower()
    return r.status == 200 and not _html(r) and ("svn" in text or "dir" in text)


def v_apache_status(r: FetchResult) -> bool:
    return r.status == 200 and "Apache Server Status" in _text(r)


def v_phpinfo(r: FetchResult) -> bool:
    text = _text(r)
    return r.status == 200 and "PHP Version" in text and "phpinfo()" in text.lower()


def v_ds_store(r: FetchResult) -> bool:
    return r.status == 200 and r.body[:4] == b"\x00\x00\x00\x01"


def v_crossdomain(r: FetchResult) -> bool:
    return r.status == 200 and "<cross-domain-policy" in _text(r).lower()


def v_web_config(r: FetchResult) -> bool:
    return r.status == 200 and "<configuration" in _text(r)


def v_dockerfile(r: FetchResult) -> bool:
    return r.status == 200 and not _html(r) and bool(re.search(r"(?mi)^FROM\s+\S+", _text(r)))


def v_compose(r: FetchResult) -> bool:
    return r.status == 200 and not _html(r) and bool(re.search(r"(?m)^services:", _text(r)))


def v_spring_env(r: FetchResult) -> bool:
    return r.status == 200 and "propertySources" in _text(r)


def v_api_docs(r: FetchResult) -> bool:
    text = _text(r)
    return r.status == 200 and ('"swagger"' in text or '"openapi"' in text or "Swagger UI" in text)


def v_admin_login(r: FetchResult) -> bool:
    text = _text(r).lower()
    return r.status == 200 and ('type="password"' in text or "type='password'" in text)


def v_dir_listing(r: FetchResult) -> bool:
    text = _text(r)
    return r.status == 200 and ("<title>Index of /" in text or "Directory listing for" in text)


VALIDATORS: dict[str, Callable[[FetchResult], bool]] = {
    "git_head": v_git_head,
    "git_config": v_git_config,
    "env": v_env,
    "php_source": v_php_source,
    "archive": v_archive,
    "sql_dump": v_sql_dump,
    "svn": v_svn,
    "apache_status": v_apache_status,
    "phpinfo": v_phpinfo,
    "ds_store": v_ds_store,
    "crossdomain": v_crossdomain,
    "web_config": v_web_config,
    "dockerfile": v_dockerfile,
    "compose": v_compose,
    "spring_env": v_spring_env,
    "api_docs": v_api_docs,
    "admin_login": v_admin_login,
    "dir_listing": v_dir_listing,
}

PROBES: tuple[Probe, ...] = (
    Probe("/.git/HEAD", "The Git repository is publicly readable", Severity.CRITICAL, "git_head",
          "The .git directory is served by the web server.",
          "Anyone can download the full source history, including deleted files, commit messages and any "
          "credential that was ever committed. This is a full source-code disclosure.",
          "Stop serving dotfiles. On nginx add `location ~ /\\.(?!well-known) { deny all; }`, and deploy only "
          "build output, never the repository directory."),
    Probe("/.git/config", "Git configuration file is public", Severity.CRITICAL, "git_config",
          "The repository config is readable, which usually means the whole .git directory is.",
          "Remote URLs often embed usernames and tokens, and the history exposes the source of the application.",
          "Block dot-paths at the web server and rotate any credential that appears in the repository."),
    Probe("/.env", "Environment file is public", Severity.CRITICAL, "env",
          "A .env file is downloadable, and it normally holds database passwords and API keys.",
          "Every secret in that file is compromised: database, mail, payment and third-party API credentials. "
          "Assume they have been read and rotate them.",
          "Remove the file from the web root, rotate every value it contained, and keep secrets in the host's "
          "environment variables instead of a file."),
    Probe("/.env.local", "Environment file (.env.local) is public", Severity.CRITICAL, "env",
          "A local environment file is downloadable.", "It holds the same class of secrets as .env.",
          "Remove it from the web root and rotate the secrets it contained."),
    Probe("/.env.production", "Production environment file is public", Severity.CRITICAL, "env",
          "A production environment file is downloadable.", "Production credentials are exposed.",
          "Remove it from the web root and rotate the secrets it contained."),
    Probe("/.env.bak", "Backup of the environment file is public", Severity.CRITICAL, "env",
          "A backup copy of the environment file is downloadable.",
          "Backups are usually forgotten during cleanup and hold the same secrets.",
          "Delete the backup, then rotate the secrets."),
    Probe("/config.php.bak", "Source backup of a config file is public", Severity.CRITICAL, "php_source",
          "An editor or deployment backup of a PHP config file is served as plain text.",
          "The web server does not execute .bak files, so the source, including database credentials, is readable.",
          "Delete editor backups from the web root and block *.bak, *.swp and *~ at the web server."),
    Probe("/wp-config.php.bak", "WordPress config backup is public", Severity.CRITICAL, "php_source",
          "A backup of wp-config.php is served as plain text.",
          "Database credentials and authentication keys are exposed.",
          "Delete the backup and rotate the WordPress salts and database password."),
    Probe("/db.sql", "Database dump is public", Severity.CRITICAL, "sql_dump",
          "A SQL dump is downloadable.", "Every table, including user records and password hashes, is exposed.",
          "Delete the dump, rotate the database credentials, and treat the leaked user data as a breach."),
    Probe("/backup.zip", "Site backup archive is public", Severity.HIGH, "archive",
          "A backup archive is downloadable.", "A backup usually contains the full source and the database.",
          "Remove backups from the web root and store them outside it."),
    Probe("/www.zip", "Site archive is public", Severity.HIGH, "archive",
          "A site archive is downloadable.", "Source code and configuration files can be read from it.",
          "Remove archives from the web root."),
    Probe("/.svn/entries", "Subversion metadata is public", Severity.HIGH, "svn",
          "Subversion metadata is served.", "It exposes source and can be used to rebuild the repository.",
          "Block .svn paths at the web server and deploy without VCS metadata."),
    Probe("/server-status", "Apache server-status is exposed", Severity.MEDIUM, "apache_status",
          "The Apache status page is public.",
          "It lists every request being served, including internal URLs and client addresses.",
          "Restrict server-status to localhost: `Require local` in its Location block."),
    Probe("/phpinfo.php", "phpinfo() page is exposed", Severity.HIGH, "phpinfo",
          "A phpinfo() page is public.",
          "It prints the PHP build, loaded modules, environment variables and filesystem paths.",
          "Delete the file; phpinfo() should never exist on a production host."),
    Probe("/.DS_Store", "macOS metadata file is public", Severity.LOW, "ds_store",
          "A .DS_Store file is downloadable.",
          "It lists the names of files in the directory, which reveals paths that are not linked anywhere.",
          "Delete .DS_Store files from the deployed content."),
    Probe("/crossdomain.xml", "Permissive crossdomain.xml is served", Severity.LOW, "crossdomain",
          "A Flash cross-domain policy is public.",
          "Legacy players can read responses from this domain from any origin.",
          "Delete the file unless a legacy Flash client still needs it."),
    Probe("/web.config", "IIS configuration file is public", Severity.HIGH, "web_config",
          "The IIS web.config is downloadable.", "It can contain connection strings and application secrets.",
          "Block web.config with an IIS request filtering rule and rotate any secret it contains."),
    Probe("/Dockerfile", "Dockerfile is public", Severity.LOW, "dockerfile",
          "The build file is downloadable.", "It reveals base images, build arguments and sometimes credentials.",
          "Ship build files outside the web root."),
    Probe("/docker-compose.yml", "docker-compose.yml is public", Severity.MEDIUM, "compose",
          "The compose file is downloadable.",
          "It reveals service topology, ports, environment variables and sometimes passwords.",
          "Serve only the built application, never the deployment files."),
    Probe("/actuator/env", "Spring Boot actuator environment is exposed", Severity.HIGH, "spring_env",
          "The actuator environment endpoint returns configuration.",
          "Property sources often include database passwords and API keys.",
          "Disable actuator endpoints in production, or expose only health/info behind authentication."),
    Probe("/swagger.json", "API documentation is public", Severity.INFO, "api_docs",
          "The API schema is readable.", "It maps every endpoint and parameter for anyone who wants to probe them.",
          "Require authentication for API docs in production."),
    Probe("/admin/", "An admin panel is reachable from the internet", Severity.INFO, "admin_login",
          "A login page for an administrative area answers on a predictable path.",
          "It is not a vulnerability by itself, but a public admin login is a standing target for password guessing.",
          "Restrict admin paths by IP or VPN, and require multi-factor authentication."),
    Probe("/wp-admin/", "WordPress admin panel is reachable", Severity.INFO, "admin_login",
          "The WordPress login page answers on a predictable path.",
          "It is the standard target for credential stuffing against WordPress sites.",
          "Add rate limiting and multi-factor authentication, or put the admin area behind a VPN."),
    Probe("/uploads/", "Directory listing is enabled", Severity.MEDIUM, "dir_listing",
          "The web server lists the contents of a directory.",
          "Every file in it can be browsed and downloaded, including files you did not link to.",
          "Disable auto-indexing: `autoindex off;` in nginx, `Options -Indexes` in Apache."),
)


class PathScanner:
    name = "paths"
    category = Category.EXPOSURE

    async def run(self, context: ScanContext) -> list[Finding]:
        origin = context.target.origin
        semaphore = asyncio.Semaphore(context.settings.probe_concurrency)
        baseline = context.baseline

        async def probe_one(index: int, probe: Probe) -> tuple[int, Probe, FetchResult | None]:
            async with semaphore:
                try:
                    result = await context.fetcher.get(
                        origin + probe.path, max_bytes=context.settings.max_probe_bytes, max_redirects=0
                    )
                except (UnsafeTarget, InvalidTarget, FetchFailed):
                    return index, probe, None
                return index, probe, result

        results = await asyncio.gather(*(probe_one(i, p) for i, p in enumerate(PROBES)))
        findings: list[Finding] = []
        hits: list[str] = []

        for index, probe, response in results:
            if response is None or response.error or response.status not in (200, 206):
                continue
            if _looks_like_soft_404(response, baseline):
                continue
            if not VALIDATORS[probe.validator](response):
                continue
            hits.append(probe.path)
            findings.append(Finding(
                id=f"EXP-{index + 1:03d}",
                title=probe.title,
                severity=probe.severity,
                category=self.category,
                summary=probe.summary,
                impact=probe.impact,
                evidence=(
                    f"GET {origin}{probe.path} -> {response.status} "
                    f"({response.header('content-type') or 'unknown type'}, {len(response.body)} bytes)\n"
                    f"{_snippet(response)}"
                ),
                remediation=probe.remediation,
                references=list(probe.references),
            ))

        findings += await self._robots(context)
        findings += await self._security_txt(context)
        findings += self._listing_on_target(context)

        context.facts["probes"] = {
            "checked": len(PROBES),
            "hits": hits,
            "baseline_status": baseline.status if baseline else None,
        }
        return findings

    async def _robots(self, context: ScanContext) -> list[Finding]:
        try:
            response = await context.fetcher.get(
                context.target.origin + "/robots.txt", max_bytes=32_768, max_redirects=1
            )
        except (UnsafeTarget, InvalidTarget, FetchFailed):
            return []
        if response.error or response.status != 200:
            return []
        interesting = [
            line for line in response.text.splitlines()
            if line.lower().startswith("disallow:")
            and any(word in line.lower() for word in
                    ("admin", "backup", "config", "private", "secret", "internal", "db", "api"))
        ]
        if not interesting:
            return []
        return [Finding(
            id="EXP-070",
            title="robots.txt points at sensitive paths",
            severity=Severity.LOW,
            category=self.category,
            summary="The robots file lists paths the site does not want indexed.",
            impact="It is a public file, so it also gives an attacker a shortlist of interesting paths to try.",
            evidence="\n".join(interesting[:6]),
            remediation=(
                "Remove sensitive paths from robots.txt and protect them with authentication instead; "
                "robots.txt is not access control."
            ),
            references=["https://www.rfc-editor.org/rfc/rfc9309"],
        )]

    async def _security_txt(self, context: ScanContext) -> list[Finding]:
        for path in ("/.well-known/security.txt", "/security.txt"):
            try:
                response = await context.fetcher.get(
                    context.target.origin + path, max_bytes=16_384, max_redirects=1
                )
            except (UnsafeTarget, InvalidTarget, FetchFailed):
                return []
            if not response.error and response.status == 200 and "Contact:" in response.text:
                return []
        return [Finding(
            id="EXP-080",
            title="No security.txt contact",
            severity=Severity.INFO,
            category=self.category,
            summary="The site does not publish a security contact.",
            impact=(
                "A researcher who finds a bug has no stated way to report it, so it may go to a public "
                "post instead."
            ),
            evidence="Neither /.well-known/security.txt nor /security.txt was found.",
            remediation="Publish /.well-known/security.txt with at least a Contact: line and an Expires: date.",
            references=["https://www.rfc-editor.org/rfc/rfc9116"],
        )]

    def _listing_on_target(self, context: ScanContext) -> list[Finding]:
        if not v_dir_listing(context.page):
            return []
        return [Finding(
            id="EXP-090",
            title="The audited path is a directory listing",
            severity=Severity.MEDIUM,
            category=self.category,
            summary="The page itself is an auto-generated index of files.",
            impact="Every file in the directory can be browsed and downloaded.",
            evidence=f"GET {context.target.url} returned an index page.",
            remediation="Disable auto-indexing and serve an explicit index page.",
            references=[],
        )]


def _looks_like_soft_404(response: FetchResult, baseline: FetchResult | None) -> bool:
    """A catch-all page answers 200 for everything; do not report those as hits."""
    if baseline is None or baseline.error:
        return False
    if response.status != baseline.status:
        return False
    if response.body == baseline.body:
        return True
    if not baseline.body:
        return False
    difference = abs(len(response.body) - len(baseline.body)) / max(len(baseline.body), 1)
    return difference < 0.02


def _snippet(response: FetchResult, limit: int = 140) -> str:
    """First characters of the body, with anything that looks like a secret masked."""
    text = " ".join(response.text[:400].split())
    text = re.sub(
        r"(\b[A-Za-z0-9_]*(?:PASS|SECRET|KEY|TOKEN|PWD)[A-Za-z0-9_]*\s*[=:]\s*)(\S+)",
        r"\1[redacted]", text, flags=re.IGNORECASE,
    )
    text = re.sub(
        r"((?:password|secret|token|key)\s*[=:]\s*)(\S+)", r"\1[redacted]", text, flags=re.IGNORECASE
    )
    return text[:limit] + ("..." if len(text) > limit else "")
