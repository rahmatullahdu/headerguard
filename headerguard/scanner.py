"""Fetch a URL and grade its response headers."""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import __version__
from .checks import Finding, grade, run_checks

USER_AGENT = f"headerguard/{__version__} (+https://github.com/rahmatullahdu/headerguard)"


class ScanError(Exception):
    pass


@dataclass
class Report:
    url: str
    final_url: str
    status: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(f.points for f in self.findings)

    @property
    def max_score(self) -> int:
        return sum(f.max_points for f in self.findings)

    @property
    def grade(self) -> str:
        return grade(round(100 * self.score / self.max_score)) if self.max_score else "F"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "score": self.score,
            "max_score": self.max_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }


def normalize(url: str) -> str:
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ScanError(f"not an http(s) URL: {url}")
    return url


def fetch(url: str, timeout: float = 10.0) -> tuple[str, int, dict[str, str]]:
    """Return (final_url, status, headers), following redirects."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.geturl(), response.status, dict(response.headers.items())
    except urllib.error.HTTPError as err:
        # Error pages still carry the site's headers, so grade them too.
        return err.geturl() or url, err.code, dict(err.headers.items())
    except (urllib.error.URLError, OSError, ValueError) as err:
        reason = getattr(err, "reason", err)
        raise ScanError(f"could not fetch {url}: {reason}") from err


def scan(url: str, timeout: float = 10.0) -> Report:
    url = normalize(url)
    final_url, status, headers = fetch(url, timeout)
    https = urlparse(final_url).scheme == "https"
    return Report(url, final_url, status, run_checks(headers, https))
