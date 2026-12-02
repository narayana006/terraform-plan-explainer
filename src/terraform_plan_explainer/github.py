"""Post the summary as a single, updatable comment on a GitHub pull request."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Callable

MARKER = "<!-- terraform-plan-explainer -->"
MAX_BODY = 60000  # GitHub's limit is 65536 characters


class GitHubError(Exception):
    pass


def pr_number_from_event(path: str | None) -> int | None:
    """Read the pull request number from a GitHub Actions event payload file."""
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        event = json.load(fh)
    number = (event.get("pull_request") or {}).get("number") or event.get("number")
    return int(number) if number else None


def build_body(markdown: str) -> str:
    if len(markdown) > MAX_BODY:
        markdown = markdown[:MAX_BODY].rsplit("\n", 1)[0] + "\n\n_Summary truncated: too long for a comment._\n"
    return f"{MARKER}\n{markdown}"


def _default_request(method: str, url: str, token: str, payload: dict | None) -> object:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "terraform-plan-explainer",
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        raise GitHubError(f"GitHub API {method} {url} failed: HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise GitHubError(f"GitHub API unreachable: {exc.reason}") from exc


def upsert_comment(
    markdown: str,
    repo: str,
    pr: int,
    token: str,
    api_url: str = "https://api.github.com",
    request: Callable[[str, str, str, dict | None], object] = _default_request,
) -> str:
    """Create the summary comment, or update the one left by an earlier run.

    Returns "created" or "updated". `request` is injectable so tests need no network.
    """
    base = f"{api_url.rstrip('/')}/repos/{repo}"
    body = build_body(markdown)
    page = 1
    while True:
        comments = request("GET", f"{base}/issues/{pr}/comments?per_page=100&page={page}", token, None)
        if not isinstance(comments, list):
            raise GitHubError("unexpected response when listing comments")
        for c in comments:
            if MARKER in (c.get("body") or ""):
                request("PATCH", f"{base}/issues/comments/{c['id']}", token, {"body": body})
                return "updated"
        if len(comments) < 100:
            break
        page += 1
    request("POST", f"{base}/issues/{pr}/comments", token, {"body": body})
    return "created"
