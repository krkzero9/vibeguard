"""Open the Secure & Auto-Fix / Deep Architecture Audit result as a pull request on the customer's GitHub repository.

The customer gives a fine-grained personal access token for that one repository (Contents and Pull requests: read
and write). It is used for this request only: never stored, logged or put into an error message.

Before anything is written, every changed file is compared with the repository: its git blob hash must equal the
uploaded original, so a repository that moved on since the upload is never overwritten. All fixes then go into one
commit on a new branch (Git Data API: tree with base_tree, commit, ref), and a pull request is opened against the
chosen branch, as a draft where GitHub allows it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import quote

from scanner import tls

API = "https://api.github.com"
TIMEOUT = 30
REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
MAX_FILES = 200


class GitHubError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _call(token: str, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(
        API + path, method=method, data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "VibeGuard",
                 **({"Content-Type": "application/json"} if payload is not None else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=tls.CONTEXT) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read() or b"{}")
        except ValueError:
            body = {}
        return e.code, body if isinstance(body, dict) else {}
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise GitHubError(f"GitHub could not be reached ({type(e).__name__}). Please try again.", 503) from None


def _explain(status: int, body: dict, doing: str) -> GitHubError:
    if status == 401:
        return GitHubError("GitHub did not accept the token. Check that you copied all of it and that it has not "
                           "expired.", 401)
    if status in (403, 404):
        return GitHubError(f"GitHub refused {doing}. Make sure the token has access to this repository with "
                           "Contents and Pull requests set to Read and write.", 403)
    message = str(body.get("message") or "")[:200]
    return GitHubError(f"GitHub could not finish {doing}" + (f": {message}" if message else "."), 502)


def git_blob_sha(data: bytes) -> str:
    """The id git (and GitHub's contents API) gives a file's content."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def changed_files(original_root: Path, fixed_root: Path) -> list[str]:
    """Project-relative paths of files the fixing run changed."""
    changed = []
    for path in sorted(fixed_root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(fixed_root).as_posix()
            before = original_root / rel
            if not before.is_file() or before.read_bytes() != path.read_bytes():
                changed.append(rel)
    return changed


def open_pull_request(token: str, repo: str, base: str | None, folder: str, original_root: Path, fixed_root: Path,
                      title: str, body: str, commit_message: str, branch: str) -> dict:
    """Returns {"url", "number", "branch", "files", "draft"}. Raises GitHubError with a message for the page."""
    token = (token or "").strip()
    if not token or len(token) > 300 or not re.fullmatch(r"[A-Za-z0-9_]+", token):
        raise GitHubError("Paste a GitHub token (it starts with github_pat_ or ghp_).")
    repo = (repo or "").strip().removeprefix("https://github.com/").removesuffix(".git").strip("/")
    if not REPO_RE.fullmatch(repo):
        raise GitHubError("Enter the repository as owner/name, for example jane/my-app.")
    folder = (folder or "").strip().strip("/")
    if folder and (".." in PurePosixPath(folder).parts or folder.startswith("/")):
        raise GitHubError("The folder must be a path inside the repository, such as apps/web.")
    files = changed_files(original_root, fixed_root)
    if not files:
        raise GitHubError("This fixing run did not change any files, so there is nothing to open a pull request for.")
    if len(files) > MAX_FILES:
        raise GitHubError(f"This run changed {len(files)} files; download the patch instead.")

    status, info = _call(token, "GET", f"/repos/{repo}")
    if status != 200:
        raise _explain(status, info, f"access to {repo}")
    base = (base or "").strip() or info.get("default_branch") or "main"
    if not BRANCH_RE.fullmatch(base):
        raise GitHubError("That branch name is not valid.")
    status, ref = _call(token, "GET", f"/repos/{repo}/git/ref/heads/{quote(base, safe='/')}")
    if status != 200:
        raise GitHubError(f"The branch '{base}' was not found in {repo}.", 404) if status == 404 else \
            _explain(status, ref, f"reading the branch '{base}'")
    base_sha = ref["object"]["sha"]

    # Never overwrite newer work: each file must still be exactly what was uploaded.
    tree = []
    differs, missing = [], []
    for rel in files:
        repo_path = f"{folder}/{rel}" if folder else rel
        status, current = _call(token, "GET", f"/repos/{repo}/contents/{quote(repo_path)}?ref={quote(base_sha)}")
        if status == 404:
            missing.append(repo_path)
            continue
        if status != 200:
            raise _explain(status, current, f"reading {repo_path}")
        if current.get("sha") != git_blob_sha((original_root / rel).read_bytes()):
            differs.append(repo_path)
            continue
        new = (fixed_root / rel).read_bytes()
        tree.append({"path": repo_path, "mode": "100644", "type": "blob",
                     "content": new.decode("utf-8") if _is_text(new) else None})
    if missing:
        hint = " Set the folder your project is in." if not folder else " Check the folder."
        raise GitHubError(f"{len(missing)} changed file(s) are not in {repo} on '{base}', for example {missing[0]}.{hint}", 409)
    if differs:
        raise GitHubError(f"{len(differs)} file(s) in {repo} are different from your upload (for example {differs[0]}), "
                          "so the fixes would overwrite newer work. Upload your latest code and run the fix again, "
                          "or apply fixes.patch yourself.", 409)
    for entry, rel in zip(tree, files):
        if entry["content"] is None:  # not UTF-8 text: upload as a blob first
            data = (fixed_root / rel).read_bytes()
            status, blob = _call(token, "POST", f"/repos/{repo}/git/blobs",
                                 {"content": base64.b64encode(data).decode(), "encoding": "base64"})
            if status != 201:
                raise _explain(status, blob, "uploading a file")
            entry.pop("content")
            entry["sha"] = blob["sha"]

    status, base_commit = _call(token, "GET", f"/repos/{repo}/git/commits/{base_sha}")
    if status != 200:
        raise _explain(status, base_commit, "reading the latest commit")
    status, new_tree = _call(token, "POST", f"/repos/{repo}/git/trees",
                             {"base_tree": base_commit["tree"]["sha"], "tree": tree})
    if status != 201:
        raise _explain(status, new_tree, "preparing the changes")
    status, commit = _call(token, "POST", f"/repos/{repo}/git/commits",
                           {"message": commit_message, "tree": new_tree["sha"], "parents": [base_sha]})
    if status != 201:
        raise _explain(status, commit, "creating the commit")

    name = branch
    for attempt in range(2, 7):
        status, created = _call(token, "POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{name}", "sha": commit["sha"]})
        if status == 201:
            break
        if status == 422 and "already exists" in str(created.get("message", "")).lower():
            name = f"{branch}-{attempt}"
            continue
        raise _explain(status, created, "creating the branch")
    else:
        raise GitHubError(f"Branches named {branch} already exist; delete old ones and try again.", 409)

    pr_body = {"title": title, "head": name, "base": base, "body": body, "maintainer_can_modify": False}
    status, pr = _call(token, "POST", f"/repos/{repo}/pulls", {**pr_body, "draft": True})
    draft = True
    if status == 422 and "draft" in json.dumps(pr).lower():  # drafts need a paid plan for private repositories
        status, pr = _call(token, "POST", f"/repos/{repo}/pulls", pr_body)
        draft = False
    if status != 201:
        raise _explain(status, pr, "opening the pull request")
    return {"url": pr["html_url"], "number": pr["number"], "branch": name, "files": len(files), "draft": draft}


def _is_text(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\0" not in data
