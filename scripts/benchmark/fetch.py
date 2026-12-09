"""Fetch the benchmark images, anonymously, as OCI layouts.

Usage: python3 -I fetch.py IMAGES_FILE LAYOUTS_DIR

Each line of IMAGES_FILE is "name reference@sha256:digest", with the digest of
the platform's manifest. Every blob is checked against its digest. A layout
that is already complete is left alone.
"""

import hashlib
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class NoAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Registries redirect blobs to storage hosts, which must not see the token."""

    def redirect_request(self, req, *args):
        new = super().redirect_request(req, *args)
        new.remove_header("Authorization")
        return new


OPENER = urllib.request.build_opener(NoAuthRedirect)


def get(url, token):
    headers = {"Accept": ACCEPT, "User-Agent": "layout-fetch"}
    if token:
        headers["Authorization"] = "Bearer " + token
    return OPENER.open(urllib.request.Request(url, headers=headers), timeout=600)


def repository(reference):
    """Split "host/repo:tag" into the host and the repository."""
    host, repo = "registry-1.docker.io", reference
    first, slash, rest = reference.partition("/")
    if slash and "." in first:
        host, repo = first, rest
    repo = repo.rsplit(":", 1)[0]
    if host == "registry-1.docker.io" and "/" not in repo:
        repo = "library/" + repo
    return host, repo


def anonymous_token(url, repo):
    try:
        get(url, None)
        return None
    except urllib.error.HTTPError as err:
        if err.code != 401:
            raise
        challenge = dict(re.findall(r'(\w+)="([^"]*)"', err.headers["WWW-Authenticate"]))
    query = urllib.parse.urlencode(
        {"service": challenge.get("service", ""), "scope": f"repository:{repo}:pull"}
    )
    with urllib.request.urlopen(challenge["realm"] + "?" + query, timeout=60) as answer:
        body = json.load(answer)
    return body.get("token") or body["access_token"]


def store(blobs, digest, stream):
    if not DIGEST.fullmatch(digest):
        raise ValueError(f"not a SHA-256 digest: {digest!r}")
    path = blobs / digest.split(":")[1]
    total = hashlib.sha256()
    with path.open("wb") as out:
        while chunk := stream.read(1 << 20):
            total.update(chunk)
            out.write(chunk)
    if "sha256:" + total.hexdigest() != digest:
        path.unlink()
        raise ValueError(f"{digest} does not match its content")
    return path


def fetch(reference, root):
    reference, _, digest = reference.partition("@")
    host, repo = repository(reference)
    base = f"https://{host}/v2/{repo}"
    token = anonymous_token(f"{base}/manifests/{digest}", repo)
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    with get(f"{base}/manifests/{digest}", token) as answer:
        path = store(blobs, digest, answer)
    manifest = json.loads(path.read_bytes())
    for blob in [manifest["config"], *manifest["layers"]]:
        with get(f"{base}/blobs/{blob['digest']}", token) as answer:
            store(blobs, blob["digest"], answer)
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    entry = {
        "mediaType": manifest.get("mediaType", "application/vnd.oci.image.manifest.v1+json"),
        "digest": digest,
        "size": path.stat().st_size,
    }
    # Written last: its presence says the layout is complete.
    (root / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [entry]}))


def images(path):
    for line in pathlib.Path(path).read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            name, reference = line.split()
            yield name, reference


def main():
    layouts = pathlib.Path(sys.argv[2])
    failed = []
    for name, reference in images(sys.argv[1]):
        if (layouts / name / "index.json").exists():
            continue
        try:
            fetch(reference, layouts / name)
            print(name, "fetched", flush=True)
        except Exception as err:
            failed.append(name)
            print(name, "FAILED", type(err).__name__, err, flush=True)
    if failed:
        sys.exit("not fetched: " + " ".join(failed))


if __name__ == "__main__":
    main()
