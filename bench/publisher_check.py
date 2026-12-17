"""E1b: check every downloaded file against the publisher's record on the Hugging Face Hub.

Large (LFS) files are published with a SHA-256; small files are stored in git, whose object id is
the SHA-1 of "blob <size>\\0<content>".  Appends to data/publisher.jsonl.
"""
import hashlib
import os
import sys

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import SETS, files_of, sha256_file, write  # noqa: E402
from measure import UPSTREAM  # noqa: E402


def git_blob_sha1(p):
    data = open(p, "rb").read()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def main():
    for name, (repo, rev) in UPSTREAM.items():
        tree = {x["path"]: x for x in requests.get(f"https://huggingface.co/api/models/{repo}/tree/{rev}",
                                                   timeout=30).json()}
        for f in files_of(SETS[name]):
            rel = os.path.relpath(f, SETS[name])
            u = tree.get(rel, {})
            if u.get("lfs"):
                kind, ok = "lfs_sha256", u["lfs"]["oid"] == sha256_file(f)
            else:
                kind, ok = "git_blob_sha1", u.get("oid") == git_blob_sha1(f)
            write("publisher", {"set": name, "file": rel, "check": kind, "matches": ok, "revision": rev})


if __name__ == "__main__":
    main()
