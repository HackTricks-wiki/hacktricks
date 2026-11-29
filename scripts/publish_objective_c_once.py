"""Publish the reviewed Objective-C chapter snapshots during the targeted release."""

from concurrent.futures import ThreadPoolExecutor
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import boto3
from botocore.exceptions import ClientError

PATH = "macos-hardening/macos-security-and-privilege-escalation/macos-basic-objective-c"
BUCKET = "hacktricks-wiki"
MAIN = re.compile(r"<main>(?P<body>.*?)</main>", re.S)
REVISIONS = {'sr': {'parent': 'b7fa9882b6471e22b7802e3e85213e2c30fb5978',
        'commit': '189fe09a401a8419a92c015bc4fa685a55182788',
        'before': 'a2c3f940aac3cfe5e59a8675c25bb89b61639842afa5f3d885fef1b32ecd8100',
        'after': 'e06080b162c98eec0c34beed4a65fc8413ce671d0b6c4699b6b65476c691de3c'}}


def command(*args):
    return subprocess.check_output(args)


def aws(service, operation, *args):
    return json.loads(command("aws", "--no-cli-pager", service, operation, *args))


def digest(content):
    return hashlib.sha256(content).hexdigest()


def prepare_chapter(root, language, spec):
    key = f"{language}/{PATH}.html"
    live_file = root / f"{language}.live.html"
    meta = aws("s3api", "get-object", "--bucket", BUCKET, "--key", key, str(live_file))
    live = live_file.read_bytes()
    if digest(live) == spec["after"]:
        return key, None, None
    if digest(live) != spec["before"]:
        raise RuntimeError(f"{language} production source has changed")
    if meta.get("ContentType") != "text/html" or meta.get("ServerSideEncryption") != "AES256" or meta.get("Metadata"):
        raise RuntimeError(f"{language} has unexpected object metadata")
    if any(name in meta for name in ("CacheControl", "ContentEncoding", "ContentLanguage",
                                      "ContentDisposition", "Expires", "WebsiteRedirectLocation")):
        raise RuntimeError(f"{language} has unexpected object headers")
    before, after = [
        MAIN.search((root / "book" / f"{language}-{state}.html").read_text(encoding="utf-8"))["body"].splitlines(keepends=True)
        for state in ("before", "after")
    ]
    article = live.decode()
    section = MAIN.search(article)
    body = section["body"]
    for kind, i1, i2, j1, j2 in difflib.SequenceMatcher(a=before, b=after, autojunk=False).get_opcodes():
        if kind == "equal":
            continue
        old, new = "".join(before[i1:i2]), "".join(after[j1:j2])
        if not old or not new or body.count(old) != 1:
            raise RuntimeError(f"{language} has an unexpected rendered section")
        body = body.replace(old, new, 1)
    updated = (article[:section.start("body")] + body + article[section.end("body"):]).encode()
    if digest(updated) != spec["after"]:
        raise RuntimeError(f"{language} output differs from the reviewed preview")
    output = root / f"{language}.reviewed.html"
    output.write_bytes(updated)
    return key, output, meta["ETag"]


def publish(root, item, s3):
    key, file, etag = item
    if file is not None:
        s3.put_object(Bucket=BUCKET, Key=key, Body=file.read_bytes(), ContentType="text/html",
                      ServerSideEncryption="AES256", IfMatch=etag)
        check = root / file.name.replace(".reviewed.", ".published.")
        aws("s3api", "get-object", "--bucket", BUCKET, "--key", key, str(check))
        if check.read_bytes() != file.read_bytes():
            raise RuntimeError(f"Uploaded object differs for {key}")
    return f"/{key}"


def main():
    distribution = os.environ["DISTRIBUTION_ID"]
    remote = {ref.rsplit("/", 1)[-1]: sha for sha, ref in
              (line.split() for line in command("git", "ls-remote", "--heads", "origin", *REVISIONS).decode().splitlines())}
    if remote != {language: spec["commit"] for language, spec in REVISIONS.items()}:
        raise RuntimeError("Language branch changed since review")
    subprocess.run(["git", "fetch", "--depth=2", "--no-tags", "origin", *remote.values()], check=True)
    with TemporaryDirectory() as folder:
        root = Path(folder)
        src = root / "src"
        src.mkdir()
        (root / "book.toml").write_text('[book]\ntitle = "Objective-C Chapter Verification"\n[build]\nuse-default-preprocessors = false\n')
        chapters = []
        for language, spec in REVISIONS.items():
            for state, sha in (("before", spec["parent"]), ("after", spec["commit"])):
                name = f"{language}-{state}.md"
                (src / name).write_bytes(command("git", "show", f"{sha}:src/{PATH}.md"))
                chapters.append(f"- [{language} {state}]({name})\n")
        (src / "SUMMARY.md").write_text("# Summary\n\n" + "".join(chapters))
        subprocess.run(["mdbook", "build", root], check=True)
        with ThreadPoolExecutor(max_workers=5) as pool:
            staged = list(pool.map(lambda language: prepare_chapter(root, language, REVISIONS[language]), REVISIONS))
        published = []
        errors = []
        s3 = boto3.client("s3")
        for item in staged:
            try:
                published.append(publish(root, item, s3))
            except (ClientError, RuntimeError, subprocess.CalledProcessError) as error:
                errors.append(str(error))
        if published:
            result = aws("cloudfront", "create-invalidation", "--distribution-id", distribution, "--paths", *published)
            print(f"Published {len(published)} verified Objective-C pages. CloudFront invalidation {result['Invalidation']['Id']}")
        if errors:
            raise RuntimeError("\n".join(errors))


if __name__ == "__main__":
    main()
