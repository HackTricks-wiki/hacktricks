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
REVISIONS = {'af': {'parent': '64c6959bc0c38f1980f0c399e82a9fcd894f9af3',
        'commit': 'eb7c815a4402def19bbb03fa082fe84b9107d53d',
        'before': '1cd8529cae9adf6bbf401bfb95765c846f7c29dfbf64f349177d34b5e06b4879',
        'after': 'c1e19e7afad18c802e025dee0d398baf0acbe3057dfa8c211a7297968aaba52d'},
 'de': {'parent': 'bf5d4197e96807ed214ec1bf46e068b5e1e47213',
        'commit': 'e72329169232abed70aab4ade91752f775c93ae4',
        'before': '2c069f118492c90431d04c9b730e1d2368dafd92c565e6d9df8a27e6a3d256cc',
        'after': '9e4abaa37164a3c047e309216d6e5d5d2409b9424b0a7ca65a9aa4fb9adcb994'},
 'el': {'parent': '6da3298a858a19c9b5e1834b80c7d4843f5cfbcf',
        'commit': '19a94b3a4a3026922fece808c7c7c47f84df6329',
        'before': '501bcedff57c959aa0b3ba0db5490a6f8baec2692c129f258e478d4976ebadef',
        'after': '413d3432685e45c124051408d6e334b6c338f6abd93c6c5472ce80c9bceede07'},
 'es': {'parent': '137cf66fbe9efbfd2c1f10f5adc1f5cc9c13181d',
        'commit': 'fd4792d056b858d0ac5f73b9a187e6378974249d',
        'before': '0f7803f76aff71e5abcb735c9b96df34d3307104579e836e323997223543541a',
        'after': 'c88dd961ca286620b95f26cfa58ace267700f48d68406fa96e92c2080f656f5d'},
 'fr': {'parent': '8065b1801f578ca69f3bba04c1462e583422c598',
        'commit': '584f181e9f498d62740ac494e8638961cc63f130',
        'before': 'a26c2c8b22a6d5d4e8fec59d5b6b5dc16ef6ea9065d9b32654d490a8f57fac03',
        'after': 'f3862762b02a4314316e3214792fbcb25ca6f465a08d649838f1e4e0e873567b'},
 'hi': {'parent': 'bef175f0f325834743c873adac62311c9d48364a',
        'commit': '8cee77b628806dfeb1d7327ba7f92224aa8da45d',
        'before': '435e20283f68671b707f35e3268a27afb1381403c07bef311d22e432b9f02d9e',
        'after': '6f0690f0cd510fd7fb81c0484765c01e625bc14ce10c204816b3377df0b19ee3'},
 'it': {'parent': '26fd8f56a21f4b917745650f073afefe6ba7dd0d',
        'commit': '264109783da2c438053eb7744c3a25ea9a72d659',
        'before': '8c955191a8630ce465ab24b2b71f649379f1a7651474605b5e085c13252703e5',
        'after': 'c2da3de50adec0fab5b600d0d2345568d4e03cc4e0b1ceb8b942207041e9608f'},
 'ja': {'parent': 'ad79a1609e2de1a6add4e93d508e628e5e1aff4f',
        'commit': 'd9e84a5e677b400ddb445de26f01287d9f14d153',
        'before': '5af24467e96d0990bf50ec623baf83bf06d1657d18f2422fc2d3a74faf04ffe9',
        'after': '80efa7035a8117cf734bd209238586a4d37322074523d0360134cc16ab56f2b4'},
 'ko': {'parent': '773160fa416fad09ac184c31b56a4ace000d6781',
        'commit': 'a030a185770019a4406d54e7e9c5687444ac6520',
        'before': '02fbb62674740aed0a8fc01bd20c36820aa18e1d2cfebfb09159ac19a3677b28',
        'after': '0478411a80f4779d50a61692c64c1eea802efcabf3f71146b0fbf09423478438'},
 'pl': {'parent': '04e5a5913226b9a31498a712f4c66a1962aac278',
        'commit': 'a7d6b3e4a6a730a532cabbde61d4968fef449efb',
        'before': '2012cb90d49628af2fa4aca5997b35f8459352f75d46ea1396ce37bd2cd18d1b',
        'after': '290cd9dd2b7bdea5acf9a19ac0be14f5234c085aa995d033f80ba699cd872403'},
 'pt': {'parent': '039c4caf551b642702d6d934183e94916a30f86b',
        'commit': 'f930f9f595e9759d9177fef73ff96bb1a1cc5d9a',
        'before': 'ffef027b1fc6cdca561a6e7c5f98626d16ef0eadd1029f2efd87e0cf6ae8b0c8',
        'after': '0de38475ff7de85dd848baf2c75ebc994c3cc861019118dd7f6c0cafa3a7209d'},
 'sr': {'parent': '08687da95019aeb34f15cb7997fe9d3a85b4bd07',
        'commit': 'b7fa9882b6471e22b7802e3e85213e2c30fb5978',
        'before': '5ea277a15a617b8f0ff53c2f26aaa39e89546bad1ae314c5bf173364192ecd29',
        'after': 'a2c3f940aac3cfe5e59a8675c25bb89b61639842afa5f3d885fef1b32ecd8100'},
 'sw': {'parent': 'f0e35871babf0a3ed2e42aaaca23eaee66bc9172',
        'commit': 'b07bf467c3d5e65278026ef85e5fa2ad9f1d8ad1',
        'before': 'c3b4deee28425e2637aa3cd89416196945787fe8bdb1c4ff91e3acb39a50fd38',
        'after': 'a270642dff841f2afeba0912aaffbc60c87bb2d34684050a5340eb60dbd2dfa0'},
 'tr': {'parent': '2690e81f332bde723ac402c19f6e9e8f550d6a08',
        'commit': '0c2e3783c1ff520aed101ab9510324d4f396fe0f',
        'before': 'cc8472e349de222a9b37407ca7164361c33b931b296f340c4549a07a6cef2dd9',
        'after': '6f5cab1ab5faaf8620cd3f5524b4fb2340bc0343714576bb891ae2252245aa6f'},
 'uk': {'parent': '2311e7126dec0c7e8bd23959b1cff8ba62ba5321',
        'commit': '61312094f3626257ebd5b7d8e136b035d26ebb31',
        'before': '749d2ef32ae79d783d14b6fc7c784b41a10369516f6d11d2cb17e8e2f237e5eb',
        'after': 'bc2f1e55a5e104d225a9c3ace3e9a91e5d20dd1a4e40d8d3ee701d22522a8ab6'},
 'vi': {'parent': '947966c0f22f4d87acb76d834694f0325266a7ab',
        'commit': 'dfe7b5869f22a601ad123e624b4bbfdd9aeb6313',
        'before': 'e3be9bf5a1b80b85a8c5a01044ffaf7e3e1330a62308605110125aa6506fb6cf',
        'after': '1ad70565f9c6f581b3fe9852810dbe4e2397c5c443f4ed90e2654ad882312110'},
 'zh': {'parent': '8c46ef8f47a0843c624963c1f58b1dff4604f2eb',
        'commit': '59a4179403095ca803d81e2222d1ec592aceacbb',
        'before': '807e121b44868490137f2a4c27625496b811aa9ae3e681fa8786a33c81313215',
        'after': '983ac58b3f2249a268b363b68ba5813d1ba8759e2f273d4147780508e44267cb'}}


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
