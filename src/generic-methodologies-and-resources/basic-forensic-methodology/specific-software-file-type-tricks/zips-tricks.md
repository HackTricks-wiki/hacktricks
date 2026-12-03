# <span class="translation-source-anchor" id="zips-tricks"></span>ZIPの小技

{{#include ../../../banners/hacktricks-training.md}}

ZIPファイルを管理するための**コマンドラインツール**は、**ZIPファイル**の診断、修復、パスワード解読に欠かせません。主なユーティリティをいくつか紹介します。<sup>[[1]](#references)</sup>

- **`unzip`**：ZIPファイルを展開できない原因を調べます。
- **`zipdetails -v`**：ZIPファイル形式の各フィールドを詳しく分析します。<sup>[[3]](#references)</sup>
- **`zipinfo`**：展開せずにZIPファイルの内容を一覧表示します。
- **`zip -F input.zip --out output.zip`** と **`zip -FF input.zip --out output.zip`**：破損したZIPファイルの修復を試みます。
- **[fcrackzip](https://github.com/hyc/fcrackzip)**：ZIPパスワードに対する辞書攻撃や総当たり攻撃に使うツールです。実行可能性はパスワードの探索空間によって異なります。<sup>[[15]](#references)</sup>

[Zipファイル形式の仕様](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)には、ZIPファイルの構造と規格に関する詳細が記載されています。<sup>[[4]](#references)</sup>

従来のパスワード保護付きZIPファイルでは、RARや7zが対応するヘッダー暗号化方式とは異なり、通常はファイル名とファイルサイズが見える状態です。ZipCryptoの既知平文攻撃で復元できるのは、元のパスワードとは限らず、**内部暗号鍵**です。この鍵があれば、同じパスワードで暗号化されたエントリを復号できます。<sup>[[13]](#references)</sup> この攻撃には、暗号化**前**のストリームの既知バイトが必要です。保存形式のメンバーでは元ファイルのバイト列ですが、DEFLATE形式のメンバーでは圧縮後のバイト列です。そのため、圧縮出力を完全に再現しなければならない場合があります。<sup>[[13]](#references)[[14]](#references)</sup> 実際の手順については、[ZIPの既知平文攻撃](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack)を参照してください。暗号解読の背景については、[論文](https://math.ucr.edu/~mike/zipattacks.pdf)と[解説記事](https://www.hackthissite.org/articles/read/793)を参照してください。<sup>[[11]](#references)[[12]](#references)</sup> このZipCrypto攻撃は AESで暗号化されたZIPエントリには適用できません。<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>ZIPヘッダーを操作したAPKのアンチリバース小技

最近のAndroidマルウェアのドロッパーは、不正なZIPメタデータを使って静的解析ツール（jadx/apktool/unzip）を妨害しつつ、端末へのAPKのインストールは可能な状態に保ちます。よく使われる手口は次のとおりです。<sup>[[2]](#references)</sup>

- ZIP汎用ビットフラグ（GPBF）のビット0を設定して、暗号化されているように見せかける
- 大きなExtraフィールドや独自のExtraフィールドを悪用してパーサーを混乱させる
- ファイル名とディレクトリ名を衝突させ、本物のアーティファクトを隠す（例：本物の`classes.dex`の隣に`classes.dex/`という名前のディレクトリを置く）

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) 実際の暗号化を行わず、暗号化フラグ（GPBFビット0）を設定する

Symptoms:
- `jadx-gui`では、次のようなエラーが発生します。
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip`では、パスワードが設定されていないにもかかわらず、APKの中核ファイルのパスワード入力を求められます。有効なAPKでは`classes*.dex`、`resources.arsc`、`AndroidManifest.xml`を暗号化できません。
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

zipdetailsによる検出：

```bash
zipdetails -v sample.apk | less
```

ローカルヘッダーとセントラルディレクトリヘッダーの汎用ビットフラグを確認します。中核エントリでも、ビット0（暗号化）が設定されていれば要注意です。

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

経験則：APKを端末にインストールして実行できるのに、ツールでは主要なエントリが「暗号化」されているように見える場合、GPBFが改ざんされています。

Local File Header（LFH）とCentral Directory（CD）の両方のエントリで、GPBFのビット0をクリアして修正します。最小限のバイトパッチャー：

<details>
<summary>最小限のGPBFビットクリア・パッチャー</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

変更するのはビット0だけです。たとえば、`0A09`は`0A08`になります。`0000`にはしません。この最小限のパッチャーは生バイト列からヘッダーシグネチャを検索するため、ファイルデータ内のシグネチャに似たバイト列を誤検出することがあります。コピー上で作業し、出力を使う前にエントリ一覧とヘッダーを確認してください。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) パーサーを誤動作させる巨大なExtraフィールドやカスタムExtraフィールド

攻撃者はヘッダーに過大なサイズのExtraフィールドや特異なIDを詰め込み、逆コンパイラーを誤動作させます。実際の攻撃では、`JADXBLOCK`のような文字列など、カスタムマーカーが埋め込まれていることがあります。

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

確認された例：`0xCAFE`（「Java Executable」）や`0x414A`（「JA:」）のような未知のIDに、大きなペイロードが格納されています。<sup>[[2]](#references)</sup>

DFIRのヒューリスティック：
- 主要なエントリ（`classes*.dex`、`AndroidManifest.xml`、`resources.arsc`）のExtraフィールドが異常に大きい場合は警告します。
- これらのエントリに含まれる未知のExtra IDは、不審なものとして扱います。

実用的な緩和策：アーカイブを再構築すると（例：展開したファイルを再ZIP化する）、悪意のあるExtraフィールドが取り除かれます。偽装された暗号化のためにツールで展開できない場合は、まず上記のようにGPBFのビット0をクリアしてから、再パッケージします：

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) ファイル名とディレクトリ名の衝突（実際のアーティファクトを隠す）

ZIPには、ファイル`X`とディレクトリ`X/`の両方を含められます。一部の展開ツールや逆コンパイラーは混乱し、ディレクトリエントリを重ねて実際のファイルを上書きしたり、隠したりすることがあります。これは`classes.dex`のようなAPKの主要な名前と衝突するエントリで確認されています。

トリアージと安全な展開：

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

修正後にプログラムで検出する方法：

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

ブルーチーム向けの検出案：
- ローカルヘッダーで暗号化が示されている（GPBFのビット0 = 1）のに、インストールおよび実行できるAPKにフラグを立てます。
- 主要なエントリに大きなExtraフィールドや未知のExtraフィールドがある場合にフラグを立てます（`JADXBLOCK`のようなマーカーを確認）。
- 特に`AndroidManifest.xml`、`resources.arsc`、`classes*.dex`について、パスの衝突（`X`と`X/`）にフラグを立てます。

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>その他の悪意あるZIPの手口（2024～2026年）

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>連結されたCentral Directory（複数EOCDによる回避）

2024年のフィッシングキャンペーンでは、攻撃者は実際には**2つのZIPファイルを連結した**単一のデータ塊を配布しました。それぞれに独自のEnd of Central Directory（EOCD）レコードとCentral Directoryがありました。異なる展開ツールは異なるディレクトリを解析しました（7-Zipは最初のものを、WinRARは最後のものを読み取りました）。その結果、攻撃者は一部のツールにしか表示されないペイロードを隠すことができました。片方のディレクトリしか調べないスキャナーは、もう一方のアーカイブを見落とす可能性があります。<sup>[[5]](#references)[[6]](#references)</sup>

**トリアージ用コマンド**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

複数のEOCDが見つかった場合、または「ペイロードの後にデータあり」という警告が表示された場合は、データの塊を分割して各部分を調べます。:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>引用オーバーラップ／重複エントリ型ボム（非再帰型）

引用オーバーラップ型ZIPボムは、小さな**カーネル**（高度に圧縮されたDEFLATEブロック）を作り、重複するエントリ間で再利用します。完全オーバーラップ型は、複数のセントラルディレクトリエントリを1つのローカルヘッダーに紐付けます。一方、引用オーバーラップ型は、DEFLATEストリーム内にローカルヘッダーを引用します。公開された構成では、入れ子アーカイブを使わずに28M:1を超える圧縮比を実現しています。<sup>[[7]](#references)</sup>

**簡易検出（LFHオフセットの重複）**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**対処**
- 展開せずに走査します。`zipdetails -v file.zip | grep -n "Local Header Offset"`を実行し、参照されているローカルヘッダーのオフセットと圧縮データの範囲を比較します。オフセットの重複は、完全オーバーラップ型の兆候です。<sup>[[7]](#references)[[8]](#references)</sup>
- パーサーを使い、展開前に許容する非圧縮サイズの合計とエントリ数に上限を設けます。`zipinfo -t file.zip`は合計を報告しますが、安全上限は適用しません。<sup>[[8]](#references)</sup>
- 展開が必要な場合は、CPUとディスクの使用量を制限したcgroupまたはVM内で行ってください（無制限の展開によるクラッシュを避けます）。<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>ローカルヘッダーとセントラルディレクトリのパーサー間の解釈の食い違い

近年の差分パーサー研究により、現代のツールチェーンでもZIPの曖昧さが悪用可能であることが示されました。基本的な仕組みは単純です。ソフトウェアによって**ローカルファイルヘッダー（LFH）** を信頼するものと**セントラルディレクトリ（CD）** を信頼するものがあるため、1つのアーカイブでも、ツールごとに異なるファイル名、パス、コメント、オフセット、エントリの集合を提示できます。<sup>[[9]](#references)</sup>

実用的な攻撃への応用:
- アップロードフィルター、AVの事前スキャン、またはパッケージ検証ツールにはCD内の無害なファイルを見せ、展開ツールには異なるLFHの名前やパスを使わせます。
- 重複した名前、一方の構造にしか存在しないエントリ、または曖昧なUnicodeパスメタデータ（たとえば、Info-ZIP Unicode Path Extra Field `0x7075`）を悪用し、パーサーごとに異なるディレクトリ構造を再構築させます。
- これをパストラバーサルと組み合わせると、「無害な」アーカイブに見せかけながら、展開時に任意ファイル書き込みを実行できます。展開側については、[アーカイブ展開時のパストラバーサル](../../../generic-hacking/archive-extraction-path-traversal.md)を参照してください。

DFIRトリアージ:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

以下を併用してください:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- セキュリティ上重要なデータ取り込みでは、LFHとCDの名前が一致しないアーカイブ、ファイル名が重複するアーカイブ、複数のEOCDレコードがあるアーカイブ、または最後のEOCDの後に余分なバイトがあるアーカイブを拒否するか、隔離してください。<sup>[[9]](#references)[[10]](#references)</sup>
- 特殊なUnicodeパス用追加フィールドを使用しているZIPや、コメントに一貫性のないZIPは、ツールによって展開後のディレクトリ構造が異なる場合、疑わしいものとして扱ってください。<sup>[[4]](#references)[[9]](#references)</sup>
- 元のバイト列の保持よりも解析を重視する場合は、サンドボックス内で展開した後、厳格なパーサーを使ってアーカイブを再パッケージ化し、生成されたファイル一覧を元のメタデータと比較します。

これはパッケージエコシステムに限った問題ではありません。同じ種類の曖昧さを利用して、別の展開ツールがアーカイブを処理する前にZIPの内容を「覗き見る」メールゲートウェイ、静的スキャナー、カスタムのデータ取り込みパイプラインからペイロードを隠すことができます。<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [CTFフォレンジック・フィールドガイド（Mikeのブログ、CTFカテゴリ）](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – パート1 – 多段階ドロッパー（APK ZIPのリバースエンジニアリング対策）](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails（IO::Compressスクリプト）](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [ZIPファイル形式仕様（PKWARE APPNOTE.TXT）](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [ZIPアーカイブの柔軟な構造を悪用し、マルウェアを検出されずに隠す（Perception Point）](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [ハッカーが新たなZIPファイル攻撃でマルウェアを隠す — 連結されたZIP中央ディレクトリ](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [より優れたZIP爆弾（David Fifield、USENIX WOOT 2019）](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [ZIP爆弾を理解する：重複／引用重複カーネルの構築](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [私のZIPはあなたのZIPではない：ZIPパーサー間の意味上のギャップの特定と悪用（USENIX Security 2025）](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Pythonパッケージインストーラーを狙うZIPパーサー混乱攻撃の防止](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [既知平文を減らしたZIP攻撃（Michael Stay、AccessData Corporation）](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site：リアルなウェブミッション、レベル15（既知平文ZIP攻撃）](https://www.hackthissite.org/articles/read/793)
- [13] [bkcrackの使い方](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrackの既知平文チュートリアル](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzipリポジトリ](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
