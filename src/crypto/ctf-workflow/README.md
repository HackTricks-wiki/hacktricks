# <span class="translation-source-anchor" id="crypto-ctf-workflow"></span>暗号CTFのワークフロー

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="triage-checklist"></span>トリアージ用チェックリスト

1. 対象を特定する：エンコード、暗号化、ハッシュ、署名、MACのどれか。
2. 制御できる要素を特定する：平文／暗号文、IV／ノンス、鍵、オラクル（パディング／エラー／タイミング）、部分的な情報漏えい。
3. 分類する：共通鍵暗号（AES／CTR／GCM）、公開鍵暗号（RSA／ECC）、ハッシュ／MAC（SHA／MD5／HMAC）、古典暗号（ヴィジュネル暗号／XOR）。
4. 可能性の高い確認から始める：デコードの各層、既知平文を使ったXOR、ノンスの再利用、モードの誤用、オラクルの挙動。
5. 必要な場合に限り、高度な手法に進む：格子（LLL／Coppersmith）、SMT／Z3、サイドチャネル。

## <span class="translation-source-anchor" id="online-resources--utilities"></span>オンラインリソースとユーティリティ

課題の特定や各層の剥離に役立つほか、仮説をすばやく検証したいときにも便利です。

### <span class="translation-source-anchor" id="hash-lookups"></span>ハッシュ検索

- 課題のハッシュが人工的に生成されたもの、または公開されているものと分かっている場合は、検索します。
- CrackStation。<sup>[[1]](#references)</sup>
- MD5Decrypt。<sup>[[2]](#references)</sup>
- hashes.orgの検索。<sup>[[3]](#references)</sup>
- OnlineHashCrack。<sup>[[4]](#references)</sup>
- GPUHash.me。<sup>[[5]](#references)</sup>
- Hash Toolkit。<sup>[[6]](#references)</sup>

実際のパスワードハッシュや機密性の高い課題資料を、第三者の検索サービスに送信しないでください。情報開示、利用規約、または大会ルールが懸念される場合は、オフラインでワードリストやルールを使った攻撃を行ってください。

### <span class="translation-source-anchor" id="identification-helpers"></span>識別に役立つツール

- CyberChef（Magic、デコード、変換）。<sup>[[7]](#references)</sup>
- dCode（暗号／エンコードの実験場）。<sup>[[8]](#references)</sup>
- Boxentriq（換字式暗号のソルバー）。<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="practice-platforms--references"></span>練習プラットフォーム／参考資料

- CryptoHack（実践的な暗号チャレンジ）。<sup>[[10]](#references)</sup>
- Cryptopals（現代暗号における古典的な落とし穴）。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="automated-decoding"></span>自動デコード

- Ciphey。<sup>[[12]](#references)</sup>
- python-codext（多数の基数・エンコーディングを試します）。<sup>[[13]](#references)</sup>

難解プログラミング言語のソースやカスタムインタープリターの状態については、[Crypto CTF Misc](../ctf-misc/)を参照してください。

## <span class="translation-source-anchor" id="encodings--classical-ciphers"></span>エンコーディングと古典暗号

### <span class="translation-source-anchor" id="technique"></span>手法

CTFの暗号問題の多くは、複数の変換を重ねたものです。たとえば、基数エンコーディング＋単純な換字＋圧縮です。目標は、各層を特定して安全に剥がしていくことです。

### <span class="translation-source-anchor" id="encodings-try-many-bases"></span>エンコーディング：さまざまな基数を試す

多層エンコーディング（base64 → base32 → …）が疑われる場合は、次を試してください。

- CyberChefの「Magic」
- `codext`（python-codext）：`codext <string>`

よくある特徴：

- Base64：`A-Za-z0-9+/=`（パディングの`=`がよく使われます）
- Base32：`A-Z2-7=`（パディングの`=`が多いことがよくあります）
- Ascii85/Base85：記号が密集しており、`<~ ~>`で囲まれていることもあります

### <span class="translation-source-anchor" id="substitution--monoalphabetic"></span>換字／単一換字式暗号

- Boxentriqの暗号文解読ツール。<sup>[[9]](#references)</sup>
- quipqiup。<sup>[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="known-plaintext-recovery-of-substituted-base32-filenames"></span>換字されたBase32ファイル名の既知平文による復元

難読化されたファイル名に`a-z2-7`しか使われておらず、固定サフィックスを削除すると約`ceil(8 * byte_length / 5)`文字になり、同じ平文からファイルごとに同じ出力が得られる場合は、**パディングなしのBase32の後に固定記号の換字が行われている**可能性を検証してください。これらの手掛かりだけでは証明になりません。予測可能なファイル名とその暗号文を集め、大文字・小文字をそのまま保ち、各平文をBase32でエンコードして、記号を位置ごとに照合してください。平文で繰り返される記号は、必ず同じ暗号文の記号に対応し、逆方向の対応も一意でなければなりません。あるランサムウェアの事例では、`ntuser.ini`と`NTUSER.DAT`がそのような対応例となりました。これにより復元できたのはファイル名であり、**ファイルの内容や暗号化キーではありません**。<sup>[[28]](#references)</sup>

```python
import base64
pairs = [("ntuser.ini", "zsub5mdlekr37dx4"), ("NTUSER.DAT", "4s5l5tul5kr6kv5t")]
forward, inverse = {}, {}
for name, ciphertext in pairs:
    b32 = base64.b32encode(name.encode("ascii")).decode().lower().rstrip("=")
    assert len(b32) == len(ciphertext)
    for p, c in zip(b32, ciphertext):
        assert forward.get(p, c) == c and inverse.get(c, p) == p
        forward[p], inverse[c] = c, p
target = "4s5l5tul5kr6kv5t"  # Remove the fixed suffix first
b32 = "".join(inverse[c] for c in target)
clear = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
assert "".join(forward[c] for c in b32) == target
print(clear.decode("ascii"))
```

対象に未対応の記号が含まれている場合は、既知のペアを増やすか、未使用のBase32記号の対応関係だけを入れ替えてください。8文字単位になるようパディングを戻し、無効なBase32や印字不可能なデコード後の名前を除外します。その後、残った候補を再エンコードし、元の暗号文**全体**と比較してください。暗号文のブロックが繰り返されている場合は、追加の推測材料になります。上の例では、`3gpng2wv`はBase32の`gaydambq`に対応し、これは5つのASCIIのゼロにデコードされました。印字可能な候補が得られただけでは、一意な証明にはなりません。<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="caesar--rot--atbash"></span>シーザー暗号／ROT／アトバシュ暗号

- Nayukiの自動シーザー暗号解読ツール。<sup>[[15]](#references)</sup>
- Rumkinのアトバシュ暗号ツール。<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="vigenère"></span>ヴィジュネル暗号

- dCodeのヴィジュネル暗号ツール。<sup>[[8]](#references)</sup>
- Guballaのヴィジュネル暗号解読ツール。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="bacon-cipher"></span>ベーコン暗号

5ビットまたは5文字のグループとして現れることがよくあります。

```
00111 01101 01010 00000 ...
AABBB ABBAB ABABA AAAAA ...
```

### <span class="translation-source-anchor" id="morse"></span>モールス信号

```
.... --- .-.. -.-. .- .-. .- -.-. --- .-.. .-
```

### <span class="translation-source-anchor" id="runes"></span>ルーン文字

ルーン文字は換字式暗号のアルファベットとしてよく使われます。「futhark cipher」を検索し、対応表を試してください。

## <span class="translation-source-anchor" id="compression-in-challenges"></span>チャレンジにおける圧縮

### <span class="translation-source-anchor" id="technique-1"></span>手法

圧縮は追加の層として頻繁に登場します（zlib／deflate／gzip／xz／zstd）。入れ子になっている場合もあります。出力がほぼ解析できそうなのに文字化けしている場合は、圧縮を疑ってください。

### <span class="translation-source-anchor" id="quick-identification"></span>簡単な識別方法

- `file <blob>`
- マジックバイトを確認します。
  - gzip：`1f 8b`
  - zlib：一般的には`78 01`、`78 5e`、`78 9c`、または`78 da`（2バイト目は圧縮フラグによって異なります）
  - zip：`50 4b 03 04`
  - bzip2：`42 5a 68`（`BZh`）
  - xz: `fd 37 7a 58 5a 00`
  - zstd: `28 b5 2f fd`

### <span class="translation-source-anchor" id="raw-deflate"></span>生のDEFLATE

CyberChef には **Raw Deflate/Raw Inflate** があり、データが圧縮されているように見えるのに `zlib` で失敗する場合、最速の方法となることがよくあります。

### <span class="translation-source-anchor" id="useful-cli"></span>便利な CLI

```bash
python3 - blob.bin <<'PY'
import sys, zlib
data = open(sys.argv[1], 'rb').read()
for wbits in [zlib.MAX_WBITS, -zlib.MAX_WBITS]:
  try:
    print(zlib.decompress(data, wbits=wbits)[:200])
  except Exception:
    pass
PY
```

## <span class="translation-source-anchor" id="common-ctf-crypto-constructs"></span>CTFでよく使われる暗号構成

### <span class="translation-source-anchor" id="technique-2"></span>手法

これらが頻繁に登場するのは、現実にありがちな開発者のミスや、よく使われるライブラリの誤用が原因です。通常の目的は、パターンを認識し、既知の抽出または再構築の手順を適用することです。

### Fernet

典型的なヒント：2つのBase64文字列（トークンとキー）。

- デコーダー／解説：AsecuritysiteのFernetデコーダー。<sup>[[18]](#references)</sup>
- Pythonでは：`from cryptography.fernet import Fernet`

### <span class="translation-source-anchor" id="shamir-secret-sharing"></span>シャミアの秘密分散

複数のシェアがあり、しきい値 `t` が示されている場合、シャミア方式の可能性が高いです。

- オンライン再構築ツール（機密性のないCTFのシェアのみを対象）。<sup>[[19]](#references)</sup>

### <span class="translation-source-anchor" id="openssl-salted-formats"></span>OpenSSLのソルト付き形式

CTFでは `openssl enc` の出力が与えられることがあります（ヘッダーは多くの場合 `Salted__` で始まります）。

総当たり用ツール：

- `bruteforce-salted-openssl`.<sup>[[20]](#references)</sup>
- `easy_BFopensslCTF`.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="general-toolset"></span>汎用ツールセット

- RsaCtfTool。<sup>[[22]](#references)</sup>
- featherduster。<sup>[[23]](#references)</sup>
- cryptovenom。<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="recommended-local-setup"></span>推奨ローカル環境

実践向けCTF環境：

- 対称プリミティブと高速なプロトタイピングには、Pythonと`pycryptodome`を使用します。<sup>[[25]](#references)</sup>
- モジュラー演算、CRT、格子、RSA/ECCの処理にはSageMathを使用します。<sup>[[26]](#references)</sup>
- 制約ベースのチャレンジ（暗号が制約に帰着する場合）にはZ3を使用します。<sup>[[27]](#references)</sup>

おすすめのPythonパッケージ：

```bash
pip install pycryptodome gmpy2 sympy pwntools z3-solver
```



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [CrackStation](https://crackstation.net/)
- [2] [MD5Decrypt](https://md5decrypt.net/)
- [3] [hashes.org検索](https://hashes.org/search.php)
- [4] [OnlineHashCrack](https://www.onlinehashcrack.com/)
- [5] [GPUHash.me](https://gpuhash.me/)
- [6] [Hash Toolkit](https://hashtoolkit.com/reverse-hash)
- [7] [GCHQ CyberChef](https://gchq.github.io/CyberChef/)
- [8] [dCodeツール](https://www.dcode.fr/tools-list)
- [9] [Boxentriqの暗号解読ツール](https://www.boxentriq.com/code-breaking)
- [10] [CryptoHack](https://cryptohack.org/)
- [11] [Cryptopals](https://cryptopals.com/)
- [12] [Ciphey](https://github.com/Ciphey/Ciphey)
- [13] [python-codext](https://github.com/dhondta/python-codext)
- [14] [quipqiup](https://quipqiup.com/)
- [15] [Nayuki - 自動シーザー暗号解読ツール](https://www.nayuki.io/page/automatic-caesar-cipher-breaker-javascript)
- [16] [Rumkin - アトバッシュ暗号](https://rumkin.com/tools/cipher/atbash/)
- [17] [Guballaヴィジュネル暗号解読ツール](https://www.guballa.de/vigenere-solver)
- [18] [Asecuritysite - Fernetデコーダー](https://asecuritysite.com/encryption/ferdecode)
- [19] [シャミアの秘密分散再構成ツール](https://christian.gen.co/secrets/)
- [20] [bruteforce-salted-openssl](https://github.com/glv2/bruteforce-salted-openssl)
- [21] [easy_BFopensslCTF](https://github.com/carlospolop/easy_BFopensslCTF)
- [22] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [23] [featherduster](https://github.com/nccgroup/featherduster)
- [24] [cryptovenom](https://github.com/lockedbyte/cryptovenom)
- [25] [PyCryptodomeのドキュメント](https://pycryptodome.readthedocs.io/en/latest/)
- [26] [SageMath](https://www.sagemath.org/)
- [27] [Z3](https://github.com/Z3Prover/z3)
- [28] [Eye Research – 暗号方式を手軽に破る方法](https://labs.eye.security/breaking-encryption-schemes-the-lazy-way/)
{{#include ../../banners/hacktricks-training.md}}
