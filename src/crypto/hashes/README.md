# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>ハッシュ、MAC、KDF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>CTFでよくあるパターン

- 「署名」が実際には`hash(secret || message)`の場合 → 長さ拡張攻撃。
- ソルトなしのパスワードハッシュ → クラッキングの反復を高速化し、事前計算されたルックアップ攻撃を可能にする。
- ハッシュとMACを混同する（hash != 認証）。

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>指定した入力でMD5ハッシュを検索する

次のPythonの例は、指定したMD5サフィックスと、`0e`で始まり、その後がすべて数字となるMD5値という、2種類の出力パターンを検索します。後者のパターンは、アプリケーションが数値文字列を緩やかに比較する場合に関係します。PHP固有の挙動とバージョンに関する注意点については、[PHPの緩やかな比較](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling)を参照してください。

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>MD5ハッシュのサフィックスを総当たりで検索

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>緩やかな比較用のMD5 0eハッシュの生成

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>ハッシュの長さ拡張攻撃

### <span class="translation-source-anchor" id="technique"></span>手法

サーバーが次のような「署名」を計算している場合、長さ拡張攻撃が可能なことがあります。

`sig = HASH(secret || message)`

また、MD5、SHA-1、SHA-256などのMerkle-Damgård構造のハッシュを使用している場合。

次の情報が分かっていれば：

- `message`
- `sig`
- ハッシュ関数
- （または`len(secret)`を総当たりで特定できれば）

次のデータに対する有効な署名を計算できます。

`message || padding || appended_data`

秘密を知らなくても実行できます。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>重要な制限：HMACは影響を受けない

長さ拡張攻撃が適用されるのは、`HASH(secret || message)`のような脆弱なプレフィックス構造です。HMAC-SHA256など、鍵と内側・外側の別々のハッシュ計算を組み合わせるHMAC構造から情報が漏れることはありません。<sup>[[1]](#references)[[2]](#references)</sup>

Web APIでこれらの署名を見つけてテストする方法については、[リクエストとパラメーターの署名](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures)を参照してください。

### <span class="translation-source-anchor" id="tools"></span>ツール

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/)、HashPumpの長さ拡張ツール用Pythonバインディング<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>分かりやすい解説

[ハッシュ長拡張攻撃について知っておくべきこと](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>曖昧なタプルのハッシュ化とMAC

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>境界混同攻撃

インクリメンタルハッシュAPIは、呼び出しの境界を認証しません。`update(A); update(B)`でハッシュ化されるのは、`update(A + B)`と同じバイト列です。したがって、連結した生データをハッシュ化またはMAC化しても、タプルは認証されません。隣接するフィールドの長さが可変の場合、攻撃者は基礎となるハッシュの衝突を見つけることなく、バイト列を別のタプルに再分割できます。<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

検証側がダイジェストによってフィールドの意味まで束縛されていると考えている一方で、攻撃者が制御する入力が、異なる境界を割り当てる別のパーサーやプロトコル手順に渡る場合、これは悪用可能になります。コミットメントに別の開示が生じたり、Fiat-Shamirトランスクリプトが異なる命題として解釈されたりする可能性があります。HMACは[ハッシュ長拡張](#hash-length-extension-attack)を防ぎますが、`HMAC(K, A || B)`には依然としてこのタプル符号化の曖昧さがあります。どちらのタプルも同じメッセージバイト列になるためです。<sup>[[8]](#references)[[9]](#references)</sup>

この監査手順を使って、曖昧なタプル符号化がセキュリティ境界を越えるかどうかを検証してください。<sup>[[8]](#references)[[9]](#references)</sup>

1. `HASH(A || B)`、`HMAC(K, A || B)`、および2つ以上のフィールドに対する連続した`update()`/`Write()`呼び出しを探します。
2. 攻撃者が制御できるフィールドや可変長フィールドをすべて特定します。連結全体を変えずに、各境界をまたいでバイトを移動できるか試します。空のフィールドも含めます。
3. 区切り方式について、入力に含まれうる区切りバイト、エスケープ処理の不一致、一部のフィールドだけを長さ符号化する設計がないか確認します。
4. 認証済みバイト列を各コンシューマーがどのように解析するか追跡します。別の分割によってセキュリティ上の判断、証明の命題、レコード、トランザクション、またはコミットメントの開示が変わる場合に限り、候補として意味があります。固定幅フィールド、または正準かつ単射なシリアライズを使えば、この特定の攻撃を防げます。
5. 同じ符号化ダイジェストが、別のプロトコルバージョン、メッセージ種別、ラウンド、またはアプリケーションでも受け入れられるか確認します。呼び出し側がそれらを分離しておくことに頼らず、こうしたコンテキストを明示的に束縛してください。

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHashとSequenceMAC

SequenceHashは、バイト文字列のシーケンスに対応した、ハッシュ関数に依存しない構成です。各`add()`操作は不可分です。値と、固定長16バイトのリトルエンディアン形式の長さサフィックスを内部ハッシュに追加します。空の値もそれぞれ独立したオブジェクトとして扱われます。外側のハッシュによって、長さ拡張可能な内部状態が露出するのを防ぎ、任意のカスタマイズ文字列によってドメイン分離を実現できます。`add()`を、基礎となるハッシュAPIの通常の書き込み処理に置き換えないでください。<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

カスタマイザーはプロトコル定義の一部として選び、アプリケーション、プロトコルバージョン、メッセージ種別、ラウンドを区別するのに十分な情報を含めてください。SequenceHashを使っても、すべての参加者がフィールドの順序、バイトエンコーディング、正準シリアライズに合意する必要があり、省略されたフィールドを保護することはできません。実装は、C2SPの中間テストベクトルと最終テストベクトルに照らして検証してください。<sup>[[8]](#references)[[11]](#references)</sup>

認証には、SequenceMACも同じアトミックなエンコードとカスタマイズ用インターフェースを提供します。少なくとも32バイトの鍵が必要です。HMACの鍵の前処理とは異なり、SequenceMACのヘッダーには鍵の正確な長さが反映されます。長い生の鍵は、その事前ハッシュと同等ではなく、ゼロバイトを追加すると鍵が変わります。この違いは、コンポーネントごとに受け付ける鍵の表現や長さのメタデータが異なる場合に重要です。<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

Python APIと、それに相当するGoおよびRustの実装は参考として利用できますが、プロトコルの実装では、この概要からエンコードを再現するのではなく、最新のC2SP仕様に従ってください。<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>パスワードのハッシュ化とクラック

### <span class="translation-source-anchor" id="first-questions4"></span>まず確認すること<sup>[[4]](#references)</sup>

- **ソルト**が使われていますか？（`salt$hash`形式を確認）
- **高速なハッシュ**（MD5/SHA1/SHA256）ですか、それとも**低速なKDF**（bcrypt/scrypt/argon2/PBKDF2）ですか？
- **形式の手がかり**（hashcatのモード／Johnの形式）はありますか？

### <span class="translation-source-anchor" id="practical-workflow56"></span>実践的な手順<sup>[[5]](#references)[[6]](#references)</sup>

1. ハッシュを特定する：
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. ソルトなしで一般的な形式の場合：オンラインデータベースや、暗号解析のワークフローのセクションで紹介した識別ツールを試してください。
3. それ以外の場合はクラックする：
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>悪用できるよくあるミス

- 同じパスワードが複数のユーザーで使い回されている → 1つをクラックして、他のアカウントへ移る。
- ハッシュの切り詰め／独自の変換 → 正規化して再試行する。
- KDFのパラメーターが弱い（例：PBKDF2の反復回数が少ない）→ それでもクラック可能。

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>秘密文字列を付加するbcryptへの選択入力オラクル

`bcrypt(user_input || secret)`を返す呼び出し可能なヘルパーは、bcryptの実装が入力を72**バイト**以降で暗黙に切り詰める場合、付加された秘密文字列に関する情報を漏らす可能性があります。UTF-8エンコード前の文字数制限では、このバイト数の上限を適用できません。マルチバイト文字でbcryptの入力を埋めると、秘密文字列の先頭部分がわずかに入る余地が残ることがあります。その場合、選択した入力と返されたハッシュを使って、候補となる接尾バイトをオフラインで照合できる可能性があります。これには、ヘルパーへの入力を制御できること、正確な変換処理とエンコーディングが分かっていること、そして実際に入力を切り詰める実装であることが必要です。ヘルパーを呼び出せることやbcryptハッシュがあることだけでは、この一連の仕組みが成立するとは限りません。[pyca/bcryptのドキュメント](https://github.com/pyca/bcrypt#maximum-password-length)によると、現在の`hashpw`は72バイトを超える入力に対してエラーを発生させますが、以前の動作では暗黙のうちに切り詰められていました。ほかのラッパーは長い入力を事前にハッシュ化したり拒否したりする場合があるため、切り詰めを前提とせず、インストール済みの実装を確認してください。

復元したシークレットを別のアカウントに対して使うには、露出したハッシュが**同じ**シークレットと変換方式で生成されたことを示す証拠に加え、別個の認証情報またはログイン経路も必要です。root権限で実行されるハッシュ生成ヘルパーをオラクルとして検討すべきなのは、権限の低いユーザーが実効ポリシーの下でそれを呼び出せる場合に限られます。受動的なホスト列挙では、そのヘルパーを呼び出したり、任意に選んだパスワードを送信したりする必要はありません。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [SkullSecurity - ハッシュ長拡張攻撃について知っておくべきこと](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - 鍵付きハッシュメッセージ認証コード](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP パスワード保存チートシート](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat のハッシュ例](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [John the Ripper のコマンドラインオプション](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy` HashPump 用 Python バインディング](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - SequenceHash と SequenceMAC の仕様](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash：誰でも使えるマルチハッシュ](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - SequenceHash の Python 実装](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - SequenceHash のテストベクトル](https://github.com/C2SP/CCTV/tree/main/sequencehash)
