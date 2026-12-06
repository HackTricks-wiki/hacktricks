# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>フィッシングにおけるホモグラフ／ホモグリフ攻撃

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概要

ホモグラフ（別名ホモグリフ）攻撃は、**ラテン文字以外の文字体系の多くのUnicodeコードポイントが、ASCII文字と見た目が同一または酷似している**ことを悪用します。ラテン文字の一部または全部を、見た目が似ている別の文字に置き換えることで、攻撃者は次のものを作成できます。

* 人間の目には正規のものに見える一方、キーワードベースの検出をすり抜ける表示名、件名、メッセージ本文。
* 被害者に信頼できるサイトを訪問していると思い込ませるドメイン、サブドメイン、URLパス。<sup>[[1]](#references)</sup>

各字形は内部的に**Unicodeコードポイント**で識別されるため、文字を1つ置き換えるだけで、単純な文字列比較を回避できます（例：`"Παypal.com"`と`"Paypal.com"`）。<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>典型的なフィッシングの手口

1. **メッセージの内容を作成する** – なりすますブランド名やキーワードに含まれる特定のラテン文字を、別の文字体系（ギリシャ文字、キリル文字、アルメニア文字、チェロキー文字など）の、見分けがつかない文字に置き換えます。
2. **関連インフラを登録する** – 必要に応じてホモグラフドメインを登録し、TLS証明書を取得します（ほとんどの認証局は見た目の類似性を確認しません）。
3. **メール／SMSを送信する** – メッセージ内の以下のいずれかの箇所にホモグリフを含めます。
   * 送信者の表示名（例：`Ηеlрdеѕk`）
   * 件名（`Urgеnt Аctіon Rеquіrеd`）
   * ハイパーリンクのテキスト、または完全修飾ドメイン名
4. **リダイレクトチェーン** – 被害者を、一見無害なウェブサイトやURL短縮サービスを経由させた後、認証情報を窃取したりマルウェアを配布したりする悪意のあるホストに誘導します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>区切り文字のように見えるホスト名

視覚的な区切り文字によって、攻撃者が所有する**サブドメイン**が、信頼されたホストの後にパスが続いているように見えることがあります。一部のフォントでは、ひらがなの`ん`（U+3093）が`/n`や`/~`に似て見えます。`/`とは異なり、これはDNSラベルの一部として扱われます。そのため、ホスト名の左側が信頼されたドメイン配下のパスに見える一方で、実際に登録可能なドメインは右側にある、という状況が生じます。<sup>[[7]](#references)</sup>

許可を得たフィッシングテストでは、信頼されたホスト名とパスに見える文字列を、自分が管理するドメインの**前に**配置します。`https://login.example.comんverify.attacker.invalid/`という例は、`login.example.com`配下のパスのように見えることがありますが、登録可能なドメインのプレースホルダーは`attacker.invalid`です。完全なホスト名に対してDNSとTLSを設定し、想定しているメールクライアントとブラウザーでリンクをテストしてください。IDNの表示ルールにより、Unicodeではなく、エンコードされた`xn--`ラベルが表示される場合があります。<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

パスに見える`verify`の部分は`parts.path`に含まれて**いません**。ホスト名の一部です。キャンペーンの全般的な設定については[フィッシングの手法](./)を、類似ドメインの監視については[フィッシングの検出](detecting-phising.md)をご覧ください。

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>よく悪用されるUnicode範囲

以下は、異なる文字体系をまたいだ類似文字を作るためによく使われる文字を含むUnicodeブロックの例です。<sup>[[2]](#references)[[3]](#references)</sup>

| スクリプト | 範囲 | 字形の例 | 似ている文字 |
|--------|-------|---------------|------------|
| ギリシャ文字  | U+0370-03FF | `Η` (U+0397) | ラテン文字の`H` |
| ギリシャ文字  | U+0370-03FF | `ρ` (U+03C1) | ラテン文字の`p` |
| キリル文字 | U+0400-04FF | `а` (U+0430) | ラテン文字の`a` |
| キリル文字 | U+0400-04FF | `е` (U+0435) | ラテン文字の`e` |
| アルメニア文字 | U+0530-058F | `օ` (U+0585) | ラテン文字の`o` |
| チェロキー文字 | U+13A0-13FF | `Ꭲ` (U+13A2) | ラテン文字の`T` |

> ヒント：Unicodeコード表を使って、ブロックやコードポイントを調べましょう。

## <span class="translation-source-anchor" id="detection-techniques"></span>検出手法

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. 複数文字体系の検査

英語圏の組織を狙ったフィッシングメールでは、複数の文字体系の文字が混在することはほとんどありません。簡単ながら効果的なヒューリスティックは、次のとおりです。

1. 検査対象の文字列の各文字を反復処理します。
2. コードポイントをスクリプト名またはUnicodeブロックに対応付けます。
3. 複数のスクリプトが含まれている**か**、想定されていない場所（表示名、ドメイン、件名、URLなど）にラテン文字以外のスクリプトが含まれている場合は、アラートを発生させます。<sup>[[3]](#references)</sup>

Pythonによる概念実証：

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Punycodeの正規化（ドメイン）

国際化ドメイン名（IDN）にはUnicode形式と、`xn--`を接頭辞とするASCII互換の**Punycode**形式があります。許可リストとの照合や比較を行う前にホスト名をIDNA/Punycode形式に変換し、表示にはUnicode形式を使用します。<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. ホモグリフ辞書／アルゴリズム

**dnstwist**（`--fuzzers homoglyph`）や**urlcrazy**などのツールを使うと、見た目がよく似たドメインの組み合わせを列挙できます。事前の削除要請や監視に役立ちます。<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>予防と緩和

* DMARC/DKIM/SPFの厳格なポリシーを適用し、未承認ドメインからのなりすましを防ぎます。
* 上記の検出ロジックを**セキュアメールゲートウェイ**および**SIEM/XSOAR**のプレイブックに実装します。
* 表示名のドメインと送信者のドメインが一致しないメッセージにフラグを付けるか、隔離します。
* ユーザーに、疑わしいテキストはUnicodeインスペクターにコピー＆ペーストすること、リンクにカーソルを合わせて確認すること、URL短縮サービスを決して信用しないことを周知します。

## <span class="translation-source-anchor" id="real-world-examples"></span>実例

* 表示名：`Сonfidеntiаl Ꭲiꮯkеt`（キリル文字の`С`、`е`、`а`、チェロキー文字の`Ꭲ`、ラテン文字の小型大文字`ꮯ`）。
* ドメインの経路：`bestseoservices.com` ➜ 自治体の`/templates`ディレクトリ ➜ `kig.skyvaulyt.ru` ➜ カスタムOTP CAPTCHAで保護された`mlcorsftpsswddprotcct.approaches.it.com`の偽Microsoftログインページ。
* Spotifyへのなりすまし：`Sρօtifս`を送信者名に使い、`redirects.ca`の背後にリンクを隠しています。

これらのサンプルはUnit 42の調査（2025年7月）に基づくもので、ホモグラフの悪用がURLリダイレクトやCAPTCHA回避と組み合わされ、自動分析をすり抜ける手口を示しています。<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ホモグラフの錯覚：見た目どおりとは限らない](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Unicode文字コード表](https://www.unicode.org/charts/)
- [3] [Unicode技術標準 #39：Unicodeセキュリティメカニズム](https://unicode.org/reports/tr39/)
- [4] [dnstwist – ドメイン組み合わせ生成エンジン](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – ドメインのタイプミス・バリエーション生成ツール](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890：アプリケーション用国際化ドメイン名（IDNA）：定義と文書フレームワーク](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [ひらがなの穴を探る：新たな類似ドメインの波を明らかに](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Google Chromeにおける国際化ドメイン名（IDN）](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
