# <span class="translation-source-anchor" id="stego-workflow"></span>ステガノグラフィのワークフロー

{{#include ../../banners/hacktricks-training.md}}

多くのステガノグラフィの問題は、手当たり次第にツールを試すより、体系的に切り分けるほうが早く解決できます。

## <span class="translation-source-anchor" id="core-flow"></span>基本的な流れ

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>簡易トリアージ・チェックリスト

効率よく答えるべき質問は次の2つです。

1. 実際のコンテナ／形式は何か？
2. ペイロードはメタデータ、追加バイト、埋め込みファイル、またはコンテンツレベルのステガノグラフィのどこにあるか？

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) コンテナを特定する

```bash
file target
ls -lah target
```

`file`の結果と拡張子が一致しない場合は、拡張子を鵜呑みにせず、シグネチャを調べてください。`file`もヒューリスティックな判定であり、不正な入力やポリグロット入力に惑わされることがあります。適切な場合は、一般的な形式をコンテナとして扱ってください（たとえば、OOXML文書はZIPパッケージです）。<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) メタデータと明らかな文字列を探す

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

複数のエンコーディングを試してください。

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) 追加データ／埋め込みファイルを確認する

```bash
binwalk target
binwalk -e target
```

抽出に失敗してもシグネチャが報告される場合は、`dd`でオフセットを指定して手動で切り出し、切り出した領域に対して`file`を再実行してください。

開始点が復元済みファイルではなくディスクイメージの場合は、まず[フォレンジック用のファイル切り出し・復元ツール](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md)を使って候補ファイルを復元し、その後、各ファイルについてこのワークフローを続けてください。

#### <span class="translation-source-anchor" id="4-if-image"></span>4) 画像の場合

- 異常を調べます：`magick identify -verbose file`
- PNG/BMPの場合は、ビットプレーン／LSBを列挙します：`zsteg -a file.png`
- PNGの構造を検証します：`pngcheck -v file.png`
- チャンネル／プレーン変換で内容が明らかになる可能性がある場合は、視覚フィルター（Stegsolve / StegoVeritas）を使用します

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) 音声の場合

- まずスペクトログラムを確認します（Sonic Visualiser）
- ストリームをデコード／調査します：`ffmpeg -v info -i file -f null -`
- 音声が規則的なトーンに聞こえる場合は、DTMFデコードを試します

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>基本ツール

高頻度で見られるコンテナレベルのケース、つまりメタデータのペイロード、末尾に追加されたバイト、拡張子を偽装した埋め込みファイルを検出します。<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

リポジトリ：https://github.com/ReFirmLabs/binwalk

#### <span class="translation-source-anchor" id="foremost"></span>最重要

```bash
foremost -i file
```

プロジェクトリポジトリ：`korczis/foremost`。<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>コンテナ、追加データ、ポリグロットの手口

ステガノグラフィの課題の多くは、有効なファイルの末尾に余分なバイトが付加されていたり、拡張子を偽装したアーカイブが埋め込まれていたりします。

#### <span class="translation-source-anchor" id="appended-payloads"></span>追加ペイロード

多くの形式は末尾のバイトを無視します。画像／音声コンテナの末尾に ZIP／PDF／スクリプトを追加できます。

簡易チェック：

```bash
binwalk file
tail -c 200 file | xxd
```

オフセットが分かっている場合は、`dd`で切り出します：

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>マジックバイト

`file`で判別できない場合は、`xxd`でマジックバイトを探し、既知のシグネチャと比較します：

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>偽装された ZIP

拡張子が zip でなくても、`7z`や`unzip`を試してみましょう：

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>ステガノグラフィ周辺の変わった例

ステガノグラフィと関連してよく見られるパターン（バイナリからの QR コード生成、点字など）へのクイックリンク。

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>バイナリから QR コードを生成

データの長さが完全平方数なら、生のピクセルデータが画像／QR コードを表している可能性があります。

```python
import math
math.isqrt(2500)  # 50
```

バイナリを画像に変換するツール：

- dCode バイナリ画像ヘルパー。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>点字

- Branah 点字翻訳ツール。<sup>[[6]](#references)</sup>

ステガノグラフィー関連のユーティリティや手法別リソースを幅広く探すには、同梱の stego-toolkit と、0xRick がまとめたリストを参照してください。<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [DominicBreuker/stego-toolkit - 人気のステガノグラフィーツールをまとめて同梱した Docker イメージ](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston ほか — ECMA-376 Open Packaging Conventions](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — バイナリ画像](https://www.dcode.fr/binary-image)
- [6] [Branah — 点字翻訳ツール](https://www.branah.com/braille-translator)
- [7] [0xRick - ステガノグラフィーのリソース](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
