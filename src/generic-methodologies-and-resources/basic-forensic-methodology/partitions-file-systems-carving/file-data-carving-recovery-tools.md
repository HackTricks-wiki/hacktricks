# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>ファイル／データのカービングと復元ツール

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>カービングと復元ツール

必ずオリジナルのデバイスではなく、**検証済みのコピー**をカービングしてください。読み取り専用での取得とハッシュ計算の手順については、[イメージの取得とマウント](../image-acquisition-and-mount.md)を参照してください。

その他のツール：[https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### <span class="translation-source-anchor" id="autopsy"></span>検死

イメージからファイルを抽出するためにフォレンジックで最もよく使われるツールは[**Autopsy**](https://www.autopsy.com/download/)です。ダウンロードしてインストールし、ファイルを取り込ませて「隠し」ファイルを探します。Autopsyはディスクイメージなどのイメージに対応するよう設計されていますが、単純なファイルには対応していない点に注意してください。

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk**は、バイナリファイルを解析して埋め込まれたコンテンツを見つけるツールです。**Binwalk v3**はRustで書き直され、自動抽出（`-e`）、既知および未知のオブジェクトの生カービング（`-c`）、再帰的／マトリョーシカスキャン（`-M`）、設定可能なワーカースレッドに対応しています。すべての外部抽出ツールが必要な場合、プロジェクトではDocker版を推奨しています。`cargo install binwalk`でインストールされるのはRust製CLIのみで、これらの外部依存関係は含まれません。<sup>[[11]](#references)</sup>

**v3で便利なコマンド**：

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

旧版v2の`--dd='.*'`という手順は、v3の`-c`に相当するものでは**ありません**。古いCTFや解説記事のコマンドを使う場合は、まず`binwalk --version`を確認してください。<sup>[[11]](#references)</sup>

⚠️  **セキュリティに関する注意** – **2.1.2bから2.3.3までのバージョン**には、**パストラバーサル**の脆弱性（CVE-2022-4510）があります。この勧告には、修正済みのpip版は記載されていません。該当するリリースで信頼できないサンプルを抽出することは避けるか、コンテナまたは非特権UIDを使ってツールを隔離してください。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>最重要

隠しファイルを見つけるためのもう一つの一般的なツールは**foremost**です。foremostの設定ファイルは`/etc/foremost.conf`にあります。特定のファイルだけを検索したい場合は、それらの設定行のコメントを外してください。何もコメント解除しなければ、foremostはデフォルトで設定されたファイル形式を検索します。

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel**も、**ファイル内に埋め込まれたファイル**を見つけて抽出できるツールです。この場合、抽出したいファイル形式について、設定ファイル（_/etc/scalpel/scalpel.conf_）の該当行のコメントを外す必要があります。

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Scalpel3による断片化ファイルのカービング

メタデータ優先の復元や連続領域を対象とするカービングツールでは分割ファイルが不完全なままになる場合、**Scalpel3**を使うと、ファイル／ブロック検証器で対応形式を再構成できます。これは、上記の旧式の`scalpel`コマンドとは別のコードベースです。まず、カービングに使うものと**同じブロックサイズ**で、必要なブロックマップを作成してください。既知の場合は`fsstat`でファイルシステムのクラスタサイズを確認し、不明な場合はパーティションイメージをスキャンする前に、妥当性を説明できる値を決めてください。検証済みのコピーのみを対象に実行し、出力先には別のボリュームを指定してください。<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

`4096`は選択したブロックサイズに置き換えてください。`-w`を指定すると、検証済みの候補に加えて**PROMISING**候補も保持され、`-b`を指定すると、再構成されたレイアウトの確認に役立つブロックベクトルが書き出されます。PROMISINGに分類されたファイルや、見慣れた拡張子のファイルがあっても、完全に復元できた証拠にはなりません。使用する前に内容を検証してください。<sup>[[13]](#references)[[14]](#references)</sup> カービングの前に削除されたパーティションやギャップを見つけるには、[一覧に表示されないパーティションの外側にあるデータを探す](./#finding-data-outside-listed-partitions)を参照してください。

### Bulk Extractor 2.x   

このツールはKaliに含まれていますが、こちらから入手できます：<https://github.com/simsong/bulk_extractor>

Bulk Extractorは証拠イメージをスキャンし、**pcapフラグメント**、**ネットワーク関連情報（URL、ドメイン、IPアドレス、MACアドレス、メールアドレス）** など、さまざまなオブジェクトを**複数のスキャナーで並行して**抽出できます。

v2.1.1リリースでは、Autotoolsによるビルドと、連続するJPEGをすべて抽出するための`-S jpeg_carve_mode=2`設定が説明されています。<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

同梱の`bulk_diff.py`は2回のbulk_extractor実行結果を比較し、`bulk_extractor_reader.py`はレポートファイルと特徴ファイルを読み込みます。<sup>[[3]](#references)</sup>

### PhotoRec

こちらから入手できます：<https://www.cgsecurity.org/wiki/TestDisk_Download>

GUI版とCLI版が用意されています。PhotoRecで検索する**ファイルの種類**を選択できます。

![すべてのスキャナーを実行し、JPEGを積極的に抽出してボディファイルを生成する - PhotoRec：GUI版とCLI版が用意されています。PhotoRecで検索するファイルの種類を選択できます](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover`（メタデータ優先）

未加工のシグネチャ抽出を行う前に、ボリュームのメタデータをまだ解析できる場合は、ファイルシステムを考慮した復元を試してください。`tsk_recover`はデフォルトで未割り当てのファイルのみをエクスポートします。`-a`は割り当て済みファイルを選択し、`-e`は両方をエクスポートします。ディスク全体のイメージの場合は、`mmls`で確認したパーティションの**開始セクター**を`-o`に渡します（バイト単位に変換しないでください）。入力がすでにパーティションイメージである場合は、`-o`を省略してください。<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

この処理では、ヘッダー／フッター抽出では復元できない、ファイルシステム由来の名前やパスを保持できます。メタデータが欠落している、または使用できないエントリについては、その後Foremost、Scalpel、またはPhotoRecを実行してください。<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview（故障しつつあるドライブのイメージ作成）

物理ドライブが不安定な場合は、**まずイメージを作成し**、抽出ツールはそのイメージに対してのみ実行するのがベストプラクティスです。GNUプロジェクトの`ddrescue`は、読み取り不能なセクターのログを記録しながら、不良ディスクを確実にコピーすることを重視しています。

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

**`--cluster-size`** オプションは、一度にコピーするセクター数を指定します。値を小さくすると、動作の遅いドライブで役立つ場合があります。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic（EXT 3/4の削除ファイル復元）

ソースのファイルシステムがLinuxのEXT系であれば、**完全な抽出を行わずに**最近削除されたファイルを復元できる場合があります。これらのジャーナルベースのツールは、アンマウントされたファイルシステム、または読み取り専用イメージで動作します。<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **互換性に関する注意** – ext4magicは開発が終了しており、現在のファイルシステムとは互換性がないとプロジェクトページに記載されています。<sup>[[10]](#references)</sup>

> 🛈 削除後にファイルシステムがマウントされていた場合、データブロックはすでに再利用されている可能性があります。その場合は、適切な抽出（Foremost/Scalpel）が依然として必要です。

### binvis

[コード](https://code.google.com/archive/p/binvis/)と[ウェブページのツール](https://binvis.io/#/)を確認してください。

#### <span class="translation-source-anchor" id="features-of-binvis"></span>BinVisの機能

- 視覚的で操作可能な**構造ビューア**
- 異なる焦点に対応する複数のプロット
- サンプルの一部に焦点を当てる
- PEやELF実行ファイルなどの**文字列やリソースを確認**
- ファイルから暗号解析に使える**パターン**を取得
- パッカーやエンコーダーのアルゴリズムを**特定**
- パターンからステガノグラフィを**特定**
- **視覚的な**バイナリ差分解析

BinVisは、ブラックボックス解析のシナリオで未知の対象を理解するための**優れた出発点**です。

不審なファイルを復元した後は、[ステガノグラフィのトリアージ手順](../../../stego/workflow/README.md#quick-triage-checklist)に従い、埋め込まれたファイルや末尾に追加されたバイト列と、コンテンツレベルの隠蔽を区別してください。

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>データカービング専用ツール

### FindAES

鍵スケジュールを検索してAESキーを探します。TrueCryptやBitLockerで使われているような、128、192、256ビットのキーを検出できます。

[こちら](https://sourceforge.net/projects/findaes/)からダウンロードできます。

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X（カービングしたアーティファクトのトリアージ）

[YARA-X](https://github.com/VirusTotal/yara-x)は、2024年に登場したYARAのRustによる書き直し版です。VirusTotalによると、一部の正規表現ルールや複雑なループを含むルールを大幅に高速実行できます。<sup>[[5]](#references)</sup> CLIの名前は`yr`で、`scan`コマンドは、再帰スキャン、スレッド数の指定、メタデータの出力に対応しています。<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>補助ツール

ターミナルで画像を見るには[**viu** ](https://github.com/atanunq/viu)を使用できます。  \
PDFをテキストに変換して読むには、Linuxのコマンドラインツール**pdftotext**を使用できます。







## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Autopsy 4.21 リリースノート](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [bulk_extractor v2.1.1 README](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [bulk_extractor Pythonツール README](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [binwalkのパストラバーサル（CVE-2022-4510）- GitHub Advisory Database](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARAは終わった。YARA-X万歳 - VirusTotalブログ](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X CLIコマンド](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [GNU ddrescue マニュアル](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [ext4magic マニュアル](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [ext4magic プロジェクトの状況](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3 README](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: tsk_recover マニュアル](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3 README](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Scalpel3 マニュアル](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3 テストのワークフロー](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
