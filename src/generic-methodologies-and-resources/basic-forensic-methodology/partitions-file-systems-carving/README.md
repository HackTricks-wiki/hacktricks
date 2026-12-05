# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>パーティション／ファイルシステム／カービング

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>パーティション

ディスクには複数の**パーティション**を含めることができます。パーティションとは、物理的に分離されたストレージではなく、ブロックの論理的な範囲です。パーティションの開始位置と長さは**論理セクター**単位で測定されます。すべてのイメージが512バイトセクターを使用していると想定しないでください。4096バイトの論理セクターも存在します。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR（マスターブートレコード）

MBRは最初の論理セクター（LBA 0）を占めます。4つの16バイトのパーティションエントリは、バイト446から始まります。その前の領域にはブートコードが含まれ、ディスク署名が含まれる場合もあります。<sup>[[4]](#references)</sup>\
最大**4つのパーティション**を使用できます（アクティブ／**ブート可能**にできるのは**最大1つ**です）。ただし、さらに多くのパーティションが必要な場合は、**拡張パーティション**を使用できます。512バイトのMBRの最後の**2バイト**は、ブートシグネチャ**0x55 0xAA**です。アクティブとしてマークできるパーティションは1つだけです。\
論理セクターが512バイトの場合、MBRの32ビットのセクターフィールドによるアドレス可能範囲の上限は約**2 TiB**（2.2 TB）です。<sup>[[4]](#references)</sup>

![パーティション - MBR（マスターブートレコード）：MBRの上限は2.2 TB](<../../../images/image (350).png>)

![パーティション - MBR（マスターブートレコード）：MBRの上限は2.2 TB](<../../../images/image (304).png>)

MBRの**バイト440～443**には、**Windowsディスク署名**があります（Windowsを使用している場合）。ハードディスクの論理ドライブ文字は、Windowsディスク署名によって決まります。この署名を変更すると、Windowsが起動しなくなる可能性があります（ツール：[**Active Disk Editor**](https://www.disk-editor.org/index.html)）。

![パーティション - MBR（マスターブートレコード）：Windowsを使用している場合、MBRのバイト440～443にはWindowsディスク署名があります。ハードディスクの論理ドライブ文字は...](<../../../images/image (310).png>)

**形式**

| オフセット      | 長さ     | 項目                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | ブートコード           |
| 446 (0x1BE) | 16 (0x10)  | 第1パーティション     |
| 462 (0x1CE) | 16 (0x10)  | 第2パーティション    |
| 478 (0x1DE) | 16 (0x10)  | 第3パーティション     |
| 494 (0x1EE) | 16 (0x10)  | 第4パーティション    |
| 510 (0x1FE) | 2 (0x2)    | シグネチャ 0x55 0xAA |

**パーティションレコード形式**

| オフセット    | 長さ   | 項目                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | アクティブフラグ（0x80 = 起動可能）                          |
| 1 (0x01)  | 1 (0x01) | 開始ヘッド                                             |
| 2 (0x02)  | 1 (0x01) | 開始セクター（ビット0～5）、シリンダーの上位ビット（6～7） |
| 3 (0x03)  | 1 (0x01) | 開始シリンダーの下位8ビット                           |
| 4 (0x04)  | 1 (0x01) | パーティションタイプコード（0x83 = Linux）                     |
| 5 (0x05)  | 1 (0x01) | 終了ヘッド                                               |
| 6 (0x06)  | 1 (0x01) | 終了セクター（ビット0～5）、シリンダーの上位ビット（6～7）   |
| 7 (0x07)  | 1 (0x01) | 終了シリンダーの下位8ビット                             |
| 8 (0x08)  | 4 (0x04) | パーティションより前のセクター数（リトルエンディアン）            |
| 12 (0x0C) | 4 (0x04) | パーティション内のセクター数                                   |

ディスク全体のMBRイメージ内のパーティションを調べるには、まず開始LBAと論理セクターサイズを取得します。`mount`が受け取るのはLBAではなく**バイトオフセット**です。以下の例が有効なのは、セクターサイズが512バイトで、パーティションがLBA 63から始まるイメージに限られます。信頼できないイメージやジャーナリングファイルシステムには、代わりに[イメージの取得とマウント](../image-acquisition-and-mount.md)で説明されている、隔離された読み取り専用の手順を使用してください。<sup>[[5]](#references)[[11]](#references)</sup>

![パーティション - MBR（マスターブートレコード）：LinuxでMBRをマウントするには、まず開始オフセットを取得する必要があります（fdiskとpコマンドを使用できます）](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA（論理ブロックアドレス指定）**

**論理ブロックアドレス指定**（**LBA**）は、コンピューターのストレージデバイス、一般にハードディスクドライブなどの二次記憶装置に保存されているデータの**ブロックの位置を指定する**ために広く使われている方式です。LBAは特に単純な線形アドレス指定方式です。**ブロックには整数のインデックスが割り当てられ**、最初のブロックがLBA 0、次のブロックがLBA 1というように続きます。

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT（GUIDパーティションテーブル）

GUIDパーティションテーブル（GPT）は、各パーティションに一意のGUIDを保存し、プライマリとバックアップのメタデータを使用します。レイアウトはMBRと次の点で異なります。<sup>[[4]](#references)</sup>

- **位置とサイズ**：LBA 0には**保護MBR**があります。プライマリGPTヘッダーはLBA 1にあり、その後にパーティションエントリー配列が続きます。バックアップ配列とヘッダーはディスクの末尾にあります。GPTでは64ビットのLBAフィールドが使われる一方、MBRのパーティションエントリーでは32ビットのLBAフィールドが使われます。
- **パーティション数の上限**：一般的な16 KiBのエントリー配列には**128個の128バイトエントリー**を格納できますが、エントリー数はGPTで固定されているのではなく、ヘッダーに記録されます。アドレス指定可能なサイズは論理セクターサイズにも左右されます（セクターサイズが512バイトの場合、約**9.4 ZB**）。<sup>[[4]](#references)</sup>
- **パーティション名**：パーティションに最大36文字のUnicode名を付けられます。

**データの耐障害性と復旧**：

- **冗長性**：MBRとは異なり、GPTではパーティション情報とブート情報が1か所だけに限定されません。これらの情報をディスク全体に複製することで、データの完全性と耐障害性を高めています。
- **巡回冗長検査（CRC）**：ヘッダーとパーティションエントリー配列には、それぞれCRC32が付いています。CRCは不整合を検出するものであり、ディスクを継続的に監視したり、それ自体で修復したりするものではありません。プライマリコピーが無効な場合は、作業用コピー上で復旧を試みる前に、最後のLBAにあるバックアップを検証してください。<sup>[[4]](#references)</sup>

**保護MBR（LBA 0）**：

- GPTは保護MBRによって後方互換性を維持しています。この機能は従来のMBR領域に置かれていますが、古いMBRベースのユーティリティがGPTディスクを誤って上書きしないよう設計されており、GPT形式のディスク上のデータの完全性を守ります。

![保護MBR、プライマリパーティションテーブル、およびディスク末尾のバックアップテーブルを示すGPTディスクのレイアウト](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG、240 × 330。

**ハイブリッドMBR（LBA 0 + GPT）**

[Wikipediaより](https://en.wikipedia.org/wiki/GUID_Partition_Table)。<sup>[[1]](#references)</sup>

EFIではなくBIOSサービスを介した**GPTベースのブート**をサポートするオペレーティングシステムでは、最初のセクターを引き続き**ブートローダー**コードの第1段階の格納に使用することもできますが、**GPT**の**パーティション**を認識するように**変更**されます。MBR内のブートローダーは、セクターサイズが512バイトだと決めつけてはなりません。

**パーティションテーブルヘッダー（LBA 1）**

[Wikipediaより](https://en.wikipedia.org/wiki/GUID_Partition_Table)。<sup>[[1]](#references)</sup>

パーティションテーブルヘッダーは、ディスク上の使用可能なブロックを定義します。また、パーティションテーブルを構成するパーティションエントリーの数とサイズも定義します（テーブル内のオフセット80および84）。

| オフセット    | 長さ   | 内容                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8バイト  | シグネチャ（「EFI PART」、45h 46h 49h 20h 50h 41h 52h 54h、またはリトルエンディアンのマシンでは0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)） |
| 8 (0x08)  | 4バイト  | UEFI 2.8向けリビジョン1.0（00h 00h 01h 00h）                                                                                                                                  |
| 12 (0x0C) | 4バイト  | リトルエンディアン形式のヘッダーサイズ（バイト単位。通常は5Ch 00h 00h 00h、または92バイト）                                                                                                 |
| 16 (0x10) | 4バイト  | ヘッダーの[CRC32](https://en.wikipedia.org/wiki/CRC32)（オフセット+0からヘッダーサイズまで）。計算時、このフィールドはゼロに設定されます。値はリトルエンディアン形式です                             |
| 20 (0x14) | 4バイト  | 予約済み。ゼロでなければなりません                                                                                                                                                       |
| 24 (0x18) | 8バイト  | 現在のLBA（このヘッダーコピーの位置）                                                                                                                                   |
| 32 (0x20) | 8バイト  | バックアップLBA（もう一方のヘッダーコピーの位置）                                                                                                                               |
| 40 (0x28) | 8バイト  | パーティションで使用可能な最初のLBA（プライマリパーティションテーブルの最終LBA + 1）                                                                                                       |
| 48 (0x30) | 8バイト  | 使用可能な最後のLBA（セカンダリパーティションテーブルの最初のLBA − 1）                                                                                                                    |
| 56 (0x38) | 16バイト | 混合エンディアンのディスクGUID                                                                                                                                                    |
| 72（0x48） | 8バイト  | パーティションエントリ配列の開始LBA（プライマリコピーでは常に2）                                                                                                     |
| 80（0x50） | 4バイト  | 配列内のパーティションエントリ数                                                                                                                                         |
| 84（0x54） | 4バイト  | 1つのパーティションエントリのサイズ（通常は80hまたは128）                                                                                                                        |
| 88（0x58） | 4バイト  | リトルエンディアンのパーティションエントリ配列のCRC32                                                                                                                            |
| 92（0x5C） | \*       | 予約領域。ブロックの残りはゼロでなければならない（セクターサイズが512バイトの場合は420バイト。ただし、セクターサイズが大きい場合はさらに大きくなることがある）                                      |

**パーティションエントリー（LBA 2～33）**

| GUIDパーティションエントリー形式 |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| オフセット                      | 長さ   | 内容                                                                                                      |
| 0 (0x00)                    | 16バイト | [パーティションタイプGUID](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs)（エンディアン混在） |
| 16 (0x10)                   | 16バイト | 一意のパーティションGUID（エンディアン混在）                                                                          |
| 32 (0x20)                   | 8バイト  | 最初のLBA（[リトルエンディアン](https://en.wikipedia.org/wiki/Little_endian)）                                      |
| 40 (0x28)                   | 8バイト  | 最後のLBA（包含、通常は奇数）                                                                             |
| 48 (0x30)                   | 8バイト  | 属性フラグ（例：ビット60は読み取り専用を示す）                                                               |
| 56 (0x38)                   | 72バイト | パーティション名（36個の[UTF-16](https://en.wikipedia.org/wiki/UTF-16)LEコード単位）                               |

**パーティションの種類**

![MBR（マスターブートレコード）- GPT（GUIDパーティションテーブル）：56（0x38） | 72バイト | パーティション名（UTF-16LEコード単位36個）](<../../../images/image (83).png>)

その他のパーティションタイプは[https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table)を参照してください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>確認

[**ArsenalImageMounter**](https://arsenalrecon.com/downloads/)でフォレンジックイメージをマウントした後、Windowsツールの[**Active Disk Editor**](https://www.disk-editor.org/index.html)を使って最初のセクターを調べることができます。次の画像では、**セクター0**で**MBR**が検出され、解釈されています。

![GPT（GUIDパーティションテーブル）- 確認：ArsenalImageMounterでフォレンジックイメージをマウントした後、WindowsツールのActive Disk Editorを使って最初のセクターを確認できます。次の...](<../../../images/image (354).png>)

GPTでは、プライマリヘッダーの**LBA 1**にある署名 _EFI PART_ を探します。LBA 0には引き続き保護MBRが含まれます。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>一覧にないパーティション外のデータを見つける

削除されたパーティションエントリや意図的に未使用にされた空き領域によって、現在のパーティションマップの外側にファイルシステムが残っていることがあります。**検証済みの未加工作業コピー**で未割り当て範囲を一覧表示し、候補となる開始LBAをファイルシステムとして調べます。`mmls`と`fsstat`は**セクターオフセット**を使用するため、実際の論理セクターサイズを両方に指定してください。GPTのメタデータセクターを隠しボリュームと誤認しないでください。<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

ギャップの先頭で`fsstat`がファイルシステムを識別できない場合は、TestDiskの**Analyse → Quick Search**を使い、必要に応じて**Deeper Search**を実行してください。候補上で`P`を押してファイルを確認します。証拠に対して**Write**を選択しないでください。GPTイメージでは、`sgdisk --verify disk.img`でCRCとプライマリ／バックアップ間の整合性を確認できますが、パーティション再設定後はバックアップヘッダーが古くなっている場合があるため、復旧前にファイルシステム構造を使って候補の境界を照合してください。<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>ファイルシステム

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Windowsのファイルシステム一覧

- **FAT12/16**：MS-DOS、WIN95/98/NT/200
- **FAT32**：95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**：2008/2012/2016/VISTA/7/8/10
- **NTFS**：XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**：2012/2016

### FAT

**FAT（ファイルアロケーションテーブル）** ファイルシステムは、その中核となるコンポーネントであるファイルアロケーションテーブルをボリュームの先頭に配置するよう設計されています。通常、ボリュームには**2つのFATコピー**がありますが、BPBでは1つも許可されています。FAT12/16ではルートディレクトリは固定領域に配置されます。FAT32では、`BPB_RootClus`で指定されたクラスタのデータ領域にルートディレクトリが格納されます。<sup>[[7]](#references)</sup>

割り当て単位は**クラスタ**です。サイズは`BPB_BytsPerSec × BPB_SecPerClus`で、必ずしも512バイトとは限りません。FATの種類はブートセクター内のバージョン文字列ではなく、データクラスタ数によって決まります。クラスタ数の境界は次のとおりです。<sup>[[7]](#references)</sup>

- **FAT12**：データクラスタ数が4,085未満。
- **FAT16**：データクラスタ数が4,085～65,524。
- **FAT32**：データクラスタ数が65,525以上。各32ビットFATエントリのうち、クラスタ番号には28ビットのみが使用されます。

32ビットのファイルサイズフィールドにより、通常のファイルの上限は**2³²−1バイト**（4 GiB弱）です。<sup>[[7]](#references)</sup>

ルートディレクトリの主な構成要素（特にFAT12およびFAT16の場合）は次のとおりです。

- **ファイル／フォルダー名**（最大8文字）
- **属性**
- **作成日、更新日、最終アクセス日**
- **FATテーブルのアドレス**（ファイルの開始クラスタを示す）
- **ファイルサイズ**

### EXT

**Ext2**は、ブートパーティションのような**ジャーナリングを行わない**（**あまり変更されないパーティション**）で最も一般的なファイルシステムです。**Ext3/4**は**ジャーナリングを行い**、通常は**その他のパーティション**で使用されます。

## <span class="translation-source-anchor" id="metadata"></span>**メタデータ**

一部のファイルにはメタデータが含まれています。これはファイルの内容に関する情報で、ファイルの種類によっては、アナリストにとって興味深い次のような情報が含まれている場合があります。

- タイトル
- 使用されたMS Officeのバージョン
- 作成者
- 作成日時および最終更新日時
- カメラの機種
- GPS座標
- 画像情報

[**exiftool**](https://exiftool.org)や[**Metadiver**](https://www.easymetadata.com/metadiver-2/)などのツールを使って、ファイルのメタデータを取得できます。

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**削除されたファイルの復元**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>ログに記録された削除ファイル

前述のとおり、ファイルが「削除」された後も、ファイルが保存されたままになっている場所はいくつかあります。これは通常、ファイルシステムからファイルを削除しても、削除済みとしてマークされるだけで、データ自体は変更されないためです。そのため、ファイルのレジストリ（MFTなど）を調べて、削除されたファイルを見つけることができます。<sup>[[2]](#references)</sup>

また、OSはファイルシステムの変更やバックアップに関する情報を大量に保存していることが多いため、それらを使ってファイル、または可能な限り多くの情報を復元できる場合があります。


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**ファイルカービング**

**ファイルカービング**は、**大量のデータの中からファイルを見つける**手法です。このようなツールの主な動作方式は3つあります。**ファイル形式のヘッダーとフッターに基づく方式**、ファイル形式の**構造**に基づく方式、そして**コンテンツ**自体に基づく方式です。

単純なヘッダー／フッター方式のカービングでは、データが連続していることを前提とするため、ファイルが分割されている場合は断片しか取得できないことがあります。ただし、これは絶対的な限界ではありません。PhotoRecには、一部の断片化したJPEGに対応するCPU負荷の高い**Paranoid → bruteforce**オプションがあり、形式を考慮した断片再構成によって、ほかの対応形式も復元できます。最新の断片再構成ワークフローについては、[ファイルカービングと復元ツール](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving)を参照してください。<sup>[[8]](#references)</sup>

ファイルカービングに使用できるツールはいくつかあり、検索対象のファイル形式を指定できます。


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>データストリーム**カ**ービング

データストリームカービングはファイルカービングに似ていますが、**完全なファイルを探すのではなく、興味深い情報の断片を探します**。\
たとえば、記録されたURLを含む完全なファイルを探す代わりに、この手法ではURLを検索します。


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>安全な削除

もちろん、ファイルやそのファイルに関するログの一部を **「安全に」削除する**方法もあります。たとえば、ファイルの**内容を**ジャンクデータで何度も上書きし、その後、ファイルに関する**ログ**を **$MFT**と **$LOGFILE**から**削除**し、さらに**ボリュームシャドウコピーを削除する**ことができます。<sup>[[3]](#references)</sup>\
こうした操作を行っても、ファイルが存在したことが**ほかの場所に記録されたままになっている**場合があることに気づくでしょう。実際そのとおりであり、そうした記録を見つけることもフォレンジック専門家の仕事の一部です。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [GUIDパーティションテーブル - Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [削除されたファイルの証拠を探すためにNTFS $I30（ディレクトリ）エントリをスキャンする方法](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [ボリューム シャドウ コピー サービス（VSS）](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [UEFI仕様：GPTディスクレイアウト](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [The Sleuth Kit mmlsマニュアル](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [The Sleuth Kit fsstatマニュアル](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft FAT仕様](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [PhotoRecの復旧オプション](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [TestDiskによる削除済みパーティションの復旧](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [sgdiskマニュアル](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [mount(8)マニュアル](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
