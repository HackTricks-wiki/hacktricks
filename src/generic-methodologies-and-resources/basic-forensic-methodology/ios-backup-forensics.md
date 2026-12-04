# <span class="translation-source-anchor" id="ios-backup-forensics-messagingcentric-triage"></span>iOSバックアップフォレンジック（メッセージアプリを中心としたトリアージ）

{{#include ../../banners/hacktricks-training.md}}

このページでは、メッセージアプリの添付ファイルを介したゼロクリック攻撃の配信を示す痕跡を探すため、iOSバックアップを再構成して分析する実践的な手順を説明します。Appleのハッシュ化されたバックアップ構造を人が読めるパスに変換し、一般的なアプリの添付ファイルを列挙してスキャンする方法に焦点を当てます。

Goals:
- Manifest.dbから読み取り可能なパスを再構築する
- メッセージアプリのデータベースを列挙する（iMessage、WhatsApp、Signal、Telegram、Viber）
- 添付ファイルのパスを特定し、対応している場合は埋め込みオブジェクト（PDF／画像／フォント）を抽出して、構造検知ツールに渡す


## <span class="translation-source-anchor" id="reconstructing-an-ios-backup"></span>iOSバックアップの再構成

MobileSyncに保存されたバックアップでは、人が読めないハッシュ化ファイル名が使用されています。SQLiteデータベースのManifest.dbは、保存された各オブジェクトを論理パスに対応付けます。<sup>[[1]](#references)[[2]](#references)</sup>

大まかな手順：
1) Manifest.dbを開き、ファイルレコード（domain、relativePath、flags、fileID／ハッシュ）を読み取る
2) domainとrelativePathに基づいて元のフォルダー階層を再現する
3) 保存された各オブジェクトを、再構成したパスにコピーするかハードリンクする

この一連の処理を実装したツール（ElegantBouncer）を使ったワークフローの例：<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Rebuild the backup into a readable folder tree
$ elegant-bouncer --ios-extract /path/to/backup --output /tmp/reconstructed
[+] Reading Manifest.db ...
✓ iOS backup extraction completed successfully!
```

Notes:
- 再構成ツールに渡す前に、暗号化されたバックアップを復号してください。ElegantBouncerは復号済みのバックアップを前提としています。<sup>[[2]](#references)[[3]](#references)</sup>
- 証拠としての価値を保つため、可能な限り元のタイムスタンプとACLを保持する

### <span class="translation-source-anchor" id="acquiring--decrypting-the-backup-usb--finder--libimobiledevice"></span>バックアップの取得と復号（USB／Finder／libimobiledevice）

- Finder／Appleデバイス／iTunesで「ローカルバックアップを暗号化」を有効にして、新しいバックアップを作成します。暗号化されたバックアップには、暗号化されていないバックアップには含まれない保存済みパスワードやヘルスケアデータが含まれる場合があります。<sup>[[8]](#references)</sup>
- クロスプラットフォーム：libimobiledevice 1.4.0には`idevicebackup2`の修正が含まれています。<sup>[[4]](#references)</sup>対話形式で暗号化を有効にしてから、ドキュメントに記載されたコマンドの順序に従い、保存先ディレクトリを最後に指定して完全バックアップを強制実行します。<sup>[[6]](#references)</sup>

```bash
# Pair, then enable encrypted backups (prompts for the password); keep the target directory last
$ idevicepair pair
$ idevicebackup2 -i encryption on ~/backups/iphone17

# Create a full encrypted backup over USB
$ idevicebackup2 backup --full ~/backups/iphone17
```

### <span class="translation-source-anchor" id="iocdriven-triage-with-mvt"></span>IOCに基づくMVTトリアージ

AmnestyのMobile Verification Toolkitは、暗号化されたiTunes／Finderバックアップからキーを抽出して復号し、その後STIX2 IOCファイルを使って復号済みバックアップをスキャンできます。<sup>[[3]](#references)</sup>

```bash
# Optionally extract a reusable key file
$ mvt-ios extract-key -k /tmp/keyfile ~/backups/iphone17

# Decrypt to a separate destination
$ mvt-ios decrypt-backup -p '<pwd>' -d /tmp/dec-backup ~/backups/iphone17

# Run IOC scanning on the decrypted tree with a STIX2 indicator file
$ mvt-ios check-backup -i indicators.stix2.json -o /tmp/mvt-results /tmp/dec-backup
```

`-o`を指定すると、JSON形式の結果は`/tmp/mvt-results/`の下に出力されます。IOCの一致結果には`_detected`という接尾辞が付き、後述する添付ファイルのパスと照合できます。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="general-artifact-parsing-ileapp"></span>一般的なアーティファクトの解析（iLEAPP）

メッセージアプリ以外のタイムラインやメタデータを調べるには、iLEAPPを未加工のバックアップフォルダーに対して実行します。入力タイプ`itunes`はiTunes／Finderバックアップに対応しており、現行リリースはiOS／iPadOS 11から最新バージョンまでをサポートしています。<sup>[[7]](#references)</sup>

```bash
$ mkdir -p /tmp/ileapp-report
$ python3 ileapp.py -t itunes -i /tmp/dec-backup -o /tmp/ileapp-report
```


## <span class="translation-source-anchor" id="messaging-app-attachment-enumeration"></span>メッセージアプリの添付ファイルを列挙する

再構成後、主要なアプリの添付ファイルを列挙します。スキーマはアプリやバージョンによって異なりますが、手順は似ています。メッセージデータベースを検索し、メッセージと添付ファイルを結合して、ディスク上のパスを特定します。<sup>[[1]](#references)[[2]](#references)</sup>

### iMessage (sms.db)
主なテーブル: message、attachment、message_attachment_join (MAJ)、chat、chat_message_join (CMJ)。<sup>[[2]](#references)</sup>

クエリの例:

```sql
-- List attachments with basic message linkage
SELECT
  m.ROWID            AS message_rowid,
  a.ROWID            AS attachment_rowid,
  a.filename         AS attachment_path,
  m.handle_id,
  m.date,
  m.is_from_me
FROM message m
JOIN message_attachment_join maj ON maj.message_id = m.ROWID
JOIN attachment a ON a.ROWID = maj.attachment_id
ORDER BY m.date DESC;

-- Include chat names via chat_message_join
SELECT
  c.display_name,
  a.filename AS attachment_path,
  m.date
FROM chat c
JOIN chat_message_join cmj ON cmj.chat_id = c.ROWID
JOIN message m ON m.ROWID = cmj.message_id
JOIN message_attachment_join maj ON maj.message_id = m.ROWID
JOIN attachment a ON a.ROWID = maj.attachment_id
ORDER BY m.date DESC;
```

添付ファイルのパスは、絶対パスの場合と、再構築されたツリー内の Library/SMS/Attachments を基準とする相対パスの場合があります。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="whatsapp-chatstoragesqlite"></span>WhatsApp（ChatStorage.sqlite）
一般的な関連付け: message テーブル ↔ media/attachment テーブル（名称はバージョンによって異なります）。メディアの行をクエリして、ディスク上のパスを取得します。Belkasoft は、メディアファイルの場所として `ZMEDIALOCALPATH` が `ZWAMEDIAITEM` にあることを示しています。ElegantBouncer の現在の実装では、`ZWAMEDIAITEM.ZMESSAGE` を `ZWAMESSAGE.Z_PK` に結合し、`Media/` で始まるパスを解決する際に `Message/` を先頭に付加します。<sup>[[9]](#references)[[10]](#references)</sup>

```sql
SELECT
  m.Z_PK                 AS message_pk,
  mi.ZMEDIALOCALPATH     AS media_path,
  datetime(m.ZMESSAGEDATE + 978307200, 'unixepoch') AS message_date,
  CASE m.ZISFROMME WHEN 1 THEN 'outgoing' ELSE 'incoming' END AS direction
FROM ZWAMEDIAITEM mi
JOIN ZWAMESSAGE m ON mi.ZMESSAGE = m.Z_PK
WHERE mi.ZMEDIALOCALPATH IS NOT NULL
ORDER BY m.ZMESSAGEDATE DESC;
```

この ElegantBouncer の再構築パスでは、`Media/` で始まるメディアパスは `AppDomainGroup-group.net.whatsapp.WhatsApp.shared/Message/Media/` 配下に解決されます。一方、Belkasoft のガイドでは `Messages/Media/` というパスが記載されています。どちらの表記とも決めつけず、バックアップを確認してください。<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="signal--telegram--viber"></span>シグナル / テレグラム / バイバー
- Signal: メッセージデータベースは暗号化されています。ただし、ディスク上にキャッシュされた添付ファイル（およびサムネイル）は通常スキャンできます。<sup>[[2]](#references)</sup>
- Telegram: アプリのメディア／キャッシュディレクトリを調べてください。Telegram は、iOS 18.0.1 上の iOS アプリ 11.2 にキャッシュ削除の不具合があることを公表し、11.3 で修正済みとしています。そのため、残存ファイルがないか確認してください。<sup>[[2]](#references)[[5]](#references)</sup>
- Viber: Viber.sqlite には、ディスク上の参照を含むメッセージ／添付ファイルのテーブルがあります。<sup>[[2]](#references)</sup>

ヒント: メタデータが暗号化されていても、メディア／キャッシュディレクトリをスキャンすれば悪意のあるオブジェクトを検出できます。<sup>[[2]](#references)</sup>


## <span class="translation-source-anchor" id="scanning-attachments-for-structural-exploits"></span>添付ファイルを構造的な脆弱性悪用についてスキャンする

添付ファイルのパスを取得したら、シグネチャではなくファイル形式の不変条件を検証する構造検出器に渡します。ElegantBouncer を使った例:<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Recursively scan only messaging attachments under the reconstructed tree
$ elegant-bouncer --scan --messaging /tmp/reconstructed
[+] Found N messaging app attachments to scan
✗ THREAT in WhatsApp chat 'John Doe': suspicious_document.pdf → FORCEDENTRY (JBIG2)
✗ THREAT in iMessage: photo.webp → BLASTPASS (VP8L)
```

構造ルールで検出できるもの:<sup>[[1]](#references)[[2]](#references)</sup>
- PDF/JBIG2 FORCEDENTRY (CVE‑2021‑30860): JBIG2 辞書のあり得ない状態
- WebP/VP8L BLASTPASS (CVE‑2023‑4863): サイズ超過のハフマンテーブル構築
- TrueType TRIANGULATION (CVE‑2023‑41990): 未文書化のバイトコードオペコード
- DNG/TIFF CVE‑2025‑43300: メタデータとストリームコンポーネントの不一致


## <span class="translation-source-anchor" id="validation-caveats-and-false-positives"></span>検証、注意事項、誤検知

- 時刻の変換: iMessage は一部のバージョンで日付を Apple 独自のエポック／単位で保存します。報告時には適切に変換してください。<sup>[[2]](#references)</sup>
- スキーマのドリフト：アプリのSQLiteスキーマは時間とともに変化します。デバイスのビルドごとにテーブル名とカラム名を確認してください
- 再帰的な抽出：PDFにはJBIG2ストリームやフォントが埋め込まれている場合があります。内部オブジェクトを抽出してスキャンできるパーサーを使用してください
- 誤検知：構造的ヒューリスティックは保守的ですが、まれに不正な形式ながら無害なメディアを検出することがあります。<sup>[[1]](#references)[[2]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ELEGANTBOUNCER：サンプルを入手できなくても脅威を検出する方法](https://www.msuiche.com/posts/elegantbouncer-when-you-cant-get-the-samples-but-still-need-to-catch-the-threat/)
- [2] [ElegantBouncerプロジェクト（GitHub）](https://github.com/msuiche/elegant-bouncer)
- [3] [MVTのiOSバックアップワークフロー](https://docs.mvt.re/en/latest/ios/backup/check/)
- [4] [libimobiledevice 1.4.0 リリースノート](https://libimobiledevice.org/news/2025/10/10/libimobiledevice-1.4.0-release/)
- [5] [アップデート11.2によりiOS 18.0.1でキャッシュのクリーンアップが機能しなくなる（Telegramのバグトラッカー）](https://bugs.telegram.org/c/44361)
- [6] [idevicebackup2のマニュアル](https://github.com/libimobiledevice/libimobiledevice/blob/master/docs/idevicebackup2.1)
- [7] [iLEAPPプロジェクト（GitHub）](https://github.com/abrignoni/iLEAPP)
- [8] [iPhone、iPad、またはiPod touchの暗号化バックアップについて（Appleサポート）](https://support.apple.com/en-ie/108353)
- [9] [Belkasoft XによるiOS版WhatsAppのフォレンジック](https://belkasoft.com/ios-whatsapp-forensics-with-belkasoft-x)
- [10] [ElegantBouncerのWhatsAppスキャナーとパス解決ツール](https://github.com/msuiche/elegant-bouncer/blob/main/src/messaging.rs)

{{#include ../../banners/hacktricks-training.md}}
