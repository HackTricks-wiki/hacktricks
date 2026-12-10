# <span class="translation-source-anchor" id="windows-artifacts"></span>Windowsのアーティファクト

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Windowsの一般的なアーティファクト

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10の通知

ユーザーごとの通知データベースは`%LOCALAPPDATA%\Microsoft\Windows\Notifications`にあります（例：`C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`）。初期のWindows 10リリースでは`appdb.dat`が使用されていましたが、Anniversary Update（1607）で`wpndatabase.db`が導入されました。SQLiteデータベースには、通知のペイロードとタイミング情報を含む`Notification`テーブルがあります。ただし、保持期間や利用可能なデータは、リリースやクリーンアップポリシーによって異なります。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>タイムライン

Windows タイムラインは、対応アプリケーションやドキュメント、その他のユーザーアクティビティの記録を含むことがあるアクティビティ履歴機能です。対象範囲はアプリケーションとWindowsのバージョンによって異なります。<sup>[[4]](#references)</sup>

データベースは`\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`にあります。SQLiteで開くか、[**WxTCmd**](https://github.com/EricZimmerman/WxTCmd)で解析できます。出力は[**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md)で確認できます。<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recallのスナップショット（Copilot+ PC）

対応するWindows 11 Copilot+ PCでは、Recallはオプトイン方式です。現行ビルドでは、スナップショットとそのインデックスは、Windows HelloとVBSエンクレーブに紐づくキーで暗号化されています。ストアのオフラインコピーを平文のSQLiteデータベースとして扱わないでください。2024年のプレビュー版とリリース版の設計では、アクセス特性が異なります。<sup>[[77]](#references)</sup>

**Recallが有効な実行中のセッション**では、同じユーザーの`AIXHost.exe`レンダリングプロセスが、別のアクセス経路になります。TotalRecall Reloadedの概念実証では、このプロセスにDLLを挿入し、RecallのCOMインターフェイスを呼び出します。全履歴を抽出するには、引き続きユーザーがWindows Helloで認証する必要があります。これはオフライン復号でも、Hello認証の回避でもありません。研究者がこのツールについて記録したのはWindows 11 ARM64上での動作です。利用する前に、対象ビルドとの互換性を確認してください。<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth`は`GetRecentCaptureThumbnail`を使い、Hello認証なしで最新のキャプチャの高解像度版を要求します。認証後、`--wait`を使うと、スクリーンショット、OCRテキスト、アプリケーションやウィンドウのコンテキストを含むキャプチャごとのメタデータを抽出できます。出力は、タイムスタンプ付きの`extraction_*`ディレクトリに書き込まれます。これらは概念実証で確認された、ビルドに依存する所見です。Recallが有効であることや、すべての画面がキャプチャされたことを保証するものではありません。<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11のメモ帳のセッション状態（未保存のテキスト）

タブ／セッション復元が有効なWindows 11ビルドでは、パッケージ版のメモ帳は、ユーザーごとの状態を`%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`に保持します。`TabState\{GUID}.bin`には、未保存のタブのテキストや、ファイルに紐づくタブで未保存の編集内容が含まれている場合があります。これらのテキストは、保存済みファイルに存在しないこともあります。`WindowState`は、開いているタブの順序とアクティブなタブを示します。これにより、状態ファイルは、アクセス後にスクラッチパッドのメモ、スクリプト、誤って貼り付けられたシークレットを探すのに役立つ情報源となります。これは、以前からある[メモ帳のメモリダンプ抽出](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text)とは異なります。<sup>[[79]](#references)</sup>

メモ帳を開いたり、閉じたり、編集したりする前に、**全体**の`TabState`ディレクトリと`WindowState`ディレクトリをコピーします。これらの操作によって、未保存の編集チャンクがフラッシュされたり削除されたりすることがあります。<sup>[[79]](#references)</sup> 次に、コピーをオフラインで[WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)を使って解析します。このツールは、タブ／ウィンドウ状態のCSVと、最小構成ではないビルドでは編集チャンクの視覚化も出力します。<sup>[[80]](#references)</sup>復元されたタブの内容と編集チャンクの両方を確認してください。現在のタブに問題がなさそうに見えても、削除されたテキストが編集チャンクに残っていることがあります。<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

存在しないと判断する前に、メモ帳の**アプリのバージョンと設定**を確認してください。セッション状態の保存は無効にできるためです。<sup>[[79]](#references)</sup>Markdown形式のタブでは、現在の内容は以前のキー入力ごとの未保存チャンクなしで保存されるため、編集の再生はできません。<sup>[[82]](#references)</sup>また、Notepad 11.2508.38.0に関する調査では、保存済みファイルのタブから以前の`file_content`、ハッシュ、最終書き込み時刻の各フィールドが取得できなくなったことも判明しています。すべてのビルドで保存済みファイル全体が保持されるとは限らないため、そうと決めつけないでください。<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS（代替データストリーム）

ローカルの信頼境界外からダウンロードされたファイルには、ゾーン情報を記録し、URLなどの取得元メタデータを含むことがある **`Zone.Identifier`代替データストリーム**が付与されている場合があります。ストリームの有無やフィールドは、作成元やシステムポリシーによって異なります。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**ファイルのバックアップ**

### <span class="translation-source-anchor" id="recycle-bin"></span>ごみ箱

Vista以降では、ドライブのルートにある **`$Recycle.bin`** フォルダー（例：`C:\$Recycle.bin`）に**ごみ箱**があります。\
このフォルダー内のファイルを削除すると、次の2つのファイルが作成されます。

- `$I{id}`：削除時刻や元のパスなどのファイル情報
- `$R{id}`：ファイルの内容

![ファイルのバックアップ - ごみ箱：$R{id}：ファイルの内容](<../../../images/image (1029).png>)

これらのファイルがあれば、[**Rifiuti2**](https://github.com/abelcheung/rifiuti2)を使って元のパスと削除時刻を抽出できます（対象のWindowsリリースに適したバージョンを使用してください）。<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![ファイルのバックアップ - ごみ箱：rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>ボリュームシャドウコピー

ボリュームシャドウコピーサービス（VSS）は、ファイルの使用中にボリュームの特定時点のシャドウコピーを作成できます。ただし、シャドウコピーはフォレンジックイメージの代わりにはなりません。<sup>[[8]](#references)</sup>

コピーのメタデータは通常、ボリュームのルートにある`\System Volume Information`に関連付けられています。識別子はシステムによって異なります。

![ごみ箱 - ボリュームシャドウコピー：これらのバックアップは通常、ファイルシステムのルートにあるSystem Volume Information内にあり、名前はUIDで構成されています。以下に示すように...](<../../../images/image (94).png>)

適切なフォレンジック用マウンターでイメージをマウントした後、[**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html)を使うと、利用可能なVSSスナップショットを列挙し、その中のファイルを閲覧またはコピーできます。<sup>[[9]](#references)</sup>

![ごみ箱 - ボリュームシャドウコピー：ArsenalImageMounterでフォレンジックイメージをマウントすると、ShadowCopyViewを使ってシャドウコピーを調査し、ファイルを抽出することもできます...](<../../../images/image (576).png>)

VSS レジストリライターの構成には`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`が含まれており、バックアップ対象から除外するファイルやキーを指定できます。<sup>[[10]](#references)[[11]](#references)</sup>

![ごみ箱 - ボリュームシャドウコピー：レジストリエントリ HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore には、バックアップ対象から除外するファイルやキーが含まれています](<../../../images/image (254).png>)

`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS`キーにも、VSS サービスの構成が含まれています。<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Office の自動保存ファイル

自動回復の保存場所は、Office アプリケーション、バージョン、構成によって異なります。Word の既定の場所として、Microsoft は`%APPDATA%\Microsoft\Word`を記載しています。現在使用中のパスは、アプリケーションの設定で確認してください。<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>シェル項目

シェル項目とは、別のファイルへのアクセス方法に関する情報を含む項目です。

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>最近使ったドキュメント（LNK）

Windows では、ユーザーが項目を開いたり、その他の方法でアクセスしたりすると、通常、その項目へのショートカットが作成されます。

- Win7～Win10：`%APPDATA%\Microsoft\Windows\Recent\`
- Office：`%APPDATA%\Microsoft\Office\Recent\`

フォルダーにアクセスした場合、そのフォルダーや関連する親フォルダーへのリンクも作成されることがあります。

これらのリンクファイルには、ターゲットの種類、ターゲットの MAC タイムスタンプ、ボリューム情報、ターゲットのパスが含まれることがあります。こうしたメタデータは、削除されたターゲットの特定に役立つ場合がありますが、その項目だけでは、特定のユーザーがターゲットを開いたことの証明にはなりません。<sup>[[13]](#references)[[14]](#references)</sup>

LNK ファイル自体のファイルシステム上のタイムスタンプと、埋め込まれたターゲットのタイムスタンプは別のものです。裏付けとなる他のアーティファクトがない限り、リンクの作成を初回使用、リンクの変更を最終使用と解釈しないでください。この形式では、ターゲットのタイムスタンプはリンクファイル自体のタイムスタンプとは別に保存されます。<sup>[[13]](#references)[[14]](#references)</sup>

既存の[**LinkParser**](http://4discovery.com/our-tools/)リンクは、過去の選択肢として残していますが、レビュー時点ではそのドキュメントを入手できませんでした。ドキュメントが公開されているコマンドラインパーサーを使う場合は、[**LECmd**](https://github.com/EricZimmerman/LECmd)を使用してください。<sup>[[15]](#references)</sup>

これらのツールでは、通常、次の2種類のタイムスタンプが表示されます。

- **ターゲットのタイムスタンプ：**
  1. ファイル変更日
  2. ファイルアクセス日
  3. ファイル作成日
- **リンクファイルのタイムスタンプ：**
  1. リンク変更日
  2. リンクアクセス日時
  3. LinkCreationDate.

最初のセットは対象を示し、2番目のセットはLNKファイル自体を示します。パーサーのドキュメントとファイルシステムの状況を踏まえて、両方を解釈してください。<sup>[[14]](#references)[[15]](#references)</sup>

Windows CLIツールの[**LECmd.exe**](https://github.com/EricZimmerman/LECmd)を実行しても、同じ情報を取得できます。<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

この場合、情報はCSVファイルに保存されます。

### <span class="translation-source-anchor" id="jumplists"></span>ジャンプリスト

ジャンプリストは、アプリケーションごとに作成される、最近使った項目や特定のタスクに関連する項目のリストで、自動生成またはカスタムのものがあります。<sup>[[13]](#references)</sup>

自動ジャンプリストは`C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\`に保存され、`{id}.automaticDestinations-ms`のような名前が使われます。このIDはアプリケーションを識別します。

カスタムジャンプリストは`C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`に保存されます。どのタスクや項目のエントリを作成するかは、アプリケーションが制御します。

ファイルシステム上の作成日時と更新日時が示すのはジャンプリストファイル自体の時刻であり、リストに含まれる各対象への最初と最後のアクセス時刻を自動的に示すものではありません。解析されたエントリをファイルのタイムスタンプや他のアーティファクトと照合してください。<sup>[[13]](#references)</sup>

[**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md)を使ってジャンプリストを調べることができます。<sup>[[5]](#references)</sup>

![最近使ったドキュメント（LNK）- ジャンプリスト：JumplistExplorerを使ってジャンプリストを調べることができます](<../../../images/image (168).png>)

（_JumplistExplorerが示すタイムスタンプはジャンプリストファイル自体に関連する点に注意してください_）

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

[**このリンクをクリックして、Shellbagについて学びましょう。**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>WindowsでのUSB使用

リムーバブルメディアからファイルにアクセスした際に作成されるアーティファクトから、USBの使用を裏付けられる場合があります。次のものが含まれます。

- Windowsの「最近使った項目」フォルダー
- Microsoft Officeの「最近使った項目」フォルダー
- ジャンプリスト

[**USBDetective**](https://usbdetective.com)などのツールは、これらのアーティファクトをUSBデバイスの記録と関連付けますが、アーティファクトを利用できるかどうかは、Windowsのバージョンやアプリケーションによって異なります。<sup>[[18]](#references)</sup>

Windows XPおよびWindows 7のMTPワークフローについて記録されたテストでは、一部のLNKが元のパスではなく`WPDNSE`フォルダーを指していました。<sup>[[16]](#references)</sup>

![Shellbag - WindowsでのUSB使用：元のパスではなくWPDNSEフォルダーを指すLNKファイルがある点に注意してください](<../../../images/image (218).png>)

その調査では、`%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`の下にコピーが見つかりました。テストでは一時ファイルは再起動後に残らず、GUIDはShellbagのデータと照合できました。これはOS、デバイス、アプリケーションに依存する挙動であり、普遍的な規則ではないものとして扱ってください。<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>レジストリ情報

[このページを確認して、](interesting-windows-registry-keys.md#usb-information)USB接続デバイスに関する興味深い情報が含まれるレジストリキーを調べましょう。

### setupapi

Vista以降では、`C:\Windows\inf\setupapi.dev.log`を調べると、デバイスのインストールに関する動作を確認できます。セクションヘッダーには`Section start`のタイムスタンプが含まれています。これはセットアップ処理を記録したものであり、正確な物理的接続時刻とみなすのではなく、他の接続証拠と照合してください。<sup>[[17]](#references)</sup>

![レジストリ情報 - setupapi：USB接続が行われた日時のタイムスタンプを確認するには、ファイル C: Windows inf setupapi.dev.log を確認します（Section start を検索）](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com)を使うと、イメージに接続されたことのあるUSBデバイスの情報を取得できます。<sup>[[18]](#references)</sup>

![setupapi - USB Detective：USBDetectiveを使うと、イメージに接続されたことのあるUSBデバイスの情報を取得できます](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>プラグ アンド プレイのクリーンアップ

`Plug and Play Cleanup`と呼ばれるスケジュールされたタスクは、古いバージョンのドライバーを削除します。Adam Harrisonが記録したWindows 10のタスク定義では、30日間使用されていないドライバーも対象となるため、リムーバブルデバイスのドライバーに関する証拠が消去される可能性があります。この動作を一般化する前に、ローカルのタスク定義とWindowsのビルドを確認してください。<sup>[[1]](#references)</sup>

タスクは次のパスにあります：`C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`。

![Windowsのプラグ アンド プレイのクリーンアップ スケジュールタスクのXML定義](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**タスクの主なコンポーネントと設定：**

- **pnpclean.dll**：実際のクリーンアップ処理を担うDLLです。
- **UseUnifiedSchedulingEngine**：`TRUE`に設定されており、汎用タスクスケジューリングエンジンを使用することを示します。
- **MaintenanceSettings**：
  - **期間（'P1M'）**：タスクスケジューラに対し、通常の自動メンテナンス中に毎月クリーンアップタスクを開始するよう指示します。
  - **期限（'P2M'）**：タスクが2か月連続で失敗した場合、緊急の自動メンテナンス中にタスクを実行するようタスクスケジューラに指示します。

この構成では定期メンテナンスをスケジュールし、連続して失敗した場合に再試行します。XMLの正確な内容や動作はバージョンによって異なります。<sup>[[1]](#references)</sup>

**詳しくは次を確認してください：** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>メールアドレス

メールには**興味深い部分が2つあります。ヘッダーとメール本文**です。**ヘッダー**では、次のような情報を確認できます：

- メールを送信した**送信者**（メールアドレス、IPアドレス、メールを転送したメールサーバー）
- **送信日時**

また、`References`ヘッダーと`In-Reply-To`ヘッダーには、返信を会話に関連付けるために使われるメッセージIDが含まれる場合があります。<sup>[[76]](#references)</sup>

![プラグアンドプレイのクリーンアップ - メール：メールの送信日時](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windowsメールアプリ

このアプリケーションは、`\Users\<username>\AppData\Local\Comms\Unistore\data\3\`などのパスにある補助的なテキストファイルまたはHTMLファイルにメールの内容を保存します。正確なフォルダー番号やファイル構成は、アーティファクトによって異なる場合があります。<sup>[[75]](#references)</sup>

メールおよび**連絡先**の**メタデータ**は、**ESEデータベース** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`内にあります。<sup>[[75]](#references)</sup>

`store.vol`はExtensible Storage Engine（ESE）形式を使用します。コピーを使用し、[ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)などのESEパーサーで調べます。ツールが`.edb`拡張子を必要とする場合は、コピーのみをリネームし、`Message`テーブルを信頼する前に、テーブルスキーマを確認してください。<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

OutlookのMAPIプロパティを調べる際に、標準的なプロパティには次のものがあります。

- `PidTagClientSubmitTime`：クライアントがメッセージを送信した時刻（UTC）。
- `PidTagConversationIndex`：会話スレッド内でのメッセージの相対的な位置。
- `PidTagEntryId`：メッセージオブジェクトの識別子。
- `PidTagMessageFlags`：送信済み、既読、未読、添付ファイルありなどの状態フラグ。
- `PidTagLastVerbExecuted`：開く、返信、転送など、メッセージに対して最後に記録された操作。<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Outlookのデータファイルの場所は、バージョンやアカウントの種類によって異なります。Microsoftは、PST/OSTファイルの一般的な保存場所として次を挙げています。

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook`（WinXP）
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

レジストリパス`HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook`から、Outlookプロファイルと関連するデータファイルの構成を特定できる場合があります。

PSTファイルには、メッセージ、連絡先、予定表データ、その他のOutlookアイテムが含まれる場合があります。コピーを[**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html)で調べることができます。<sup>[[25]](#references)[[67]](#references)</sup>

![Windowsメールアプリ - Microsoft Outlook：Kernel PST Viewerツールを使ってPSTファイルを開くことができます](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OSTファイル

**OSTファイル**は、ExchangeまたはMicrosoft 365アカウント用のローカルキャッシュです。キャッシュモードはPOPまたはIMAPアカウントには適用されません。オフライン期間は設定可能で、既定では12か月であることが多い一方、PST/OSTのサイズ上限は別途設定できます。OSTファイルを表示するには、[**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html)を利用できます。<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>添付ファイルの復元

失われた添付ファイルは、次の場所から復元できる場合があります。

- 従来のOutlook/IE構成の場合: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- 新しいOutlook/IE11構成の場合: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`。<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>ThunderbirdのMBOXファイル

**Thunderbird**のプロファイルデータは`%APPDATA%\Thunderbird\Profiles`に保存されます。メールフォルダーには通常、アカウントごとの`Mail`または`ImapMail`ディレクトリ内に、拡張子のないmboxファイルが使われます。<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>画像のサムネイル

- **Windows XP**: サムネイルプレビューは通常、フォルダーごとの`thumbs.db`ファイルに保存されていました。
- **ネットワークフォルダー**: 関連するサムネイル機能が有効な場合、UNCフォルダーに`thumbs.db`ファイルが作成されることがあります。すべてのWindowsバージョンやポリシーで作成されるとは限らないため、注意してください。
- **Windows Vista以降**: システムのサムネイルキャッシュは`%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`に一元管理され、**thumbcache_xxx.db**などのファイルが保存されます。[**Thumbsviewer**](https://thumbsviewer.github.io)は従来の`Thumbs.db`を解析できます。一方、[**ThumbCache Viewer**](https://thumbcacheviewer.github.io)は最新のサムネイルキャッシュデータベースを解析できます。<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Windowsレジストリ情報

システムおよびユーザーの構成データを保存するWindowsレジストリは、次の場所にあるハイブファイルに格納されています。

- `%WINDIR%\System32\Config`には、さまざまな`HKEY_LOCAL_MACHINE`サブキーを構成するコンピューターのハイブがあります。
- `%USERPROFILE%\NTUSER.DAT`には、ユーザーの`HKEY_CURRENT_USER`ハイブがあります。
- 一部の古いWindowsインストールでは、`%WINDIR%\System32\Config\RegBack\`にもコピーが保存されています。Windows 10バージョン1803以降では、定期バックアップを有効にしない限り、このディレクトリにファイルが自動的に保存されません。<sup>[[34]](#references)[[35]](#references)</sup>
- 最新のWindowsでは、ユーザーごとのシェルおよびクラス登録データも通常`%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`に保存されています。<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>ツール

レジストリハイブの分析に役立つツールはいくつかあります。出力を利用する前に、各ツールが対応するハイブ形式とバージョンを確認してください。

- **レジストリエディター**: Windowsに標準搭載されています。現在のセッションのWindowsレジストリをGUIで確認できます。
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): レジストリファイルを読み込み、GUIで内容を確認できます。また、興味深い情報を含むキーを示すブックマーク機能も備えています。
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): こちらにも、読み込んだレジストリを確認するためのGUIがあり、レジストリ内の興味深い情報を示すプラグインも備わっています。
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): 読み込んだレジストリハイブから情報を抽出できる、もう一つのGUIアプリケーションです。<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>削除された要素の復元

削除されたハイブセルは、その領域が再利用されるまで残っていることがありますが、復元の可否はハイブの状態とパーサーに左右されます。復元された削除済みキーは、確実な記録ではなく、検証が必要な証拠として扱ってください。

### <span class="translation-source-anchor" id="last-write-time"></span>最終書き込み時刻

レジストリキーには最終書き込み時刻のタイムスタンプがあり、Windows はキーまたはその値エントリのいずれかについてこれを公開します。そのため、値が必ずしも独立した変更タイムスタンプを持つとは限りません。<sup>[[69]](#references)</sup>

### SAM

**SAM**ハイブには、システムのブートキー情報によって保護されたパスワードハッシュなど、ローカルユーザーおよびグループのアカウントデータが含まれています。<sup>[[38]](#references)[[39]](#references)</sup>

`SAM\Domains\Account\Users`から、アカウント識別子や、一部のログオンおよびポリシーのフィールドを取得できます。オフラインでハッシュを抽出するには、関連するブートキー情報を復元するために`SYSTEM`ハイブも必要です。<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Windows レジストリの注目すべきエントリ


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>実行されたプログラム

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Windows の基本的なプロセス

一般的な Windows プロセスに関する既存の[投稿](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)も参考資料として残しています。プロセスの動作に関する主張は、最新の Windows ドキュメントやローカルの証拠で裏付けてください。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Windows の最近使ったアプリ

該当する情報を公開する Windows 10 のバージョンでは、`NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`にアプリケーションごとのサブキーがあり、最終使用時刻や起動回数などのフィールドが含まれています。このアーティファクトはそれ以降のリリースでは削除されているため、対象のビルドを確認してください。<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM（バックグラウンド アクティビティ モデレーター）

バックグラウンド アクティビティ モデレーターが公開されているシステムでは、`SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}`または新しい`...\bam\State\UserSettings\{SID}`のパスを調べます。値はユーザー SID をキーとし、追跡された実行ファイルのパスや FILETIME に類似した実行データを含む場合があります。このアーティファクトはバージョンに依存するため、ほかの証拠と照合してください。<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Windows プリフェッチ

プリフェッチはリソースと起動メタデータをキャッシュし、プログラムをより速く起動できるようにします。

プリフェッチファイルは`C:\Windows\Prefetch`内に`.pf`ファイルとして保存されます。形式、保持期間、ファイル数の上限は Windows のバージョンによって異なります。Microsoft の説明によると、Windows 8 以降では直近8回の実行時刻が保持され、最大1024個のファイルが保存されます。そのため、古い固定上限の説明を一般化すべきではありません。<sup>[[13]](#references)</sup>

ファイル名は通常`{program_name}-{hash}.pf`という形式で、ハッシュはパスや引数などの実行コンテキストから生成されます。Windows 10 以降ではファイルが圧縮されている場合があります。ファイルの存在は実行を示す有用な証拠ですが、それだけでユーザーが実行したことを証明するものではないため、ほかのアーティファクトと照合してください。<sup>[[13]](#references)</sup>

これらのファイルの調査には[**PECmd.exe**](https://github.com/EricZimmerman/PECmd)を使用できます。このツールは、ディレクトリの解析、CSV/HTML 出力、および該当する Windows 10 のプリフェッチファイルの解凍に対応しています。<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM（バックグラウンド アクティビティ モデレーター）- Windows プリフェッチ: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>スーパープリフェッチ

**Superfetch/SysMain**は、過去の使用パターンを利用して読み込みを改善し、Prefetchを補完します。これらを生成するシステムでは、データベースファイルは通常`C:\Windows\Prefetch\Ag*.db`にあります。形式と有無はバージョンによって異なります。<sup>[[41]](#references)</sup>

これらのデータベースには、アプリケーション名、使用回数、アクセスされたファイルやボリューム、パス、時間範囲が含まれる場合がありますが、正確な実行ログとして扱うべきではありません。<sup>[[41]](#references)</sup>

既存の[**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/)へのリンクは、利用可能なパーサーの候補として残しています。使用する前に、ツールのドキュメントで現在の利用可否とサポートされる出力を確認してください。

### SRUM

**System Resource Usage Monitor**（SRUM）は、アプリケーションとユーザーによるリソース使用状況を記録します。Windows 8で導入され、ESEデータベース`C:\Windows\System32\sru\SRUDB.dat`にデータを保存します。<sup>[[13]](#references)</sup>

次の情報が記録されます。

- AppIDとパス
- レコードに関連付けられたユーザー/SID
- 送信バイト数
- 受信バイト数
- ネットワークインターフェース
- 接続時間
- プロセス実行時間

収集間隔と保持期間は実装によって異なります。すべてのレコードが正確に60分間の実行を示すと想定しないでください。<sup>[[13]](#references)</sup>

現在のツールバージョンのドキュメントに記載されたオプションを使用して、[**srum_dump**](https://github.com/MarkBaggett/srum-dump)でデータを抽出、確認できます。<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### <span class="translation-source-anchor" id="appcompatcache-shimcache"></span>AppCompatCache（ShimCache）

**AppCompatCache**は**ShimCache**とも呼ばれ、Windowsのアプリケーション互換性インフラストラクチャの一部であり、互換性の判断に用いるファイルメタデータを記録します。ハイブのパス、レコード形式、保持容量、フィールドはWindowsのリリースによって異なります。最新のWindowsでは、ShimCacheだけではユーザーがファイルを実行した証拠にはなりません。関連する`SYSTEM`ハイブを[**AppCompatCacheParser**ツール](https://github.com/EricZimmerman/AppCompatCacheParser)で解析し、その出力を他の実行痕跡と照合してください。<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache（ShimCache）：保存された情報の解析には、AppCompatCacheParserツールの使用が推奨されます](<../../../images/image (75).png>)

### Amcache

**Amcache.hve**ファイルは、Windowsが確認したアプリケーションやファイルを記録するレジストリハイブです。通常は`C:\Windows\AppCompat\Programs\Amcache.hve`にあります。

関連付けられたファイルエントリと関連付けられていないファイルエントリ、パス、SHA1値が含まれることがありますが、存在することはインベントリ上の証拠であり、それだけではプロセスが実行された証拠にはなりません。<sup>[[13]](#references)[[44]](#references)</sup>

**Amcache.hve**を抽出して分析するには、[**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser)ツールを使用します。このコマンドはハイブを解析し、CSV形式で出力します。<sup>[[44]](#references)</sup>

例：

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

生成されたCSVファイルのうち、`Amcache_Unassociated file entries`は、認識されたプログラムに関連付けられていないファイルを調査する際に役立ちます。<sup>[[44]](#references)</sup>

### RecentFileCache

Windows 7システムでは、`C:\Windows\AppCompat\Programs\RecentFileCache.bcf`に最近確認されたバイナリに関する情報が含まれている場合があります。利用可否と意味はバージョンによって異なります。

[**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser)を使用してファイルを解析できます。<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>スケジュールされたタスク

スケジュールされたタスクの証拠は、最新のタスクの場合は`C:\Windows\System32\Tasks`に、従来のタスクの場合は`C:\Windows\Tasks`の`.job`ファイルに見つかることがあります。OSに適したタスク定義形式を調べてください。<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>サービス

サービス制御マネージャーのデータベースは`SYSTEM\CurrentControlSet\Services`にあります（オフラインのSYSTEMハイブの場合は、対応するcontrol-setキーを調べてください）。実行ファイルのパスや開始の種類など、サービスとドライバーの構成情報が含まれています。<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Windows ストア**

インストールされているWindows Storeアプリケーションは、`\ProgramData\Microsoft\Windows\AppRepository\`以下に記録されていることがあり、データベース **`StateRepository-Machine.srd`** も含まれます。スキーマとパスはWindowsのリリースによって異なります。<sup>[[71]](#references)</sup>

このデータベースには、アプリケーション識別子、パッケージ番号、表示名が含まれている場合があります。識別子に欠番があることだけでは、アプリケーションがアンインストールされた証拠にはなりません。パッケージとレジストリの状態と照合してください。

パッケージ登録は`HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`にも存在する場合があります。Microsoftの資料では、プロビジョニング済みアプリを削除するためのバージョン固有の`Deprovisioned`サブキーが説明されています。すべてのビルドに`Deleted`サブキーが存在すると想定しないでください。<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Windowsイベント

プロバイダーによっては、Windowsイベントに次の情報が含まれます。

- 発生した事象
- イベントスキーマおよびホストの時刻情報に照らして解釈する必要がある`TimeCreated`タイムスタンプ
- 関与したユーザー
- 関与したホスト（ホスト名、IPアドレス）
- アクセスされたアセット（ファイル、フォルダー、プリンター、サービス）。<sup>[[49]](#references)</sup>

Windows Vistaより前では、イベントログは通常、`C:\Windows\System32\config`以下の従来のバイナリ形式を使用していました。Vista以降ではWindowsイベントログ形式が使用され、通常は`C:\Windows\System32\winevt\Logs`以下に保存されます。`.evtx`ファイルには、XML形式でレンダリングされたイベントデータが含まれます。<sup>[[46]](#references)[[47]](#references)</sup>

SYSTEMレジストリには、構成されたファイルパスや保持設定など、チャネル構成が **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** に保存されています。<sup>[[47]](#references)</sup>

Windowsイベントビューアー（**`eventvwr.msc`**）や、[**Event Log Explorer**](https://eventlogxp.com)などのツール、[**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md)を使って表示できます。<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Windows セキュリティイベントログについて

Vista 以降では、Security チャネルは通常 `C:\Windows\System32\winevt\Logs\Security.evtx` に保存されます。最大サイズと保持ポリシーは設定可能です。循環ログ記録では、ファイルが上限に達すると古い記録が上書きされる場合があります。関連する監査が有効になっている場合、このチャネルには認証、ログオフ、特権、監査ポリシー、オブジェクトアクセスの各イベントが記録されます。<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>ユーザー認証に関する主なイベント ID:

- **イベント ID 4624**: アカウントへのログオンに成功しました。<sup>[[50]](#references)</sup>
- **イベント ID 4625**: アカウントへのログオンに失敗しました。<sup>[[51]](#references)</sup>
- **イベント ID 4634**: ログオンセッションが終了しました。<sup>[[52]](#references)</sup>
- **イベント ID 4647**: ユーザーがログオフを開始しました。<sup>[[53]](#references)</sup>
- **イベント ID 4672**: 新しいログオンに特別な特権が割り当てられました。システムアカウントや管理者アカウントでは一般的なため、これだけで悪意のある活動の証拠とはなりません。<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624、4625、4634、4647 に記録されることが多いログオンの種類:

- **対話型 (2)**: ローカルでの対話型ログオン。
- **ネットワーク (3)**: 共有リソースへのアクセス。
- **バッチ (4)**: バッチプロセスによるログオン。
- **サービス (5)**: サービスによるログオン。
- **ロック解除 (7)**: ワークステーションのロック解除。
- **NetworkCleartext (8)**: 認証パッケージに平文の資格情報を渡すネットワークログオン。
- **NewCredentials (9)**: 外部接続に使用する、指定された別の資格情報でのログオン。
- **リモート対話型 (10)**: リモート デスクトップまたはターミナル サービスによるログオン。
- **キャッシュされた対話型 (11)**: キャッシュされたドメイン資格情報を使用する対話型ログオン。
- **キャッシュされたリモート対話型 (12)**: キャッシュされたリモート対話型ログオン。
- **キャッシュされたロック解除 (13)**: キャッシュされた資格情報を使用したロック解除。<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>イベント ID 4625 のステータスコードとサブステータスコード:

- **0xC0000064**: 該当するユーザーがいません。
- **0xC000006A**：ユーザー名は正しいが、パスワードが間違っている。
- **0xC0000234**：アカウントがロックアウトされている。
- **0xC0000072**：アカウントが無効になっている。
- **0xC000006F**：許可された時間外のログオン。
- **0xC0000070**：ワークステーションの制限に違反している。
- **0xC0000193**：アカウントの有効期限が切れている。
- **0xC0000071**：パスワードの有効期限が切れている。
- **0xC0000133**：クライアントとサーバーの時刻差が大きすぎる。
- **0xC0000224**：アカウントのパスワードを変更する必要がある。
- **0xC0000225**：`STATUS_NOT_FOUND`。このコードだけでは、システムの不具合か攻撃かを特定できない。
- **0xC000015B**：要求されたログオンの種類は、このアカウントに許可されていない。<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>イベントID 4616：

- **時刻の変更**：システム時刻が変更された。多くのイベントは通常の時刻サービスによる補正を反映しているため、改ざんと判断する前に、実行者と時刻ソースを照合する。<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>イベントID 12、13、1074、6005、6006、6008、6009：

- **電源とサービスの状況**：イベント12はOSの起動、13はOSのシャットダウン、1074は計画されたシャットダウンまたは再起動、6008は予期しないシャットダウンを記録し、6009は起動時のWindowsバージョンを記録する。イベント6005と6006は、それぞれイベントログサービスの開始と停止を示す。これら自体はOSの起動やシャットダウンの証拠ではない。<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>イベントID 1102：

- **ログの削除**：イベント1102はセキュリティ監査ログが消去されたことを記録する。このイベントだけで意図を決めつけず、実行者と前後のイベントを調査する。<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USBデバイス追跡のイベントID：

- **20001 / 20003**：初回使用やインストールのアクティビティを特定するのに役立つ`UserPnp`のデバイスインストールイベント。
- **10000 / 10100**：デバイスのアクティビティに伴って発生する場合がある`DriverFrameworks-UserMode`のイベント。
- **イベントID 112**：挿入に関連するタイムスタンプの把握に役立つ`DeviceSetupManager/Admin`のアクティビティ。
- プロバイダー、チャネル、イベントの意味はWindowsのバージョンによって異なる。意味を判断する前に、プロバイダー名とイベントのペイロードを確認する。<sup>[[59]](#references)</sup>

ログオンの種類と、それに関連する認証情報の例については、[Altered Securityの詳細ガイド](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)を参照してください。<sup>[[60]](#references)</sup>

ログオンの種類、状態、サブステータス、送信元アドレス、プロセスの各フィールドなどのイベント詳細は、イベント ID 4625 の状況把握に役立ちます。状態コードや繰り返される失敗パターンは調査の手掛かりであり、結論ではありません。<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows イベントの復元

イベントログは通常、循環方式で記録されるため、ロガーによって上書きされたレコードは復元できない場合があります。稼働中のシステムを操作する前に、フォレンジックイメージまたは作業用コピーを保存してください。対象の`.evtx`データにツールのバージョンが対応していることを確認したうえで、**Bulk_extractor**などの検証済みパーサーまたはカーバーを使用し、イベントを復元しようというだけの理由で、稼働中のシステムのプラグを抜かないでください。<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Windows イベントを使った一般的な攻撃の特定

実用的なイベント ID のリファレンスについては、既存の[Red Team Recipe](https://redteamrecipe.com/event-codes/)へのリンクを参照し、その例を上記のプロバイダーのドキュメントと照らし合わせて検証してください。

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>ブルートフォース攻撃

繰り返されるイベント ID 4625 の失敗を、その後の 4624 の成功、ログオンの種類、状態、送信元、アカウントの状況と関連付けてください。この一連の動きは調査の指標であり、攻撃の証拠ではありません。<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>時刻の変更

イベント ID 4616 はシステム時刻の変更を記録するため、タイムライン分析を複雑にすることがあります。時刻サービスの記録やホストの証拠と照合してください。<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB デバイスの追跡

USB のイベント ID はプロバイダー固有です。`UserPnp` 20001/20003、`DriverFrameworks-UserMode` 10000/10100、`DeviceSetupManager/Admin` 112 を SetupAPI およびレジストリの痕跡と関連付けてください。<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>システム電源イベント

OS の起動、シャットダウン、再起動、予期しない電源断の状況把握には 12/13/1074/6008/6009 を使用してください。6005/6006 はイベントログサービスの開始／停止を示します。<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>ログの削除

セキュリティイベント ID 1102 はセキュリティ監査ログが消去されたことを記録します。実行したアカウントおよびプロセスと関連付けて調査してください。<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Windows のプラグアンドプレイのクリーンアップ](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Windows の一般的なプロセスを調査する](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Windows 10 の通知をデジタルフォレンジックの視点から見る](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Eric Zimmerman のフォレンジックツール](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier と代替データストリーム](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [ボリューム シャドウ コピー サービス](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [VSSでのレジストリのバックアップおよび復元操作](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [バックアップおよび復元用のレジストリキー](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [AutoRecoverの保存場所に関するWordのパフォーマンス問題](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [インシデント対応ガイドブック](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: シェルリンクのバイナリファイル形式](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTPフォレンジック: データ持ち出しの痕跡を特定する](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [SetupAPIデバイス インストール ログ エントリ](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryIDと関連する型](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Outlookデータファイルを検索して転送する](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [キャッシュ Exchange モードを有効にする](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [一部のアイテムのみが同期される](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Outlookデータファイルのサイズ制限を構成する](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [プロファイル - Thunderbirdがユーザーデータを保存する場所](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbirdのアカウント設定とmboxディレクトリ](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCacheインターフェイス](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Thumbs Viewer](https://thumbsviewer.github.io)
- [33] [Thumbcache Viewer](https://thumbcacheviewer.github.io)
- [34] [レジストリハイブ](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [RegBackにバックアップされないシステムレジストリ](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Windowsレジストリの復元](https://www.mitec.cz/wrr.html)
- [38] [レジストリをリモート編集する](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [パスワードの技術概要](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetchの証拠](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [イベントログファイル形式](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Eventlogレジストリキー](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [TimeCreatedイベントプロパティ](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [イベント4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [イベント4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [イベント4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [イベント4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [イベント4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: NTSTATUS値](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [イベント 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [システムイベントログを使用して予期しない再起動をトラブルシューティングする](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [処理中のシャットダウンをトラブルシューティングする](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Windows 10のUSBストレージデバイスのフォレンジック](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Windowsログオンの種類を徹底解説](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [イベントログエクスプローラー](https://eventlogxp.com)
- [62] [イベント 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [バックグラウンドアクティビティモデレーター](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [レジストリ - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [Outlookデスクトップでクイック印刷を使用するとPDF添付ファイルが印刷されなくなる](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Windowsレジストリファイル](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Kernel PST ビューアー](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Kernel OSTビューアー](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [更新中に削除したアプリが復元されないようにする](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT：FTKおよびRegistry Viewerのテスト結果](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [インストール済みサービスのデータベース](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [タスク](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [タスクスケジューラサービスを利用できないというエラーでスケジュールされたタスクが失敗する](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Windows Mailデータベースの操作](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322：インターネットメッセージ形式](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Windowsクライアント向けRecallを管理する](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [そのWindowsメモ帳のウィンドウ、本当に空ですか？](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [メモ帳の状態ライブラリとWindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Windowsの痕跡を探る：メモ帳ファイル](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Windowsメモ帳のMarkdownサポート](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
