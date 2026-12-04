# <span class="translation-source-anchor" id="anti-forensic-techniques"></span>アンチフォレンジック技術

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="timestamps"></span>タイムスタンプ

攻撃者は、検出を回避するために**ファイルのタイムスタンプを変更する**ことに関心を持つ場合があります。\
タイムスタンプは、MFT 内の属性 `$STANDARD_INFORMATION` \_\_ および \_\_ `$FILE_NAME` にあります。

どちらの属性にも4つのタイムスタンプがあります。**変更**、**アクセス**、**作成**、および **MFT レジストリの変更**（MACE または MACB）です。

**Windows エクスプローラー**やその他のツールには、**`$STANDARD_INFORMATION`** の情報が表示されます。

### <span class="translation-source-anchor" id="timestomp---anti-forensic-tool"></span>TimeStomp - アンチフォレンジックツール

このツールは **変更**します。**`$STANDARD_INFORMATION`** 内のタイムスタンプ情報を **ただし**、**変更しません**。**`$FILE_NAME`** 内の情報は。そのため、**不審な** **アクティビティ**を**特定**できます。

### Usnjrnl

**USN ジャーナル**（Update Sequence Number Journal）は、ボリュームの変更を追跡する NTFS（Windows NT ファイルシステム）の機能です。[**UsnJrnl2Csv**](https://github.com/jschicht/UsnJrnl2Csv) ツールを使用すると、これらの変更を調査できます。

![TimeStomp - アンチフォレンジックツール - Usnjrnl：USN ジャーナル（Update Sequence Number Journal）は、ボリュームの変更を追跡する NTFS（Windows NT ファイルシステム）の機能です。...](<../../images/image (801).png>)

前の画像は、**ツール**が表示した**出力**です。ファイルに**いくつかの変更が加えられた**ことを確認できます。

### $LogFile

[先行書き込みログ](https://en.wikipedia.org/wiki/Write-ahead_logging)と呼ばれるプロセスで**ファイルシステムへのすべてのメタデータ変更が記録されます**。記録されたメタデータは、NTFS ファイルシステムのルートディレクトリにある `**$LogFile**` という名前のファイルに保存されます。[LogFileParser](https://github.com/jschicht/LogFileParser) などのツールを使って、このファイルを解析し、変更を特定できます。

![Usnjrnl - $LogFile：ファイルシステムに対するすべてのメタデータの変更は、先行書き込みログと呼ばれるプロセスで記録されます。記録されたメタデータは、ルートディレクトリにある $LogFile という名前のファイルに保存されます...](<../../images/image (137).png>)

再び、ツールの出力から**いくつかの変更が加えられた**ことを確認できます。

同じツールを使って、**タイムスタンプがどの時刻に変更されたか**を特定できます。

![Usnjrnl - $LogFile：同じツールを使って、タイムスタンプがどの時刻に変更されたかを特定できます](<../../images/image (1089).png>)

- CTIME：ファイルの作成時刻
- ATIME：ファイルの変更時刻
- MTIME: ファイルのMFTレジストリ変更時刻
- RTIME: ファイルのアクセス時刻

### <span class="translation-source-anchor" id="standard_information-and-file_name-comparison"></span>`$STANDARD_INFORMATION`と`$FILE_NAME`の比較

疑わしい変更済みファイルを特定するもう一つの方法は、両方の属性の時刻を比較して**不一致**を探すことです。

### <span class="translation-source-anchor" id="nanoseconds"></span>ナノ秒

**NTFS**のタイムスタンプの**精度**は**100ナノ秒**です。そのため、2010-10-10 10:10:**00.000:0000のようなタイムスタンプを持つファイルは非常に疑わしい**です。

### <span class="translation-source-anchor" id="setmace---anti-forensic-tool"></span>SetMace - アンチフォレンジックツール

このツールは、`$STARNDAR_INFORMATION`と`$FILE_NAME`の両方の属性を変更できます。ただし、Windows Vista以降では、この情報を変更するには稼働中のOSが必要です。

## <span class="translation-source-anchor" id="data-hiding"></span>データの隠蔽

NFTSはクラスターと最小情報サイズを使用します。つまり、ファイルがクラスターとその半分を占有した場合、**残りの半分はファイルが削除されるまで使われません**。そのため、**このスラック領域にデータを隠す**ことが可能です。

slackerのように、この「隠された」領域にデータを隠せるツールがあります。ただし、`$logfile`と`$usnjrnl`を分析すれば、データが追加されたことが分かる場合があります。

![SetMace - アンチフォレンジックツール - データの隠蔽: slackerのように、この「隠された」領域にデータを隠せるツールがあります。ただし、$logfileと$usnjrnlを分析すれば、次のようなことが分かる場合があります...](<../../images/image (1060).png>)

その後、FTK Imagerなどのツールを使ってスラック領域を取得できます。この種のツールでは、難読化または暗号化された内容が保存されることもあるので注意してください。

## UsbKill

これは、USBポートに何らかの変更が検出されると**コンピューターをシャットダウンする**ツールです。\
これを発見するには、実行中のプロセスを調べ、**実行中の各Pythonスクリプトを確認**します。

## <span class="translation-source-anchor" id="live-linux-distributions"></span>ライブLinuxディストリビューション

これらのディストリビューションは**RAM上で実行**されます。検出できるのは、**NTFSファイルシステムが書き込み権限付きでマウントされている場合**に限られます。読み取り権限のみでマウントされている場合、侵入を検出することはできません。

## <span class="translation-source-anchor" id="secure-deletion"></span>安全な削除

[https://github.com/Claudio-C/awesome-data-sanitization](https://github.com/Claudio-C/awesome-data-sanitization)

### <span class="translation-source-anchor" id="delayed-windows-self-deletion"></span>Windowsによる遅延自己削除

Windowsの実行中イメージは、プロセスがアクティブな間、ロックされている場合があります。プロセスは削除処理を子プロセスの`cmd.exe`に引き継ぎ、タイマーとして`choice`を使い、シェルが`del`に到達する前に終了できます。遅延を設けることで、元のプロセスがイメージハンドルを解放できます。パスにスペースが含まれる場合は、フルパスを引用符で囲む必要があります。<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

```cmd
cmd.exe /C choice /C Y /N /D Y /T 6 ^>nul ^& Del /F /Q "<full-path-of-current-executable>"
```

この文字列を別の対話型`cmd`プロンプトから入力するのではなく、`cmd.exe`への引数として直接渡す場合は、`^&`の代わりに`&`を使い、`^>nul`の代わりに`>nul`を使います。これによりディレクトリエントリは削除されますが、**安全な消去ではなく**、実行履歴、タスク、ファイルシステムジャーナル、その他のフォレンジック痕跡も削除されません。コマンドラインに`cmd.exe`の短時間だけ存在する子プロセスを探します。コマンドラインに`choice /T`、`Del`、および親プロセスのイメージパスが含まれているものです。<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="windows-configuration"></span>Windowsの設定

フォレンジック調査を大幅に困難にするために、Windowsの複数のログ記録方法を無効にできます。

### <span class="translation-source-anchor" id="disable-timestamps---userassist"></span>タイムスタンプを無効にする - UserAssist

これは、ユーザーが各実行ファイルを実行した日時を記録するレジストリキーです。

UserAssistを無効にするには、次の2つの手順が必要です。

1. UserAssistを無効にすることを示すため、2つのレジストリキー`HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackProgs`と`HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackEnabled`をどちらもゼロに設定します。
2. `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\<hash>`のようなレジストリサブツリーを削除します。

### <span class="translation-source-anchor" id="disable-timestamps---prefetch"></span>タイムスタンプを無効にする - Prefetch

Windowsシステムのパフォーマンス向上を目的として、実行されたアプリケーションの情報が保存されます。ただし、これはフォレンジックにも役立ちます。

- `regedit`を実行します
- ファイルパス`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SessionManager\Memory Management\PrefetchParameters`を選択します
- `EnablePrefetcher`と`EnableSuperfetch`の両方を右クリックします
- それぞれで「変更」を選択し、値を1（または3）から0に変更します
- 再起動します

### <span class="translation-source-anchor" id="disable-timestamps---last-access-time"></span>タイムスタンプを無効にする - 最終アクセス時刻

Windows NTサーバー上のNTFSボリュームからフォルダーを開くたびに、システムは**一覧表示された各フォルダーのタイムスタンプフィールドを更新**します。このフィールドは最終アクセス時刻と呼ばれます。頻繁に使用されるNTFSボリュームでは、これがパフォーマンスに影響することがあります。

1. レジストリエディター（Regedit.exe）を開きます。
2. `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem`に移動します。
3. `NtfsDisableLastAccessUpdate`を探します。存在しない場合は、このDWORDを追加して値を1に設定すると、この処理が無効になります。
4. レジストリエディターを閉じ、サーバーを再起動します。

### <span class="translation-source-anchor" id="delete-usb-history"></span>USB履歴を削除する

すべての**USBデバイスエントリ**は、Windowsレジストリの**USBSTOR**レジストリキーに保存されています。このキーには、USBデバイスをPCまたはノートパソコンに接続するたびに作成されるサブキーが含まれています。このキーはここにあります：H`KEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR`。これを**削除すると**、USBの履歴が削除されます。\
削除されたことを確認する（および削除する）には、[**USBDeview**](https://www.nirsoft.net/utils/usb_devices_view.html)も使用できます。

USBに関する情報を保存するもう1つのファイルは、`C:\Windows\INF`内にある`setupapi.dev.log`です。このファイルも削除してください。

### <span class="translation-source-anchor" id="disable-shadow-copies"></span>シャドウコピーを無効にする

`vssadmin list shadowstorage`でシャドウコピーを**一覧表示**する\
`vssadmin delete shadow`を実行してシャドウコピーを**削除**する

[https://www.ubackup.com/windows-10/how-to-delete-shadow-copies-windows-10-5740.html](https://www.ubackup.com/windows-10/how-to-delete-shadow-copies-windows-10-5740.html)で提案されている手順に従って、GUIから削除することもできます。

シャドウコピーを無効にする[手順はこちら](https://support.waters.com/KB_Inf/Other/WKB15560_How_to_disable_Volume_Shadow_Copy_Service_VSS_in_Windows)：

1. Windowsのスタートボタンをクリックした後、テキスト検索ボックスに「services」と入力して、サービスプログラムを開きます。
2. 一覧から「Volume Shadow Copy」を見つけて選択し、右クリックして「プロパティ」を開きます。
3. 「スタートアップの種類」のドロップダウンメニューから「無効」を選択し、「適用」、「OK」の順にクリックして変更を確定します。

レジストリで、シャドウコピーの対象となるファイルの設定を変更することもできます`HKLM\SYSTEM\CurrentControlSet\Control\BackupRestore\FilesNotToSnapshot`

### <span class="translation-source-anchor" id="overwrite-deleted-files"></span>削除済みファイルを上書きする

- **Windowsのツール**を使用できます：`cipher /w:C`を実行すると、Cドライブ内の空き領域にあるデータが消去されます。
- [**Eraser**](https://eraser.heidi.ie)などのツールも使用できます。

### <span class="translation-source-anchor" id="delete-windows-event-logs"></span>Windowsイベントログを削除する

- Windows + R --> eventvwr.msc --> 「Windowsログ」を展開 --> 各カテゴリを右クリックして「ログの消去」を選択
- `for /F "tokens=*" %1 in ('wevtutil.exe el') DO wevtutil.exe cl "%1"`
- `Get-EventLog -LogName * | ForEach { Clear-EventLog $_.Log }`

### <span class="translation-source-anchor" id="disable-windows-event-logs"></span>Windowsイベントログを無効にする

- `reg add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\eventlog' /v Start /t REG_DWORD /d 4 /f`
- サービスの項目で「Windows Event Log」サービスを無効にします。
- `WEvtUtil.exec clear-log`または`WEvtUtil.exe cl`

### <span class="translation-source-anchor" id="disable-usnjrnl"></span>$UsnJrnlを無効にする

- `fsutil usn deletejournal /d c:`

---

## <span class="translation-source-anchor" id="advanced-logging--trace-tampering-2023-2025"></span>高度なログ記録とトレースの改ざん（2023～2025年）

### <span class="translation-source-anchor" id="powershell-scriptblockmodule-logging"></span>PowerShellのスクリプトブロック／モジュールのログ記録

最近のWindows 10/11およびWindows Serverのバージョンでは、
`Microsoft-Windows-PowerShell/Operational`（イベント4104/4105/4106）に**詳細なPowerShellフォレンジックアーティファクト**が保存されます。  
攻撃者はそれらをリアルタイムで無効化または消去できます：

```powershell
# Turn OFF ScriptBlock & Module logging (registry persistence)
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\PowerShell\\3\\PowerShellEngine" \
                 -Name EnableScriptBlockLogging -Value 0 -PropertyType DWord -Force
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging" \
                 -Name EnableModuleLogging -Value 0 -PropertyType DWord -Force

# In-memory wipe of recent PowerShell logs
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' |
  Remove-WinEvent               # requires admin & Win11 23H2+
```

防御側は、これらのレジストリキーへの変更や、大量のPowerShellイベントの削除を監視する必要があります。

### <span class="translation-source-anchor" id="etw-event-tracing-for-windows-patch"></span>ETW（Windowsイベントトレーシング）のパッチ

エンドポイントセキュリティ製品はETWに大きく依存しています。2024年に広まった回避手法の1つは、メモリ上の`ntdll!EtwEventWrite`/`EtwEventWriteFull`を
パッチし、ETW呼び出しがすべてイベントを出力せずに`STATUS_SUCCESS`
を返すようにする方法です。<sup>[[5]](#references)</sup>

```c
// 0xC3 = RET on x64
unsigned char patch[1] = { 0xC3 };
WriteProcessMemory(GetCurrentProcess(),
                   GetProcAddress(GetModuleHandleA("ntdll.dll"), "EtwEventWrite"),
                   patch, sizeof(patch), NULL);
```

公開されているPoC（例: `EtwTiSwallow`）は、同じ手法をPowerShellまたはC++で実装しています。  
パッチは**プロセス内に限定**されるため、別のプロセス内で動作するEDRは検知できない可能性があります。<sup>[[5]](#references)</sup>
検知方法: メモリ上の`ntdll`とディスク上のものを比較するか、ユーザーモードに入る前にフックします。

### <span class="translation-source-anchor" id="alternate-data-streams-ads-revival"></span>代替データストリーム（ADS）の復活

2023年のマルウェアキャンペーン（例: **FIN12**のローダー）では、従来型スキャナーの目を逃れるため、第2段階のバイナリをADS内に
配置する事例が確認されています。

```cmd
rem Hide cobalt.bin inside an ADS of a PDF
type cobalt.bin > report.pdf:win32res.dll
rem Execute directly
wmic process call create "cmd /c report.pdf:win32res.dll"
```

`dir /R`、`Get-Item -Stream *`、またはSysinternalsの`streams64.exe`でストリームを列挙できます。
ホストファイルをFAT/exFATにコピーしたり、SMB経由でコピーしたりすると、隠しストリームは失われます。これは、調査担当者がペイロードを復元するために利用できます。


### <span class="translation-source-anchor" id="byovd--aukill-2023"></span>BYOVDと「AuKill」（2023年）

Bring-Your-Own-Vulnerable-Driver（脆弱なドライバーの持ち込み）は、ランサムウェア侵入における**フォレンジック対策**として、今では日常的に使われています。  
オープンソースツールの**AuKill**は、署名済みだが脆弱なドライバー（`procexp152.sys`）を読み込み、暗号化とログ破壊**の前に**、EDRおよびフォレンジックセンサーを一時停止または終了させます。<sup>[[1]](#references)</sup>

```cmd
AuKill.exe -e "C:\\Program Files\\Windows Defender\\MsMpEng.exe"
AuKill.exe -k CrowdStrike
```

その後ドライバーは削除され、痕跡はほとんど残りません。<sup>[[1]](#references)</sup>  
対策: Microsoftの脆弱なドライバーのブロックリスト（HVCI/SAC）を有効にし、ユーザーが書き込み可能なパスからのカーネルサービス作成をアラート対象にします。


---

## <span class="translation-source-anchor" id="linux-anti-forensics-self-patching-and-cloud-c2-20232025"></span>Linuxのフォレンジック対策: 自己パッチ適用とクラウドC2（2023～2025年）

### <span class="translation-source-anchor" id="selfpatching-compromised-services-to-reduce-detection-linux"></span>検知を減らすために侵害したサービスへ自己パッチを適用（Linux）
攻撃者は、再侵害を防ぎ、脆弱性ベースの検知を抑えるため、サービスの悪用直後にそのサービスへ「自己パッチ」を適用するケースが増えています。その方法は、脆弱なコンポーネントを最新の正規アップストリームバイナリ/JARに置き換えることです。これにより、永続化とC2を維持したまま、スキャナーにはホストがパッチ適用済みと報告されます。<sup>[[3]](#references)</sup>

例: Apache ActiveMQ OpenWire RCE（CVE‑2023‑46604）。<sup>[[3]](#references)[[4]](#references)</sup>
- 侵害後、攻撃者はMaven Central（repo1.maven.org）から正規のJARを取得し、ActiveMQのインストール先にある脆弱なJARを削除して、ブローカーを再起動しました。
- これにより、初期のRCEは塞がれましたが、他の侵入口（cron、SSH設定の変更、独立したC2インプラント）は維持されました。

運用例（説明用）
```bash
# ActiveMQ install root (adjust as needed)
AMQ_DIR=/opt/activemq
cd "$AMQ_DIR"/lib

# Fetch patched JARs from Maven Central (versions as appropriate)
curl -fsSL -O https://repo1.maven.org/maven2/org/apache/activemq/activemq-client/5.18.3/activemq-client-5.18.3.jar
curl -fsSL -O https://repo1.maven.org/maven2/org/apache/activemq/activemq-openwire-legacy/5.18.3/activemq-openwire-legacy-5.18.3.jar

# Remove vulnerable files and ensure the service uses the patched ones
rm -f activemq-client-5.18.2.jar activemq-openwire-legacy-5.18.2.jar || true
ln -sf activemq-client-5.18.3.jar activemq-client.jar
ln -sf activemq-openwire-legacy-5.18.3.jar activemq-openwire-legacy.jar

# Apply changes without removing persistence
systemctl restart activemq || service activemq restart
```

フォレンジック／ハンティングのヒント
- サービスディレクトリを調べ、予定外のバイナリ/JARの置き換えがないか確認します。
  - Debian/Ubuntu: `dpkg -V activemq`を実行し、ファイルのハッシュ／パスをリポジトリミラーと比較します。
  - RHEL/CentOS: `rpm -Va 'activemq*'`
  - パッケージマネージャーの管理対象ではないJARバージョンがディスク上に存在しないか、またはシンボリックリンクが別経路で更新されていないか確認します。
- タイムライン: `find "$AMQ_DIR" -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort` ctime/mtimeと侵害期間を照合します。
- シェル履歴／プロセスのテレメトリ: 最初の悪用直後に`repo1.maven.org`または他のアーティファクトCDNへ`curl`/`wget`した証拠がないか確認します。
- 変更管理：パッチ適用済みバージョンが存在するかだけでなく、誰が、なぜ「パッチ」を適用したのかを検証する。

### <span class="translation-source-anchor" id="cloudservice-c2-with-bearer-tokens-and-antianalysis-stagers"></span>ベアラートークンを使うクラウドサービスC2と、解析対策を施したステージャー
観測された手口では、長期運用向けの複数のC2経路と、解析対策を施したパッケージングが組み合わされていた。<sup>[[3]](#references)</sup>
- サンドボックスや静的解析を妨げるための、パスワード保護されたPyInstaller ELFローダー（例：暗号化されたPYZ、`/_MEI*`への一時展開）。
  - 痕跡：`strings`で見つかる`PyInstaller`、`pyi-archive`、`PYZ-00.pyz`、`MEIPASS`など。
  - 実行時の痕跡：`/tmp/_MEI*`またはカスタムの`--runtime-tmpdir`パスへの展開。
- ハードコードされたOAuthベアラートークンを使う、Dropbox経由のC2
  - ネットワーク上の痕跡：`api.dropboxapi.com` / `content.dropboxapi.com`と`Authorization: Bearer <token>`。
  - プロキシ、NetFlow、Zeek、Suricataで、通常はファイルを同期しないサーバーワークロードからDropboxドメインへのHTTPSアウトバウンド通信を調査する。
- トンネリング（例：Cloudflare Tunnelの`cloudflared`）を介した並行／バックアップC2。一方のチャネルがブロックされても制御を維持する。
  - ホスト上のIOC：`cloudflared`のプロセス／ユニット、`~/.cloudflared/*.json`の設定、Cloudflareのエッジへの443番ポートのアウトバウンド通信。

### <span class="translation-source-anchor" id="persistence-and-hardening-rollback-to-maintain-access-linux-examples"></span>アクセス維持のための永続化と「ハードニングのロールバック」（Linuxの例）
攻撃者は、自己パッチ適用と永続的なアクセス経路を組み合わせることが多い。<sup>[[3]](#references)</sup>
- Cron/Anacron：定期実行のため、各`/etc/cron.*/`ディレクトリ内の`0anacron`スタブを編集する。
  - Hunt:
    ```bash
    for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done
    grep -R --line-number -E 'curl|wget|python|/bin/sh' /etc/cron.*/* 2>/dev/null
    ```
- SSH設定のハードニングをロールバック：rootログインを有効にし、低権限アカウントのデフォルトシェルを変更する。
  - rootログインが有効化されていないか調査する：
    ```bash
    grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config
    # flag values like "yes" or overly permissive settings
    ```
  - システムアカウント（例：`games`）で不審な対話型シェルが使われていないか調査する：
    ```bash
    awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
    ```
- 8文字のアルファベットからなるランダムな短い名前のビーコン痕跡がディスクに作成され、クラウドC2にも接続する：
  - Hunt:
    ```bash
    find / -maxdepth 3 -type f -regextype posix-extended -regex '.*/[A-Za-z]{8}$' \
      -exec stat -c '%n %s %y' {} \; 2>/dev/null | sort
    ```

防御担当者は、これらの痕跡を外部公開状況やサービスへのパッチ適用イベントと関連付け、初期侵入を隠すために使われたフォレンジック対策としての自己修復を明らかにする必要がある。

## <span class="translation-source-anchor" id="static-embedded-shell-execution"></span>静的な埋め込みシェルの実行

インタープリターとコマンド実装を埋め込んだスクリプトラッパーは、`/bin/sh`や個別のユーティリティプロセスを起動せずに、1つの実行ファイル内で対応するシェル操作を実行できる。HimitsuShellは、このようなmuslベースの静的バイナリをビルドする。[SHcラッパー](../../linux-hardening/processes-crontab-systemd-dbus/cron-and-systemd-timers.md)とは異なり、組み込みコマンドの実行にホストシェルや別のユーティリティプロセスを起動する必要がない。未対応のコマンドはシステムシェルにフォールバックできる。<sup>[[9]](#references)</sup>

これにより、シェルプロセスや子プロセスの`execve`が見えにくくなる。<sup>[[9]](#references)</sup>ラッパープロセスとそのシステムコールはカーネルトレースポイントを通じて引き続き観測可能であるため、カーネルトレースにも見えないというプロジェクトの主張を文字どおりに受け取るべきではない。<sup>[[9]](#references)[[11]](#references)</sup>

ドキュメントに記載された x86_64 ビルドでは、入力ファイルの名前を`launcher.sh`のままにして、コンパイル前にコンテナへコピーします。出力は`safeLauncher`です。<sup>[[9]](#references)</sup>

```bash
curl -LO https://github.com/HimitsuShell/Himitsu/releases/download/v2.1.0/himitsu_core_x86_64_linux_musl.tar.gz
docker load -i himitsu_core_x86_64_linux_musl.tar.gz
docker run --name himitsu_core -d -it himitsu_core
docker cp launcher.sh himitsu_core:/var/work/
docker exec himitsu_core /var/work/compile.sh
docker cp himitsu_core:/var/work/safeLauncher .
```

公開されている`compile.sh`は、スクリプトを AES-256-CTR で暗号化し、有効期限の値と中間キー／IVを AES-256-CBC で暗号化します。暗号化したファイルを`xxd -i`で C 配列に変換し、`lib.bc`と`-static -s`を使ってリンクします。最終的な暗号化キーと IV も埋め込まれているため、これは簡単な静的抽出への耐性であり、決して復元できない秘密ではありません。<sup>[[10]](#references)</sup>

デフォルトの LLVM パスは`-sobf`と`-sub`です。ビルド前に`/var/work/compile.sh`を編集すると、制御フロー平坦化（`fla`）や偽の制御フロー（`bcf`）など、ドキュメントに記載された別のオプションを有効にできます。<sup>[[9]](#references)[[10]](#references)</sup>

このラッパーに頼る前に、スクリプトとの互換性をテストしてください。このプロジェクトは POSIX シェル構文を対象としており、Bash／Zsh スクリプトは失敗する可能性があると警告しています。また、組み込みコマンド以外のコマンドはシステムシェルを呼び出すと説明しています。<sup>[[9]](#references)</sup>

平坦化された制御フローの解析については、[狭い実行スライスによる平坦化制御フローの回避](../../reversing/reversing-tools-basic-methods/#bypass-flattened-control-flow-with-a-narrow-execution-slice)を参照してください。

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Sophos X-Ops – AuKill：EDRを無効化する武器化された脆弱なドライバー（2023年3月）](https://news.sophos.com/en-us/2023/03/07/aukill-a-weaponized-vulnerable-driver-for-disabling-edr)
- [2] [Red Canary – ステルスのための EtwEventWrite のパッチ適用：検出とハンティング（2024年6月）](https://redcanary.com/blog/etw-patching-detection)
- [3] [Red Canary – 永続化のためのパッチ適用：DripDropper Linux マルウェアのクラウド内での活動](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [CVE‑2023‑46604 – Apache ActiveMQ OpenWire の RCE（NVD）](https://nvd.nist.gov/vuln/detail/CVE-2023-46604)
- [5] [.NETを隠す – ETW（Adam Chester / XPN）](https://blog.xpnsec.com/hiding-your-dotnet-etw/)
- [6] [FortiGuard Labs – 正規ソフトウェアに埋め込まれた SectopRAT の亜種を発見](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [7] [Microsoft Learn – choice コマンド](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/choice)
- [8] [Microsoft Learn – del コマンド](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/del)
- [9] [HimitsuShell README](https://github.com/HimitsuShell/HimitsuShell)
- [10] [HimitsuShell ビルドスクリプト](https://github.com/HimitsuShell/HimitsuShell/blob/main/inside_container/compile.sh)
- [11] [Linux カーネルのイベントヒストグラムとシステムコールのトレース](https://docs.kernel.org/trace/histogram.html)
