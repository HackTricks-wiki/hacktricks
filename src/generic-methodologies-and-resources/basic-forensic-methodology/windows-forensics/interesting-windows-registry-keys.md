# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>興味深い Windows レジストリキー

{{#include ../../../banners/hacktricks-training.md}}

Windows レジストリハイブは、_何が起きたのか？_ から _どのユーザーが、いつ、どこから？_ へと調査を進める最速の手段の一つです。稼働中のシステムを分析する場合は`CurrentControlSet`を使用します。オフラインのハイブを分析する場合は、`ControlSet001`を固定で指定するのではなく、まずどの`ControlSet00x`が有効だったかを特定します。

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows のバージョンと所有者情報

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`：Windows のエディション／ビルド、インストール時刻、登録所有者、製品名、その他のビルドメタデータ。
- `SYSTEM\Select`：`Current`、`Default`、`LastKnownGood`を、システムが使用する実際の`ControlSet00x`の値に対応付けます。

### <span class="translation-source-anchor" id="computer-name"></span>コンピューター名

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`：現在のホスト名。

### <span class="translation-source-anchor" id="time-zone-setting"></span>タイムゾーン設定

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`：設定されたタイムゾーンと、夏時間関連の値。

### <span class="translation-source-anchor" id="access-time-tracking"></span>アクセス時刻の追跡

- `SYSTEM\CurrentControlSet\Control\FileSystem`：`NtfsDisableLastAccessUpdate`は、NTFS の最終アクセス時刻が更新されているかどうかを示します。
- 有効にするには、次を実行します：`fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>シャットダウンの詳細

- `SYSTEM\CurrentControlSet\Control\Windows`：最後にシャットダウンした時刻。
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`：古いシステムでは、シャットダウンカウンターも確認できる場合があります。

### <span class="translation-source-anchor" id="network-configuration"></span>ネットワーク構成

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`：インターフェイスの IP、DHCP リース、ゲートウェイ、DNS データ。<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`：ネットワークプロファイル名／SSIDと、初回および最終接続時刻。
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}`および`...\Unmanaged\{GUID}`：ゲートウェイの MAC アドレスや DNS サフィックスなど、プロファイルの関連付けデータ。
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`：ホストが公開しているローカル共有フォルダー。

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>リモートアクセスとネットワーク共有の履歴

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`：送信 RDP の MRU リスト（`MRU0`..`MRU9`）。<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`：ホストごとの送信 RDP 履歴。サブキーには通常`UsernameHint`が保存され、キーの`LastWrite`時刻は調査の手掛かりとして役立ちます。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`：特定のユーザーに紐付いた、割り当て済みネットワークドライブ、UNC 共有、リムーバブルメディアのマウントポイント。

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>自動起動プログラムとスケジュールされた永続化

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>`および`...\Tasks\{GUID}`：スケジュールされたタスクのメタデータ。ここにタスクが存在するのに`SD`値が`Tree\<TaskName>`にない場合は、Tarrask型の隠蔽されたタスク改ざんを疑い、`C:\Windows\System32\Tasks\<TaskName>`と照合してください。

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>検索、入力したパス、MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`：エクスプローラーの検索語句。<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`：エクスプローラーで手動入力したパス。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`：直近26件の`Win + R`コマンド。`MRUList`に順序が保持されます。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`：最近開いたドキュメントとフォルダー。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`：Officeの最近使ったファイル。

### <span class="translation-source-anchor" id="user-activity-tracking"></span>ユーザーアクティビティの追跡

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`：GUI経由の実行履歴。値名はROT13でエンコードされ、バイナリデータには実行回数と最終実行時刻が含まれます。<sup>[[1]](#references)</sup>
- `UserAssist`は強力な補足証拠として扱い、単独で判断しないでください。主にエクスプローラーから起動されたアプリや`.lnk`ファイルを追跡するため、コマンドラインやサービスによる実行を見逃すことがあります。Windows 10以降では、エントリがあってもプロセスが完全に実行されたとは限りません。
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}`および`SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`：SIDの帰属情報と最終実行時刻を含む、Windows 10/11の最新の実行痕跡。これらはローカルで実行されたバイナリの調査に特に役立ちますが、古いエントリはすぐに消えることがあり、ネットワーク共有やリムーバブルメディアからの実行は信頼性が低くなります。
- Prefetch、Amcache、ShimCache、SRUMなど、より広範な実行アーティファクトについては、メインの[Windowsフォレンジック概要](./#programs-executed)を参照してください。

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

- Shellbagsは`NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`と`UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`の両方に保存されます。<sup>[[1]](#references)</sup>
- `NTUSER.DAT`のエントリはUNC/ネットワークの参照履歴に特に役立ちます。一方、Windows Vista以降では、ローカルまたはリムーバブルフォルダーのshellbagは通常`UsrClass.dat`に保存されます。
- フォルダーが削除された後でも、フォルダーの存在や移動履歴、フォルダー表示設定が分かる場合があります。アーカイブファイルへのエクスプローラーのようなアクセスも、shellbagの痕跡を残すことがあります。<sup>[[1]](#references)</sup>
- すべてのshellbagがフォルダーへのアクセス成功を示すわけではないため、LNK、ジャンプリスト、タイムスタンプ、またはボリュームのマッピングと照合してください。
- 解析には **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** または**SBECmd**を使用してください。

### <span class="translation-source-anchor" id="usb-information"></span>USB情報

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`：USB大容量記憶装置の主要なインベントリ（ベンダー、製品、リビジョン、シリアル番号/デバイスインスタンス）。
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`：ストレージ以外のデバイスを含む、より広範なUSBデバイスのインベントリ。
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`：最近のWindows 10/11ビルドでは、デバイスごとのライフサイクルタイムスタンプ（インストール、初回インストール、最終接続、最終取り外しなど）を確認する重要な場所です。<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`：ボリュームとデバイス識別子をドライブ文字／ボリューム GUID に対応付けます。特定のドライブ文字について残るのは、最後のマッピングのみの場合があります。
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`：ボリュームのシリアル番号や以前のメディアのメタデータを調べる際に役立つ手掛かりです。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`：ユーザー固有のドライブ文字および共有へのアクセス履歴。<sup>[[2]](#references)</sup>
- MTP/PTP 経由で接続された最新のスマートフォンやタブレットは、`USBSTOR` に**表示されない**場合があります。`HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` と `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices` も確認してください。<sup>[[2]](#references)</sup>
- デバイスをユーザーに結び付けるには、デバイスまたはボリュームの識別子から、シェルバッグ、LNK、ジャンプリスト、`RecentDocs`、`MountPoints2` などのユーザーごとのアーティファクトをたどります。<sup>[[2]](#references)</sup>

プロバイダー固有のログレコードとの相関については、[USB デバイス追跡イベント](windows-event-logs.md#eventids-for-usb-device-tracking)を参照してください。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Windows レジストリ・フォレンジックのチートシート 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Windows 10 および 11 における USB デバイス・フォレンジック - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
