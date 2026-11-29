# <span class="translation-source-anchor" id="興味深い-windows-registry-キー"></span><span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>興味深い Windows レジストリキー

{{#include ../../../banners/hacktricks-training.md}}

Windows のレジストリハイブは、_何が起きたのか？_ から _どのユーザーが、いつ、どこから？_ へと調査を進めるための最も手早い手段の一つです。稼働中のシステムを分析する場合は `CurrentControlSet` を優先します。オフラインでハイブを分析する場合は、`ControlSet001` を決め打ちせず、最初にどの `ControlSet00x` がアクティブだったかを特定します。

### <span class="translation-source-anchor" id="windows-のバージョンと所有者情報"></span><span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows のバージョンと所有者の情報

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: Windows のエディションとビルド、インストール時刻、登録所有者、製品名、その他のビルドメタデータ。
- `SYSTEM\Select`: `Current`、`Default`、`LastKnownGood` を、システムで使用される実際の `ControlSet00x` の値に対応付けます。

### <span class="translation-source-anchor" id="computer-name"></span>コンピューター名

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: 現在のホスト名。

### <span class="translation-source-anchor" id="タイムゾーン設定"></span><span class="translation-source-anchor" id="time-zone-setting"></span>タイムゾーンの設定

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: 設定されたタイムゾーンと夏時間に関連する値。

### <span class="translation-source-anchor" id="アクセス時刻の追跡"></span><span class="translation-source-anchor" id="access-time-tracking"></span>アクセス時刻の記録

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` は、NTFS の最終アクセス時刻が更新されているかどうかを示します。
- 更新を有効にするには、`fsutil behavior set disablelastaccess 0` を使用します。

### <span class="translation-source-anchor" id="shutdown-details"></span>シャットダウンの詳細

- `SYSTEM\CurrentControlSet\Control\Windows`: 最後のシャットダウン時刻。
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: 古いシステムでは、シャットダウンのカウンターが記録されている場合もあります。

### <span class="translation-source-anchor" id="network-configuration"></span>ネットワーク設定

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: インターフェースの IP アドレス、DHCP リース、ゲートウェイ、DNS のデータ。<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: ネットワークプロファイル名や SSID、および最初と最後の接続時刻。
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` と `...\Unmanaged\{GUID}`: ゲートウェイの MAC アドレスや DNS サフィックスなど、プロファイルを関連付けるためのデータ。
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: ホストが公開しているローカル共有フォルダー。

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>リモートアクセスとネットワーク共有の履歴

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: 外向き RDP 接続の MRU リスト（`MRU0`..`MRU9`）。<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: 接続先ホストごとの外向き RDP 接続履歴。サブキーには通常 `UsernameHint` が格納され、キーの `LastWrite` 時刻は調査を進めるうえで有用です。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: 特定のユーザーに紐づく、マッピングされたネットワークドライブ、UNC 共有、リムーバブルメディアのマウントポイント。

### <span class="translation-source-anchor" id="自動起動するプログラムとスケジュールされた永続化"></span><span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>自動起動するプログラムとスケジュールタスクによる永続化

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` と `...\Tasks\{GUID}`: スケジュールタスクのメタデータ。ここにタスクが存在する一方で `Tree\<TaskName>` に `SD` 値がない場合は、Tarrask 型のタスク隠蔽を目的とした改ざんを疑い、`C:\Windows\System32\Tasks\<TaskName>` と照合します。

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>検索、入力されたパス、MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: エクスプローラーでの検索語句。<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: エクスプローラーに手入力されたパス。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: 直近の 26 件の `Win + R` コマンド。`MRUList` にその順序が保持されます。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: 最近開いたドキュメントとフォルダー。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: Office で最近使用したファイル。

### <span class="translation-source-anchor" id="ユーザーアクティビティの追跡"></span><span class="translation-source-anchor" id="user-activity-tracking"></span>ユーザーの操作履歴

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: GUI からの実行履歴。値の名前は ROT13 でエンコードされており、バイナリデータには実行回数と最終実行時刻が含まれます。<sup>[[1]](#references)</sup>
- `UserAssist` は単独で結論を出す根拠ではなく、強力な補強証拠として扱います。主にエクスプローラー経由で起動されたアプリや `.lnk` ファイルを記録するため、コマンドラインやサービスからの実行は記録されないことがあります。Windows 10 以降では、一部のエントリはプロセスが最後まで実行されたことを必ずしも意味しません。
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` と `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: SID への紐付けと最終実行時刻を含む、最近の Windows 10/11 の実行痕跡。ローカルで実行されたバイナリの調査に特に有用ですが、古いエントリは比較的早く消えることがあり、ネットワーク共有やリムーバブルメディアからの実行については信頼性が低くなります。
- Prefetch、Amcache、ShimCache、SRUM など、より幅広い実行アーティファクトについては、[Windows フォレンジックの概要](./#programs-executed)を参照してください。

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

- Shellbag は、`NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` と `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` の両方に保存されます。<sup>[[1]](#references)</sup>
- `NTUSER.DAT` のエントリは UNC やネットワーク上のフォルダーの閲覧履歴に特に有用です。一方、Windows Vista 以降では、ローカルおよびリムーバブルメディア上のフォルダーの Shellbag は通常 `UsrClass.dat` に保存されます。
- フォルダーが削除された後でも、フォルダーの存在、アクセスの経路、フォルダー表示の設定を示すことがあります。エクスプローラーと同様の方法でアーカイブファイルにアクセスした場合も、Shellbag の痕跡が残ることがあります。<sup>[[1]](#references)</sup>
- すべての Shellbag がフォルダーへのアクセス成功を証明するわけではないため、LNK、Jump List、タイムスタンプ、ボリュームのマッピングと照合してください。
- 解析には **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** または **SBECmd** を使用します。

### <span class="translation-source-anchor" id="usb-information"></span>USB 情報

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: USB 大容量記憶装置の主要な一覧情報（ベンダー、製品、リビジョン、シリアル番号やデバイスインスタンス）。
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: ストレージ以外のデバイスも含む、より広範な USB デバイスの一覧情報。
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: 最近の Windows 10/11 ビルドでは、インストール、初回インストール、最後の接続、最後の取り外しなど、デバイスごとのライフサイクルに関するタイムスタンプを調べるうえで非常に重要な場所です。<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: ボリュームとデバイス識別子を、ドライブ文字やボリューム GUID に対応付けます。特定のドライブ文字については、最後の対応関係だけが残っている場合があります。
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: ボリュームのシリアル番号や過去のメディアのメタデータを調べるうえで有用です。
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: ユーザーごとのドライブ文字と共有へのアクセス履歴。<sup>[[2]](#references)</sup>
- MTP/PTP 経由で接続された最近のスマートフォンやタブレットは、`USBSTOR` に表示され**ない**場合があります。`HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` と `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices` も確認してください。<sup>[[2]](#references)</sup>
- デバイスとユーザーを結び付けるには、デバイスやボリュームの識別子を起点に、Shellbag、LNK、Jump List、`RecentDocs`、`MountPoints2` など、ユーザーごとのアーティファクトを調べます。<sup>[[2]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Windows レジストリフォレンジックのチートシート 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Windows 10 および 11 における USB デバイスフォレンジック - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
