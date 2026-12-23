# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows イベントログの分析

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>ログの保存場所とビューアー

プロバイダーによっては、Windowsイベントに次の情報が含まれます。

- 発生した事象
- イベントスキーマおよびホストの時刻情報に照らして解釈する必要がある`TimeCreated`タイムスタンプ
- 関与したユーザー
- 関与したホスト（ホスト名、IPアドレス）
- アクセスされた資産（ファイル、フォルダー、プリンター、またはサービス）。<sup>[[6]](#references)</sup>

Windows Vista より前のイベントログでは、通常、`C:\Windows\System32\config` にある従来のバイナリ形式が使われていました。Vista 以降では Windows イベントログ形式が使われ、通常は `C:\Windows\System32\winevt\Logs` に保存されます。`.evtx` ファイルには、XML 形式で表示されるイベントデータが含まれています。<sup>[[3]](#references)[[4]](#references)</sup>

SYSTEM レジストリには、**`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** の下にチャネル設定が保存されます。これには、設定されたファイルパスと保持設定が含まれます。<sup>[[4]](#references)</sup>

Windows イベント ビューアー（**`eventvwr.msc`**）や、[**Event Log Explorer**](https://eventlogxp.com) などのツールで表示できます。また、[**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md) も利用できます。<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Windows セキュリティイベントログについて

Vista 以降では、Security チャネルは通常 `C:\Windows\System32\winevt\Logs\Security.evtx` に保存されます。最大サイズと保持ポリシーは設定可能です。循環ログ記録では、ファイルが上限に達すると古い記録が上書きされる場合があります。該当する監査が有効になっている場合、このチャネルには認証、ログオフ、特権、監査ポリシー、およびオブジェクトアクセスのイベントが記録されます。<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>ユーザー認証に関する主なイベント ID:

- **イベント ID 4624**：アカウントへのログオンが成功した。<sup>[[7]](#references)</sup>
- **イベント ID 4625**：アカウントへのログオンに失敗した。<sup>[[8]](#references)</sup>
- **イベント ID 4634**：ログオン セッションが終了した。<sup>[[9]](#references)</sup>
- **イベント ID 4647**：ユーザーがログオフを開始した。<sup>[[10]](#references)</sup>
- **イベント ID 4672**：新しいログオンに特別な特権が割り当てられた。システム アカウントや管理者アカウントでは一般的なため、これだけで悪意のある活動の証拠とはなりません。<sup>[[11]](#references)</sup>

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
- **CachedUnlock (13)**：キャッシュされた資格情報を使用したロック解除。<sup>[[7]](#references)[[8]](#references)</sup>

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
- **0xC000015B**：要求されたログオンの種類は、このアカウントに許可されていません。<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>イベントID 4616：

- **時刻の変更**：システム時刻が変更されました。多くのイベントは通常の時刻同期サービスによる補正を反映しているため、改ざんとみなす前に、実行者と時刻情報のソースを照合してください。<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>イベントID 12、13、1074、6005、6006、6008、6009：

- **電源とサービスの状況**：イベント12はOSの起動、13はOSのシャットダウン、1074は計画されたシャットダウンまたは再起動、6008は予期しないシャットダウンを記録し、6009は起動時のWindowsバージョンを記録する。イベント6005と6006は、それぞれイベントログサービスの開始と停止を示すものであり、それ自体はOSの起動やシャットダウンの証拠ではありません。<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>イベントID 1102：

- **ログの消去**：イベント1102は、セキュリティ監査ログが消去されたことを記録します。このイベントだけから意図を決めつけず、実行者や前後のイベントを調査してください。<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USBデバイス追跡のイベントID：

- **20001 / 20003**：初回使用やインストールのアクティビティを特定するのに役立つ`UserPnp`のデバイスインストールイベント。
- **10000 / 10100**：デバイスのアクティビティに伴って発生する場合がある`DriverFrameworks-UserMode`のイベント。
- **イベントID 112**：挿入に関連するタイムスタンプの把握に役立つ`DeviceSetupManager/Admin`のアクティビティ。
- プロバイダー、チャネル、イベントの意味はWindowsのバージョンによって異なります。意味を判断する前に、プロバイダー名とイベントのペイロードを確認してください。<sup>[[16]](#references)</sup>

ログオンの種類と、それに関連する認証情報の実例については、[Altered Securityの詳細ガイド](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)を参照してください。<sup>[[17]](#references)</sup>

ログオンの種類、状態、サブステータス、送信元アドレス、プロセスの各フィールドを含むイベントの詳細は、イベントID 4625の状況把握に役立ちます。状態コードや繰り返される失敗パターンは調査の手掛かりであり、結論ではありません。<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows イベントの復元

イベントログは通常、循環方式で記録されるため、ロガーによって上書きされたレコードは復元できない場合があります。稼働中のシステムに操作を加える前に、フォレンジックイメージまたは作業用コピーを保全してください。**Bulk_extractor**などの検証済みパーサーまたはカーバーは、そのツールのバージョンが対象の`.evtx`データに対応していることを確認したうえでのみ使用し、イベントの復旧を試みることだけを目的に、稼働中のシステムの電源を切ったり、プラグを抜いたりしないでください。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Windows イベントを使った一般的な攻撃の特定

実用的なイベント ID のリファレンスについては、既存の[Red Team Recipe](https://redteamrecipe.com/event-codes/)へのリンクを参照し、その例を上記のプロバイダーのドキュメントと照らし合わせて検証してください。

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>ブルートフォース攻撃

イベントID 4625の失敗が繰り返された後に4624の成功が記録されている場合は、ログオンの種類、状態、送信元、アカウント情報と照合してください。この一連の動きは調査の指標であり、攻撃の証拠ではありません。<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>時刻の変更

イベントID 4616はシステム時刻の変更を記録し、タイムライン分析を複雑にする可能性があります。時刻同期サービスの情報やホストの証拠と照合してください。<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB デバイスの追跡

USB イベント ID はプロバイダーごとに異なります。`UserPnp` 20001/20003、`DriverFrameworks-UserMode` 10000/10100、`DeviceSetupManager/Admin` 112 を、[SetupAPI](README.md#setupapi) および[レジストリアーティファクト](interesting-windows-registry-keys.md#usb-information)と関連付けてください。<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>システム電源イベント

OS の起動、シャットダウン、再起動、および予期しない電源断の状況を把握するには、12/13/1074/6008/6009 を使用します。6005/6006 はイベント ログ サービスの開始／停止を示します。<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>ログの削除

セキュリティ イベント ID 1102 は、セキュリティ監査ログが消去されたことを記録します。関連するアカウントとプロセスを特定し、関連付けてください。<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>関連する Windows アーティファクト

ファイルシステム、アプリケーション、およびレジストリの証拠については、[Windows アーティファクト カタログ](README.md#choose-by-evidence-type)を参照してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Eric Zimmerman のフォレンジック ツール](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI デバイス インストール ログ エントリ](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [イベント ログ ファイル形式](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog レジストリ キー](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated イベント プロパティ](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [イベント 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [イベント 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [イベント 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [イベント 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [イベント 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS 値](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [イベント 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [システム イベント ログを使用した予期しない再起動のトラブルシューティング](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [処理中のシャットダウンのトラブルシューティング](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Windows 10 の USB ストレージ デバイス フォレンジック](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Windows のログオンの種類](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [イベント ログ エクスプローラー](https://eventlogxp.com)
- [19] [イベント 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
