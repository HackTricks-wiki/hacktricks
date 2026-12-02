# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows サービス トリガー: 列挙と悪用

{{#include ../../banners/hacktricks-training.md}}

Windows サービス トリガーにより、条件が発生したとき（例: IP アドレスが利用可能になる、名前付きパイプへの接続が試みられる、ETW イベントが発行される）に、Service Control Manager (SCM) がサービスを開始または停止できます。対象サービスに対する SERVICE_START 権限がなくても、そのトリガーを発火させることでサービスを開始できる場合があります。<sup>[[1]](#references)</sup>

このページでは、攻撃者にとって使いやすい列挙方法と、一般的なトリガーを簡単に有効化する方法に焦点を当てます。

> Tip: 特権を持つ組み込みサービス（例: RemoteRegistry、WebClient/WebDAV、EFS）を開始すると、新たな RPC/名前付きパイプのリスナーが公開され、さらなる悪用チェーンにつながる可能性があります。

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>サービス トリガーの列挙

- sc.exe (ローカル)
  - サービスのトリガーを一覧表示: `sc.exe qtriggerinfo <ServiceName>`
- レジストリ (ローカル)
  - トリガーの格納場所: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - 再帰的にダンプ: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API (ローカル)
  - QueryServiceConfig2 に SERVICE_CONFIG_TRIGGER_INFO (8) を指定して呼び出し、SERVICE_TRIGGER_INFO を取得します。
    - ドキュメント: QueryServiceConfig2[W/A] および SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- MS‑SCMR 経由の RPC (リモート)
  - MS‑SCMR を使用して SCM にリモートから問い合わせ、トリガー情報を取得できます。TrustedSec の Titanis はこれを公開しています: `Scm.exe qtriggers`。
  - Impacket は msrpc MS-SCMR 内で構造体を定義しています。これらを使用してリモート問い合わせを実装できます。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (一括列挙)
  - `TriggerInfo` キーを公開しているすべてのサービスをすばやく一覧表示します:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell（プログラムによる操作）
  - James Forshaw の `NtObjectManager` モジュールは、`sc.exe` の出力をスクレイピングせずにトリガーのメタデータを解析するための `Get-Win32ServiceTrigger` を公開しています。

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>高価値なトリガーの種類とその起動方法

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>ネットワークエンドポイントトリガー

クライアントが IPC エンドポイントへの接続を試みると、これらのトリガーによってサービスが起動します。クライアントが実際に接続できるようになる前に SCM がサービスを自動起動するため、低権限ユーザーにとって便利です。<sup>[[1]](#references)</sup>

- 名前付きパイプトリガー
  - 動作: \\.\pipe\<PipeName> へのクライアント接続の試行により、SCM がサービスを起動し、サービスがリッスンを開始できるようになります。
  - 起動（PowerShell）:
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - 内部実装に関する注記: 名前付きパイプトリガーは `npsvctrig.sys` によって実装されています。これは、登録されたトリガーパイプ名に対するオープンを監視するファイルシステムミニフィルターです。このため、サービス自体がパイプを作成して待ち受ける前でも、オープンを試みるとサービスを起動できます。<sup>[[5]](#references)</sup>
  - こちらも参照: 起動後の悪用に関する Named Pipe Client Impersonation。

- RPC エンドポイントトリガー（Endpoint Mapper）
  - 動作: サービスに関連付けられたインターフェース UUID を Endpoint Mapper（EPM、TCP/135）に問い合わせると、エンドポイントを登録できるよう SCM がサービスを起動します。
  - 起動方法（Impacket）:
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>カスタム（ETW）トリガー

サービスは、ETW プロバイダー／イベントに関連付けられたトリガーを登録できます。追加のフィルター（キーワード／レベル／バイナリ／文字列）が設定されていない場合、そのプロバイダーからの任意のイベントによってサービスが開始されます。<sup>[[1]](#references)</sup>

- 例（WebClient/WebDAV）：プロバイダー {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - トリガーを一覧表示：`sc.exe qtriggerinfo webclient`
  - プロバイダーが登録されていることを確認：`logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - 一致するイベントを発生させるには、通常、そのプロバイダーにログを記録するコードが必要です。フィルターが設定されていなければ、任意のイベントで十分です。
  - プロバイダーを発火させる最小限の C の形式（追加の ETW フィルターが設定されていない場合）：
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>グループ ポリシー トリガー

サブタイプ: Machine/User。対応するポリシーが存在するドメイン参加ホストでは、起動時にトリガーが実行されます。`gpupdate` だけでは変更がない限りトリガーされませんが:<sup>[[1]](#references)</sup>

- アクティベーション: `gpupdate /force`
  - 関連するポリシーの種類が存在する場合、これにより確実にトリガーが発火し、サービスが起動します。

### <span class="translation-source-anchor" id="ip-address-available"></span>IP アドレス利用可能時

最初の IP アドレスが取得されたとき（または最後の IP アドレスが失われたとき）に発火します。起動時にトリガーされることもよくあります。<sup>[[1]](#references)</sup>

- アクティベーション: 接続を切り替えて再トリガーします。例:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>デバイス インターフェイスの到着

一致するデバイス インターフェイスが到着すると、サービスを開始します。データ項目が指定されていない場合、トリガーのサブタイプ GUID に一致するすべてのデバイスがトリガーを発火させます。起動時およびホットプラグ時に評価されます。<sup>[[1]](#references)</sup>

- 起動方法: トリガーのサブタイプで指定されたクラス/ハードウェア ID に一致するデバイス（物理または仮想）を接続/挿入します。

### <span class="translation-source-anchor" id="domain-join-state"></span>ドメイン参加状態

MSDN の紛らわしい記述にかかわらず、これは起動時にドメインの状態を評価します。<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → ドメインに参加している場合にサービスを開始
- DOMAIN_LEAVE_GUID → ドメインに参加していない場合に限りサービスを開始

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>システム状態の変化 – WNF（未公開）

一部のサービスでは、未公開の WNF ベースのトリガー（SERVICE_TRIGGER_TYPE 0x7）が使われています。起動するには、該当する WNF 状態を公開する必要があります。詳細は状態名によって異なります。背景情報: Windows Notification Facility の内部仕様。

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>集約サービス トリガー（未公開）

一部のサービス（例: CDPSvc）で、Windows 11 上で確認されています。集約された構成は次の場所に保存されています。

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

サービスの Trigger 値は GUID であり、その GUID を持つサブキーが集約イベントを定義します。構成要素のイベントのいずれかをトリガーすると、サービスが開始します。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>ファイアウォール ポート イベント（注意点と DoS リスク）

特定のポート/プロトコルにスコープを限定したトリガーが、指定されたポートに関係する変更だけでなく、あらゆるファイアウォール ルールの変更（無効化/削除/追加）で起動することが確認されています。さらに悪いことに、プロトコルを指定せずにポートを構成すると、再起動をまたいで BFE の起動が破損し、多数のサービス障害に波及してファイアウォール管理ができなくなる可能性があります。最大限の注意を払ってください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>実践的なワークフロー

1) 注目するサービス（RemoteRegistry、WebClient、EFS、…）のトリガーを列挙します。
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Network Endpoint トリガーが存在する場合:
- 名前付きパイプ → \\.\pipe\<PipeName> へのクライアント接続を試みます
- RPC エンドポイント → インターフェイス UUID の Endpoint Mapper ルックアップを実行します

3) ETW トリガーが存在する場合:
- `sc.exe qtriggerinfo` でプロバイダーとフィルターを確認します。フィルターがなければ、そのプロバイダーからのあらゆるイベントがサービスを開始します

4) Group Policy/IP/Device/Domain トリガーの場合:
- 環境に働きかける手段を使います。例: `gpupdate /force`、NIC の切り替え、デバイスのホットプラグなど

## <span class="translation-source-anchor" id="related"></span>関連情報

- 名前付きパイプ トリガーを介して特権サービスを開始した後、そのサービスになりすませる場合があります。

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>コマンドの要約

- トリガーの一覧表示（ローカル）: `sc.exe qtriggerinfo <Service>`
- レジストリの表示: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC リモート（Titanis）: `Scm.exe qtriggers`
- ETW プロバイダーの確認（WebClient）: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>注意点 / オペレーター向けメモ

- まず `sc.exe qc <Service>` でサービスの開始の種類を確認します。`DISABLED` の場合、トリガーを発火させるだけでは不十分で、最初に構成を変更する方法を見つける必要があります。
- トリガーで開始するサービスは、アイドル状態になると再び停止することがあります。後続の操作が短時間しか利用できないリスナー（RPC/名前付きパイプ/WebDAV）に依存する場合は、トリガーを発火させた直後に利用してください。
- `sc.exe qtriggerinfo` は、未公開のすべてのトリガーの種類を完全に理解できるわけではありません。新しい Windows ビルドでの集約トリガーについては、`HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents` で、裏付けとなる GUID と構成要素のイベントを確認してください。

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>検出と強化に関する注意事項

- サービス全体の TriggerInfo をベースライン化し、監査します。集約トリガーについては、HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents も確認してください。
- 特権サービスの UUID に対する不審な EPM ルックアップや、サービスの開始に先行する名前付きパイプへの接続試行を監視します。
- サービス トリガーを変更できるユーザーを制限します。トリガーの変更後に予期しない BFE 障害が発生した場合は、不審な事象として扱ってください。

## <span class="translation-source-anchor" id="references"></span>参考資料
- [1] [Windows サービスをトリガーする方法は一つではない (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2 関数 (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Service Control Manager Remote Protocol – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (SCM トリガーの列挙)](https://github.com/trustedsec/Titanis)
- [5] [npsvctrig.sys のリバースエンジニアリング - 名前付きパイプ サービス トリガー (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [WebClient サービスをプログラムから開始する (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
