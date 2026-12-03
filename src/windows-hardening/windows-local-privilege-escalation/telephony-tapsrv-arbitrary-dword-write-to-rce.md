# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony の tapsrv における任意の DWORD 書き込みから RCE へ（TAPI サーバーモード）

{{#include ../../banners/hacktricks-training.md}}

Windows Telephony サービス（TapiSrv、`tapisrv.dll`）が**TAPI サーバー**として構成されている場合、認証済みの SMB クライアントに対し、名前付きパイプ `\pipe\tapsrv` 経由で **`tapsrv` MSRPC インターフェイス**を公開します。非同期イベント配信における CVE-2026-20931 により、攻撃者はメールスロットハンドルとされるものを、**`NETWORK SERVICE` が書き込み可能な既存ファイルへの、制御可能な 4 バイト書き込み**に変えることができます。公開された攻撃チェーンでは、まず Telephony 管理者リストを上書きし、次に管理者のみが利用できる DLL の読み込みに到達して、`NETWORK SERVICE` としてコードを実行します。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>攻撃対象領域

- **リモートからの攻撃は有効化されている場合のみ可能**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing`で共有が許可されている必要があります（または `TapiMgmt.msc` / `tcmsetup /c <server>` で構成します）。デフォルトでは `tapsrv` はローカル接続のみです。
- インターフェイス：SMB **名前付きパイプ**経由の MS-TRP（`tapsrv`）。そのため、攻撃者には有効な SMB 認証情報が必要です。
- サービスアカウント：`NETWORK SERVICE`（手動起動、オンデマンド）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>プリミティブ：メールスロットパスの混同 → 任意の DWORD 書き込み
- `ClientAttach(pszDomainUser, pszMachine, ...)` は非同期イベント配信を初期化します。プルモードでは、サービスは次の処理を行います：
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  `pszDomainUser` がメールスロットパス（`\\*\MAILSLOT\...`）であることを検証せずに処理します。`NETWORK SERVICE` が書き込み可能な**既存のファイルシステムパス**であれば、すべて受け付けられます。
- 非同期イベントの書き込みごとに、単一の **`DWORD` = `InitContext`**（後続の `Initialize` リクエストで攻撃者が制御可能）を開いたハンドルに書き込み、**任意の値を任意の場所に書き込む（4 バイト）** ことができます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>書き込みを確実に発生させる
1. **対象ファイルを開く**：`pszDomainUser = <existing writable path>`（例：`C:\Windows\TAPI\tsec.ini`）を指定して `ClientAttach` を呼び出します。
2. 書き込む `DWORD` ごとに、`ClientRequest` に対して次の RPC シーケンスを実行します：
   - `Initialize`（`Req_Func 47`）：`InitContext = <4-byte value>` を設定し、`pszModuleName = DIALER.EXE`（またはユーザーごとの優先順位リストで上位にある別のエントリ）を指定します。
   - `LRegisterRequestRecipient`（`Req_Func 61`）：`dwRequestMode = LINEREQUESTMODE_MAKECALL`、`bEnable = 1`（ラインアプリを登録し、最優先の受信先を再計算します）。
   - `TRequestMakeCall`（`Req_Func 121`）：`NotifyHighestPriorityRequestRecipient` を強制的に呼び出し、非同期イベントを生成します。
   - `GetAsyncEvents`（`Req_Func 0`）：キューから取り出して書き込みを完了させます。
   - `bEnable = 0` を指定して `LRegisterRequestRecipient` を再度呼び出します（登録解除）。
   - ラインアプリを終了するには `Shutdown`（`Req_Func 86`）を呼び出します。
- 優先順位の制御：「最優先」の受信先は、`pszModuleName` を `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` と照合して選択されます（クライアントを偽装して読み取ります）。必要に応じて、`LSetAppPriority`（`Req_Func 69`）でモジュール名を追加します。
- `OPEN_EXISTING` が使われるため、ファイルは**すでに存在していなければなりません**。`NETWORK SERVICE` が書き込み可能な候補として、`C:\Windows\System32\catroot2\dberr.txt`、`C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`、`...\MpSigStub.log` などがあります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>DWORD 書き込みから TapiSrv 内での RCE へ
1. **Telephony の「admin」権限を自分に付与**：`C:\Windows\TAPI\tsec.ini`を対象にし、上記の4バイト書き込みを使って`[TapiAdministrators]\r\n<DOMAIN\\user>=1`を追記します。**新しい**セッション（`ClientAttach`）を開始すると、サービスがINIを再読み込みし、アカウントに`ptClient->dwFlags |= 9`を設定します。
2. **管理者限定のDLL読み込み**：`GetUIDllName`を`dwObjectType = TUISPIDLL_OBJECT_PROVIDERID`で送信し、`dwProviderFilenameOffset`経由でパスを指定します。管理者の場合、サービスは`LoadLibrary(path)`を実行し、続いてエクスポート関数`TSPI_providerUIIdentify`を呼び出します：
   - 実在するWindows SMB共有へのUNCパスで動作します。一部の攻撃者側SMBサーバーでは`ERROR_SMB_GUEST_LOGON_BLOCKED`が発生します。
   - 別の方法：同じ4バイト書き込みプリミティブを使ってローカルDLLをゆっくり配置し、その後読み込みます。
3. **ペイロード**：エクスポート関数は`NETWORK SERVICE`として実行されます。最小限のDLLで`cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt`を実行し、ゼロ以外の値（例：`0x1337`）を返すと、サービスがDLLをアンロードするため、実行を確認できます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>強化／検出に関する注意事項
- CVE-2026-20931に対するMicrosoftのセキュリティ更新プログラムをインストールしてください。さらに、必要でない限りTAPIサーバーモードを無効にし、リモートから`\pipe\tapsrv`へアクセスできないようにしてください。
- クライアントから渡されたパスを開く前に、メールスロット名前空間（`\\*\MAILSLOT\`）の検証を必須にしてください。
- `C:\Windows\TAPI\tsec.ini`のACLを厳格化して変更を監視し、既定以外のパスを読み込む`GetUIDllName`呼び出しに警告を出してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [電話の相手は誰？ WindowsテレフォニーサービスのRCEを悪用する（CVE-2026-20931）](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft セキュリティ対応センター — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
