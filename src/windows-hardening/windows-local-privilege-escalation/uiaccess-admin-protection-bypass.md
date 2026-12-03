# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>UIAccessを介した管理者保護の回避

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概要
- WindowsのAppInfoは、アクセシビリティ用のUIAccessアプリケーションを起動するために使われる内部経路`RAiLaunchAdminProcess`を公開しています。UIAccessを使うと、選択された操作をユーザーインターフェイス特権分離（UIPI）の境界を越えて実行できます。ただし、あらゆるプロセスセキュリティ境界を回避できるわけではありません。<sup>[[1]](#references)[[3]](#references)</sup>
- UIAccessを直接有効にするには、**SeTcbPrivilege**を使って`NtSetInformationToken(TokenUIAccess)`を呼び出す必要があるため、低特権の呼び出し元はサービスに頼ります。サービスはUIAccessを設定する前に、対象バイナリに対して次の3つのチェックを実行します。
  - 埋め込みマニフェストに`uiAccess="true"`が含まれている。
  - ローカルコンピューターのルートストアで信頼されている任意の証明書による署名がある（EKUやMicrosoftの要件はありません）。
  - システムドライブ上の管理者のみが書き込み可能なパスに配置されている（例：`C:\Windows`、`C:\Windows\System32`、`C:\Program Files`。ただし、書き込み可能な特定のサブパスは除く）。
- `RAiLaunchAdminProcess`はUIAccessの起動時に同意を求めるプロンプトを表示しません（表示すると、アクセシビリティツールでプロンプトを操作できなくなるためです）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>トークンの調整と整合性レベル
- チェックに成功すると、AppInfoは**呼び出し元のトークンをコピー**し、UIAccessを有効にして、整合性レベル（IL）を引き上げます。
  - 制限付きの管理者ユーザー（Administratorsグループに属しているが、フィルター処理された状態で実行中）➜ **高IL**。
  - 非管理者ユーザー ➜ ILを **+16レベル**引き上げ（上限は**高**。システムILが割り当てられることはありません）。
  - 呼び出し元のトークンですでにUIAccessが有効な場合、ILは変更されません。
- 「ラチェット」手法：UIAccessプロセスは自分自身のUIAccessを無効にしてから`RAiLaunchAdminProcess`経由で再起動することで、ILをさらに+16引き上げられます。中ILから高ILにするには255回の再起動が必要です（目立ちますが、機能します）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>UIAccessによって管理者保護を回避できる理由
- UIAccessを使うと、低ILのプロセスから高ILのウィンドウにウィンドウメッセージを送信できます（UIPIフィルターを回避します）。**同じIL**では、`SetWindowsHookEx`のような従来のUIプリミティブを使って、ウィンドウを所有する任意のプロセス（COMが使用する**メッセージ専用ウィンドウ**を含む）に**コードを注入したり、DLLを読み込ませたりできます**。 
- 管理者保護は、UIAccessプロセスを**制限付きユーザーのID**で起動しますが、**高IL**で、しかもユーザーに気付かれないように起動します。任意のコードがこの高ILのUIAccessプロセス内で実行されると、攻撃者はデスクトップ上のほかの高ILプロセス（別のユーザーに属するものも含む）にコードを注入でき、意図された分離が破られます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>HWNDからプロセスハンドルを取得するプリミティブ（`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`）
- Windows 10 1803以降では、このAPIはWin32k内（`NtUserGetWindowProcessHandle`）に移され、呼び出し元が指定した`DesiredAccess`を使ってプロセスハンドルを開けます。カーネル経路では`ObOpenObjectByPointer(..., KernelMode, ...)`が使われ、通常のユーザーモードのアクセスチェックが回避されます。<sup>[[2]](#references)</sup>
- 実際の前提条件：対象ウィンドウが同じデスクトップ上にあり、UIPIチェックを通過する必要があります。以前は、UIAccessを持つ呼び出し元はUIPIの失敗を回避し、カーネルモードのハンドルを取得できました（CVE-2023-41772として修正済み）。
- 過去の影響：ウィンドウハンドルが、呼び出し元では通常取得できない`PROCESS_DUP_HANDLE`、`PROCESS_VM_READ`、`PROCESS_VM_WRITE`、`PROCESS_VM_OPERATION`などのプロセスアクセスを可能にする**ケイパビリティ**になっていました。修正が公開される前は、対象がメッセージ専用ウィンドウを含むウィンドウを公開している場合、サンドボックスや保護されたプロセスの境界を越えることができました。<sup>[[2]](#references)</sup>
- 実用的な悪用フロー：HWNDを列挙または特定し（例：`EnumWindows`/`FindWindowEx`）、所有PIDを取得して（`GetWindowThreadProcessId`）、`GetProcessHandleFromHwnd`を呼び出し、返されたハンドルをメモリの読み書きやコード乗っ取りのプリミティブに使用します。
- 修正後の動作：UIPIによるアクセス拒否時に、UIAccessがカーネルモードでのオープンを許可することはなくなり、許可されるアクセス権は従来のフックセットに限定されます。Windows 11 24H2ではプロセス保護チェックと、機能フラグで有効化されるより安全な経路が追加されています。システム全体でUIPIを無効にする（`EnforceUIPI=0`）と、これらの保護が弱まります。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>セキュアディレクトリ検証の脆弱性（AppInfo `AiCheckSecureApplicationDirectory`）
AppInfoは、指定されたパスを`GetFinalPathNameByHandle`で解決し、その後、ハードコードされたルートや除外対象に対して**文字列による許可／拒否チェック**を行います。この単純な検証に起因するバイパス手法はいくつかあります：
- **ディレクトリの名前付きストリーム**：書き込み可能な除外対象ディレクトリ（例：`C:\Windows\tracing`）は、ディレクトリ自体の名前付きストリームを使うことで回避できます。例：`C:\Windows\tracing:file.exe`。文字列チェックでは`C:\Windows\`が確認され、除外対象のサブパスを見落とします。
- **許可されたルート内にある書き込み可能なファイル／ディレクトリ**：`CreateProcessAsUser`は **`.exe`拡張子を必要としません**。許可されたルート配下の書き込み可能なファイルを実行可能ペイロードで上書きすれば動作します。または、署名済みの`uiAccess="true"` EXEを任意の書き込み可能なサブディレクトリ（存在する場合は`Tasks_Migrated`などの更新時の残存ファイル）にコピーすれば、セキュアパスのチェックを通過できます。
- **MSIXを`C:\Program Files\WindowsApps`に配置（修正済み）**：管理者以外のユーザーが、除外対象ではなかった`WindowsApps`に配置される署名済みMSIXパッケージをインストールできました。MSIX内にUIAccessバイナリをパッケージし、`RAiLaunchAdminProcess`経由で起動すると、**プロンプトなしで高ILのUIAccessプロセス**が生成されました。Microsoftはこのパスを除外して対処しました。また、`uiAccess`制限付きMSIX機能自体も、インストールにすでに管理者権限を必要とします。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>攻撃の手順（プロンプトなしで高ILを取得）
1. **署名済みUIAccessバイナリ**（マニフェストに`uiAccess="true"`）を入手またはビルドします。現実的な評価を行う場合は、ラボで明示的に許可された信頼情報とパスを使用してテストしてください。本番マシンのLocal Machineルートストアに攻撃者の証明書を追加しないでください。
2. AppInfoの許可リストで受け入れられる場所に配置します（または、前述のパス検証の境界事例や書き込み可能なファイルを悪用します）。
3. `RAiLaunchAdminProcess`を呼び出し、UIAccessと昇格ILを付与して**通知なしで**起動します。
4. 高ILの足がかりを得たら、**ウィンドウフック／DLLインジェクション**や、同じILで使えるその他のプリミティブを用いて、デスクトップ上の別の高ILプロセスを標的にし、管理者コンテキストを完全に侵害します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>書き込み可能な候補パスの列挙
PowerShellヘルパーを実行し、選択したトークンから見て、名目上セキュアなルート内にある書き込み可能または上書き可能なオブジェクトを特定します：<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- より広く確認するには管理者として実行します。`-ProcessId`に低権限プロセスを指定すると、そのトークンのアクセスを再現できます。
- 候補を`RAiLaunchAdminProcess`で使用する前に、既知の許可対象外サブディレクトリを手動で除外してください。

## <span class="translation-source-anchor" id="related"></span>関連項目

セキュアデスクトップのアクセシビリティレジストリ伝播によるLPE（RegPwn）：

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [UI Accessの悪用によるAdministrator Protectionの回避](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [GetProcessHandleFromHwnd（GPHFH）の詳細解説](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — UIAccess アプリケーション](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
