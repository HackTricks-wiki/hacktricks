# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows資格情報の保護

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Windows XPで導入された[WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)プロトコルは、HTTPプロトコル経由の認証を目的として設計されており、**Windows XPからWindows 8.0、およびWindows Server 2003からWindows Server 2012では既定で有効**です。この既定の設定により、LSASS（ローカル セキュリティ機関サブシステム サービス）に**パスワードが平文で保存**されます。攻撃者はMimikatzを使用し、次のコマンドを実行して**これらの認証情報を抽出**できます。<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

この機能の**有効・無効を切り替える**には、レジストリキーの _**UseLogonCredential**_ と _**Negotiate**_ を _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ 内で「1」に設定する必要があります。これらのキーが**存在しないか、「0」に設定されている**場合、WDigestは**無効**です。

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA保護（PPおよびPPLで保護されたプロセス）

**保護されたプロセス（PP）** と**保護されたプロセス ライト（PPL）** は、**Windowsカーネルレベルの保護機能**であり、**LSASS**などの機密性の高いプロセスへの不正アクセスを防ぐために設計されています。**Windows Vista**で導入された**PPモデル**は、もともと**DRM**の適用を目的として作られ、**特別なメディア証明書**で署名されたバイナリのみを保護できました。**PP**としてマークされたプロセスにアクセスできるのは、**同じくPP**で、かつ**同等以上の保護レベル**を持つプロセスだけです。その場合でも、特別に許可されていない限り、**アクセス権は制限されます**。

**PPL**は**Windows 8.1**で導入された、PPのより柔軟なバージョンです。**「保護レベル」** を**デジタル署名のEKU（拡張キー使用法）** フィールドに基づいて導入することで、LSASSやDefenderなどの**幅広い用途**に対応します。保護レベルは`EPROCESS.Protection`フィールドに格納されます。このフィールドは`PS_PROTECTION`構造体で、次の要素を含みます。
- **タイプ**（`Protected`または`ProtectedLight`）
- **署名者**（例：`WinTcb`、`Lsa`、`Antimalware`など）

この構造体は1バイトに格納され、**どのプロセスがどのプロセスにアクセスできるか**を決定します。
- **署名者の値が高いプロセスは、値の低いプロセスにアクセスできます**
- **PPLはPPにアクセスできません**
- **保護されていないプロセスは、どのPPL/PPにもアクセスできません**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>攻撃者の視点で知っておくべきこと

- **LSASSがPPLとして実行されている**場合、通常の管理者コンテキストから`OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)`を使用して開こうとしても、`SeDebugPrivilege`が有効であっても **`0x5 (Access Denied)`で失敗します**。
- Process Hackerなどのツールを使うか、プログラムから`EPROCESS.Protection`の値を読み取ることで、**LSASSの保護レベルを確認**できます。
- 通常、LSASSは`PsProtectedSignerLsa-Light`（`0x41`）に設定されています。これは、`WinTcb`（`0x61`または`0x62`）などの**より高いレベルの署名者によって署名されたプロセスだけがアクセスできます**。
- PPLは**ユーザーランドに限られた制限**であり、**カーネルレベルのコードで完全に回避できます**。
- LSASSがPPLであっても、**カーネルシェルコードを実行できる場合や**、**適切なアクセス権を持つ高い権限のプロセスを利用できる場合は、認証情報のダンプを防げません**。
- **PPLの設定または解除**には再起動、または**セキュアブート／UEFIの設定**が必要です。これにより、レジストリの変更を元に戻した後もPPLの設定が維持される場合があります。
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>起動時にPPLプロセスを作成する（公式API）

Windowsでは、拡張スタートアップ属性リストを使用して、子プロセスの作成時に保護プロセスライト（PPL）レベルを要求する、公式に文書化された方法が用意されています。これは署名要件を回避するものではありません。対象イメージは、要求された署名者クラスに対応する署名を受けている必要があります。

C/C++での最小限の手順：

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

注意事項と制約：
- `STARTUPINFOEX`と`InitializeProcThreadAttributeList`および`UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`を使用し、`EXTENDED_STARTUPINFO_PRESENT`を`CreateProcess*`に渡します。<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- 保護レベルの`DWORD`には、`PROTECTION_LEVEL_WINTCB_LIGHT`、`PROTECTION_LEVEL_WINDOWS`、`PROTECTION_LEVEL_WINDOWS_LIGHT`、`PROTECTION_LEVEL_ANTIMALWARE_LIGHT`、`PROTECTION_LEVEL_LSA_LIGHT`などの定数を設定できます。
- 子プロセスがPPLとして起動するのは、そのイメージが該当する署名者クラスに対応する署名を受けている場合に限られます。そうでない場合、通常は`ERROR_INVALID_IMAGE_HASH (577)`／`STATUS_INVALID_IMAGE_HASH (0xC0000428)`でプロセスの作成に失敗します。
- これは回避手段ではなく、適切な署名を受けたイメージを対象とする、サポートされたAPIです。ツールのセキュリティ強化や、PPLで保護された構成の検証に役立ちます。

最小限のローダーを使ったCLIの例：<sup>[[1]](#references)</sup>
- アンチマルウェア署名者：`CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-light署名者：`CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**PPL保護を回避する方法：**

PPLにもかかわらずLSASSをダンプする場合、主な方法は3つあります。
1. **署名済みのカーネルドライバー（例：Mimikatz + mimidrv.sys）を使用して**、**LSASSの保護フラグを削除します**：

![認証情報保護とのやり取りを示すMimikatz mimidrvドライバーの出力](../../images/mimidrv.png)

2. **脆弱なドライバーの持ち込み（BYOVD）** によって独自のカーネルコードを実行し、保護を無効にします。**PPLKiller**、**gdrv-loader**、**kdmapper**などのツールを使えば実行できます。
3. 開かれているLSASSハンドルを持つ別のプロセス（AVプロセスなど）から**既存のLSASSハンドルを盗み**、それを自分のプロセスに**複製します**。これは`pypykatz live lsa --method handledup`手法の基礎となっています。
4. 任意のコードをそのアドレス空間、または別の特権プロセス内に読み込ませることができる**特権プロセスを悪用**すれば、PPLの制限を実質的に回避できます。この手法の例は[bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/)または[https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump)で確認できます。

**LSASS の LSA 保護（PPL/PP）の現在の状態を確認する**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

**`mimikatz privilege::debug sekurlsa::logonpasswords`** を実行すると、この保護が原因でエラーコード `0x00000005` が発生し、失敗する可能性が高いです。

- この確認の詳細については、[https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**は、**Windows 10（Enterprise および Education エディション）** 専用の機能で、**仮想セキュアモード（VSM）** と**仮想化ベースのセキュリティ（VBS）** を使用して、マシンの資格情報のセキュリティを強化します。CPU の仮想化拡張機能を利用して、主要なプロセスを保護されたメモリ空間内に分離し、メインのオペレーティングシステムからアクセスできないようにします。この分離により、カーネルであっても VSM 内のメモリにアクセスできず、**Pass-the-Hash**などの攻撃から資格情報を効果的に保護できます。**ローカル セキュリティ機関（LSA）** は、このセキュアな環境内でトラストレットとして動作し、メイン OS の**LSASS**プロセスは VSM 内の LSA との通信のみを担います。

既定では、**Credential Guard**は有効になっておらず、組織内で手動で有効化する必要があります。資格情報の抽出機能が制限される**Mimikatz**などのツールへの対策として、セキュリティを強化するうえで非常に重要です。ただし、カスタムの**セキュリティ サポート プロバイダー（SSP）** を追加し、ログイン時に資格情報を平文で取得することで、脆弱性が悪用される可能性は依然としてあります。

**Credential Guard**が有効かどうかを確認するには、レジストリ キー _**LsaCfgFlags**_（次の場所にある）_**HKLM\System\CurrentControlSet\Control\LSA**_ を確認します。値が「**1**」の場合は**UEFI ロック**で有効、「**2**」の場合はロックなしで有効、「**0**」の場合は無効であることを示します。このレジストリの確認は有力な指標ですが、Credential Guard を有効にするために必要な手順はこれだけではありません。この機能を有効にするための詳しいガイダンスと PowerShell スクリプトがオンラインで公開されています。

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Windows 10 での **Credential Guard** の有効化方法、および**Windows 11 Enterprise と Education（バージョン 22H2）** の対応システムでの自動有効化について、詳しい説明と手順を確認するには、[Microsoft のドキュメント](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)をご覧ください。<sup>[[9]](#references)</sup>

資格情報の取得を目的としたカスタム SSP の実装に関する詳細は、[こちらのガイド](../active-directory-methodology/custom-ssp.md)をご覧ください。

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP の Restricted Admin モード

**Windows 8.1 および Windows Server 2012 R2**では、_**RDP の Restricted Admin モード**_ を含む、複数の新しいセキュリティ機能が導入されました。このモードは、[**Pass-the-Hash**](https://blog.ahasayen.com/pass-the-hash/)攻撃に伴うリスクを軽減し、セキュリティを強化する目的で設計されました。

従来、RDP 経由でリモート コンピューターに接続すると、資格情報は接続先のコンピューターに保存されます。これは、特に高い権限を持つアカウントを使用する場合に、重大なセキュリティ リスクとなります。しかし、_**Restricted Admin モード**_ の導入により、このリスクは大幅に軽減されます。

**mstsc.exe /RestrictedAdmin**コマンドを使用して RDP 接続を開始すると、資格情報をリモート コンピューターに保存せずに認証が行われます。この方法により、マルウェアに感染した場合や、悪意のあるユーザーがリモートサーバーにアクセスした場合でも、資格情報がサーバーに保存されていないため、漏えいを防ぐことができます。

**制限付き管理者モード**では、RDPセッションからネットワークリソースにアクセスしようとしても、個人の資格情報は使用されず、代わりに**コンピューターの ID**が使用される点に注意してください。

この機能は、リモートデスクトップ接続のセキュリティを強化し、セキュリティ侵害が発生した場合に機密情報が漏えいするのを防ぐうえで、大きな前進となります。

![資格情報の抽出に関する Windows RAM メモリの図](../../images/RAM.png)

詳しい情報については、[こちらのリソース](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)をご覧ください。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>キャッシュされた資格情報

Windows は、**ローカル セキュリティ機関（LSA）** を通じて**ドメイン資格情報**を保護し、**Kerberos**や**NTLM**などのセキュリティプロトコルを使用したログオン処理をサポートします。Windows の主な機能の 1 つは、**直近 10 件のドメインへのログオン**をキャッシュし、**ドメイン コントローラーがオフラインの場合**でもユーザーがコンピューターにアクセスできるようにすることです。これは、会社のネットワークから離れていることが多いノート PC ユーザーにとって便利な機能です。

キャッシュするログオン数は、特定の**レジストリ キーまたはグループ ポリシー**で変更できます。この設定を確認または変更するには、次のコマンドを使用します。

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

これらのキャッシュされた資格情報へのアクセスは厳しく制限されており、表示に必要なアクセス許可を持つのは**SYSTEM**アカウントのみです。この情報にアクセスする必要がある管理者は、SYSTEM ユーザーの権限で操作する必要があります。資格情報は次の場所に保存されます。`HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Mimikatz**を使用すると、`lsadump::cache`コマンドでこれらのキャッシュされた資格情報を抽出できます。

詳しくは、元の[情報源](http://juggernaut.wikidot.com/cached-credentials)をご覧ください。<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>保護されたユーザー

**保護されたユーザー グループ**に属すると、資格情報の窃取や悪用に対する保護が強化され、ユーザーに次のようなセキュリティ上の利点がもたらされます。

- **資格情報の委任（CredSSP）**：グループ ポリシーの**既定の資格情報の委任を許可する**設定が有効になっていても、保護されたユーザーのプレーンテキスト資格情報はキャッシュされません。
- **Windows Digest**：**Windows 8.1 および Windows Server 2012 R2**以降では、Windows Digest の状態にかかわらず、保護されたユーザーのプレーンテキスト資格情報はキャッシュされません。
- **NTLM**：保護されたユーザーのプレーンテキスト資格情報や NT 一方向関数（NTOWF）はキャッシュされません。
- **Kerberos**：保護されたユーザーの場合、Kerberos 認証では**DES**鍵や**RC4 鍵**は生成されず、最初のチケット保証チケット（TGT）の取得後に、プレーンテキスト資格情報や長期鍵がキャッシュされることもありません。
- **オフライン サインイン**：保護されたユーザーの場合、サインイン時またはロック解除時にキャッシュされた検証情報が作成されないため、これらのアカウントではオフライン サインインはサポートされません。

**保護されたユーザー グループ**のメンバーであるユーザーがデバイスにサインインすると、これらの保護機能が有効になります。これにより、資格情報が侵害されるさまざまな手法から保護するための重要なセキュリティ対策が確実に適用されます。

詳しくは、公式[ドキュメント](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)をご覧ください。<sup>[[10]](#references)</sup>

**表の出典：** [**ドキュメント**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)。<sup>[[11]](#references)</sup>

| Windows Server 2003 製品版 | Windows Server 2003 SP1 以降 | <p>Windows Server 2012、<br>Windows Server 2008 R2、<br>Windows Server 2008</p> | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| アカウント オペレーター       | アカウント オペレーター        | アカウント オペレーター                                                             | アカウント オペレーター            |
| 管理者           | 管理者            | 管理者                                                                 | 管理者                |
| 管理者          | 管理者           | 管理者                                                                | 管理者               |
| バックアップ オペレーター        | バックアップ オペレーター         | バックアップ オペレーター                                                              | バックアップ オペレーター             |
| 証明書発行者         |                          |                                                                               |                              |
| ドメイン管理者           | ドメイン管理者            | ドメイン管理者                                                                 | ドメイン管理者                |
| ドメイン コントローラー      | ドメイン コントローラー       | ドメイン コントローラー                                                            | ドメイン コントローラー           |
| エンタープライズ管理者       | エンタープライズ管理者        | エンタープライズ管理者                                                             | エンタープライズ管理者            |
|                         |                          |                                                                               | エンタープライズ キー管理者        |
|                         |                          |                                                                               | キー管理者                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| 印刷オペレーター         | 印刷オペレーター          | 印刷オペレーター                                                               | 印刷オペレーター              |
|                         |                          | 読み取り専用ドメイン コントローラー                                                  | 読み取り専用ドメイン コントローラー |
| レプリケーター              | レプリケーター               | レプリケーター                                                                    | レプリケーター                   |
| スキーマ管理者           | スキーマ管理者            | スキーマ管理者                                                                 | スキーマ管理者                |
| サーバー オペレーター        | サーバー オペレーター         | サーバー オペレーター                                                              | サーバー オペレーター             |

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [CreateProcessAsPPL – 最小限の PPL プロセス起動ツール](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX 構造体（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – 背景と内部動作](https://itm4n.github.io/lsass-runasppl/)
- [6] [RDP の制限付き管理者モード](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [キャッシュされた資格情報 - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest 認証（Microsoft TechNet）](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Windows Defender Credential Guard の管理（Microsoft Learn）](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [保護されたユーザー セキュリティ グループ（Microsoft Learn）](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [付録 C: Active Directory の保護されたアカウントとグループ（Microsoft Learn）](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
