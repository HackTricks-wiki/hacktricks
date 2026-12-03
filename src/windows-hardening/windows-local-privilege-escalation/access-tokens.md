# <span class="translation-source-anchor" id="access-tokens"></span>アクセストークン

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>アクセストークン

各プロセスには、セキュリティ コンテキストを定義する**プライマリ アクセス トークン**があります。スレッドは通常そのトークンを使用しますが、一時的に**偽装トークン**を持つこともできます。トークンには、ユーザー SID、グループ SID、特権、整合性情報、およびログオン セッションのログオン SIDが含まれます。プロセスは通常、親のプライマリ トークンへの参照を継承します。トークンの内容の独立したコピーを受け取るわけではありません。<sup>[[4]](#references)</sup>

次のコマンドを実行すると、この情報を確認できます: `whoami /all`

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

または、Sysinternals の _Process Explorer_ を使います（プロセスを選択し、[Security] タブにアクセスします）。

![アクセス トークン - アクセス トークン: または、Sysinternals の Process Explorer を使います（プロセスを選択し、[Security] タブにアクセスします）](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>ローカル管理者

管理者に**UAC 管理者承認モード**が適用される場合、対話型ログオンによって、完全な管理者トークンとフィルター処理されたトークンが作成されます。エクスプローラーと通常の子プロセスは、既定でフィルター処理されたトークンを使用します。**管理者として実行**などの昇格要求を行うと、UAC は完全なトークンでプログラムを起動します。組み込みの Administrator アカウントを使用する場合や、管理者承認モードが無効になっている場合は、動作が異なります。<sup>[[5]](#references)</sup>

バイパス手法とポリシーの詳細については、専用の[**UAC ページ**](../authentication-credentials-uac-and-efs/uac-user-account-control.md)を参照してください。

実際には、**昇格されていない管理者シェルは、通常、フィルター処理されたトークンで実行されます**。そのため、プロセスが昇格されるまでは、`whoami /groups`で **`BUILTIN\Administrators`が`Deny only`として表示される**ことがよくあります。内部的には、Windows は**リンクされた昇格トークン**（`TokenLinkedToken`）を保持し、`TokenElevationType`などのフィールドで状態を追跡します。

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>資格情報を使ったユーザー偽装

**他の任意のユーザーの有効な資格情報**があれば、それらの資格情報を使って**新しいログオン セッション**を**作成**できます:

```
runas /user:domain\username cmd.exe
```

**アクセス トークン**には、**LSASS**内のログオン セッションへの**参照**も含まれています。これは、プロセスがネットワーク上のオブジェクトにアクセスする必要がある場合に役立ちます。\
次の方法で、**ネットワーク サービスへのアクセスに別の資格情報を使用する**プロセスを起動できます:

```
runas /user:domain\username /netonly cmd.exe
```

これは、ネットワーク上のオブジェクトにアクセスするための有効な資格情報があるものの、その資格情報はネットワーク上でのみ使用され、現在のホストでは有効でない場合に役立ちます（現在のホストでは、現在のユーザーの特権が使用されます）。

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>`runas /netonly`の詳細

`runas /netonly`（および `make_token` などの C2 ヘルパー）は、**`LOGON32_LOGON_NEW_CREDENTIALS`** トークンを作成します。これはラテラルムーブメントにおいて、次の理由から理解しておくと非常に役立ちます。<sup>[[3]](#references)</sup>

- **ローカルでは**、新しいプロセスは現在のトークンと**同じローカル ID**、グループ、整合性レベル、およびアクセス判断の大部分を維持します。
- **リモートでは**、SMB / WinRM / LDAP / HTTP / Kerberos / NTLM によるアウトバウンド認証で**指定された資格情報**を使用できます。
- したがって、ネットワークアクセスは**別のアカウント**として行われる一方で、`whoami`には**元のローカルユーザー**が表示される場合があります。

資格情報がドメインまたは別のホストで有効であり、ユーザーが現在のマシンに**ローカルログオンできない、またはすべきでない**場合に、これは非常に有効な選択肢です。

### <span class="translation-source-anchor" id="types-of-tokens"></span>トークンの種類

使用できるトークンは2種類あります。<sup>[[4]](#references)[[6]](#references)</sup>

- **プライマリトークン**：プロセスのセキュリティコンテキストを表します。通常、子プロセスは親のプライマリトークンを継承しますが、明示的なトークンを指定するプロセス作成 API では、それぞれ独自のトークンアクセス要件と呼び出し元の権限要件が適用されます。
- **偽装トークン**：サーバースレッドがアクセスチェックの際にクライアントのセキュリティコンテキストを一時的に使用できるようにします。レベルは次の4種類です。
  - **匿名**：識別されていないユーザーと同様のアクセスをサーバーに許可します。
  - **識別**：サーバーがクライアントの ID を確認できるようにしますが、オブジェクトへのアクセスには使用できません。
  - **偽装**：サーバーがクライアントの ID で動作できるようにします。
  - **委任**：認証方式とアカウント設定が委任に対応している場合、サーバーがリモートシステム上でクライアントになりすませるようにします。

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>取得したトークンを使用前にトリアージする

ユーザー名だけでトークンを選ばないでください。同じアカウントでも、ログオンセッション、サービス SID、特権、整合性レベル、制限、ネットワーク資格情報が異なる複数のトークンが存在することがあります。<sup>[[9]](#references)</sup>少なくとも **`TokenType`** を照会し、 **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, および **`TokenStatistics.AuthenticationId`** を `GetTokenInformation` で照会します。<sup>[[7]](#references)</sup>

制限付きトークンには、拒否専用 SID、削除された特権、制限 SID が含まれることがあります。制限 SID が存在する場合、Windows は有効な SID に対するアクセスチェックと制限 SID に対するアクセスチェックをそれぞれ実行します。**両方のチェックでアクセスが許可される必要があります**。したがって、出力に魅力的なユーザー SID や有効なグループが表示されていても、それだけではトークンが対象オブジェクトにアクセスできることの証明にはなりません。<sup>[[8]](#references)</sup>

文書化されているトークンとプロセス作成の要件には、次の判断フローを使用してください。<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. **プライマリトークン**を `CreateProcessWithTokenW` または `CreateProcessAsUserW` に渡すには、その前に `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` のアクセス権を持つハンドルが必要です。
2. **偽装トークン**は `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)` で変換します。識別レベルのトークンから ID 情報を取得できますが、そのクライアントとしてアクセスチェックを実行することはできません。
3. `CreateProcessWithTokenW` には `SeImpersonatePrivilege` が必要で、子プロセスは呼び出し元のセッションで起動します。一方、`CreateProcessAsUserW` はトークンのセッションを使用しますが、通常は `SeIncreaseQuotaPrivilege` が必要で、`SeAssignPrimaryTokenPrivilege` も必要になる場合があります。資格情報を利用でき、これらの特権がない場合は、文書化されている代替手段として `CreateProcessWithLogonW` を使用できます。

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>プロセスの所有者だけでなく、トークンハンドルを探す

各プロセスのプライマリトークンを開くだけでは、サービスやブローカープロセス内に通常のハンドルとして保持されている**偽装トークン**を見逃すことがあります。再利用可能なハンドルテーブルの手順では、システムハンドルを列挙してトークンオブジェクトを絞り込み、`PROCESS_DUP_HANDLE`を指定して各所有者を開き、候補のハンドルを現在のプロセスに複製してから、前述のフィールドを照会します。複製したハンドルに`TOKEN_QUERY`と`TOKEN_DUPLICATE`が含まれていることを確認してください。トークンハンドルが見つかっても、使用可能なプライマリトークンとして複製できるとは限りません。保護されたプロセスやプロセスのDACLによって、所有プロセスのハンドルを開けない場合もあります。<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken`は、プロセスのプライマリトークンと保持されているトークンハンドルの両方の列挙を自動化します。`list_token`はユーザー名ごとに優先候補を1つ保持し、`list_all_token`はすべての候補を表示します。PIDを指定すると、列挙対象を1つの所有プロセスに限定できます。<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

手動での調査やアクセス確認には、**TokenUniverse**を使ってプロセス／スレッドのトークンを開き、既存のトークンハンドルを検索し、制限やログオンセッションを調べ、トークンを複製して、複数のプロセス作成方法をテストできます。<sup>[[13]](#references)</sup>プロセス間ハンドル操作の基本については、こちらを参照してください：

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>実行中のスレッドの偽装トークンを探す

サービススレッドは、**プロセスのプライマリトークン**がサービスアカウントのものであっても、一時的にクライアントになりすますことがあります。そのため、プロセス所有者のスキャンではクライアントのコンテキストを見逃すことがあります。<sup>[[4]](#references)</sup>TokenUniverseではアクセス可能なプロセス／スレッドのトークンを一覧表示できます。System Informerでは、プロセスの**Threads**タブと**Impersonation**列を確認し、候補となるスレッドを探します。<sup>[[13]](#references)[[14]](#references)</sup>

対象を絞ったAPIチェックでは、`TH32CS_SNAPTHREAD`スナップショットを取得し、`THREADENTRY32.th32OwnerProcessID`でサービスのPIDに絞り込み、次に、アクセス可能な各スレッドについて`OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)`と`OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)`を呼び出します。<sup>[[15]](#references)[[16]](#references)</sup>`TRUE`を指定すると トークンを開く際のアクセスチェックで、呼び出し元の**プロセス**コンテキストが使われます。スキャナー自体が識別レベルで偽装している場合は、この点が重要です。<sup>[[17]](#references)</sup>複製やプロセス作成の手順に進む前に、トークンのユーザー、種類、偽装レベル、ログオンIDを確認してください。<sup>[[7]](#references)</sup>列挙してから開くまでの間に、スレッドが偽装を終了することがあります。また、トークンがない場合、匿名トークン、保護されたスレッド、スレッドのDACL、トークンのDACLによって収集できないことがあります。<sup>[[16]](#references)[[17]](#references)</sup>サービスが保持するトークンハンドルをスキャンするのとは異なり、この方法で調べるのは**現在スレッドに割り当てられているトークン**です。

既存のスレッドをスキャンするのではなく、特権を持つクライアントを自分のパイプに接続させてスレッドトークンを取得する攻撃経路については、[名前付きパイプを介したクライアント偽装](named-pipe-client-impersonation.md)を参照してください。

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>トークンの偽装

十分な権限があれば、metasploitの _**incognito**_ モジュールを使って、ほかの**トークン**を簡単に**一覧表示**し、**偽装**できます。これは、**別のユーザーになりすまして操作を実行する**場合に役立ちます。この手法で**権限を昇格**させることもできます。

操作中に忘れがちな、実用上の注意事項をいくつか紹介します。<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** を使うには、呼び出し元に **`SeImpersonatePrivilege`** が必要です。また、新しいプロセスは**呼び出し元のセッション**で実行されます。
- **`CreateProcessAsUserW`** は、`CreateProcessWithTokenW`が`1314`で失敗した場合の代替手段になり得ますが、呼び出し元が必要な特権を満たしている場合に限ります。また、子プロセスを**トークンが示すセッション**で実行する必要がある場合にも適切な方法です。<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** は**偽装トークン**を返します。プロセスを作成する前に、**`DuplicateTokenEx(..., TokenPrimary, ...)`** で変換します。変換後も、作成されたプロセスはそのネットワークログオンを使って、認証が必要なリモート共有やプリンターにアクセスできません。このログオンの種類では資格情報がキャッシュされないためです。資格情報があり、以降のネットワークアクセスが必要な場合は、対話型ログオンまたはネットワーククリアテキストログオンを使用してください。これを、ローカルの識別情報を維持したまま送信資格情報を提供する`LOGON32_LOGON_NEW_CREDENTIALS`（`runas /netonly`）と混同しないでください。<sup>[[18]](#references)</sup>
- すべての偽装トークンが同じように役立つわけではありません。**`SecurityIdentification`** ではユーザーを検査できますが、**そのユーザーとして操作することはできません**。強制実行プリミティブやパイプ/RPCクライアントから識別レベルのトークンしか取得できない場合は、**`TokenImpersonationLevel`** を確認し、**`SecurityImpersonation`** 以上のトークンを生成するプリミティブに切り替えてください。

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>LSASSに触れずにトークンを窃取する

すでに**サービス**または**SYSTEM**のコンテキストがあり、**特権ユーザーがログオンしている**場合、そのユーザーのトークンを窃取または複製する方が、**LSASS**をダンプするよりも目立たないことがよくあります。多くの実際の侵入では、次の操作を行うにはこれで十分です。<sup>[[2]](#references)</sup>

- そのユーザーとしてローカルで操作を実行する
- そのユーザーとしてリモートリソースにアクセスする
- 再利用可能な資格情報を先に抽出せずにAD操作を実行する

特権コンテキストからの**セッション/ユーザートークンの乗っ取り**例については、[**WTS Impersonator**](../stealing-credentials/wts-impersonator.md)を確認してください。**`WTSQueryUserToken`** などのAPIは**高度に信頼されたサービス**向けで、通常は **`LocalSystem` + `SeTcbPrivilege`** が必要です。そのため、主にサービスレベルのコンテキストをすでに制御している場合に役立ちます。まず**SYSTEM**を取得するための、権限に応じた方法については、以下のページを確認してください。

### <span class="translation-source-anchor" id="token-privileges"></span>トークンの特権

**特権昇格に悪用できるトークン特権**について学びましょう。


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

[**利用可能なすべてのトークン特権とその定義の一部が掲載された外部ページ**](https://github.com/gtworek/Priv2Admin)をご覧ください。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [アクセストークンの理解と悪用 — パートII](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [LSASSに触れずにWindowsのトークンを悪用してActive Directoryを侵害する](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Cobalt Strikeの「make_token」コマンドを解き明かす](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [アクセストークン - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [ユーザーアカウント制御の仕組み - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [偽装レベル - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [TOKEN_INFORMATION_CLASS列挙型 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [制限付きトークン - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [CreateProcessWithTokenW 関数 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [CreateProcessAsUserW 関数 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [DuplicateHandle 関数 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [System Informer のスレッドトークン機能リクエスト](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [スレッドリストの走査 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
