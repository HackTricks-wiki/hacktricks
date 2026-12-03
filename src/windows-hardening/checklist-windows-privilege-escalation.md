# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>チェックリスト - Windowsローカル権限昇格

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Windows のローカル権限昇格ベクトルを探すのに最適なツール:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[システム情報](windows-local-privilege-escalation/index.html#system-info)

- [ ] [**システム情報**](windows-local-privilege-escalation/index.html#system-info)を取得する
- [ ] **カーネル**の[**エクスプロイトをスクリプトで検索する**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] **Googleで検索**して、カーネルの**エクスプロイト**を探す
- [ ] **searchsploitで検索**して、カーネルの**エクスプロイト**を探す
- [ ] [**環境変数**](windows-local-privilege-escalation/index.html#environment)に興味深い情報はあるか？
- [ ] [**PowerShellの履歴**](windows-local-privilege-escalation/index.html#powershell-history)にパスワードはあるか？
- [ ] [**インターネット設定**](windows-local-privilege-escalation/index.html#internet-settings)に興味深い情報はあるか？
- [ ] [**ドライブ**](windows-local-privilege-escalation/index.html#drives)は？
- [ ] [**WSUSのエクスプロイト**](windows-local-privilege-escalation/index.html#wsus)は？
- [ ] [**サードパーティ製エージェントの自動更新機能 / IPCの悪用**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)は？

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[ログ記録 / AVの列挙](windows-local-privilege-escalation/index.html#enumeration)

- [ ] [**監査** ](windows-local-privilege-escalation/index.html#audit-settings)と[**WEF** ](windows-local-privilege-escalation/index.html#wef)の設定を確認する
- [ ] [**LAPS**](windows-local-privilege-escalation/index.html#laps)を確認する
- [ ] [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)が有効か確認する
- [ ] [**LSA保護**](windows-local-privilege-escalation/index.html#lsa-protection)は？
- [ ] [**Credentials Guard**](windows-local-privilege-escalation/index.html#credentials-guard)[は？](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**キャッシュされた資格情報**](windows-local-privilege-escalation/index.html#cached-credentials)は？
- [ ] [**AV**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)が存在するか確認する
- [ ] [**AppLockerポリシー**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)は？
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**管理者保護 / UIAccess によるサイレント昇格**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**セキュアデスクトップのアクセシビリティ レジストリ伝播（RegPwn）**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**ユーザー権限**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] [**現在の**ユーザーの**権限**](windows-local-privilege-escalation/index.html#users-and-groups)を確認する
- [ ] あなたは[**特権グループのメンバー**](windows-local-privilege-escalation/index.html#privileged-groups)ですか?
- [ ] これらの[特権が現在のトークンに含まれているか](windows-local-privilege-escalation/access-tokens.md)を確認します。**無効**と表示されていても対象です: **SeImpersonatePrivilege、SeAssignPrimaryPrivilege、SeTcbPrivilege、SeBackupPrivilege、SeRestorePrivilege、SeCreateTokenPrivilege、SeLoadDriverPrivilege、SeTakeOwnershipPrivilege、SeDebugPrivilege**。無効化されている特権を有効にできるのは、その特権がすでにトークンに含まれている場合のみです。<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] ボリューム保守権限として[**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md)を確認します。それだけでは、ボリュームの生データへの読み取りアクセスが許可されていることにはなりません。ディスクまたはボリュームを開くには、別途アクセス要件もあります。<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**ユーザーセッション**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] [**ユーザーのホームディレクトリ**](windows-local-privilege-escalation/index.html#home-folders)を確認する（アクセス可能か？）
- [ ] [**パスワードポリシー**](windows-local-privilege-escalation/index.html#password-policy)を確認する
- [ ] [**クリップボードの内容**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)は？

### <span class="translation-source-anchor" id="network"></span>[ネットワーク](windows-local-privilege-escalation/index.html#network)

- [ ] **現在の** [**ネットワーク** **情報**](windows-local-privilege-escalation/index.html#network)を確認する
- [ ] 外部からのアクセスが制限されている**隠れたローカルサービス**を確認する

### <span class="translation-source-anchor" id="running-processes"></span>[実行中のプロセス](windows-local-privilege-escalation/index.html#running-processes)

- [ ] プロセスのバイナリの[**ファイルとフォルダーのアクセス許可**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**メモリからのパスワード探索**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**安全でないGUIアプリ**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] `ProcDump.exe`を使って**興味深いプロセス**から認証情報を盗む？（Firefox、Chromeなど...）

### <span class="translation-source-anchor" id="services"></span>[サービス](windows-local-privilege-escalation/index.html#services)

- [ ] [**変更できるサービス**はありますか？](windows-local-privilege-escalation/index.html#permissions)
- [ ] [いずれかの**サービス**によって**実行**される**バイナリ**を**変更**できますか？](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [任意の**サービス**の**レジストリ**を**変更**できますか？](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [**引用符で囲まれていないサービス**のバイナリ**パス**を悪用できますか？](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [サービストリガー：特権サービスを列挙してトリガーする](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**アプリケーション**](windows-local-privilege-escalation/index.html#applications)

- [ ] **書き込み** [**権限**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**スタートアップアプリケーション**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **脆弱な** [**ドライバー**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[DLLハイジャック](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] PATH内の任意のフォルダーに**書き込めますか**？
- [ ] **存在しないDLLを読み込もうとする**既知のサービスバイナリはありますか？
- [ ] 任意の**バイナリフォルダー**に**書き込めますか**？

### <span class="translation-source-anchor" id="network-1"></span>[ネットワーク](windows-local-privilege-escalation/index.html#network)

- [ ] ネットワーク（共有、インターフェイス、ルート、近隣ノードなど）を列挙する
- [ ] localhost（127.0.0.1）で待ち受けているネットワークサービスを重点的に確認する

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windowsの資格情報](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)の資格情報
- [ ] 利用できる可能性のある[**Windows資格情報マネージャー**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault)の資格情報はありますか？
- [ ] 興味深い[**DPAPI資格情報**](windows-local-privilege-escalation/index.html#dpapi)はありますか？
- [ ] 保存済み[**Wi-Fiネットワーク**](windows-local-privilege-escalation/index.html#wifi)のパスワードはありますか？
- [ ] [**保存済みRDP接続**](windows-local-privilege-escalation/index.html#saved-rdp-connections)に興味深い情報はありますか？
- [ ] [**最近実行したコマンド**](windows-local-privilege-escalation/index.html#recently-run-commands)にパスワードはありますか？
- [ ] [**リモートデスクトップ資格情報マネージャー**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)のパスワードはありますか？
- [ ] [**AppCmd.exe**が存在します](windows-local-privilege-escalation/index.html#appcmd-exe)か？資格情報はありますか？
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? DLL サイドローディング?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[ファイルとレジストリ（認証情報）](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**認証情報**](windows-local-privilege-escalation/index.html#putty-creds) **および** [**SSH ホストキー**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] レジストリ内の[**SSH キー**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] [**無人インストール用ファイル**](windows-local-privilege-escalation/index.html#unattended-files)内のパスワード?
- [ ] [**SAM と SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)のバックアップはあるか?
- [ ] 生ボリュームの読み取り可能なハンドルへのアクセスが別途許可されている場合は、`SAM`、`SYSTEM`、DPAPI のデータ、および `MachineKeys` が露出する可能性を評価してください。このアクセスを **SeManageVolumePrivilege** だけから推測しないでください。<sup>[[5]](#references)</sup>
- [ ] [**クラウド認証情報**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml) ファイル?
- [ ] [**キャッシュされた GPP パスワード**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] [**IIS Web 構成ファイル**](windows-local-privilege-escalation/index.html#iis-web-config)内のパスワード?
- [ ] [**Web** **ログ**](windows-local-privilege-escalation/index.html#logs)に興味深い情報はあるか?
- [ ] ユーザーに[**認証情報を尋ねる**](windows-local-privilege-escalation/index.html#ask-for-credentials)か?
- [ ] [**ごみ箱内に興味深いファイル**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)はあるか?
- [ ] 認証情報を含む[**その他のレジストリ**](windows-local-privilege-escalation/index.html#inside-the-registry)はあるか?
- [ ] [**ブラウザーデータ**](windows-local-privilege-escalation/index.html#browsers-history)（データベース、履歴、ブックマークなど）の中は?
- [ ] ファイルとレジストリ内で[**一般的なパスワード検索**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry)
- [ ] パスワードを自動検索する[**ツール**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords)

### <span class="translation-source-anchor" id="leaked-handlers"></span>[漏洩したハンドル](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] 管理者が実行しているプロセスのハンドルにアクセスできますか?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[パイプクライアントの偽装](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] 悪用できるか確認してください



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Project Zero - UI Access を悪用して Administrator Protection を回避する](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RegPwnの脆弱性](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - 特権](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - トークン内の特権の変更](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFileによる物理ディスクとボリューム](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - ファイルシステムでの特権の管理](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
