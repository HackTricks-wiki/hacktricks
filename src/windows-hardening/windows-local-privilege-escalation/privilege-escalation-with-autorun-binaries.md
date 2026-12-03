# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Autorunsを使った権限昇格

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic**を使うと、**起動時**にプログラムを実行できます。起動時に実行されるよう設定されているバイナリを確認するには、次のコマンドを使用します。

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>スケジュールされたタスク

**タスク**は、**特定の頻度**で実行するようスケジュールできます。次のコマンドを使って、実行がスケジュールされているバイナリを確認します。

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

`/sc ONLOGON /rl HIGHEST`を指定して作成したタスクは、**登録されたプリンシパルで利用可能な**最高の実行レベルを要求します。このスイッチだけでは、そのプリンシパルは変更されず、UACも回避できません。低い権限で実行されているプロセスは、最高の実行レベルを持つタスクを登録したり、タスクの実行ユーザーとしてSYSTEMを選択したりできません。上記の例は、すでに昇格済みの呼び出し元が実行する操作として扱い、標準ユーザーからSYSTEMへ昇格する手段と見なさないでください。<sup>[[8]](#references)</sup>

SYSTEMとして実行される有効なタスクは、タスク定義とアクションファイルが保護されていても、確認が必要です。[タスクをオンデマンドで実行するには、タスクに対する実行権限が必要です](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)。低い権限のユーザーがその権限を持つ場合は、実際のアクションを詳しく調べてください。特に、Active DirectoryのACLを変更したり、アカウント保護設定をリセットしたりするPowerShellスクリプトに注意してください。タスクの`AllowDemandStart`設定を確認し、スクリプトの入力と影響を検証してください。固定タスクを起動する権限だけでは、任意のコードを実行できるとは限りません。

## <span class="translation-source-anchor" id="folders"></span>フォルダー

**スタートアップフォルダーにあるすべてのバイナリは、起動時に実行されます**。一般的なスタートアップフォルダーは次に示すとおりですが、スタートアップフォルダーの場所はレジストリに記載されています。[場所についてはこちらをご覧ください。](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

より高い権限を持つユーザーのスタートアップ項目が、別のユーザーが書き込み可能なディレクトリから繰り返しファイルを開く、保護されたスクリプトを起動する場合があります。そのディレクトリを権限昇格の経路と見なす前に、項目の**実際のログオンID**、スクリプトの入力ディレクトリとACL、そして実際のアクションを確認してください。特に、[`hh.exe`はコンパイル済みHTML Help（`.chm`）ファイルを開きます](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program)。呼び出し元から渡されたファイルをスクリプトがこれに渡す場合、ファイル名や先頭のバイトを確認していても、コンテンツの信頼境界を越えることになります。[HTML Helpのポリシーでは、実行可能なショートカットを制限できます](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands)。そのため、適用されているポリシーと、アクセス可能なコンテンツの動作を確認してください。`.chm`という拡張子やマジックバイトだけでは、より高い権限でコードが実行される証拠にはなりません。列挙中に信頼できないファイルを開くことなく、自動実行設定、プロセスのコマンドライン、パスのアクセス権を調べてください。

同じコンテンツの信頼境界の問題は、より高い権限を持つユーザーが、別のユーザーによって差し替え可能なドキュメントフォルダーから`.chm`を**手動で開く**場合にも発生します。対象ファイルと親ディレクトリの書き込み権限、実際のビューアーの実行ユーザーとファイルを開いたイベント、そして有効なHTML Helpポリシーを確認してください。フォルダーが書き込み可能であることや、ドキュメントの確認を求められたことだけでは、より高い権限のユーザーが攻撃者の制御下にあるコンテンツを開いたとは言えません。

> **参考情報**：アーカイブの展開時に悪用される*パストラバーサル*脆弱性（WinRAR 7.13以前で悪用されたCVE-2025-8088など）を利用すると、**解凍中にこれらのスタートアップフォルダー内へペイロードを直接配置でき**、次回のユーザーログオン時にコードが実行されます。この手法の詳細については、次を参照してください：


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>レジストリ

> [!TIP]
> [ここからの注記](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f)：レジストリエントリ**Wow6432Node**は、64ビット版Windowsを実行していることを示します。オペレーティングシステムはこのキーを使用して、64ビット版Windowsで動作する32ビットアプリケーション向けにHKEY_LOCAL_MACHINE\SOFTWAREの個別のビューを表示します。

### <span class="translation-source-anchor" id="runs"></span>実行

**一般的に知られている**自動実行レジストリ：

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

**Run**および**RunOnce**として知られるレジストリキーは、ユーザーがシステムにログインするたびにプログラムを自動実行するためのものです。キーのデータ値に割り当てられるコマンドラインは、260文字以下に制限されています。<sup>[[2]](#references)</sup>

**サービスの実行**（起動時のサービスの自動起動を制御可能）：

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx：**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

Windows Vista以降では、**Run**および**RunOnce**レジストリキーは自動的には生成されません。これらのキーのエントリは、プログラムを直接起動することも、依存関係として指定することもできます。たとえば、ログオン時にDLLファイルを読み込むには、「Depend」キーとともに**RunOnceEx**レジストリキーを使用できます。これは、システム起動時に「C:\temp\evil.dll」を実行するレジストリエントリを追加することで実現できます：<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **悪用例 1**：**HKLM**内の前述のレジストリのいずれかに書き込める場合、別のユーザーのログイン時に権限を昇格できます。

> [!TIP]
> **悪用例 2**：**HKLM**内のレジストリで指定されたバイナリを上書きできる場合、そのバイナリをバックドアに置き換えることで、別のユーザーのログイン時に権限を昇格できます。

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>スタートアップパス

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

**スタートアップ**フォルダーに配置されたショートカットは、ユーザーのログオン時またはシステムの再起動時に、サービスやアプリケーションを自動的に起動します。**スタートアップ**フォルダーの場所は、**ローカルコンピューター**と**現在のユーザー**の両方のスコープについて、レジストリで定義されています。つまり、指定されたこれらの**スタートアップ**の場所にショートカットを追加すれば、ログオンまたは再起動後にリンク先のサービスやプログラムが起動します。そのため、プログラムを自動実行するスケジュールを設定する簡単な方法となります。<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
>  **HKLM**配下のいずれかの\[User] Shell Folderを上書きできれば、その場所を自分が制御するフォルダーに指定し、ユーザーがシステムにログインするたびに実行されるバックドアを配置して、権限を昇格できます。

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

このユーザーごとのレジストリ値には、そのユーザーのログオン時に実行されるスクリプトまたはコマンドを指定できます。主に**永続化**のためのプリミティブです。影響を受けるユーザーのコンテキストでのみ実行されますが、侵害後の調査や自動実行項目の確認時にもチェックする価値があります。<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> 現在のユーザーに対してこの値を書き込める場合、管理者権限がなくても、次回の対話型ログオン時に実行を再度トリガーできます。別のユーザーのハイブに対して書き込める場合、そのユーザーのログオン時にコードを実行できる可能性があります。

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- 対象ユーザーがすでに読み取り可能なランチャーファイルの`.bat`、`.cmd`、`.ps1`などには、フルパスを指定してください。
- この値が削除されるまで、ログオフや再起動後も有効です。
- `HKLM\...\Run`とは異なり、これ自体で**昇格**が許可されるわけではありません。ユーザースコープの永続化です。

### <span class="translation-source-anchor" id="winlogon-keys"></span>Winlogonキー

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

通常、**Userinit**キーには**userinit.exe**が設定されています。ただし、このキーが変更されていると、ユーザーのログオン時に指定された実行ファイルも**Winlogon**によって起動されます。同様に、**Shell**キーは、Windowsの既定のシェルである**explorer.exe**を指すように設定されています。<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> レジストリ値またはバイナリを上書きできれば、権限を昇格できます。

### <span class="translation-source-anchor" id="policy-settings"></span>ポリシー設定

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

**Run**キーを確認してください。

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### AlternateShell

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>セーフモードのコマンドプロンプトを変更する

`HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`のWindowsレジストリには、既定で`cmd.exe`が設定された **`AlternateShell`** 値があります。つまり、起動時にF8キーを押して「セーフモードとコマンドプロンプト」を選択すると、`cmd.exe`が使用されます。ただし、F8キーを押して手動で選択しなくても、このモードでコンピューターが自動的に起動するよう設定できます。

「セーフモードとコマンドプロンプト」で自動起動するブートオプションを作成する手順:<sup>[[5]](#references)</sup>

1. `boot.ini`ファイルの属性を変更して、読み取り専用、システム、隠し属性を解除します: `attrib c:\boot.ini -r -s -h`
2. `boot.ini`を開いて編集します。
3. 次のような行を挿入します: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. 変更を`boot.ini`に保存します。
5. 元のファイル属性を再設定します: `attrib c:\boot.ini +r +s +h`

- **エクスプロイト1:** **AlternateShell**レジストリキーを変更すると、カスタムコマンドシェルを設定でき、不正アクセスに利用される可能性があります。
- **エクスプロイト 2（PATH の書き込み権限）：** システムの**PATH**変数のいずれかの部分、特に`C:\Windows\system32`より前の部分への書き込み権限があると、カスタムの`cmd.exe`を実行できます。システムがセーフモードで起動された場合、これはバックドアとして機能する可能性があります。
- **エクスプロイト 3（PATH と boot.ini の書き込み権限）：** `boot.ini`への書き込み権限があれば、セーフモードでの自動起動を有効にでき、次回の再起動時に不正アクセスが可能になります。

現在の**AlternateShell**設定を確認するには、次のコマンドを使用します。

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>インストール済みコンポーネント

Active Setup は、Windows の機能のひとつで、**デスクトップ環境が完全に読み込まれる前に開始します**。特定のコマンドの実行が優先され、ユーザーのログオンを続行する前に完了する必要があります。このプロセスは、レジストリの Run や RunOnce セクションにある項目など、ほかのスタートアップ項目が実行される前に行われます。

Active Setup は、次のレジストリキーによって管理されます。

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

これらのキーには、それぞれ特定のコンポーネントに対応するさまざまなサブキーがあります。特に注目すべきキーの値は次のとおりです。

- **IsInstalled：**
  - `0`の場合、コンポーネントのコマンドは実行されません。
  - `1`の場合、各ユーザーにつき一度コマンドが実行されます。`IsInstalled`の値が存在しない場合、これが既定の動作です。
- **StubPath：** Active Setup によって実行されるコマンドを定義します。`notepad`の起動など、有効なコマンドラインであれば指定できます。

**セキュリティ上の注意：**

- **`IsInstalled`** が`"1"`に設定されたキーの値を変更または書き込み、特定の **`StubPath`** を指定すると、不正なコマンド実行につながり、権限昇格に悪用される可能性があります。
- 十分な権限があれば、任意の **`StubPath`** 値が参照するバイナリファイルを変更することでも、権限昇格が可能です。

Active Setup コンポーネント全体の **`StubPath`** 設定を調べるには、次のコマンドを使用できます。

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>ブラウザー ヘルパー オブジェクト

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>ブラウザー ヘルパー オブジェクト（BHO）の概要

ブラウザー ヘルパー オブジェクト（BHO）は、Microsoft の Internet Explorer に追加機能を提供する DLL モジュールです。これらは起動するたびに Internet Explorer と Windows Explorer に読み込まれます。ただし、**NoExplorer**キーを 1 に設定すると実行をブロックでき、Windows Explorer の各インスタンスへの読み込みを防止できます。<sup>[[1]](#references)</sup>

BHO は Internet Explorer 11 を介して Windows 10 と互換性がありますが、新しいバージョンの Windows の既定のブラウザーである Microsoft Edge ではサポートされていません。

システムに登録されている BHO を調べるには、次のレジストリキーを確認します。

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

各BHOはレジストリ内で一意の識別子として機能する**CLSID**によって表されます。各CLSIDの詳細情報は`HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`にあります。

レジストリ内のBHOを照会するには、次のコマンドを使用できます。

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Internet Explorerの拡張機能

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

レジストリにはDLLごとに新しいレジストリ項目が1つ作成され、**CLSID**で表されることに注意してください。CLSIDの情報は`HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`で確認できます。

### <span class="translation-source-anchor" id="font-drivers"></span>フォントドライバー

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>コマンドを開く

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>コンテキストメニューのCOMハンドラー

エクスプローラーのコンテキストメニューハンドラーは、`HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers`や`HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`などのキーに登録されたシェル拡張機能です。ハンドラーの既定値、または場合によってはそのキー名がCLSIDです。そのCLSIDをたどって`HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`を確認します。既定値には、ハンドラーの呼び出し時に読み込まれるDLLが指定されています。

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

32ビットと64ビットの両方のレジストリビューを確認してください。`HKCR`はユーザーごとのクラス登録とコンピューター全体のクラス登録を統合するため、プロセスがどの基になるキーを解決するかを確認してください。低い権限のユーザーがコンピューター全体に適用される`InprocServer32`の値を変更できる場合、より高い権限のプロセスを別のDLLに誘導できる可能性があります。ただし、権限昇格には、そのプロセスがハンドラーを呼び出す必要があります。レジストリ値自体が保護されていても、書き込み可能なDLLパスが同様のリスクを生む可能性があります。

### <span class="translation-source-anchor" id="image-file-execution-options"></span>イメージファイル実行オプション

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

自動実行項目が見つかる場所はすべて、**すでに**[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe)によって検索されていることに注意してください。ただし、自動実行されるファイルを**より包括的に一覧表示する**には、Sysinternalsの[autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)を使用できます。

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>詳細

**レジストリなど、Autorunsに関する詳細はこちら** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [一般的なマルウェアの永続化メカニズム](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – 起動またはログオン時の自動起動実行: レジストリのRunキー／スタートアップフォルダー](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – 起動またはログオン時の初期化スクリプト: ログオンスクリプト（Windows）](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – 自動起動のカテゴリ（Windows Sysinternalsツールによるトラブルシューティング、第2版）](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [別のシェルを起動するブートオプションを追加する方法](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Metasploit 総括 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [Metasploit プルリクエスト #21032 – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – タスクのセキュリティ コンテキスト](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
