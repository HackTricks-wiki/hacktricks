# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>書き込み可能なシステム PATH と DLL ハイジャックによる権限昇格

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>はじめに

**システム全体の `PATH` に含まれるディレクトリに書き込める**場合（自分のユーザー `PATH` だけではありません）、システム上で**権限を昇格**できる可能性があります。

これは、より高い権限で動作するサービスやプロセスが、先に検索する場所には存在しない DLL を読み込もうとし、最終的に書き込み可能なシステム `PATH` ディレクトリを検索する場合に、**DLL ハイジャック**として悪用できます。

書き込み可能な Machine `PATH` エントリは、コード実行を証明するものではなく、あくまで悪用の**足がかり**です。標準の検索順序を使用するパッケージ化されていないアプリケーションでは、リダイレクト、API sets、SxS、読み込み済みモジュールのリスト、KnownDLLs、アプリケーションと Windows のディレクトリ、現在のディレクトリを検索した後に `PATH` に到達します。フルパスの指定や `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` のポリシーによって、`PATH` が検索対象から完全に除外される場合もあります。<sup>[[4]](#references)</sup>

**DLL ハイジャック**の詳細については、以下を参照してください。

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>DLL ハイジャックによる権限昇格

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>見つからない DLL の特定

まず、**プロセスを特定**します。そのプロセスは**より高い権限**で動作し、**書き込み可能なシステム `PATH` ディレクトリから DLL を読み込もうとします**。

この手法が依存するのは、**Machine/System PATH** のエントリであり、自分の **User PATH** だけではないことを忘れないでください。そのため、Procmon での調査に時間を費やす前に、**Machine PATH** のエントリを列挙し、どれに書き込めるかを確認する価値があります。<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

ACL の表示だけでは誤解を招く場合があります。グループへの所属、拒否 ACE、継承されたアクセス許可が結果に影響するためです。許可されたテストでは、作成・削除の試行によって **現在のトークンの実効アクセス権** を確認できます（この試行は侵襲的であり、アラートが発生する可能性があります）:<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span><span class="translation-source-anchor" id="対象の実効-path-を確認する"></span>対象プロセスの有効な `PATH` を確認する

レジストリから読み取った Machine `PATH` は設定データです。ローダーが使用するのは **対象プロセス** の環境ブロックです。各プロセスはそれぞれ環境ブロックを持ち、子プロセスは通常、親プロセスの環境ブロックのコピーを継承します。そのため、長時間稼働しているサービスは古い値を保持している可能性があり、カスタム環境で起動されたサービスの値はシェルで確認できる値と異なる場合があります。対象の PID がそのディレクトリを正確に調べたことを示す Procmon の観測結果を確かな根拠としてください。検証環境で `PATH` を変更した後は、該当するプロセスツリーを再起動するかシステムを再起動してから、検索が行われないと結論付けてください。<sup>[[5]](#references)</sup>

こうしたケースでは、それらのプロセスがすでに稼働している可能性があることが問題です。サービスが読み込もうとして失敗する DLL を特定するには、できるだけ早く（プロセスが起動する前に）Procmon を起動し、次の操作を行います。

> [!WARNING]
> ユーザーが書き込めるディレクトリを Machine `PATH` に追加すると、**脆弱な状態が作り出されます**。特権プロセスのうち、どのプロセスが `PATH` 内のそのディレクトリを参照するかを明らかにするため、この操作は隔離された調査用 VM でのみ行ってください。評価対象のホストでは、システム設定を変更せず、既存の書き込み可能なエントリを監視してください。<sup>[[1]](#references)</sup>

- **作成する**: フォルダー `C:\privesc_hijacking` を作成し、パス `C:\privesc_hijacking` を **システムの Path 環境変数** に追加します。これは **手動** または **PS** で行えます。

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- **`procmon`** を起動し、**`Options`** --> **`Enable boot logging`** に進み、表示されたプロンプトで **`OK`** を押します。
- 次に、**再起動**します。コンピューターが再起動すると、**`procmon`** はできるだけ早くイベントの **記録** を開始します。
- **Windows** が **起動したら、`procmon` を再度実行**します。すでに実行されていたことが通知され、イベントをファイルに **保存するかどうか尋ねられます**。**はい** を選び、**イベントをファイルに保存**します。
- **その後**、**ファイル** が **生成されたら**、開いている **`procmon`** のウィンドウを **閉じ**、**イベントファイルを開きます**。
- **プロセスが読み込もうとした** DLL のうち、書き込み可能な System Path フォルダーにあるものをすべて見つけるため、次の **フィルター** を追加します。

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **ブートログが必要なのは、通常の方法では観察できないほど早期に起動するサービスだけです**。対象のサービスやプログラムを **必要に応じて起動できる** 場合（たとえば、COM インターフェースの操作、サービスの再起動、スケジュールされたタスクの再実行によって）、通常は **`Path contains .dll`**、**`Result is NAME NOT FOUND`**、**`Path begins with <writable_machine_path>`** などのフィルターを設定して、通常の Procmon キャプチャを続けるほうが早く済みます。

### <span class="translation-source-anchor" id="missed-dlls"></span><span class="translation-source-anchor" id="見逃された-dll"></span>見つからなかった DLL

無料の **仮想（vmware）Windows 11 マシン** でこれを実行したところ、次の結果が得られました。

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

この場合、`.exe` の結果は無視してください。見つからない DLL を探す試行は、次のサービスから発生しました。

| サービス                        | DLL                | コマンドライン                                                       |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| タスク スケジューラ (Schedule)   | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| 診断ポリシー サービス (DPS)      | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

次の例では、[**権限昇格を目的とした `WptsExtensions.dll` の悪用**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)に関するこの記事で説明されている手法を使用します。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span><span class="translation-source-anchor" id="追加で-triage-する価値のある候補"></span>調査する価値があるその他の候補

`WptsExtensions.dll` はよい例ですが、特権サービスで繰り返し見つかる **phantom DLL** はこれだけではありません。現在の検出ルールや公開されている DLL ハイジャックのカタログでも、次のような名前が引き続き追跡されています。<sup>[[2]](#references)</sup>

| サービス / シナリオ | 見つからない DLL | 備考 |
| --- | --- | --- |
| タスク スケジューラ (`Schedule`) | `WptsExtensions.dll` | クライアント システムでの典型的な **SYSTEM** 権限取得候補。書き込み可能なディレクトリが **Machine PATH** にあり、サービスが起動時にその DLL を探索する場合に有効です。 |
| Windows Server 上の NetMan | `wlanhlp.dll` / `wlanapi.dll` | **サーバー エディション** では、サービスが **SYSTEM** として実行され、一部のビルドでは **一般ユーザーが必要に応じて起動できる** ため、再起動時にしか利用できないケースより有望です。 |
| Connected Devices Platform Service (`CDPSvc`) | `cdpsgshims.dll` | 通常、まず **`NT AUTHORITY\LOCAL SERVICE`** の権限が得られます。それでも、トークンには **`SeImpersonatePrivilege`** があるため、多くの場合は十分であり、[RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md) につなげられます。 |

これらの名前は、成功が保証された候補ではなく、**トリアージの手がかり** として扱ってください。挙動は **SKU やビルドに依存** し、Microsoft がリリース間で変更する可能性があります。重要なのは、**Machine PATH をたどる高権限サービスが探す、見つからない DLL** を探すことです。特に、サービスを **再起動せずに再度トリガーできる** 場合は有望です。

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span><span class="translation-source-anchor" id="weaponize-する前に-candidate-を検証する"></span>悪用する前に候補を検証する

`NAME NOT FOUND` イベントだけでは不十分です。ペイロードを配置する前に、一連の条件をすべて確認してください。<sup>[[1]](#references)[[4]](#references)</sup>

1. イベントの **PID、コマンドライン、サービス アカウント、整合性レベル** が想定どおりであり、見つからないパスが書き込み可能な Machine `PATH` ディレクトリと完全に一致すること。
2. 同じ DLL のベース名について、それより前に探索されるディレクトリで `SUCCESS` が返されておらず、読み込み済みモジュールの一覧、KnownDLLs、リダイレクト、SxS マニフェストによってもモジュールが解決されないこと。
3. 低権限ユーザーが意図したトリガーを実行すると、探索が繰り返されること。起動時にしか行われない探索も利用できますが、必要に応じて実行できる探索に比べると、運用上はるかに不利です。
4. ペイロードのアーキテクチャがプロセスと一致すること。アプリケーションが後でエクスポートを解決する場合は、正規の DLL をプロキシするか、想定されるシンボルをエクスポートしてください。[DLL の作成とコンパイル](README.md#creating-and-compiling-dlls) を参照してください。
5. まず、PID、ID、タイムスタンプを記録する無害なカナリア DLL を使用してください。先行するファイル探索によってコードが実行されたと推測するのではなく、Procmon で配置先のパスからの **`Load Image`** が成功したことを確認してください。

### <span class="translation-source-anchor" id="exploitation"></span>悪用

**権限を昇格する** には、**`WptsExtensions.dll`** をハイジャックします。**パス** と **名前** が分かったら、悪意のある DLL を生成します。

[**これらの例のいずれかを試すことができます**](README.md#creating-and-compiling-dlls)。実行できるペイロードには、リバースシェルの取得、ユーザーの追加、ビーコンの実行などがあります...

> [!WARNING]
> **すべてのサービスが** **`NT AUTHORITY\SYSTEM`** として **実行されるわけではありません**。一部のサービスは **`NT AUTHORITY\LOCAL SERVICE`** として実行され、**権限が少ない**ため、これらのサービスを悪用しても新しいユーザーを作成できない場合があります。\
> ただし、このアカウントには **`SeImpersonatePrivilege`** ユーザー権限があるため、[**Potato スイートを使用して権限を昇格できます**](../roguepotato-and-printspoofer.md)。この場合は、ユーザーの作成を試みるよりもリバースシェルを使用する方が適しています。

**タスク スケジューラ** サービスは通常 **`NT AUTHORITY\SYSTEM`** として実行されますが、実際の環境を確認し、サービス名だけから実行時のアカウントを推測しないでください。<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

**悪意のある DLL を生成したら** （_私の場合は x64 のリバースシェルを使用し、シェルを取得できましたが、msfvenom で生成したものだったため Defender に停止されました_）、**WptsExtensions.dll** という名前で書き込み可能な System Path に保存し、コンピューターを **再起動** します（または、影響を受けるサービスやプログラムが再実行されるように、サービスを再起動するなどしてください）。

サービスが再起動すると、**DLL がロードされて実行されるはずです**（**ライブラリが想定どおりロードされたか** を確認するために、**Procmon** を使った方法を **再利用** できます）。

> [!NOTE]
> 実行をトリガーする前に、後片付けを計画してください。サービスが DLL をマッピングしたままにして、停止するまでファイルをロックする場合があります。`WptsExtensions.dll` の場合、Task Scheduler を停止するには昇格した権限が必要です。目的のコンテキストを取得したら、対象を安全に停止し、ペイロードを削除して、ラボでのみ行った `PATH` の変更を元に戻してください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>修正策 / 検出

Machine `PATH` に含まれるすべてのディレクトリから、弱い書き込み権限の付与を削除し、古いエントリを除去してください。開発者は、信頼できるライブラリをフルパスでロードするか、`SetDefaultDllDirectories` / `LoadLibraryEx` の検索フラグを使用して検索先を制限するべきです。防御側は、Machine `PATH` の変更と、特権プロセスがシステムディレクトリ以外のユーザーが書き込み可能なディレクトリから DLL をロードする動作を関連付けて検出できます。<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="参考資料"></span>References

- [1] [Windows の DLL ハイジャックについての解説（明確になっていることを願って）](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [永続化または権限昇格を目的とした疑わしい DLL のロード](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL ハイジャック – Windows の権限昇格](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [ダイナミックリンクライブラリの検索順序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [環境変数](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
