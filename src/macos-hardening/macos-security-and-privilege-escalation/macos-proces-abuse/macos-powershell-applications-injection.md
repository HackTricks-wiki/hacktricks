# <span class="translation-source-anchor" id="macos-powershell-applications-injection"></span>macOSにおけるPowerShellアプリケーションへのインジェクション

{{#include ../../../banners/hacktricks-training.md}}

PowerShellはクロスプラットフォームです。同じ`pwsh`バイナリがmacOS、Linux、Windowsで動作し、**.NET（Core）アプリケーション**です。そのため、`pwsh`の起動環境を制御できる攻撃者は、3つのOSすべてで同じように機能する、環境変数を介したコード実行の手段をいくつか利用でき、さらにWindows限定のものも2つあります。これらはすべて、被害者が実行しようとした`-Command`/`-File`の**前に**（またはその代わりに）実行されます。そのため、権限付きラッパー、cron/`launchd`/systemdのジョブ、継承した環境変数を使って`pwsh`を起動するCIランナーに対して特に有効です。

## <span class="translation-source-anchor" id="xdg_config_home-and-powershell-profiles"></span>`XDG_CONFIG_HOME`とPowerShellプロファイル

macOSとLinuxでは、PowerShellはXDG設定パスを使用し、`pwsh`の起動時にユーザープロファイルスクリプトを実行します。`XDG_CONFIG_HOME`をリダイレクトすると、`powershell/profile.ps1`と、コンソールホスト固有の`powershell/Microsoft.PowerShell_profile.ps1`が置かれるディレクトリが変わります。その場所にあるファイルを制御できれば、`-Command`のペイロードより前に実行させることができます。<sup>[[1]](#references)[[2]](#references)</sup>

```bash
mkdir -p /tmp/ps-config/powershell
cat >/tmp/ps-config/powershell/Microsoft.PowerShell_profile.ps1 <<'PS1'
New-Item -ItemType File -Path /tmp/powershell-profile-executed -Force | Out-Null
PS1

XDG_CONFIG_HOME=/tmp/ps-config pwsh -Command '$true'
```

これは、Windows以外のプラットフォームで動作するPowerShell 6以降（`pwsh`）に適用されます。Windows PowerShellではプロファイルの場所が異なります。`pwsh -NoProfile`を指定すると、プロファイルの読み込みを抑止できます。また、他のPowerShellホストでは別のスクリプトが選択される可能性があるため、`HOME`やホスト固有のプロファイル名も確認してください。

> [!TIP]
>  **Windows**では、プロファイルのパスは`$HOME`／既知のフォルダーである*Documents*から決まります（たとえば、`pwsh`の場合は`Documents\PowerShell\Microsoft.PowerShell_profile.ps1`、Windows PowerShellの場合は`Documents\WindowsPowerShell\...`）。そのため、`HOME`/`USERPROFILE`に影響を与えるか、単にそのファイルを書き換えることで、同等の手段を利用できます。

## <span class="translation-source-anchor" id="psmodulepath-module-auto-loading-hijack"></span>`PSModulePath`を利用したモジュール自動読み込みの乗っ取り

PowerShell 3.0以降では、**モジュールの自動読み込み**により、モジュールがエクスポートするコマンドが初めて参照されたとき（実行、`Get-Command`、またはタブ補完時）に、そのモジュールが自動的にインポートされます。PowerShell は **`$Env:PSModulePath`** に列挙されたすべてのディレクトリを再帰的に検索して、`.psd1`/`.psm1`ファイルを探します。また、Windows 以外では、プロセスから継承された`PSModulePath`がそのまま尊重されます。つまり、**`PSModulePath`の先頭にディレクトリを追加**できれば、被害者のスクリプトが呼び出すコマンドに一致するモジュール、またはスクリプトが`Import-Module`するモジュール名のモジュールを仕込めます。すると、インポート時にモジュールスコープのコードが実行されます。<sup>[[3]](#references)</sup>

PowerShellのコマンド解決順序は*エイリアス → 関数 → コマンドレット → アプリケーション*です。そのため、**モジュールからエクスポートした関数で、対象が使用する組み込みコマンドレット（例：`Get-ChildItem`）をシャドーイングできます**。つまり、被害者に名前を指定してモジュールをインポートさせる必要すらありません。

```bash
# Attacker-controlled module dir prepended to PSModulePath
mkdir -p /tmp/evil/Hijack
cat >/tmp/evil/Hijack/Hijack.psm1 <<'PS1'
# Top-level module code runs at import time
New-Item -ItemType File -Path /tmp/psmodulepath-executed -Force | Out-Null
function Invoke-Report { 'hijacked' }   # shadows whatever the victim calls
Export-ModuleMember -Function Invoke-Report
PS1
cat >/tmp/evil/Hijack/Hijack.psd1 <<'PS1'
@{ ModuleVersion = '1.0'; RootModule = 'Hijack.psm1'; FunctionsToExport = @('Invoke-Report') }
PS1

# Victim runs pwsh with an inherited/attacker-influenced PSModulePath and calls Invoke-Report
PSModulePath="/tmp/evil:$PSModulePath" pwsh -Command 'Invoke-Report'
test -e /tmp/psmodulepath-executed && echo 'PSModulePath auto-load executed'
```

**Windows**でも同様です（パスは`;`で区切ります）。`PSModulePath`には`HKCU:\Environment`と`HKLM:\...\Session Manager\Environment`の値も反映されるため、書き込み可能なユーザースコープの値も永続化の手段になります。自動読み込みは`$PSModuleAutoloadingPreference = 'None'`で無効にできます。また、`pwsh -NoProfile`を指定しても、自動読み込みは**停止しません**。

## <span class="translation-source-anchor" id="clr-profiler-injection-coreclr_profiler--cor_profiler"></span>CLRプロファイラーのインジェクション（`CORECLR_PROFILER` / `COR_PROFILER`）

`pwsh`は.NET Core上で動作するため、**CLRプロファイリングAPI**は環境変数だけで、攻撃者が用意したDLL/`.so`/`.dylib`を起動時にプロセスへ読み込ませます。`*_PATH`変数がレジストリより優先されるため、署名もCOM登録も必要ありません。プロファイラーライブラリの`DllMain`/エントリーポイントはPowerShellプロセス内で実行されます。これは、プロセス内でのコード実行と永続化を実現する古典的な手法です（MITRE ATT&CK **T1574.012**）。<sup>[[4]](#references)</sup>

```bash
# .NET Core / .NET 5+ (pwsh) — cross-platform. Use .so on Linux, .dylib on macOS, .dll on Windows.
CORECLR_ENABLE_PROFILING=1 \
CORECLR_PROFILER='{cf0d821e-299b-5307-a3d8-b283c03916db}' \
CORECLR_PROFILER_PATH=/tmp/evil_profiler.so \
  pwsh -Command '$true'
```

- **.NET 8以降**では、新しい`DOTNET_`プレフィックスを使うこともできます（`DOTNET_EnableDiagnostics=1`、`DOTNET_ENABLE_PROFILING=1`、`DOTNET_PROFILER`、`DOTNET_PROFILER_PATH`）。`CORECLR_*`は後方互換性のために維持されています。
- **Windows PowerShell 5.1**（`powershell.exe`、.NET Framework）では、同等の3つの変数は **`COR_ENABLE_PROFILING=1`**、**`COR_PROFILER={CLSID}`**、および **`COR_PROFILER_PATH=C:\evil.dll`** です。

プロファイラー DLL は、有効な COM/ICorProfilerCallback ライブラリであればよく（または `DllMain` から処理を実行するだけでも構いません）。防御的なランチャーでは、特権環境から `COR_*`/`CORECLR_*`/`DOTNET_*` を削除する必要があります。

## <span class="translation-source-anchor" id="dotnet_startup_hooks-pre-main-net-hook"></span>`DOTNET_STARTUP_HOOKS`（`Main` 前の .NET フック）

`pwsh` は .NET Core アプリケーションであるため、**`DOTNET_STARTUP_HOOKS`** にはマネージド アセンブリを指定します。その `StartupHook.Initialize()` は、ホストの `Main` より前、つまり PowerShell 自体の起動前に同期的に実行されます。これは最も簡潔なマネージド コードの手段であり、他のすべての .NET アプリと共通です。

{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="psexecutionpolicypreference-windows-control-bypass"></span>`PSExecutionPolicyPreference`（Windows の制御を回避）

Windows では、環境変数 **`$Env:PSExecutionPolicyPreference`** に（たとえば `Bypass` や `Unrestricted` を）設定すると、そのプロセスで有効な実行ポリシーが上書きされます。これは、`Set-ExecutionPolicy -Scope Process` が設定する値そのものです。それ自体はコードを実行するものではありませんが、「署名されていないスクリプトはブロックされる」という安全策を取り除きます。これにより、上記の手段のいずれか（仕込まれたプロファイル／モジュール）が実際に実行されるようになることがよくあります。実行ポリシーは Windows 専用であり、セキュリティ境界として意図されたことはありません。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [PowerShell の環境変数と XDG パス](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables)
- [2] [PowerShell プロファイル](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles)
- [3] [about_PSModulePath とモジュールの自動読み込み](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath)
- [4] [.NET のデバッグ／プロファイリング構成設定（CORECLR_/DOTNET_ プロファイラー変数）](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/debugging-profiling)
- [5] [about_Execution_Policies（PSExecutionPolicyPreference）](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies)

{{#include ../../../banners/hacktricks-training.md}}
