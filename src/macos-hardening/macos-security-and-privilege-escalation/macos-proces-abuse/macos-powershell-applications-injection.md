# <span class="translation-source-anchor" id="macos-powershell-applications-injection"></span>Injeção de aplicativos PowerShell no macOS

{{#include ../../../banners/hacktricks-training.md}}

O PowerShell é multiplataforma: o mesmo binário `pwsh` é executado no macOS, Linux e Windows, e é um **aplicativo .NET (Core)**. Isso dá a um invasor que controla o ambiente de uma invocação de `pwsh` várias primitivas de execução de código por variáveis de ambiente que funcionam de forma idêntica nos três sistemas operacionais, além de algumas exclusivas do Windows. Todas elas são executadas **antes** (ou em vez de) `-Command`/`-File` que a vítima pretendia executar, o que as torna ideais contra wrappers privilegiados, tarefas de cron/`launchd`/systemd e executores de CI que iniciam `pwsh` com um ambiente herdado.

## <span class="translation-source-anchor" id="xdg_config_home-and-powershell-profiles"></span>`XDG_CONFIG_HOME` e perfis do PowerShell

No macOS e no Linux, o PowerShell usa caminhos de configuração XDG e executa scripts de perfil do usuário quando o `pwsh` é iniciado. Redirecionar `XDG_CONFIG_HOME` altera o diretório que contém `powershell/profile.ps1` e o arquivo específico do host de console `powershell/Microsoft.PowerShell_profile.ps1`; um arquivo controlado nesse local pode, portanto, ser executado antes de uma carga útil `-Command`.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
mkdir -p /tmp/ps-config/powershell
cat >/tmp/ps-config/powershell/Microsoft.PowerShell_profile.ps1 <<'PS1'
New-Item -ItemType File -Path /tmp/powershell-profile-executed -Force | Out-Null
PS1

XDG_CONFIG_HOME=/tmp/ps-config pwsh -Command '$true'
```

Isso se aplica ao PowerShell 6+ (`pwsh`) em plataformas que não sejam Windows; o Windows PowerShell usa locais de perfil diferentes. `pwsh -NoProfile` impede o carregamento de perfis. Verifique também `HOME` e os nomes de perfil específicos do host, pois outros hosts do PowerShell podem escolher scripts diferentes.

> [!TIP]
> No **Windows** , os caminhos dos perfis são derivados de `$HOME` / da pasta conhecida *Documents* (por exemplo, `Documents\PowerShell\Microsoft.PowerShell_profile.ps1` para `pwsh`, `Documents\WindowsPowerShell\...` para Windows PowerShell), portanto, influenciar `HOME`/`USERPROFILE` — ou simplesmente gravar nesse arquivo — é uma primitiva equivalente.

## <span class="translation-source-anchor" id="psmodulepath-module-auto-loading-hijack"></span>Sequestro do carregamento automático de módulos por `PSModulePath`

Desde o PowerShell 3.0, o **carregamento automático de módulos** importa um módulo automaticamente na primeira vez que um comando exportado por ele é referenciado (invocado, consultado com `Get-Command` ou selecionado por preenchimento com tabulação). O PowerShell pesquisa recursivamente todos os diretórios listados em **`$Env:PSModulePath`** em busca de arquivos `.psd1`/`.psm1` e, em sistemas que não sejam Windows, o `PSModulePath` herdado pelo processo é respeitado tal como está. Assim, se você puder **preceder `PSModulePath` com um diretório**, poderá instalar um módulo que corresponda a um comando chamado pelo script da vítima ou ao nome de um módulo que o script importe com `Import-Module` — e o código no escopo do módulo será executado no momento da importação.<sup>[[3]](#references)</sup>

Como a resolução de comandos do PowerShell segue a ordem *Alias → Função → Cmdlet → Aplicativo*, uma **função exportada pelo seu módulo pode se sobrepor a um cmdlet integrado** usado pelo alvo (por exemplo, `Get-ChildItem`), então você nem precisa que a vítima importe algo pelo nome.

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

No **Windows** , o mesmo se aplica (caminhos separados por `;`); `PSModulePath` também recebe valores de `HKCU:\Environment` e `HKLM:\...\Session Manager\Environment`, portanto, um valor no escopo do usuário que possa ser gravado também é uma primitiva de persistência. O carregamento automático pode ser desativado com `$PSModuleAutoloadingPreference = 'None'`, e `pwsh -NoProfile` **não** o impede.

## <span class="translation-source-anchor" id="clr-profiler-injection-coreclr_profiler--cor_profiler"></span>Injeção por profiler do CLR (`CORECLR_PROFILER` / `COR_PROFILER`)

O `pwsh` é executado no .NET Core, então a **API de criação de perfil do CLR** carrega uma DLL/`.so`/`.dylib` do invasor no processo durante a inicialização, usando apenas o ambiente — sem assinatura nem registro COM, porque as variáveis `*_PATH` têm precedência sobre o registro. O ponto de entrada/`DllMain` da biblioteca do profiler é executado dentro do processo do PowerShell, uma técnica clássica de execução de código em processo e persistência (MITRE ATT&CK **T1574.012**).<sup>[[4]](#references)</sup>

```bash
# .NET Core / .NET 5+ (pwsh) — cross-platform. Use .so on Linux, .dylib on macOS, .dll on Windows.
CORECLR_ENABLE_PROFILING=1 \
CORECLR_PROFILER='{cf0d821e-299b-5307-a3d8-b283c03916db}' \
CORECLR_PROFILER_PATH=/tmp/evil_profiler.so \
  pwsh -Command '$true'
```

- No **.NET 8+** , as variáveis também podem usar o novo prefixo `DOTNET_` (`DOTNET_EnableDiagnostics=1`, `DOTNET_ENABLE_PROFILING=1`, `DOTNET_PROFILER`, `DOTNET_PROFILER_PATH`); `CORECLR_*` é mantido por compatibilidade com versões anteriores.
- No **Windows PowerShell 5.1** (`powershell.exe`, .NET Framework), a tríade equivalente é **`COR_ENABLE_PROFILING=1`**, **`COR_PROFILER={CLSID}`** e **`COR_PROFILER_PATH=C:\evil.dll`**.

A DLL de criação de perfil só precisa ser uma biblioteca COM/ICorProfilerCallback válida (ou simplesmente executar seu trabalho em `DllMain`). Inicializadores defensivos devem remover `COR_*`/`CORECLR_*`/`DOTNET_*` de ambientes privilegiados.

## <span class="translation-source-anchor" id="dotnet_startup_hooks-pre-main-net-hook"></span>`DOTNET_STARTUP_HOOKS` (gancho .NET pré-`Main`)

Como `pwsh` é um aplicativo .NET Core, **`DOTNET_STARTUP_HOOKS`** aponta para um assembly gerenciado cujo `StartupHook.Initialize()` é executado de forma síncrona antes do `Main` do host — ou seja, antes de o próprio PowerShell iniciar. Este é o mecanismo mais direto para código gerenciado e é compartilhado por todos os outros aplicativos .NET:

{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="psexecutionpolicypreference-windows-control-bypass"></span>`PSExecutionPolicyPreference` (desativação do controle no Windows)

No Windows, definir a variável de ambiente **`$Env:PSExecutionPolicyPreference`** (por exemplo, como `Bypass` ou `Unrestricted`) substitui a Política de Execução efetiva desse processo — é exatamente isso que `Set-ExecutionPolicy -Scope Process` grava. Isso não executa código por si só, mas remove a proteção que bloqueia scripts não assinados, muitas vezes a peça que faltava para fazer um dos mecanismos acima (um perfil/módulo instalado) realmente ser executado. A Política de Execução existe apenas no Windows e nunca foi uma barreira de segurança.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Variáveis de ambiente do PowerShell e caminhos XDG](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables)
- [2] [Perfis do PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles)
- [3] [about_PSModulePath e carregamento automático de módulos](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath)
- [4] [Configurações de depuração e criação de perfil do .NET (variáveis de criação de perfil CORECLR_/DOTNET_)](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/debugging-profiling)
- [5] [sobre_Políticas_de_Execução (PSExecutionPolicyPreference)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies)

{{#include ../../../banners/hacktricks-training.md}}
