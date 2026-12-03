# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Direitos perigosos do macOS e permissões TCC

{{#include ../../../banners/hacktricks-training.md}}

Os direitos declaram capacidades e exceções de segurança que o sistema operacional concede ao código assinado. As entradas abaixo se concentram naquelas que são especialmente úteis durante uma análise ofensiva.<sup>[[13]](#references)</sup>

> [!WARNING]
> Observe que direitos iniciados por **`com.apple`** não estão disponíveis para terceiros; somente a Apple pode concedê-los... Ou, se você estiver usando um certificado empresarial, na verdade poderá criar seus próprios direitos começando com **`com.apple`** e contornar as proteções baseadas nisso.

## <span class="translation-source-anchor" id="high"></span>Alto

### `com.apple.rootless.install.heritable`

O direito **`com.apple.rootless.install.heritable`** permite que um processo **contorne o SIP**. Consulte [esta página para saber mais](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

O direito **`com.apple.rootless.install`** permite que um processo **contorne o SIP**. Consulte [esta página para saber mais](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (anteriormente chamado de `task_for_pid-allow`)**

Esse direito permite que um processo obtenha a **porta de tarefa de qualquer** processo, exceto o kernel. Consulte [**esta página para saber mais**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Esse direito permite que outros processos com o direito **`com.apple.security.cs.debugger`** obtenham a porta de tarefa do processo executado pelo binário com esse direito e **injetem código nele**. Consulte [**esta página para saber mais**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.cs.debugger`

Aplicativos com o direito de ferramenta de depuração podem chamar `task_for_pid()` para obter uma porta de tarefa válida para aplicativos não assinados e de terceiros com o direito `Get Task Allow` definido como `true`. No entanto, mesmo com o direito de ferramenta de depuração, um depurador **não consegue obter as portas de tarefa** de processos que **não têm o direito `Get Task Allow`** e que, portanto, são protegidos pela Proteção da Integridade do Sistema. Consulte [**esta página para saber mais**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger).<sup>[[3]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Esse direito permite que um aplicativo **carregue frameworks, plug-ins ou bibliotecas sem exigir que sejam assinados pela Apple ou com o mesmo ID de equipe** do executável principal, de modo que um invasor poderia abusar do carregamento de uma biblioteca arbitrária para injetar código. Consulte [**esta página para saber mais**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Esse direito é muito semelhante a **`com.apple.security.cs.disable-library-validation`** , mas, **em vez** de **desativar diretamente** a validação de bibliotecas, permite que o processo **chame uma chamada de sistema `csops` para desativá-la** durante a execução.

O nome do direito está codificado no XNU, junto à operação `csops` que o utiliza:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

O manipulador do kernel para `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) mostra exatamente como essa primitiva é restrita:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Portanto, a operação:

- É **exclusiva do macOS** (`ENOTSUP` em todas as outras plataformas).
- Funciona apenas no **próprio processo** (`forself == 1`) — não é possível remover com ela a validação de bibliotecas de outro processo.
- Exige que o processo realmente **tenha o direito** e recusa a operação se o processo estiver marcado como `CS_INSTALLER` ou for executado sob um caminho raiz de subsistema.
- Remove **`CS_REQUIRE_LV | CS_FORCED_LV`** dos sinalizadores de assinatura de código do processo.

O comentário no XNU explica o caso de uso pretendido e também por que ele é interessante para um invasor:

> Esta opção é usada para remover a validação de bibliotecas de um processo em execução. Isso é usado em arquiteturas de plug-ins quando um programa precisa carregar bibliotecas não confiáveis. [...] Depois que um processo carrega a biblioteca não confiável, confiar na validação de bibliotecas dali em diante não será eficaz.

Em outras palavras, **qualquer binário que tenha esse direito é um alvo para injeção de dylib**: execute código dentro dele (ou convença-o a carregar seu plug-in) depois que ele tiver descartado `CS_REQUIRE_LV`, e você herdará tudo o que o processo hospedeiro estiver autorizado a fazer.

### `com.apple.security.cs.allow-dyld-environment-variables`

Esse direito permite **usar variáveis de ambiente DYLD** , que poderiam ser usadas para injetar bibliotecas e código. Confira [**isto para mais informações**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` ou `com.apple.rootless.storage`.`TCC`

[**De acordo com este blog**](https://objective-see.org/blog/blog_0x4C.html) **e** [**este blog**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), esses direitos permitem que um processo **modifique** o banco de dados do **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Direitos de autorização **`system.install.apple-software`** e **`system.install.apple-software.standard-user`**

Esses direitos dos Serviços de Autorização controlam a instalação de software fornecido pela Apple. Um processo autorizado a obtê-los pode contornar o fluxo de autorização habitual, o que pode ser útil para **escalonamento de privilégios**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Direito necessário para pedir ao **kernel que carregue uma extensão do kernel**.

### **`com.apple.private.icloud-account-access`**

O direito **`com.apple.private.icloud-account-access`** possibilita a comunicação com o serviço XPC **`com.apple.iCloudHelper`** , que **fornecerá tokens do iCloud**.

O **iMovie** e o **Garageband** tinham esse direito.

Para obter mais **informações** sobre a exploração que permite **obter tokens do iCloud** por meio desse direito, confira a palestra: [**#OBTS v5.0: "O que acontece no seu Mac fica no iCloud da Apple?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

A FAZER: não sei o que isso permite fazer

### `com.apple.private.apfs.revert-to-snapshot`

A FAZER: [**Este relatório**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) menciona que esse direito poderia ser usado para atualizar conteúdos protegidos por SSV após uma reinicialização. Se souber como, envie um PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

A FAZER: [**O mesmo relatório**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) menciona que a criação de um snapshot selado poderia ser usada para atualizar conteúdos protegidos por SSV após uma reinicialização. Se souber como, envie um PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Esta lista de direitos **dos grupos de chaves** aos quais o aplicativo tem acesso:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Concede permissões de **Acesso total ao disco** , uma das permissões mais elevadas do TCC.

### **`kTCCServiceAppleEvents`**

Permite que o app envie eventos a outros aplicativos, comumente usados para **automatizar tarefas**. Ao controlar outros apps, ele pode abusar das permissões concedidas a esses outros apps.

Como fazê-los pedir a senha do usuário:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Ou fazê-los executar **ações arbitrárias**.

### **`kTCCServiceEndpointSecurityClient`**

Permite, entre outras permissões, **gravar no banco de dados TCC dos usuários**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Permite **alterar** o atributo **`NFSHomeDirectory`** de um usuário, o que altera o caminho da pasta pessoal e, portanto, permite **contornar o TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Permite modificar arquivos dentro do pacote de um app (dentro de app.app), algo **desativado por padrão**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

É possível verificar quem tem esse acesso em _Configurações do Sistema_ > _Privacidade e Segurança_ > _Gerenciamento de Apps._

### `kTCCServiceAccessibility`

O processo poderá **abusar dos recursos de acessibilidade do macOS**, o que significa que, por exemplo, poderá pressionar teclas. Assim, poderá solicitar acesso para controlar um app como o Finder e aprovar a caixa de diálogo com essa permissão.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Direitos relacionados ao Trustcache/CDhash

Há alguns direitos que podem ser usados para contornar as proteções do Trustcache/CDhash, que impedem a execução de versões desatualizadas dos binários da Apple.

## <span class="translation-source-anchor" id="medium"></span>Média

### `com.apple.security.cs.allow-jit`

Esse direito permite que um processo **crie memória gravável e executável** passando a flag `MAP_JIT` para a função de sistema `mmap()`. Confira [**estas informações**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Esse direito permite **substituir ou corrigir código C**, usar a função obsoleta há muito tempo **`NSCreateObjectFileImageFromMemory`** (que é fundamentalmente insegura) ou usar o framework **DVDPlayback** . Confira [**estas informações**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Incluir esse direito expõe seu app a vulnerabilidades comuns em linguagens de programação com gerenciamento de memória inseguro. Considere cuidadosamente se seu app precisa dessa exceção.

### `com.apple.security.cs.disable-executable-page-protection`

Esse direito permite **modificar seções dos próprios arquivos executáveis** no disco para forçar o encerramento. Confira [**estas informações**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection).<sup>[[12]](#references)</sup>

> [!CAUTION]
> O direito de desativar a proteção da memória executável é extremo: ele remove uma proteção de segurança fundamental do seu app, possibilitando que um invasor reescreva o código executável do app sem ser detectado. Se possível, prefira direitos mais específicos.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Esse direito permite montar um sistema de arquivos nullfs (proibido por padrão). Ferramenta: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

De acordo com esta publicação de blog, essa permissão do TCC geralmente aparece na forma:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Permite que o processo **solicite todas as permissões do TCC**.

### **`kTCCServicePostEvent`**

Permite **injetar eventos sintéticos de teclado e mouse** em todo o sistema por meio de `CGEventPost()`. Um processo com essa permissão pode simular pressionamentos de teclas, cliques do mouse e eventos de rolagem em qualquer aplicativo — efetivamente, **controlando remotamente** a área de trabalho.

Isso é especialmente perigoso quando combinado com `kTCCServiceAccessibility` ou `kTCCServiceListenEvent`, pois permite tanto ler quanto injetar entradas.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Permite **interceptar todos os eventos de teclado e mouse** em todo o sistema (monitoramento de entrada / registro de teclas). Um processo pode registrar um `CGEventTap` para capturar cada tecla digitada em qualquer aplicativo, incluindo senhas, números de cartão de crédito e mensagens privadas.

Para ver técnicas detalhadas de exploração, consulte:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Permite **ler o buffer de exibição** — fazer capturas de tela e gravar vídeos da tela de qualquer aplicativo, inclusive de campos de texto seguros. Com OCR, isso pode extrair automaticamente senhas e dados confidenciais da tela.

> [!WARNING]
> A partir do macOS Sonoma, a captura de tela exibe um indicador persistente na barra de menus. Em versões anteriores, a gravação da tela pode ocorrer sem qualquer indicação.

### **`kTCCServiceCamera`**

Permite **capturar fotos e vídeos** com a câmera integrada ou câmeras USB conectadas. A injeção de código em um binário com permissão para acessar a câmera permite vigilância visual silenciosa.

### **`kTCCServiceMicrophone`**

Permite **gravar áudio** de todos os dispositivos de entrada. Daemons em segundo plano com acesso ao microfone permitem vigilância sonora ambiente persistente, sem janela de aplicativo visível.

### **`kTCCServiceLocation`**

Permite consultar a **localização física** do dispositivo por triangulação de Wi-Fi ou beacons Bluetooth. O monitoramento contínuo revela endereços residenciais e de trabalho, padrões de viagem e rotinas diárias.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Acesso a **Contatos** (nomes, e-mails, telefones — úteis para spear phishing), **Calendário** (agendas de reuniões, listas de participantes) e **Fotos** (fotos pessoais, capturas de tela que podem conter credenciais, metadados de localização).

Para conhecer técnicas completas de exploração para roubo de credenciais por meio de permissões TCC, consulte:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Direitos de Sandbox e Assinatura de Código

### `com.apple.security.temporary-exception.mach-lookup.global-name`

As **exceções temporárias da sandbox** enfraquecem o App Sandbox ao permitir a comunicação com serviços Mach/XPC em todo o sistema que normalmente são bloqueados pela sandbox. Este é o **principal mecanismo de escape da sandbox** — um app comprometido em sandbox pode usar exceções de mach-lookup para acessar daemons privilegiados e explorar suas interfaces XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Para ver uma cadeia de exploração detalhada: app em sandbox → exceção de mach-lookup → daemon vulnerável → escape da sandbox, consulte:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Os **direitos do DriverKit** permitem que binários de driver em espaço de usuário se comuniquem diretamente com o kernel por meio de interfaces IOKit. Binários do DriverKit gerenciam hardware: USB, Thunderbolt, PCIe, dispositivos HID, áudio e redes.

Comprometer um binário do DriverKit permite:
- **Superfície de ataque do kernel** por meio de chamadas `IOConnectCallMethod` malformadas
- **Falsificação de dispositivos USB** (emular um teclado para injeção HID)
- **Ataques de DMA** por meio de interfaces PCIe/Thunderbolt

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Para obter detalhes sobre a exploração do IOKit/DriverKit, consulte:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [XNU — `bsd/sys/codesign.h` (operações `CS_OPS_*` e `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (manipulador de `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Direito de ferramenta de depuração (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Direito para desativar a validação de bibliotecas](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Direito para permitir variáveis de ambiente DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: Contornando o TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Toque música e contorne o TCC, também conhecido como CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "O que acontece no seu Mac fica no iCloud da Apple?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [O pesadelo da atualização OTA da Apple: contornando a verificação de assinatura e comprometendo o kernel](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Direito para permitir a execução de código compilado por JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Direito para permitir memória executável não assinada](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Direito para desativar a proteção de memória executável](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Direitos](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Arquivo do Apple Developer — Guia de programação dos Serviços de autorização](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)

{{#include ../../../banners/hacktricks-training.md}}
