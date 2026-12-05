# <span class="translation-source-anchor" id="macos-sip"></span>SIP do macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Informações básicas**

**A Proteção da Integridade do Sistema (SIP)** no macOS é um mecanismo criado para impedir que até mesmo os usuários com os maiores privilégios façam alterações não autorizadas em pastas importantes do sistema. Esse recurso desempenha um papel fundamental na manutenção da integridade do sistema, restringindo ações como adicionar, modificar ou apagar arquivos em áreas protegidas. As principais pastas protegidas pelo SIP incluem:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

As regras que regem o comportamento do SIP estão definidas no arquivo de configuração localizado em **`/System/Library/Sandbox/rootless.conf`**. Nesse arquivo, os caminhos precedidos por um asterisco (\*) são indicados como exceções às restrições rigorosas do SIP.

Veja o exemplo abaixo:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Este trecho indica que, embora o SIP proteja, em geral, o diretório **`/usr`** , há subdiretórios específicos (`/usr/libexec/cups`, `/usr/local` e `/usr/share/man`) nos quais alterações são permitidas, conforme indicado pelo asterisco (\*) antes dos caminhos.

Para verificar se um diretório ou arquivo está protegido pelo SIP, use o comando **`ls -lOd`** para verificar a presença do sinalizador **`restricted`** ou **`sunlnk`** . Por exemplo:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

Neste caso, o sinalizador **`sunlnk`** indica que o próprio diretório `/usr/libexec/cups` **não pode ser apagado**, embora seja possível criar, modificar ou apagar arquivos dentro dele.

Por outro lado:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Aqui, o sinalizador **`restricted`** indica que o diretório `/usr/libexec` está protegido pelo SIP. Em um diretório protegido pelo SIP, não é possível criar, modificar ou apagar arquivos.

Além disso, se um arquivo tiver o **`com.apple.rootless`** como **atributo** estendido, esse arquivo também estará **protegido pelo SIP**.

> [!TIP]
> Observe que o hook **Sandbox** **`hook_vnode_check_setextattr`** impede qualquer tentativa de modificar o atributo estendido **`com.apple.rootless`.**

**O SIP também limita outras ações de root** , como:

- Carregar extensões de kernel não confiáveis
- Obter portas de tarefa de processos assinados pela Apple
- Modificar variáveis NVRAM
- Permitir a depuração do kernel

As opções são mantidas em uma variável nvram como um sinalizador de bits (`csr-active-config` no Intel; `lp-sip0` é lido da Árvore de Dispositivos inicializada no ARM). Você encontra os sinalizadores no código-fonte do XNU em `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Status do SIP

Você pode verificar se o SIP está ativado no seu sistema com o seguinte comando:

```bash
csrutil status
```

Se precisar desativar o SIP, reinicie o computador no modo de recuperação (pressionando Command+R durante a inicialização) e execute o seguinte comando:

```bash
csrutil disable
```

Se quiser manter o SIP ativado, mas remover as proteções contra depuração, você pode fazer isso com:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Outras restrições

- **Impede o carregamento de extensões de kernel não assinadas** (kexts), garantindo que apenas extensões verificadas interajam com o kernel do sistema.
- **Impede a depuração** dos processos do sistema macOS, protegendo os componentes essenciais do sistema contra acesso e modificação não autorizados.
- **Impede ferramentas** como o dtrace de inspecionar processos do sistema, protegendo ainda mais a integridade do funcionamento do sistema.

[**Saiba mais sobre o SIP nesta palestra**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Autorizações relacionadas ao SIP**

- `com.apple.rootless.xpc.bootstrap`: Controlar o launchd
- `com.apple.rootless.install[.heritable]`: Acessar o sistema de arquivos
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Gerenciar UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: Recursos de configuração do XPC
- `com.apple.rootless.xpc.effective-root`: Acesso root via XPC do launchd
- `com.apple.rootless.restricted-block-devices`: Acesso a dispositivos de bloco brutos
- `com.apple.rootless.internal.installer-equivalent`: Acesso irrestrito ao sistema de arquivos
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Acesso total à NVRAM
- `com.apple.rootless.storage.label`: Modificar arquivos restringidos pelo atributo estendido com.apple.rootless com o rótulo correspondente
- `com.apple.rootless.volume.VM.label`: Manter a memória swap da VM no volume

## <span class="translation-source-anchor" id="sip-bypasses"></span>Formas de contornar o SIP

Contornar o SIP permite que um invasor:

- **Acesse dados do usuário**: Leia dados confidenciais do usuário, como e-mails, mensagens e histórico do Safari, de todas as contas de usuário.
- **Contorne o TCC**: Manipule diretamente o banco de dados TCC (Transparência, Consentimento e Controle) para conceder acesso não autorizado à webcam, ao microfone e a outros recursos.
- **Estabeleça persistência**: Coloque malware em locais protegidos pelo SIP, tornando-o resistente à remoção, mesmo com privilégios de root. Isso também inclui a possibilidade de adulterar a Ferramenta de Remoção de Malware (MRT).
- **Carregar extensões do kernel**: embora existam salvaguardas adicionais, contornar o SIP simplifica o processo de carregamento de extensões do kernel não assinadas.

### <span class="translation-source-anchor" id="installer-packages"></span>Pacotes do instalador

**Pacotes do instalador assinados com o certificado da Apple** podem contornar suas proteções. Isso significa que até mesmo pacotes assinados por desenvolvedores comuns serão bloqueados se tentarem modificar diretórios protegidos pelo SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Arquivo SIP inexistente

Uma possível brecha é que, se um arquivo estiver especificado em **`rootless.conf`, mas não existir atualmente**, ele poderá ser criado. Um malware poderia explorar isso para **estabelecer persistência** no sistema. Por exemplo, um programa malicioso poderia criar um arquivo .plist em `/System/Library/LaunchDaemons` se ele estiver listado em `rootless.conf`, mas não existir.

### com.apple.rootless.install.heritable

> [!CAUTION]
> O direito **`com.apple.rootless.install.heritable`** permite contornar o SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Foi descoberto que era possível **substituir o pacote do instalador depois que o sistema verificasse a assinatura do código** e, em seguida, o sistema instalaria o pacote malicioso em vez do original. Como essas ações eram realizadas por **`system_installd`**, isso permitiria contornar o SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Se um pacote fosse instalado a partir de uma imagem montada ou de uma unidade externa, o **instalador** **executaria** o binário desse **sistema de arquivos** (em vez de um local protegido pelo SIP), fazendo com que **`system_installd`** executasse um binário arbitrário.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Pesquisadores desta publicação do blog**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) descobriram uma vulnerabilidade no mecanismo de Proteção da Integridade do Sistema (SIP) do macOS, apelidada de vulnerabilidade “Shrootless”. Esta vulnerabilidade tem como foco o daemon **`system_installd`** , que possui um direito, **`com.apple.rootless.install.heritable`**, que permite que qualquer um de seus processos filhos contorne as restrições do SIP ao sistema de arquivos.<sup>[[4]](#references)</sup>

O daemon **`system_installd`** instala pacotes assinados pela **Apple**.

Os pesquisadores descobriram que, durante a instalação de um pacote assinado pela Apple (arquivo .pkg), **`system_installd`** **executa** quaisquer scripts de **pós-instalação** incluídos no pacote. Esses scripts são executados pelo shell padrão, **`zsh`**, que automaticamente **executa** comandos do arquivo **`/etc/zshenv`** , se ele existir, mesmo em modo não interativo. Esse comportamento poderia ser explorado por invasores: criando um arquivo `/etc/zshenv` malicioso e aguardando que **`system_installd` invoque `zsh`**, eles poderiam realizar operações arbitrárias no dispositivo.<sup>[[4]](#references)</sup>

Além disso, descobriu-se que **`/etc/zshenv` poderia ser usado como uma técnica geral de ataque**, não apenas para contornar o SIP. Cada perfil de usuário tem um arquivo `~/.zshenv`, que funciona da mesma forma que `/etc/zshenv`, mas não requer permissões de root. Esse arquivo poderia ser usado como mecanismo de persistência, sendo acionado sempre que `zsh` é iniciado, ou como mecanismo de elevação de privilégios. Se um usuário administrador elevar seus privilégios para root usando `sudo -s` ou `sudo <command>`, o arquivo `~/.zshenv` será acionado, efetivamente elevando os privilégios para root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

Em [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/), descobriu-se que o mesmo processo **`system_installd`** ainda podia ser explorado porque colocava o **script pós-instalação dentro de uma pasta com nome aleatório, protegida pelo SIP, em `/tmp`**. O problema é que o próprio **`/tmp` não é protegido pelo SIP**, então era possível **montar** uma **imagem virtual nele**; em seguida, o **instalador** colocaria ali o **script pós-instalação**, **desmontaria** a imagem virtual, **recriaria** todas as **pastas** e **adicionaria** o script de **pós-instalação** com o **payload** a ser executado.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[utilitário fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Foi identificada uma vulnerabilidade na qual **`fsck_cs`** era induzido a corromper um arquivo crucial devido à sua capacidade de seguir **links simbólicos**. Especificamente, os invasores criaram um link de _`/dev/diskX`_ para o arquivo `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. A execução de **`fsck_cs`** em _`/dev/diskX`_ levou à corrupção de `Info.plist`. A integridade desse arquivo é vital para o SIP (System Integrity Protection) do sistema operacional, que controla o carregamento de extensões do kernel. Depois de corrompido, o SIP fica comprometido em sua capacidade de gerenciar as exclusões do kernel.<sup>[[6]](#references)</sup>

Os comandos para explorar essa vulnerabilidade são:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

A exploração dessa vulnerabilidade tem implicações graves. O arquivo `Info.plist`, normalmente responsável por gerenciar as permissões das extensões do kernel, deixa de funcionar. Isso inclui a impossibilidade de colocar certas extensões na lista de bloqueio, como `AppleHWAccess.kext`. Consequentemente, com o mecanismo de controle do SIP fora de funcionamento, essa extensão pode ser carregada, concedendo acesso não autorizado de leitura e gravação à RAM do sistema.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Montagem sobre pastas protegidas pelo SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Era possível montar um novo sistema de arquivos sobre **pastas protegidas pelo SIP para contornar a proteção**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Contorno do atualizador (2016)](https://objective-see.org/blog/blog_0x14.html)

O sistema é configurado para inicializar a partir de uma imagem de disco do instalador incorporada ao `Install macOS Sierra.app` para atualizar o SO, usando o utilitário `bless`. O comando usado é o seguinte:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

A segurança desse processo pode ser comprometida se um invasor alterar a imagem de atualização (`InstallESD.dmg`) antes da inicialização. A estratégia consiste em substituir um carregador dinâmico (dyld) por uma versão maliciosa (`libBaseIA.dylib`). Essa substituição faz com que o código do invasor seja executado quando o instalador é iniciado.<sup>[[7]](#references)</sup>

O código do invasor assume o controle durante o processo de atualização, explorando a confiança do sistema no instalador. O ataque prossegue alterando a imagem `InstallESD.dmg` por meio de swizzling de métodos, visando particularmente o método `extractBootBits`. Isso permite injetar código malicioso antes de a imagem de disco ser usada.<sup>[[7]](#references)</sup>

Além disso, dentro de `InstallESD.dmg`, há um `BaseSystem.dmg`, que serve como sistema de arquivos raiz do código de atualização. Injetar uma biblioteca dinâmica nesse sistema permite que o código malicioso opere dentro de um processo capaz de alterar arquivos no nível do sistema operacional, aumentando significativamente o potencial de comprometimento do sistema.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

Nesta palestra da [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk), mostra-se como o **`systemmigrationd`** (que pode contornar o SIP) executa um script **bash** e um script **perl** , que podem ser explorados por meio das variáveis de ambiente **`BASH_ENV`** e **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Conforme [**descrito nesta publicação do blog**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), um script `postinstall` dos pacotes `InstallAssistant.pkg` permitia executar:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

e era possível criar um link simbólico em `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` que permitiria a um usuário **remover as restrições de qualquer arquivo, contornando a proteção do SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> O direito **`com.apple.rootless.install`** permite contornar o SIP

Sabe-se que o direito `com.apple.rootless.install` permite contornar a Proteção da Integridade do Sistema (SIP) no macOS. Isso foi mencionado especialmente em relação a [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

Neste caso específico, o serviço XPC do sistema localizado em `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` possui esse direito. Isso permite que o processo relacionado contorne as restrições do SIP. Além disso, esse serviço apresenta um método que permite mover arquivos sem aplicar nenhuma medida de segurança.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Snapshots selados do sistema

Os snapshots selados do sistema são um recurso introduzido pela Apple no **macOS Big Sur (macOS 11)** como parte do mecanismo de **Proteção da Integridade do Sistema (SIP)** , para oferecer uma camada adicional de segurança e estabilidade ao sistema. Essencialmente, são versões somente leitura do volume do sistema.

Veja mais detalhes:

1. **Sistema imutável**: os snapshots selados do sistema tornam o volume do sistema macOS “imutável”, ou seja, ele não pode ser modificado. Isso impede alterações não autorizadas ou acidentais no sistema que poderiam comprometer a segurança ou a estabilidade do sistema.
2. **Atualizações de software do sistema**: ao instalar atualizações ou upgrades do macOS, o macOS cria um novo snapshot do sistema. Em seguida, o volume de inicialização do macOS usa **APFS (Apple File System)** para mudar para esse novo snapshot. Todo o processo de aplicação das atualizações se torna mais seguro e confiável, pois o sistema pode sempre reverter para o snapshot anterior caso algo dê errado durante a atualização.
3. **Separação de dados**: Em conjunto com o conceito de separação dos volumes de dados e do sistema introduzido no macOS Catalina, o recurso de snapshot selado do sistema garante que todos os seus dados e ajustes sejam armazenados em um volume separado de “**Dados**”. Essa separação torna seus dados independentes do sistema, simplificando o processo de atualização do sistema e aumentando a segurança.

Lembre-se de que esses snapshots são gerenciados automaticamente pelo macOS e não ocupam espaço adicional no disco, graças aos recursos de compartilhamento de espaço do APFS. Também é importante observar que esses snapshots são diferentes dos **snapshots do Time Machine**, que são backups de todo o sistema acessíveis ao usuário.

### <span class="translation-source-anchor" id="check-snapshots"></span>Verificar snapshots

O comando **`diskutil apfs list`** lista os **detalhes dos volumes APFS** e sua estrutura:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

Na saída anterior, é possível ver que os **locais acessíveis ao usuário** estão montados em `/System/Volumes/Data`.

Além disso, o **snapshot do volume do sistema macOS** está montado em `/` e está **selado** (assinado criptograficamente pelo sistema operacional). Portanto, se o SIP for contornado e o snapshot for modificado, o **sistema operacional não inicializará mais**.

Também é possível **verificar se o selo está ativado** executando:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Além disso, o disco do snapshot também está montado como **somente leitura**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [SyScan360 - Stefan Esser - OS X El Capitan afundando o S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blog Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: “Unauthd” (three) logic bugs ftw! - Blog Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft encontra nova vulnerabilidade no macOS, Shrootless, que pode contornar a Proteção da Integridade do Sistema](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Análise técnica: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [A segurança rootless da Apple, sem frutos, é quebrada por código que cabe em um tuíte - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Contornando a Proteção da Integridade do Sistema da Apple - Blog Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Causando enxaqueca - Um bypass exclusivo do SIP no macOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple corrige vulnerabilidades em scripts do instalador - Blog Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: a prova de conceito para contornar o SIP cabe até em um tuíte](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
