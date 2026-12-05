# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Extensões do kernel e caches do kernel do macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

As extensões do kernel (kexts) são **pacotes** com a extensão **`.kext`** que são **carregados diretamente no espaço do kernel do macOS**, fornecendo funcionalidades adicionais ao sistema operacional principal.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Status de descontinuação e DriverKit / extensões do sistema  
A partir do **macOS Catalina (10.15)** , a Apple marcou a maioria dos KPIs legados como *obsoletos* e introduziu as estruturas **System Extensions e DriverKit** , que são executadas no **espaço do usuário**. A partir do **macOS Big Sur (11)** , o sistema operacional *se recusará a carregar* kexts de terceiros que dependam de KPIs obsoletos, a menos que o computador seja inicializado no modo **Segurança reduzida** . No Apple Silicon, ativar kexts também exige que o usuário:

1. Reinicie no **Recovery** → *Utilitário de Segurança de Inicialização*.
2. Selecione **Segurança reduzida** e marque **“Permitir o gerenciamento de extensões do kernel por usuários de desenvolvedores identificados”**.
3. Reinicie e aprove a kext em **Ajustes do Sistema → Privacidade e Segurança**.

Os drivers de espaço do usuário escritos com DriverKit/extensões do sistema **reduzem drasticamente a superfície de ataque** , pois falhas ou corrupção de memória ficam confinadas a um processo em sandbox, em vez de ocorrerem no espaço do kernel.<sup>[[1]](#references)</sup>  

> 📝 A partir do macOS Sequoia (15), a Apple removeu completamente vários KPIs legados de rede e USB – a única solução compatível com versões futuras para os fornecedores é migrar para as extensões do sistema.

### <span class="translation-source-anchor" id="requirements"></span>Requisitos

Obviamente, isso é tão poderoso que **é complicado carregar uma extensão do kernel**. Estes são os **requisitos** que uma extensão do kernel deve atender para ser carregada:

- Ao **entrar no modo de recuperação**, as **extensões do kernel devem ter permissão para** serem carregadas:

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- A extensão do kernel deve ser **assinada com um certificado de assinatura de código do kernel**, que só pode ser **concedido pela Apple**. A empresa e os motivos pelos quais isso é necessário serão analisados em detalhes.
- A extensão do kernel também deve ser **reconhecida por autenticação**; a Apple poderá verificá-la em busca de malware.
- Em seguida, o usuário **root** é quem pode **carregar a extensão do kernel** , e os arquivos dentro do pacote devem **pertencer ao root**.
- Durante o processo de upload, o pacote deve ser preparado em um **local protegido que não seja de root**: `/Library/StagedExtensions` (requer a concessão `com.apple.rootless.storage.KernelExtensionManagement`).
- Por fim, ao tentar carregá-la, o usuário [**receberá uma solicitação de confirmação**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) e, se aceitar, o computador deverá ser **reiniciado** para carregá-la.

### <span class="translation-source-anchor" id="loading-process"></span>Processo de carregamento

No Catalina, era assim: É interessante notar que o processo de **verificação** ocorre no **espaço do usuário**. No entanto, somente aplicativos com a concessão **`com.apple.private.security.kext-management`** podem **solicitar ao kernel o carregamento de uma extensão**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. A CLI **`kextutil`** **inicia** o processo de **verificação** para carregar uma extensão
   - Ele se comunicará com **`kextd`** enviando uma mensagem por um **serviço Mach**.
2. **`kextd`** verificará várias coisas, como a **assinatura**
   - Ele se comunicará com **`syspolicyd`** para **verificar** se a extensão pode ser **carregada**.
3. **`syspolicyd`** **solicitará** ao **usuário** se a extensão ainda não tiver sido carregada.
   - **`syspolicyd`** informará o resultado a **`kextd`**
4. Por fim, **`kextd`** poderá **instruir o kernel a carregar** a extensão

Se **`kextd`** não estiver disponível, **`kextutil`** poderá realizar as mesmas verificações.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Enumeração e gerenciamento (kexts carregadas)

`kextstat` era a ferramenta tradicional, mas está **obsoleta** nas versões recentes do macOS. A interface moderna é **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

A sintaxe antiga ainda está disponível para consulta:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

Também é possível usar `kmutil inspect` para **despejar o conteúdo de uma Kernel Collection (KC)** ou verificar se uma kext resolve todas as dependências de símbolos:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## Kernelcache

> [!CAUTION]
> Embora se espere que as extensões do kernel estejam em `/System/Library/Extensions/`, se você acessar essa pasta **não encontrará nenhum binário**. Isso se deve ao **kernelcache** ; para fazer engenharia reversa de uma `.kext`, é preciso encontrar uma maneira de obtê-lo.

O **kernelcache** é uma **versão pré-compilada e pré-vinculada do kernel XNU**, juntamente com **drivers** e **extensões do kernel** essenciais. Ele é armazenado em formato **compactado** e descompactado na memória durante o processo de inicialização. O kernelcache proporciona uma **inicialização mais rápida** , pois disponibiliza uma versão pronta para execução do kernel e dos drivers essenciais, reduzindo o tempo e os recursos que seriam gastos para carregar e vincular esses componentes dinamicamente durante a inicialização.

Os principais benefícios do kernelcache são a **velocidade de carregamento** e o fato de todos os módulos serem pré-vinculados (sem impedimento no tempo de carregamento). Além disso, depois que todos os módulos forem pré-vinculados, o KXLD poderá ser removido da memória, de modo que o **XNU não poderá carregar novas KEXTs.**

> [!TIP]
> A ferramenta [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) descriptografa contêineres AEA (Apple Encrypted Archive / recurso AEA) da Apple — o formato de contêiner criptografado usado pela Apple para recursos OTA e algumas partes de IPSW — e pode gerar o arquivo .dmg/recurso subjacente, que você pode então extrair com as ferramentas aastuff fornecidas.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Kernelcache local
  
No iOS, ele está localizado em **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; no macOS, você pode encontrá-lo com: **`find / -name "kernelcache" 2>/dev/null`** \
No meu caso, no macOS, encontrei-o em:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Encontre também aqui o [**kernelcache da versão 14 com símbolos**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Compactado em IMG4 / BVX2 (LZFSE)

O formato de arquivo IMG4 é um formato de contêiner usado pela Apple em seus dispositivos iOS e macOS para **armazenar e verificar** com segurança componentes do firmware (como o **kernelcache**). O formato IMG4 inclui um cabeçalho e várias tags que encapsulam diferentes partes de dados, incluindo o payload propriamente dito (como um kernel ou carregador de inicialização), uma assinatura e um conjunto de propriedades de manifesto. O formato oferece suporte à verificação criptográfica, permitindo que o dispositivo confirme a autenticidade e a integridade do componente de firmware antes de executá-lo.

Geralmente, é composto pelos seguintes componentes:

- **Carga útil (IM4P)**:
  - Frequentemente compactado (LZFSE4, LZSS, …)
  - Opcionalmente criptografado
- **Manifesto (IM4M)**:
  - Contém a assinatura
  - Dicionário adicional de chave/valor
- **Informações de restauração (IM4R)**:
  - Também conhecido como APNonce
  - Impede a repetição de algumas atualizações
  - OPCIONAL: geralmente não é encontrado

Descompactar o Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Desarmar símbolos do kernel

**`Disarm`** permite simbolicar funções do kernelcache usando matchers. Esses matchers são apenas regras de padrão simples (linhas de texto) que dizem ao disarm como reconhecer e simbolicar automaticamente funções, argumentos e strings de panic/log dentro de um binário.

Basicamente, você indica a string que uma função está usando, e o disarm a encontrará e **a simbolicará**.

Você pode encontrar alguns `xnu.matchers` em [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html), na seção **`Matchers`** . Você também pode criar seus próprios matchers.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Baixar

Um **IPSW (software para iPhone/iPad)** é o formato de pacote de firmware da Apple usado para restaurações de dispositivos, atualizações e pacotes completos de firmware. Entre outras coisas, ele contém o **kernelcache**.

- [**GitHub do KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

Em [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases), é possível encontrar todos os kits de depuração do kernel. Você pode baixá-lo, montá-lo, abri-lo com a ferramenta [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), acessar a pasta **`.kext`** e **extraí-la**.

Verifique se há símbolos com:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Às vezes, a Apple lança **kernelcache** com **símbolos**. Você pode baixar alguns firmwares com símbolos seguindo os links nessas páginas. Os firmwares conterão o **kernelcache** , entre outros arquivos.

Para **extrair** o cache do kernel, você pode fazer o seguinte:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Outra opção para **extrair** os arquivos começa por alterar a extensão de `.ipsw` para `.zip` e **descompactá-lo** .

Depois de extrair o firmware, você obterá um arquivo como: **`kernelcache.release.iphone14`**. Ele está no formato **IMG4** ; você pode extrair as informações relevantes com:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Inspecionando o kernelcache

Verifique se o kernelcache tem símbolos com

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Com isso, agora podemos **extrair todas as extensões** ou **aquela em que você está interessado:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Vulnerabilidades recentes e técnicas de exploração

| Ano | CVE | Resumo |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Uma falha lógica em **`storagekitd`** permitia que um invasor *root* registrasse um pacote de sistema de arquivos malicioso que, por fim, carregava uma **kext não assinada**, **ignorando a Proteção da Integridade do Sistema (SIP)** e possibilitando rootkits persistentes. Corrigido no macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | O daemon de instalação com o entitlement `com.apple.rootless.install` podia ser explorado para executar scripts arbitrários pós-instalação, desativar o SIP e carregar kexts arbitrárias. <sup>[[3]](#references)</sup> |

**Principais conclusões para equipes red team**

1. **Procure daemons com entitlements (`codesign -dvv /path/bin | grep entitlements`) que interajam com o Disk Arbitration, o Installer ou o Kext Management.**  
2. **Explorar brechas que contornam o SIP quase sempre permite carregar uma kext → execução de código no kernel**.

**Dicas de defesa**

*Mantenha o SIP ativado*, monitore invocações de `kmutil load`/`kmutil create -n aux` provenientes de binários que não sejam da Apple e gere alertas para qualquer gravação em `/Library/Extensions`. Os eventos do Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` oferecem visibilidade quase em tempo real.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Depuração do kernel e das kexts do macOS

O fluxo de trabalho recomendado pela Apple é criar um **Kernel Debug Kit (KDK)** correspondente à versão em execução e, em seguida, conectar o **LLDB** por meio de uma sessão de rede **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Depuração local pontual de um panic

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Depuração remota ao vivo a partir de outro Mac

1. Baixe e instale a versão exata do **KDK** para a máquina de destino.
2. Conecte o Mac de destino e o Mac host com um **cabo USB-C ou Thunderbolt**.
3. No **destino**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. No **host**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Conectando o LLDB a uma kext carregada específica

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  O KDP expõe apenas uma interface **somente leitura** . Para instrumentação dinâmica, será necessário aplicar patches ao binário no disco, recorrer à **interceptação de funções do kernel** (por exemplo, `mach_override`) ou migrar o driver para um **hipervisor** para obter acesso completo de leitura e gravação.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Segurança do DriverKit para macOS - Guia de Segurança das Plataformas Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Análise da CVE-2024-44243, uma forma de contornar a Proteção da Integridade do Sistema do macOS por meio de extensões do kernel - Blog de Segurança da Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft encontra nova vulnerabilidade no macOS, Shrootless, que pode contornar a Proteção da Integridade do Sistema - Blog de Segurança da Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
