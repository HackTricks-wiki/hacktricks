# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

O I/O Kit é uma **estrutura de driver de dispositivo** de código aberto e orientada a objetos no kernel XNU, que lida com **drivers de dispositivo carregados dinamicamente**. Ele permite adicionar código modular ao kernel em tempo real, oferecendo suporte a diversos tipos de hardware.

Os drivers do IOKit basicamente **exportam funções do kernel**. Os **tipos** dos parâmetros dessas funções são **predefinidos** e verificados. Além disso, assim como o XPC, o IOKit é apenas outra camada **sobre as mensagens do Mach**.

O **código do kernel XNU do IOKit** é disponibilizado como código aberto pela Apple em [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Além disso, os componentes do IOKit no espaço do usuário também são de código aberto [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

No entanto, **nenhum driver do IOKit** é de código aberto. De qualquer forma, de vez em quando uma versão de um driver pode incluir símbolos que facilitam a depuração. Veja aqui como [**obter as extensões de driver do firmware**](macos-kernel-extensions.md#download).

Ele é escrito em **C++**. Você pode obter símbolos C++ demangleados com:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> As **funções expostas** pelo IOKit podem realizar **verificações de segurança adicionais** quando um cliente tenta chamar uma função, mas observe que os apps geralmente são **limitados** pelo **sandbox** quanto às funções do IOKit com as quais podem interagir.

## <span class="translation-source-anchor" id="drivers"></span>Controladores

No macOS, elas estão localizadas em:

- **`/System/Library/Extensions`**
  - Arquivos KEXT incorporados ao sistema operacional OS X.
- **`/Library/Extensions`**
  - Arquivos KEXT instalados por software de terceiros

No iOS, elas estão localizadas em:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

Até o número 9, os drivers listados são **carregados no endereço 0**. Isso significa que eles não são drivers reais, mas **fazem parte do kernel e não podem ser descarregados**.

Para encontrar extensões específicas, você pode usar:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Para carregar e descarregar extensões do kernel, faça:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

O **IORegistry** é uma parte essencial da estrutura IOKit no macOS e no iOS, que funciona como um banco de dados para representar a configuração e o estado do hardware do sistema. É uma **coleção hierárquica de objetos que representam todo o hardware e os drivers** carregados no sistema, bem como as relações entre eles.

Você pode obter o IORegistry usando a ferramenta de linha de comando **`ioreg`** para inspecioná-lo no console (especialmente útil no iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Você pode baixar **`IORegistryExplorer`** em **Xcode Additional Tools** em [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) e inspecionar a **IORegistry do macOS** por meio de uma interface **gráfica** .

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

No IORegistryExplorer, os “planos” são usados para organizar e exibir as relações entre diferentes objetos no IORegistry. Cada plano representa um tipo específico de relação ou uma visualização específica da configuração de hardware e drivers do sistema. Aqui estão alguns dos planos comuns que você pode encontrar no IORegistryExplorer:

1. **Plano IOService**: Este é o plano mais geral, que exibe os objetos de serviço que representam drivers e nubs (canais de comunicação entre drivers). Ele mostra as relações entre provedores e clientes desses objetos.
2. **Plano IODeviceTree**: Este plano representa as conexões físicas entre dispositivos conforme são conectados ao sistema. Ele costuma ser usado para visualizar a hierarquia de dispositivos conectados por barramentos como USB ou PCI.
3. **Plano IOPower**: Exibe objetos e suas relações em termos de gerenciamento de energia. Pode mostrar quais objetos estão afetando o estado de energia de outros, o que é útil para depurar problemas relacionados à energia.
4. **Plano IOUSB**: Focado especificamente em dispositivos USB e suas relações, mostrando a hierarquia dos hubs USB e dos dispositivos conectados.
5. **Plano IOAudio**: Este plano representa os dispositivos de áudio e suas relações dentro do sistema.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Exemplo de código de comunicação com o driver

O código a seguir se conecta ao serviço do IOKit `YourServiceNameHere` e chama o seletor 0:

- Primeiro, ele chama **`IOServiceMatching`** e **`IOServiceGetMatchingServices`** para obter o serviço.
- Em seguida, estabelece uma conexão chamando **`IOServiceOpen`**.
- Por fim, chama uma função com **`IOConnectCallScalarMethod`** , indicando o seletor 0 (o seletor é o número atribuído à função que você quer chamar).

<details>
<summary>Exemplo de chamada de espaço do usuário a um seletor do driver</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Há **outras** funções que podem ser usadas para chamar funções do IOKit além de **`IOConnectCallScalarMethod`** , como **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Engenharia reversa do ponto de entrada do driver

Você pode obtê-los, por exemplo, de uma [**imagem de firmware (ipsw)**](macos-kernel-extensions.md#download). Em seguida, carregue-a no seu descompilador favorito.

Você pode começar descompilando a função **`externalMethod`** , pois essa é a função do driver que receberá a chamada e chamará a função correta:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Essa chamada desmanglada horrível significa:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Observe que, na definição anterior, o parâmetro **`self`** está ausente; a definição correta seria:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Na verdade, você pode encontrar a definição real em [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Com essas informações, você pode usar Ctrl+Right → `Edit function signature` e definir os tipos conhecidos:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

O novo código descompilado ficará assim:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Para a próxima etapa, precisamos ter definido o struct **`IOExternalMethodDispatch2022`** . Ele é de código aberto em [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); você pode defini-lo:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Agora, seguindo `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, você pode ver muitos dados:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Altere o tipo de dado para **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

após a alteração:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

E, como agora estamos lá, temos um **array de 7 elementos** (confira o código final decompilado). Clique para criar um array de 7 elementos:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Depois que o array for criado, você poderá ver todas as funções exportadas:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Se você se lembra, para **chamar** uma função **exportada** do espaço do usuário, não precisamos chamar o nome da função, mas sim o **número do seletor**. Aqui você pode ver que o seletor **0** corresponde à função **`initializeDecoder`**, o seletor **1** corresponde a **`startDecoder`**, e o seletor **2** corresponde a **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Superfície de ataque recente do IOKit (2023–2025)

- **Captura de teclas via IOHIDFamily** – A CVE-2024-27799 (14.5) mostrou que um cliente `IOHIDSystem` permissivo podia capturar eventos HID mesmo com a entrada segura ativada; garanta que os manipuladores de `externalMethod` verifiquem os direitos de acesso, em vez de apenas o tipo de cliente do usuário.<sup>[[2]](#references)</sup>
- **Corrupção de memória no IOGPUFamily** – As CVE-2024-44197 e CVE-2025-24257 corrigiram gravações fora dos limites (OOB) acessíveis por apps em sandbox que enviam dados de comprimento variável malformados a clientes de usuário da GPU; o problema típico são verificações de limites inadequadas nos argumentos de `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Monitoramento de teclas legado** – A CVE-2023-42891 (14.2) confirmou que clientes de usuário HID continuam sendo um vetor de escape da sandbox; faça fuzzing em qualquer driver que exponha filas de teclado/eventos.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Dicas rápidas para triagem e fuzzing

- Enumere todos os métodos externos de um cliente de usuário a partir do espaço do usuário para preparar um fuzzer:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Ao fazer engenharia reversa, preste atenção às contagens de `IOExternalMethodDispatch2022`. Um padrão comum de bugs em CVEs recentes é a inconsistência entre `structureInputSize`/`structureOutputSize` e o comprimento real de `copyin`, que leva a acessos fora dos limites do heap em `IOConnectCallStructMethod`.
- A possibilidade de alcançar o alvo a partir da sandbox ainda depende dos direitos de acesso. Antes de investir tempo em um alvo, verifique se um app de terceiros pode acessar o cliente:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Em bugs de GPU/iomfb, passar arrays grandes demais por meio de `IOConnectCallMethod` costuma ser suficiente para acionar uma verificação de limites incorreta. Harness mínimo (seletor X) para acionar uma confusão de tamanhos:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Drivers no espaço do usuário

### <span class="translation-source-anchor" id="driverkit-basics"></span>Noções básicas do DriverKit

**DriverKit** é a alternativa da Apple às extensões de kernel (kexts) no espaço do usuário, introduzida no macOS 10.15. Os binários do DriverKit (pacotes `.dext`) são executados como processos no espaço do usuário, mas se comunicam diretamente com o kernel por meio de uma interface IOKit privilegiada.<sup>[[4]](#references)</sup>

As extensões do DriverKit gerenciam hardware:
- Controladores e dispositivos **USB**
- Dispositivos **Thunderbolt** / PCIe
- Dispositivos **HID** (teclados, mouses, controles de jogos)
- Hardware de **áudio**
- interfaces de **rede**
- Dispositivos **seriais** e de **armazenamento em bloco**

Ao contrário das kexts (que exigiam a inicialização com o SIP desativado ou notarização), as extensões DriverKit são instaladas por meio de `SystemExtensions.framework` e exigem apenas **aprovação única do usuário**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Descoberta e enumeração

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Implicações de segurança

> [!WARNING]
> Os binários DriverKit têm um **canal de comunicação direta com o kernel**. O envio de mensagens malformadas por esse canal pode acionar vulnerabilidades no kernel. Cada driver registra classes específicas de cliente do usuário, e chamadas `IOConnectCallMethod` malformadas podem causar corrupção de memória no kernel.

**Superfície de ataque:**
1. **Fuzzing de mensagens IOKit do kernel** — Cada cliente do usuário DriverKit expõe seletores que podem ser chamados pelo espaço do usuário. Argumentos malformados acionam bugs no kernel.
2. **Falsificação de dispositivos USB** — Um binário DriverKit USB comprometido pode apresentar um perfil de dispositivo USB malicioso (por exemplo, emular um teclado para injeção HID).
3. **Ataques DMA** — Extensões DriverKit para PCIe/Thunderbolt podem ter acesso DMA à memória física.
4. **Persistência** — Depois de instalados como extensão do sistema, os binários DriverKit persistem após reinicializações e atualizações de apps.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing de clientes do usuário IOKit do DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVEs do DriverKit

| CVE | Descrição |
|---|---|
| CVE-2022-26766 | Vulnerabilidade na pilha USB do DriverKit — execução de código no kernel |
| CVE-2021-30838 | Confusão de tipos no cliente do usuário IOKit em drivers gráficos |
| CVE-2024-44197 | Gravação fora dos limites em IOGPUFamily por meio de argumentos DriverKit malformados |

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Atualizações de segurança da Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Resumo da CVE-2024-27799 do IOHIDFamily](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Atualizações de segurança da Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Extensões do sistema](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
