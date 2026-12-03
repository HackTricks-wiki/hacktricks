# <span class="translation-source-anchor" id="macos-security-protections"></span>Proteções de segurança do macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

O Gatekeeper costuma se referir à combinação de **Quarentena + Gatekeeper + XProtect**, 3 módulos de segurança do macOS que tentarão **impedir que os usuários executem softwares potencialmente maliciosos baixados**.

Mais informações em:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Processos Limitantes

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Proteção da Integridade do Sistema


{{#ref}}
macos-sip.md
{{#endref}}

### Sandbox

O Sandbox do macOS **limita os aplicativos** executados dentro dele às **ações permitidas especificadas no perfil do Sandbox** com o qual o app está sendo executado. Isso ajuda a garantir que **o aplicativo acesse somente os recursos esperados**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Transparência, Consentimento e Controle**

O **TCC (Transparência, Consentimento e Controle)** é uma estrutura de segurança. Ele foi projetado para **gerenciar as permissões** dos aplicativos, regulando especificamente o acesso deles a recursos sensíveis. Isso inclui itens como **serviços de localização, contatos, fotos, microfone, câmera, acessibilidade e acesso total ao disco**. O TCC garante que os apps só possam acessar esses recursos após obter o consentimento explícito do usuário, reforçando assim a privacidade e o controle sobre os dados pessoais.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Restrições de Inicialização/Ambiente e Cache de Confiança

As restrições de inicialização no macOS são um recurso de segurança para **regular a inicialização de processos** , definindo **quem pode iniciar** um processo, **como** e **de onde**. Introduzidas no macOS Ventura, elas classificam os binários do sistema em categorias de restrição dentro de um **cache de confiança**. Cada binário executável tem **regras** definidas para sua **inicialização**, incluindo restrições de **si próprio**, **processo pai** e **responsável** . Estendidos a apps de terceiros como restrições de **ambiente** no macOS Sonoma, esses recursos ajudam a mitigar possíveis explorações do sistema, regulando as condições de inicialização dos processos.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Ferramenta de Remoção de Malware

A Ferramenta de Remoção de Malware (MRT) é outra parte da infraestrutura de segurança do macOS. Como o nome sugere, a principal função do MRT é **remover malwares conhecidos de sistemas infectados**.

Quando um malware é detectado em um Mac (pelo XProtect ou por algum outro meio), o MRT pode ser usado para **remover o malware** automaticamente. O MRT opera silenciosamente em segundo plano e normalmente é executado sempre que o sistema é atualizado ou quando uma nova definição de malware é baixada (parece que as regras usadas pelo MRT para detectar malware ficam dentro do binário).

Embora o XProtect e o MRT façam parte das medidas de segurança do macOS, eles desempenham funções diferentes:

- **XProtect** é uma ferramenta preventiva. Ela **verifica os arquivos à medida que são baixados** (por meio de determinados aplicativos) e, se detectar algum tipo conhecido de malware, **impede a abertura do arquivo**, evitando assim que o malware infecte o sistema desde o início.
- O **MRT**, por outro lado, é uma **ferramenta reativa**. Ele atua depois que um malware é detectado no sistema, com o objetivo de remover o software mal-intencionado e limpar o sistema.

O aplicativo MRT está localizado em **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Gerenciamento de tarefas em segundo plano

O **macOS** agora **alerta** sempre que uma ferramenta usa uma **técnica conhecida para manter a execução do código** (como Itens de Início de Sessão, Daemons...), para que o usuário saiba melhor **qual software está persistindo**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Isso é executado por um **daemon** localizado em `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` e pelo **agente** em `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

O **`backgroundtaskmanagementd`** detecta que algo foi instalado em uma pasta persistente **obtendo os FSEvents** e criando **manipuladores** para eles.<sup>[[1]](#references)</sup>

Além disso, há um arquivo plist que contém **aplicativos conhecidos** que costumam persistir, mantido pela Apple e localizado em: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Enumeração

É possível **enumerar todos** os itens em segundo plano configurados executando a ferramenta de linha de comando da Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Além disso, também é possível listar essas informações com [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Essas informações são armazenadas em **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** , e o Terminal precisa de FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Interferindo no BTM

Quando uma nova persistência é encontrada, é gerado um evento do tipo **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Portanto, qualquer maneira de **impedir** que esse **evento** seja enviado ou que o **agente alerte** o usuário ajudará um invasor a _**contornar**_ o BTM.<sup>[[1]](#references)</sup>

- **Redefinir o banco de dados**: executar o comando a seguir redefine o banco de dados (que deverá ser reconstruído do zero). No entanto, depois disso, **nenhum novo alerta de persistência será exibido até que o sistema seja reiniciado**.<sup>[[1]](#references)</sup>
  - É necessário ter **root** .

```bash
# Reset the database
sfltool resettbtm
```

- **Parar o agente**: é possível enviar um sinal de parada ao agente para que ele **não alerte o usuário** quando novas detecções forem encontradas.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Erro**: se o **processo que criou a persistência for encerrado logo em seguida**, o daemon tenta **obter informações** sobre ele, **falha**, e **não consegue enviar o evento** que indica que um novo item está persistindo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [OBTS v6.0: "Desmistificando (e contornando) o gerenciamento de tarefas em segundo plano do macOS" - Patrick Wardle e Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Nova ferramenta para desenvolvedores: "DumpBTM" - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Gerenciar itens de início de sessão e tarefas em segundo plano no Mac - Implantação da plataforma Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
