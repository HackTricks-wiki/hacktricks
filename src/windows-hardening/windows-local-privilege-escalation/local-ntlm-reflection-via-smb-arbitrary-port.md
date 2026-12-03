# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Reflexão NTLM local via porta SMB arbitrária

{{#include ../../banners/hacktricks-training.md}}

Versões recentes do Windows introduziram **suporte do cliente SMB a portas TCP alternativas**. Esse recurso pode ser abusado para transformar a **autenticação NTLM local** em uma **elevação local de privilégios para SYSTEM** quando o invasor consegue:<sup>[[1]](#references)</sup>

1. Abrir uma conexão SMB com um listener controlado pelo invasor em uma **porta diferente da 445**
2. Manter essa conexão TCP ativa
3. Induzir um **cliente local privilegiado** a acessar o **mesmo caminho de compartilhamento SMB**
4. Repassar a **autenticação NTLM local** resultante de volta ao serviço SMB real da máquina

Esse é o mecanismo por trás da **CVE-2026-24294**, corrigida em **março de 2026**.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Por que funciona

O truque mais antigo de reflexão CMTI / SPN serializado é abordado aqui:

{{#ref}}
../ntlm/README.md
{{#endref}}

Essa variante mais recente **não** precisa de um nome de host empacotado. Em vez disso, ela explora dois comportamentos do cliente SMB:<sup>[[1]](#references)</sup>

- **Suporte a portas alternativas** no **Windows 11 24H2** e no **Windows Server 2025**, disponibilizado aos usuários com `net use \\host\share /tcpport:<port>`
- **Reutilização / multiplexação de conexões SMB**, em que várias sessões autenticadas podem compartilhar a mesma conexão TCP

Isso significa que um usuário com poucos privilégios pode primeiro criar uma conexão TCP do cliente SMB com um servidor SMB controlado pelo invasor em uma porta alta e, em seguida, induzir um serviço privilegiado a acessar o **mesmo caminho UNC exato**. Se o Windows decidir reutilizar a conexão TCP existente, a troca NTLM privilegiada será enviada pelo transporte controlado pelo invasor e poderá ser retransmitida para o servidor SMB local.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Pré-requisitos

- O alvo oferece suporte a portas SMB alternativas:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** ou posterior
  - **Windows Server 2025** ou posterior
- O invasor pode executar um servidor SMB local ou remoto em uma porta alta escolhida
- O invasor pode induzir um serviço privilegiado a acessar um caminho UNC
- A autenticação privilegiada precisa ser **autenticação NTLM local**
- O alvo precisa permitir retransmissão:<sup>[[1]](#references)</sup>
  - A Synacktiv relatou que isso funcionava por padrão no **Windows Server 2025**
  - A cadeia de exploração deles **não** funcionou no **Windows 11 24H2** , pois a assinatura SMB de saída é imposta por padrão nessa versão

## <span class="translation-source-anchor" id="userland-and-internals"></span>Espaço do usuário e componentes internos

Na linha de comando, o recurso parece simples:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Programaticamente, o cliente usa `WNetAddConnection4W` com dados `lpUseOptions` não documentados. A opção relevante é `TraP` (parâmetros de transporte), que acaba chegando ao cliente SMB do kernel por meio de um FSCTL e é analisada por `mrxsmb`.<sup>[[1]](#references)[[3]](#references)</sup>

Observações práticas importantes:<sup>[[1]](#references)</sup>

- **A sintaxe UNC continua sem um campo para a porta**
- **`net use` é por sessão de logon**
- O desvio ainda funciona porque **a conexão TCP e a sessão SMB são objetos separados**
- É obrigatório reutilizar o **mesmo caminho de compartilhamento** se o exploit depender de o cliente SMB reutilizar a conexão TCP criada anteriormente

## <span class="translation-source-anchor" id="exploitation-flow"></span>Fluxo de exploração

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Crie o transporte SMB controlado pelo invasor

Execute um servidor SMB em uma porta alta e faça o Windows se conectar a ele:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

O servidor pode aceitar qualquer par de credenciais que você controlar, por exemplo, `user:user`. O objetivo desta etapa ainda não é elevar privilégios, mas apenas fazer o cliente SMB do Windows abrir e manter uma conexão TCP reutilizável com seu ponto de escuta.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Force um serviço privilegiado a acessar o mesmo caminho UNC

Use uma primitiva de coerção, como **PetitPotam** , contra o **mesmo** caminho `\\192.168.56.3\share`. Se o cliente coagido tiver privilégios e o nome de destino for local (`localhost` ou um IP/nome de host local), o Windows executará a **autenticação NTLM local**.

Como a conexão TCP é reutilizada, essa troca NTLM privilegiada é enviada ao serviço SMB do invasor, em vez de diretamente ao servidor SMB local verdadeiro.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Encaminhe a autenticação privilegiada de volta ao SMB local

O serviço SMB controlado pelo invasor encaminha a troca NTLM privilegiada para `ntlmrelayx.py`, que a retransmite para o listener SMB verdadeiro da máquina e obtém uma sessão como `NT AUTHORITY\SYSTEM`.<sup>[[1]](#references)</sup>

Ferramentas típicas do artigo público:<sup>[[1]](#references)</sup>

- `smbserver.py` em uma porta personalizada para receber a autenticação privilegiada pela conexão TCP reutilizada
- `ntlmrelayx.py` para retransmitir o NTLM capturado para o SMB local
- `PetitPotam.exe` ou outra primitiva de coerção para forçar a autenticação privilegiada

## <span class="translation-source-anchor" id="operator-notes"></span>Observações para o operador

- Esta é uma técnica de **elevação local de privilégios** , não um truque genérico de retransmissão remota<sup>[[1]](#references)</sup>
- O serviço SMB controlado pelo invasor precisa tratar a autenticação privilegiada na **mesma conexão TCP** usada originalmente para montar o compartilhamento<sup>[[1]](#references)</sup>
- Se o acesso forçado atingir um **caminho de compartilhamento diferente**, o Windows poderá estabelecer uma conexão diferente e a cadeia será interrompida<sup>[[1]](#references)</sup>
- Os requisitos de assinatura SMB podem impedir o relay, mesmo quando a etapa de porta arbitrária funciona<sup>[[1]](#references)</sup>
- Se você só tiver material Kerberos ou não puder forçar NTLM local, esta variante exata não será suficiente<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Detecção e reforço da segurança

- Aplique o patch **CVE-2026-24294** da **terça-feira de patches de março de 2026**<sup>[[4]](#references)</sup>
- Fique atento ao uso de `net use` ou `New-SmbMapping` com **portas SMB não padrão**<sup>[[1]](#references)</sup>
- Gere alertas para tráfego SMB de saída incomum de estações de trabalho ou servidores para **portas TCP altas**<sup>[[1]](#references)</sup>
- Revise oportunidades de coerção, como acionadores no estilo **EFSRPC / PetitPotam** <sup>[[1]](#references)</sup>
- Imponha a assinatura SMB sempre que possível; a Synacktiv observa especificamente que isso impediu o relay no Windows 11 24H2<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Synacktiv - Contornando as mitigações de reflexão de autenticação do Windows para shells SYSTEM - Parte 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Configurar portas SMB alternativas para o Windows Server 2025](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Documentação da Microsoft - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
