# <span class="translation-source-anchor" id="mythic"></span>Mítico

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>O que é o Mythic?

Mythic é uma estrutura modular, colaborativa e de código aberto de comando e controle (C2), projetada para operações de red team. Ela permite que operadores gerenciem e implantem agentes (payloads) em diferentes sistemas operacionais, incluindo Windows, Linux e macOS. O Mythic oferece uma interface de usuário no navegador para tarefas multioperador, gerenciamento de arquivos, gerenciamento de SOCKS/rpfwd e geração de payloads.

Ao contrário das estruturas monolíticas, o próprio repositório do Mythic **não** inclui tipos de payload ou perfis C2. Agentes, wrappers e perfis C2 geralmente são instalados como componentes externos e podem ser atualizados independentemente do núcleo do Mythic.

### <span class="translation-source-anchor" id="installation"></span>Instalação

Para instalar o Mythic, siga as instruções no **[repositório do Mythic](https://github.com/its-a-feature/Mythic)** oficial. Um processo comum de inicialização a partir do diretório do Mythic é:

```bash
sudo make
sudo ./mythic-cli start
```

Se o Mythic já estiver em execução, normalmente você pode adicionar um novo agente ou perfil com `./mythic-cli install github ...` e, em seguida, reiniciar o Mythic ou iniciar diretamente apenas o novo componente.

### <span class="translation-source-anchor" id="agents"></span>Agentes

O Mythic oferece suporte a vários agentes, que são os **payloads que executam tarefas nos sistemas comprometidos**. Cada agente pode ser adaptado a necessidades específicas e executado em diferentes sistemas operacionais.

Por padrão, o Mythic não tem nenhum agente instalado. Os agentes da comunidade de código aberto estão em [**https://github.com/MythicAgents**](https://github.com/MythicAgents), e a [**matriz de recursos da comunidade**](https://mythicmeta.github.io/overview/agent_matrix.html) é útil para verificar rapidamente os sistemas operacionais, formatos de payload, wrappers e perfis C2 compatíveis.<sup>[[1]](#references)</sup>

Para instalar um agente dessa organização, você pode executar:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

A forma `sudo -E` é útil quando você está instalando a partir de um ambiente que não é de root. Você pode adicionar novos agentes com o comando anterior mesmo que o Mythic já esteja em execução.

### <span class="translation-source-anchor" id="c2-profiles"></span>Perfis C2

Os perfis C2 no Mythic definem **como os agentes se comunicam com o servidor Mythic**. Eles especificam o protocolo de comunicação, os métodos de criptografia e outras configurações. Você pode criar e gerenciar perfis C2 pela interface web do Mythic.

Por padrão, o Mythic é instalado sem perfis; no entanto, é possível baixar alguns perfis do repositório [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) executando:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Perfis atuais relevantes para os operadores:

- [`http`](https://github.com/MythicC2Profiles/http): tráfego GET/POST assíncrono básico.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): tráfego HTTP mais flexível, com vários domínios de callback, alternância em caso de falha/round-robin, cabeçalhos e parâmetros de consulta personalizados, além de transformações de mensagens (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) aplicadas a cookies, cabeçalhos, parâmetros de consulta ou ao corpo.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): formatação de mensagens HTTP orientada por JSON/TOML quando o perfil estático `http` é fácil demais de reconhecer.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Observações atuais sobre plataformas

- Muitos agentes e perfis públicos agora são instalados com imagens de contêiner remotas pré-compiladas.
  Se você bifurcar um componente ou aplicar um patch localmente e o Mythic continuar usando o comportamento
  antigo, verifique as entradas `.env` geradas para `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` e `*_USE_VOLUME`; habilitar
  `*_USE_BUILD_CONTEXT="true"` geralmente é o que faz o Mythic recompilar usando seu
  contexto Docker local, em vez de reutilizar silenciosamente a imagem remota.
- Os scripts de navegador são um dos recursos de qualidade de vida mais valiosos do Mythic
  para operadores: eles podem transformar a saída bruta de comandos em tabelas, visualizadores
  de capturas de tela, links para download, links de pesquisa e botões que enviam tarefas subsequentes
  diretamente pela interface. As versões atuais do Mythic permitem que cada operador mantenha
  seus próprios scripts, ative-os ou desative-os globalmente ou por tarefa, e obtenha os melhores resultados
  quando os agentes retornam JSON estruturado em vez de texto simples. Isso é especialmente
  útil para fluxos de trabalho repetitivos de `ls`, `ps`, triagem e navegação de arquivos.<sup>[[4]](#references)[[6]](#references)</sup>
- As versões mais recentes do Mythic também oferecem suporte a tarefas interativas e padrões Push C2
  que reduzem a necessidade de consultas periódicas com `sleep 0` durante operações intensivas em PTY/SOCKS/rpfwd
  . Quando há suporte no agente/perfil, isso geralmente gera menos sobrecarga
  do que sobrecarregar o servidor com verificações constantes apenas para manter um canal
  interativo utilizável.<sup>[[3]](#references)</sup>
- Os criadores de payloads atuais do Mythic da era 3.4 levam mais em conta o contexto do que os textos antigos
  dão a entender: agora é possível agrupar ou ocultar parâmetros de compilação com base no sistema operacional selecionado
  ou em outras opções de compilação; os tipos de payload podem declarar se oferecem suporte a
  vários perfis C2 ou várias instâncias do mesmo C2 em uma compilação, e
  as variações de parâmetros C2 permitem que um agente oculte campos que não
  implementa de fato. Isso importa quando você alterna entre `http`, `httpx`, `smb`,
  `tcp` e `websocket`, porque as opções de compilação válidas e seguras já não são um
  formulário estático e uniforme.<sup>[[5]](#references)</sup>
- Se você estiver criando um par personalizado de agente/perfil e não quiser o formato de mensagem
  JSON do Mythic nem a criptografia padrão na transmissão, use um
  `translation_container`: o Mythic remove o UUID e envia o blob criptografado e
  o material da chave ao tradutor por gRPC, esperando receber bytes nativos do agente
  em retorno. Esta é a maneira mais simples de oferecer suporte a protocolos binários, enquadramento personalizado ou
  criptografia no lado do agente sem reescrever todo o servidor.
- Lembre-se de que os callbacks vinculados/P2P não se limitam a encaminhar tarefas. O fluxo 
  `get_tasking` do Mythic também pode transportar respostas, além de dados de `delegates`, `socks`,
  `rpfwd` e `interactive`. Na prática, um callback de saída pode atender
  callbacks internos e canais de pivoteamento no mesmo ciclo de consulta; se os agentes
  filhos fizerem suas próprias verificações periódicas, `get_delegate_tasks=false` impede
  que o pai consuma acidentalmente os trabalhos enfileirados do callback interno.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Payloads wrapper

Os payloads wrapper permitem manter a mesma lógica de agente e, ao mesmo tempo, alterar a representação em disco que é entregue ou persistida.

- `service_wrapper`: transforma outro payload em um executável de serviço do Windows, o que é útil quando o caminho de execução exige um binário de serviço válido.
- `scarecrow_wrapper`: encapsula shellcode compatível com o carregador ScareCrow para gerar saídas carregadas pelo loader, como EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Agente Apollo](https://github.com/MythicAgents/Apollo)

Apollo é um agente para Windows escrito em C# usando o .NET Framework 4.0, projetado para uso nas ofertas de treinamento da SpecterOps.<sup>[[2]](#references)</sup>

Instale-o com:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Notas sobre a compilação/o perfil atual

- Atualmente, o Apollo pode gerar payloads `WinExe`, `Shellcode`, `Service` e `Source`.
- Os perfis Apollo mais usados são `http`, `httpx`, `smb`, `tcp` e `websocket`.
- O `httpx` costuma ser a opção mais flexível quando você precisa de rotação de domínios, suporte a proxy, posicionamento personalizado de mensagens e transformações de mensagens, em vez do perfil estático mais antigo `http`.
- O Apollo é um dos agentes comunitários com mais recursos e atualmente oferece integrações do lado do Mythic, como scripts de navegador, visualizações do explorador de arquivos/processos, capturas de tela, registro de teclas, SOCKS, rpfwd, Push C2 e roteamento P2P.
- O Apollo é compatível com payloads wrapper, como `service_wrapper` e `scarecrow_wrapper`.
- O Apollo é compatível com o carregamento dinâmico de comandos, permitindo manter o payload inicial enxuto e carregar comandos adicionais ou módulos Forge posteriormente, em vez de compilar todos os recursos de pós-exploração na primeira compilação.
- Ao gerar saída em shellcode, o builder atual do Apollo também oferece opções de formato do Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) e opções de comportamento de bypass do Donut (`None`, `Abort on fail`, `Continue on fail`). Isso é útil quando o objetivo final é encapsular novamente o shellcode com `service_wrapper`, `scarecrow_wrapper` ou um carregador personalizado.
- `register_file` e `register_assembly` são os recursos de staging para `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` e `powerpick`. Nas compilações atuais do Apollo, esses artefatos preparados são armazenados em cache no lado do cliente como blobs AES256 protegidos por DPAPI.
- Os resultados de `ls` e `ps` se integram especialmente bem aos scripts de navegador e ao explorador de arquivos/processos do Mythic, o que agiliza significativamente a triagem dos operadores em operações colaborativas.
- Os trabalhos de fork-and-run do Apollo herdam as configurações do processo sacrificial de
  `spawnto_x86` / `spawnto_x64`, herdam a seleção do processo pai de `ppid` e
  então usam a primitiva de injeção atualmente selecionada. Na prática, isso significa que
  seus ajustes de OPSEC para um comando frequentemente afetam `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` e `spawn` ao
  mesmo tempo.
- Os backends de injeção do Apollo documentados atualmente incluem `CreateRemoteThread`,
  `QueueUserAPC` (no estilo early-bird) e `NtCreateThreadEx` via syscalls. Use
  `get_injection_techniques` antes de atividades ruidosas de pós-exploração e
  `set_injection_technique` se precisar trocar uma primitiva que
  entre em conflito com o alvo ou com o comando que deseja executar.
- `blockdlls` afeta apenas os processos sacrificiais criados para trabalhos de pós-exploração
  . Combinado com um alvo `spawnto_x64` menos suspeito que o padrão
  `rundll32.exe` puro, esse é um dos ajustes mais simples no Apollo
  a fazer antes de executar tarefas com muito assembly/PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Pipeline de compilação de agentes .NET com foco em detecção

Um fork do Apollo com foco em detecção deve ser tratado como um **problema de todo o sistema de compilação**, não como uma etapa final de `obfuscate.exe`. Este estudo de caso complementa a [metodologia geral de evasão de antivírus](av-bypass.md) e as [ferramentas de inspeção de .NET](../reversing/reversing-tools-basic-methods/README.md): alterações nos identificadores de comunicação, nos metadados de IL e no empacotamento de dependências, na reflexão e nas tarefas compiladas dinamicamente compõem um único limite de compatibilidade.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Mutação de protocolo com reconhecimento de YARA

Audite as regras públicas de arquivo/memória antes de alterar o código. Por exemplo, a regra `Multi_Trojan_Mythic_4beb7e17` da Elastic é acionada quando estão presentes quaisquer **7 de 11** strings JSON/de ação do Mythic, incluindo `task_id`, `post_response`, `c2_profile`, `get_tasking` e `get_delegate_tasks`. Renomear campos suficientes pode contornar esse limiar, mas esses são valores de protocolo, não símbolos cosméticos: o agente e a implementação correspondente do servidor/perfil precisam ser alterados em conjunto.<sup>[[7]](#references)[[8]](#references)</sup>

Isso remove apenas um conjunto de recursos estáticos. A frequência dos check-ins, o formato das mensagens, o fluxo de tarefas/respostas e a reconstrução de strings em tempo de execução ainda podem ser indicadores comportamentais ou de memória; portanto, valide tanto o artefato compilado quanto um callback executado, em vez de considerar uma varredura de strings sem resultados como prova de sucesso.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Mescle antes de aplicar transformações globais

A incorporação de recursos com ferramentas como o Costura deixa os assemblies complementares como recursos compactados. Um ofuscador que processa apenas o módulo externo, portanto, não detecta os nomes de tipos nem os metadados desses recursos; já ofuscar cada DLL de forma independente pode atribuir nomes incompatíveis aos contratos entre assemblies. Primeiro, mescle as saídas da compilação no nível de IL (por exemplo, com [ILRepack](https://github.com/gluck/il-repack)) e, em seguida, aplique um único mapa de renomeação ao módulo resultante.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Uma etapa personalizada pode usar [dnlib](https://github.com/0xd4d/dnlib) para transformações de IL/metadados gerenciados e [AsmResolver](https://github.com/Washi1337/AsmResolver) para aplicar patches a PE/recursos após a gravação. No estudo de caso, instruções `ldstr` elegíveis foram convertidas em chamadas de token inteiro/descriptografador, usando uma nova chave XOR rotativa de 16 bytes; enquanto isso, símbolos e namespaces foram mapeados para nomes plausíveis no estilo corporativo, em vez de identificadores sequenciais curtos. Outras etapas removeram atributos selecionados do compilador/depurador, eliminaram referências de mesclagem/incorporação, renomearam recursos e corrigiram informações de versão. Gere novamente os nomes, o código morto e o material de criptografia para cada compilação independente: alterar o texto cifrado remove bytes estáveis, mas um descriptografador estável ou um padrão de transformação reconhecível também constitui uma assinatura.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Mantenha as tarefas dinâmicas sincronizadas com a carga útil

O Apollo pode compilar o código-fonte da tarefa no servidor, enviar os bytes da DLL e carregá-la com `Assembly.Load()`. Depois que os tipos públicos do agente base são renomeados, as tarefas posteriores compiladas com a API original deixam de ser resolvidas. Trate o mapa de renomeação exportado como um artefato ABI específico da carga útil:<sup>[[8]](#references)</sup>

1. Vincule o mapa e o contexto dos tipos ao identificador exato da carga útil/compilação.
2. Para cada compilação de tarefa, obtenha esse mapa e reescreva uma árvore de código-fonte temporária.
3. Reescreva apenas as referências resolvidas a namespaces, tipos, tipos aninhados/genéricos, campos e propriedades; em seguida, compile com o assembly mesclado e ofuscado.
4. Rejeite mapas ausentes ou incompatíveis antes de entregar a tarefa e execute um teste de inicialização após a compilação.

A substituição global indiscriminada não é segura, pois um identificador também pode aparecer em uma cadeia de caracteres, declaração local, acesso a membro, tipo de framework ou namespace não relacionado. Se um reescritor de texto/regex for mantido, proteja explicitamente esses contextos e teste regressivamente sempre que o esquema do mapa ou uma etapa de renomeação mudar.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Torne os contratos de reflexão independentes do namespace

O código de descoberta que verifica `t.FullName.StartsWith("Tasks.")` depende do namespace e falha após o remapeamento de namespaces. Em vez disso, faça a descoberta com base em uma relação estável entre tipos, preservando os nomes das classes de comando se o despacho ainda usar `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Mantenha uma lista de permissões explícita dos nomes visíveis por reflexão, campos do serializador, pontos de entrada e APIs entre assemblies que não devem ser renomeados. Por fim, descompile o resultado com ILSpy/dnSpy, examine as representações em arquivo e em memória e exercite todos os caminhos de comando/carregador em um laboratório de EDR; uma compilação que inicia com sucesso ainda pode conter tarefas quebradas pela renomeação ou comportamentos detectados apenas durante a execução.<sup>[[8]](#references)</sup>

Este agente tem muitos comandos, o que o torna muito semelhante ao Beacon do Cobalt Strike, com alguns extras. Entre eles, oferece suporte a:

### <span class="translation-source-anchor" id="common-actions"></span>Ações comuns

- `cat`: Exibe o conteúdo de um arquivo
- `cd`: Altera o diretório de trabalho atual
- `cp`: Copiar um arquivo de um local para outro
- `ls`: Lista arquivos e diretórios no diretório atual ou no caminho especificado
- `ifconfig`: Obtém adaptadores e interfaces de rede
- `netstat`: Obtém informações sobre conexões TCP e UDP
- `pwd`: Exibe o diretório de trabalho atual
- `ps`: Lista os processos em execução no sistema de destino (com informações adicionais)
- `jobs`: Lista todos os trabalhos em execução associados a tarefas de longa duração
- `download`: Baixar um arquivo do sistema-alvo para a máquina local
- `upload`: Envia um arquivo da máquina local para o sistema de destino
- `reg_query`: Consulta chaves e valores do Registro no sistema de destino
- `reg_write_value`: Grava um novo valor em uma chave especificada do Registro
- `sleep`: Altera o intervalo de espera do agente, que determina a frequência com que ele se comunica com o servidor Mythic
- E muitos outros; use `help` para ver a lista completa de comandos disponíveis.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Escalonamento de privilégios

- `getprivs`: Habilita o maior número possível de privilégios no token do thread atual
- `getsystem`: Abre um identificador para o winlogon e duplica o token, elevando efetivamente os privilégios ao nível SYSTEM
- `make_token`: Cria uma nova sessão de logon e a aplica ao agente, permitindo a personificação de outro usuário
- `steal_token`: Rouba um token primário de outro processo, permitindo que o agente personifique o usuário desse processo
- `pth`: Ataque Pass-the-Hash, que permite ao agente autenticar-se como um usuário usando seu hash NTLM, sem precisar da senha em texto simples
- `mimikatz`: Executa comandos do Mimikatz para extrair credenciais, hashes e outras informações confidenciais da memória ou do banco de dados SAM
- `rev2self`: Reverte o token do agente para seu token primário, reduzindo efetivamente os privilégios ao nível original
- `ppid`: Altera o processo pai dos trabalhos de pós-exploração especificando um novo ID de processo pai, permitindo maior controle sobre o contexto de execução dos trabalhos
- `printspoofer`: Executa comandos do PrintSpoofer para contornar as medidas de segurança do spooler de impressão, permitindo o escalonamento de privilégios ou a execução de código
- `dcsync`: Sincroniza as chaves Kerberos de um usuário com a máquina local, permitindo a quebra de senhas offline ou outros ataques
- `ticket_cache_add`: Adiciona um tíquete Kerberos à sessão de logon atual ou a uma sessão especificada, permitindo reutilizar tíquetes ou se passar por outro usuário

### <span class="translation-source-anchor" id="process-execution"></span>Execução de processos

- `assembly_inject`: Permite injetar um carregador de assembly .NET em um processo remoto
- `blockdlls`: Impede o carregamento de DLLs não assinadas pela Microsoft em tarefas de pós-exploração
- `execute_assembly`: Executa um assembly .NET no contexto do agente
- `execute_coff`: Executa um arquivo COFF na memória, permitindo a execução de código compilado em memória
- `execute_pe`: Executa um executável não gerenciado (PE)
- `keylog_inject`: Injeta um keylogger em outro processo e transmite as teclas pressionadas para a visualização de registro de teclas do Mythic
- `screenshot` / `screenshot_inject`: Captura a área de trabalho atual diretamente ou
  injetando um assembly de captura de tela em um processo/sessão de destino
- `get_injection_techniques`: Mostra as técnicas de injeção disponíveis e a técnica selecionada no momento
- `inline_assembly`: Executa um assembly .NET em um AppDomain descartável, permitindo a execução temporária de código sem afetar o processo principal do agente
- `register_assembly`: Registra um assembly .NET para execução posterior
- `register_file`: Registra um arquivo no cache do agente para uso posterior com `execute_*` ou tarefas do PowerShell
- `run`: Executa um binário no sistema de destino, usando o PATH do sistema para localizar o executável
- `set_injection_technique`: Altera a primitiva de injeção usada por tarefas de pós-exploração
- `shinject`: Injeta shellcode em um processo remoto, permitindo a execução de código arbitrário na memória
- `inject`: Injeta o shellcode do agente em um processo remoto, permitindo a execução do código do agente na memória
- `spawn`: Inicia uma nova sessão do agente no executável especificado, permitindo executar shellcode em um novo processo
- `spawnto_x64` e `spawnto_x86`: Altera o binário padrão usado em tarefas de pós-exploração para um caminho especificado, em vez de usar `rundll32.exe` sem parâmetros, o que gera muito ruído.

### <span class="translation-source-anchor" id="mythic-forge"></span>Forja Mítica

Isso permite **carregar arquivos COFF/BOF** do Mythic Forge, um repositório de payloads e ferramentas pré-compilados que podem ser executados no sistema de destino. Com todos os comandos que podem ser carregados, será possível realizar ações comuns executando-os como BOFs no processo atual do agente (geralmente com melhor OPSEC do que iniciar um processo separado).

Comece a instalá-los com:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Em seguida, use `forge_collections` para exibir os módulos COFF/BOF do Mythic Forge, a fim de selecioná-los e carregá-los na memória do agente para execução. Por padrão, as 2 coleções a seguir são adicionadas ao Apollo:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Depois que um módulo é carregado, ele aparece na lista como outro comando, como `forge_bof_sa-whoami` ou `forge_bof_sa-netuser`.

Para BOFs, lembre-se de que o Forge **não** simplesmente passa uma única string plana de argumentos
 para o Apollo. Ele mapeia os parâmetros do BOF para o formato de array tipado do Mythic e, em seguida,
 os encaminha para o fluxo `execute_coff` do Apollo. Se um BOF carregado pelo Forge se comportar
 de forma estranha, verifique os tipos de argumentos / o ponto de entrada esperados do BOF, em vez de conferir apenas
 a linha de comando digitada. Observe também que o carregador de BOF mais recente do Apollo alterou
 o tratamento dos argumentos em relação às versões muito mais antigas, da era 2.3.1; portanto, BOFs desatualizados ou
 coleções antigas podem falhar simplesmente porque as expectativas de empacotamento mudaram.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Execução de PowerShell e scripts

- `powershell_import`: Importa um novo script do PowerShell (.ps1) para o cache do agente, para execução posterior
- `powershell`: Executa um comando do PowerShell no contexto do agente, permitindo scripts e automação avançados
- `powerpick`: Injeta um assembly carregador do PowerShell em um processo sacrificial e executa um comando do PowerShell (sem registro em log do PowerShell).
- `psinject`: Executa o PowerShell em um processo especificado, permitindo a execução direcionada de scripts no contexto de outro processo
- `shell`: Executa um comando de shell no contexto do agente, de forma semelhante à execução de um comando no cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Movimentação lateral

- `jump_psexec`: Usa a técnica PsExec para se mover lateralmente para um novo host, primeiro copiando o executável do agente Apollo (apollo.exe) e executando-o.
- `jump_wmi`: Usa a técnica WMI para se mover lateralmente para um novo host, primeiro copiando o executável do agente Apollo (apollo.exe) e executando-o.
- `link` e `unlink`: Criam e encerram links P2P (por exemplo, por SMB/TCP) entre callbacks.
- `wmiexecute`: Executa um comando no sistema local ou em um sistema remoto especificado usando WMI, com credenciais opcionais para representação.
- `net_dclist`: Recupera uma lista de controladores de domínio do domínio especificado, útil para identificar possíveis alvos de movimentação lateral.
- `net_localgroup`: Lista os grupos locais no computador especificado; se nenhum computador for especificado, usa o localhost.
- `net_localgroup_member`: Recupera os membros de um grupo local especificado no computador local ou remoto, permitindo enumerar os usuários de grupos específicos.
- `net_shares`: Lista os compartilhamentos remotos e sua acessibilidade no computador especificado, útil para identificar possíveis alvos de movimentação lateral.
- `socks`: Habilita um proxy compatível com SOCKS 5 na rede de destino, permitindo tunelar o tráfego por meio do host comprometido. Compatível com ferramentas como proxychains.
- `rpfwd`: Começa a escutar em uma porta especificada no host de destino e encaminha o tráfego pelo Mythic para um IP e uma porta remotos, permitindo acesso remoto a serviços na rede de destino.
- `listpipes`: Lista todos os named pipes no sistema local, que podem ser úteis para movimentação lateral ou elevação de privilégios por meio da interação com mecanismos IPC.

Para primitivas de execução WMI de nível inferior, usadas por `jump_wmi` ou `wmiexecute`, consulte [WmiExec](lateral-movement/wmiexec.md). Para padrões mais amplos de pivotagem, consulte [Encapsulamento e encaminhamento de portas](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Comandos diversos
- `help`: Exibe informações detalhadas sobre comandos específicos ou informações gerais sobre todos os comandos disponíveis no agente.
- `clear`: Marca tarefas como «limpas» para que os agentes não possam obtê-las. Você pode especificar `all` para limpar todas as tarefas ou `task Num` para limpar uma tarefa específica.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Agente Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon é um agente escrito em Golang que é compilado em executáveis para **Linux e macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Notas sobre a compilação/o perfil atual

- As compilações atuais do Poseidon têm como destino Linux e macOS, em `x86_64` e `arm64`.
- Os formatos de saída compatíveis incluem executáveis nativos e formatos semelhantes a bibliotecas compartilhadas, como `dylib` e `so`.
- O Poseidon é compatível com `http`, `websocket`, `tcp` e `dynamichttp`, e os compiladores atuais disponibilizam configurações para múltiplas saídas, como `egress_order` e limites de failover.
- Os metadados de recursos atuais do Poseidon também anunciam scripts de navegador, integração com navegadores de arquivos/processos, execução interativa de tarefas, registro de teclas, capturas de tela, Push C2, SOCKS, rpfwd e P2P, permitindo que ele funcione como um verdadeiro nó de pivotagem em Linux/macOS, e não apenas como um shell remoto simples.
- Vale a pena verificar opções de compilação como `proxy_bypass` e `garble` quando você precisa de um comportamento de rede mais limpo ou de mais ofuscação de binários Go.
- `pty` é um dos comandos recentes mais úteis para melhorar a experiência de operações em Linux/macOS
  porque abre um PTY interativo e pode disponibilizar uma porta no Mythic
  para uma interação mais completa com o terminal, sem recorrer à antiga opção `sleep 0`
  + alternativa paliativa com SOCKS.
- A documentação atual do Poseidon é especialmente interessante para técnicas de operação voltadas ao macOS: `jxa` executa JavaScript for Automation em memória,
  `screencapture` captura a área de trabalho do usuário conectado, `clipboard_monitor` transmiteas alterações no pasteboard, `execute_library` carrega uma dylib local e chama uma
  função dela, e `libinject` força um processo remoto a carregar uma
  dylib armazenada em disco.
- Para tarefas de longa duração, lembre-se de que o Poseidon executa operações pós-exploração
  em goroutines/threads cooperativas, que não podem ser encerradas à força. A
  documentação também observa explicitamente que atualmente não há ofuscação
  integrada ao agente; por isso, as técnicas de operação no nível de compilação/perfil são mais importantes do que em implantes comerciais
  fortemente ofuscados.

Para técnicas específicas de macOS relacionadas a operações com suporte do Mythic, abuso do JAMF ou ideias de MDM como C2, consulte [Red Teaming no macOS](../macos-hardening/macos-red-teaming/README.md).

Quando usado em Linux ou macOS, ele tem alguns comandos interessantes:

### <span class="translation-source-anchor" id="common-actions-1"></span>Ações comuns

- `cat`: Exibe o conteúdo de um arquivo
- `cd`: Altera o diretório de trabalho atual
- `chmod`: Altera as permissões de um arquivo
- `config`: Exibir a configuração atual e as informações do host
- `cp`: Copiar um arquivo de um local para outro
- `curl`: Executar uma única solicitação web com cabeçalhos e método opcionais
- `upload`: Enviar um arquivo para o alvo
- `download`: Baixar um arquivo do sistema-alvo para a máquina local
- E muito mais

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Pesquisar informações confidenciais

- `triagedirectory`: Encontrar arquivos de interesse em um diretório de um host, como arquivos confidenciais ou credenciais.
- `getenv`: Obter todas as variáveis de ambiente atuais.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Técnicas específicas para macOS

- `jxa`: Executar JavaScript for Automation na memória via `OSAScript`, o que é
  útil para pós-exploração nativa no macOS sem gravar arquivos de script
  separados.
- `clipboard_monitor`: Consultar a área de transferência e informar alterações ao Mythic,
  o que é útil em fluxos de trabalho de roubo de credenciais/tokens que dependem de copiar e colar.
- `screencapture`: Capturar a área de trabalho do usuário no macOS.
- `execute_library`: Carregar uma dylib do disco e chamar uma função exportada específica.
- `libinject`: Injetar um stub de shellcode que força outro processo do macOS a carregar uma dylib do disco.
- `persist_launchd`: Criar persistência de LaunchAgent / LaunchDaemon diretamente a partir do agente.

### <span class="translation-source-anchor" id="move-laterally"></span>Movimentar-se lateralmente

- `ssh`: Conectar-se ao host via SSH usando as credenciais designadas e abrir um PTY sem iniciar o ssh.
- `sshauth`: Conectar-se aos hosts especificados via SSH usando as credenciais designadas. Também é possível usá-lo para executar um comando específico nos hosts remotos via SSH ou para copiar arquivos com SCP.
- `link_tcp`: Conectar-se a outro agente via TCP, permitindo a comunicação direta entre agentes.
- `link_webshell`: Conectar-se a um agente usando o perfil P2P de webshell, permitindo acesso remoto à interface web do agente.
- `rpfwd`: Iniciar ou parar um encaminhamento reverso de porta, permitindo acesso remoto a serviços na rede-alvo.
- `socks`: Iniciar ou parar um proxy SOCKS5 na rede-alvo, permitindo encaminhar o tráfego pelo host comprometido. Compatível com ferramentas como proxychains.
- `portscan`: Verificar hosts em busca de portas abertas, útil para identificar possíveis alvos para movimentação lateral ou outros ataques.

### <span class="translation-source-anchor" id="process-execution-1"></span>Execução de processos

- `shell`: Executa um único comando de shell por meio de /bin/sh, permitindo a execução direta de comandos no sistema de destino.
- `run`: Executa um comando a partir do disco com argumentos, permitindo executar binários ou scripts no sistema de destino.
- `pty`: Abre um PTY interativo, permitindo interação direta com o shell no sistema de destino.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: execução de tarefas supervisionada pelo Mythic

[Sage](https://github.com/MythicAgents/sage) é um contêiner de chat do Mythic, não um implante nem uma ferramenta de acesso inicial. Requer o Mythic v4.0.15 ou posterior e credenciais de um provedor de modelos ou um endpoint compatível com OpenAI. As ações no alvo também exigem um callback de payload ativo. Instale o Sage a partir do diretório do Mythic, crie um canal de chat com o modelo `Sage` e configure o modelo e as credenciais. Comece no modo `conversation`, somente leitura; mude para `supervised` apenas quando estiver pronto para aprovar tarefas.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Para uma operação de AD autorizada e orientada por objetivos, use este fluxo de trabalho:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Confirme se o callback pretendido está ativo. Conecte o BloodHound se o Sage precisar consultar [caminhos de ataque](active-directory-methodology/bloodhound.md); o chat supervisionado pode funcionar sem ele. O recurso `collect-graph` coleta dados do diretório por meio de um callback e os ingere no BloodHound, mas a coleta automatizada exige um perfil de payload compatível. Os perfis documentados são Apollo e Merlin; somente o Apollo foi validado em operação.
2. Defina o canal como `supervised` e use `/goal <scoped objective>` para manter um objetivo entre solicitações. Para uma tarefa direta, revise o callback, o comando e os argumentos no cartão de aprovação do Mythic. Um cartão de recurso pode aprovar várias tarefas subjacentes do Mythic; portanto, verifique o escopo antes de aceitar. Rejeitar ignora essa ação; Responder fornece orientações para uma nova proposta.
3. Inspecione `/state` após cada etapa. O Sage registra um recurso como concluído somente quando um verificador consegue associá-lo à saída de tarefas do Mythic, a arquivos, credenciais ou registros de callback, ou a dados do BloodHound coletados pelo payload. Uma linha pendente não satisfaz o pré-requisito de um recurso posterior. Se uma tarefa aprovada atingir o prazo de espera sem saída confirmada, inspecione o ID da tarefa do Mythic antes de aprovar uma nova tentativa; o resultado ainda é desconhecido.

O Sage descobre os agentes instalados e seus esquemas de comandos pelo Mythic, em vez de exigir um payload fixo para tarefas diretas. Ele verifica o comando proposto em relação aos comandos carregados e ao esquema de parâmetros do callback. Os recursos automatizados ainda dependem de adaptadores específicos para cada payload; descobrir um comando não comprova que todos os recursos funcionam com esse agente.<sup>[[9]](#references)[[10]](#references)</sup> Uma alteração no esquema ou na vinculação de um arquivo registrado interrompe uma tarefa direta até que uma nova aprovação seja concedida. O token do canal também precisa do escopo Mythic correspondente (`task.write` para tarefas, por exemplo), ou essa ferramenta protegida será desativada.<sup>[[9]](#references)[[11]](#references)</sup>

A camada de recursos do Sage seleciona ações com base no estado observado do Mythic e do BloodHound e registra os efeitos somente após a verificação. Os recursos `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` e `dcsync-account` ainda exigem o acesso pertinente; eles não substituem os pré-requisitos subjacentes de [abuso de GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) ou [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

Para ações apoiadas por ferramentas, coloque um binário aprovado na pasta de arquivos do Sage `Payload_Type/sage/tools/`. `/tools staged` lista os arquivos disponíveis. No modo supervisionado, o Sage pode colocar um arquivo ausente no armazenamento de arquivos da operação do Mythic com `file.write`, sem um cartão de aprovação separado; isso não o envia para um callback nem o executa em um alvo. Uma tarefa de callback posterior precisa de aprovação.<sup>[[9]](#references)[[11]](#references)</sup>

O modo `auto` elimina a aprovação por ação e só foi testado em um laboratório GOAD. Uma meta de canal no modo `supervised` **não** elimina as aprovações.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Matriz de recursos dos agentes da comunidade Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [README do Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Destaques do Mythic v3.2: tarefas interativas, C2 por push e navegador de arquivos dinâmico](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Scripts do navegador - Documentação do Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Atualizações do Mythic 3.3->3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Transformando as operações de Red Team com as preciosidades ocultas do Mythic: scripts do navegador](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts: regras YARA Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Do fork ao framework: o que modificar o Apollo nos ensinou sobre invasão de agentes](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [README do Sage](https://github.com/MythicAgents/sage)
- [10] [Sage: IA para operações de violação presumida, integrada ao Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Referência de ferramentas e recursos do Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
