# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Kernel e Extensões do Sistema do macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Kernel XNU

O **núcleo do macOS é o XNU**, sigla de «X is Not Unix». É um kernel híbrido que combina Mach, componentes do BSD e o framework de drivers I/O Kit, escrito em C++. A Apple publica a árvore do código-fonte do XNU, incluindo os subsistemas `osfmk`, `bsd` e `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Do ponto de vista de quem pesquisa segurança ou desenvolve para Unix, o **macOS** pode parecer bastante **semelhante** a um sistema **FreeBSD**, com uma interface gráfica elegante e muitos aplicativos próprios. A maioria dos aplicativos desenvolvidos para BSD compila e roda no macOS sem modificações, pois o sistema inclui as ferramentas de linha de comando conhecidas por usuários de Unix. Por incorporar o Mach, o XNU traz diferenças importantes entre o macOS e um sistema tradicional semelhante ao Unix. Essas diferenças podem causar problemas ou oferecer vantagens particulares.

As versões de código aberto do XNU estão disponíveis no repositório oficial da Apple. <sup>[[1]](#references)</sup>

### Mach

O Mach é um **microkernel** projetado para ser **compatível com UNIX**. Um dos seus princípios de projeto era **minimizar** a quantidade de **código** executado no espaço do **kernel** e permitir que funções típicas do kernel, como o sistema de arquivos, a rede e a E/S, **rodassem como tarefas no espaço de usuário**.

No XNU, o Mach é **responsável por muitas das operações críticas de baixo nível** normalmente gerenciadas por um kernel, como o escalonamento do processador, a multitarefa e o gerenciamento da memória virtual.

### BSD

O **kernel** XNU também **incorpora** uma quantidade significativa de código derivado do projeto **FreeBSD**. Esse código **é executado como parte do kernel junto com o Mach**, no mesmo espaço de endereçamento. O código do FreeBSD integrado ao XNU pode diferir bastante do original, pois precisou de adaptações para funcionar com o Mach. O FreeBSD contribui para várias operações do kernel:

- Gerenciamento de processos
- Tratamento de sinais
- Mecanismos básicos de segurança, incluindo gerenciamento de usuários e grupos
- Infraestrutura de chamadas de sistema
- Pilha TCP/IP e sockets
- Firewall e filtragem de pacotes

Entender a interação entre BSD e Mach pode ser difícil porque eles se baseiam em modelos diferentes. O BSD usa processos como unidade básica de execução, enquanto o Mach opera com threads. O XNU concilia essa diferença **associando cada processo BSD a uma tarefa do Mach** que contém exatamente uma thread do Mach. Quando a chamada de sistema fork() do BSD é usada, o código do BSD dentro do kernel usa funções do Mach para criar uma tarefa e uma estrutura de thread.

Além disso, **Mach e BSD mantêm modelos de segurança diferentes**. O modelo do Mach se baseia em direitos sobre portas, enquanto o modelo do BSD inclui credenciais e propriedade dos processos. Diferenças na fronteira entre esses modelos já criaram oportunidades de escalada local de privilégios. O espaço de usuário interage com essas camadas por meio de traps do Mach e chamadas de sistema do BSD. Esses elementos compõem a arquitetura híbrida do kernel do macOS.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### I/O Kit - Drivers

O I/O Kit é o framework de código aberto e orientado a objetos que o XNU usa para drivers de dispositivos. Historicamente, as extensões do kernel o usavam para carregar código modular dinamicamente no kernel. Nas versões atuais do macOS, cada vez mais drivers compatíveis são transferidos para extensões DriverKit no espaço de usuário. O I/O Kit também disponibiliza interfaces de cliente de usuário por meio das quais os processos se comunicam com os drivers. A página dedicada ao I/O Kit explica seu registro, seu modelo de correspondência, seus clientes de usuário e sua superfície de ataque.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="coprocessadores-na-arquitetura-do-macos"></span>Coprocessadores e hardware de segurança dedicado

Os Macs com Apple silicon ou chip T2 incluem um **Secure Enclave**, com ROM de boot e mecanismo AES próprios. Ele dá suporte à geração e ao armazenamento seguros de chaves, ao processamento biométrico e à hierarquia de chaves usada pelos recursos de proteção de dados. As plataformas da Apple também usam outros coprocessadores para tirar dos núcleos principais da CPU as tarefas sensíveis à latência e isolar funções críticas para a segurança. Suas atribuições e interfaces variam conforme o modelo e a versão do sistema operacional. Os detalhes de baixo nível do firmware e dos canais de comunicação dependem da implementação e precisam ser confirmados no dispositivo em questão. <sup>[[2]](#references)</sup>

Em uma análise de segurança, a superfície de ataque do macOS vai além dos processos normais de usuário e do kernel XNU. Drivers, analisadores de firmware, interfaces de memória compartilhada e clientes de usuário do I/O Kit ou do DriverKit podem intermediar o acesso ao hardware dedicado. Confirme o componente, a geração do hardware e a fronteira de confiança antes de concluir qual seria o impacto de uma exploração.

A tabela a seguir reúne pontos de baixo nível que vale a pena verificar, levando em conta que sua aplicação varia de um Mac para outro. A Apple documenta o Secure Enclave e a fronteira de segurança do hardware. O Asahi Linux e o `m1n1` oferecem referências de engenharia reversa sobre dispositivos Apple silicon e a comunicação com seus coprocessadores. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Componente | Arquitetura e pontos da superfície de ataque a verificar no dispositivo | Possível impacto de um comprometimento |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Processador ARM dedicado com microkernel, ROM de boot e cadeia de inicialização segura próprios. Costuma ser descrito como operando em um ambiente seguro separado. O uso exato dos níveis de exceção depende do SoC. Analise as atualizações de firmware do SEP, os drivers do macOS que se comunicam com seus canais de mensagens e os intermediários no espaço de usuário, como `seputil` e `securityd`. | Exposição de material criptográfico de longa duração, contorno de políticas biométricas ou enfraquecimento das proteções do FileVault e do Apple Pay. |
| **System Management Controller (SMC)** | Firmware proprietário em um controlador fora do modelo normal de níveis de exceção ARM do processador de aplicações. O macOS acessa seus serviços por meio de drivers de plataforma e de I/O Kit. Verifique a entrada de energia por USB-C, o gerenciamento das ventoinhas e da bateria, as interfaces de sensores e os mecanismos de atualização de firmware. | Contorno de limites térmicos, manipulação da alimentação, dados falsos de sensores, negação de serviço ou persistência no firmware ou na NVRAM. |
| **Chips de segurança T1/T2** | SoCs separados da Apple que executam o bridgeOS, com ambientes de execução ARM e processos de inicialização segura próprios. Eles se comunicam com o macOS por canais de dispositivo geralmente descritos como semelhantes a PCIe ou USB, com intermediação de drivers do I/O Kit. Verifique os fluxos de DFU e restauração, a IPC associada a `tccd`, os pipelines de mídia que passam pela ponte e os serviços de entrada. | Enfraquecimento da inicialização segura, exposição das chaves do SSD, abuso dos controles de acesso à câmera ou ao microfone, ou emulação de entrada HID. |
| **Display Coprocessor (DCP)** | Trabalhos de engenharia reversa descrevem o firmware de vídeo sendo executado em um ambiente isolado, com buffers de descritores compartilhados, interfaces de serviço do DCP e proteção da IOMMU DART. Procure interfaces relacionadas a `DCPAVService` e analisadores de imagens de firmware. Confirme o SoC antes de atribuir a ele um nível de exceção específico. | Injeção de quadros arbitrários, exposição do framebuffer ou negação de serviço no processamento de vídeo. |
| **Apple Neural Engine (ANE)** | Cluster dedicado a aprendizado de máquina, distinto de um núcleo ARM de uso geral. O macOS o acessa por meio do Core ML, de serviços de compilação como `ANECompilerService`, de modelos `.ane` compilados, de interfaces do I/O Kit e de carregadores de firmware. | Exposição de modelos ou de dados de áudio e imagem processados, adulteração de inferências ou escalada por uma falha em um analisador ou driver. |
| **GPU AGX** | O firmware roda em núcleos de GPU personalizados com escalonador próprio. Aplicativos em EL0 enviam comandos Metal e buffers compartilhados por interfaces validadas pelo kernel, incluindo componentes de drivers e firmware AGX, como `com.apple.AGXFirmware`. | Exposição de memória acessível por DMA, escape da sandbox por um driver de GPU ou comprometimento persistente do firmware. |
| **Apple Video Encoder e mecanismos de mídia** | Descrições de engenharia reversa situam o firmware de mídia em um ambiente isolado semelhante a EL1. Fluxos de bits de codecs, conjuntos de parâmetros, buffers controlados pelo usuário, VideoToolbox e famílias de drivers como `AppleAVE2` são pontos importantes para a análise de parsers. | Exposição de quadros não comprimidos, contorno de DRM ou execução de código com acesso a mecanismos de DMA. |
| **Image Signal Processor (ISP)** | O firmware seguro de processamento da câmera está associado ao cluster dos mecanismos de mídia, enquanto os drivers de câmera do macOS rodam no processador de aplicações. Entre os pontos a analisar estão as HALs de câmera, os descritores de quadros brutos, as filas de configuração do ISP, as interfaces do I/O Kit e as atualizações de firmware. | Captura silenciosa de imagens brutas, contorno de indicadores de privacidade, imagens fabricadas ou comprometimento do driver ou do firmware. |
| **Unidades matriciais AMX** | Essas unidades, semelhantes a coprocessadores, são acessadas por instruções específicas da arquitetura que podem ser usadas por código gerado para o espaço de usuário ou para o kernel. Examine a virtualização do estado AMX pelo kernel, as trocas de contexto, `thread_set_state` e a geração de código no espaço de usuário. | Vazamento de registradores matriciais entre processos, identificação de cargas de trabalho ou escalada por corrupção no gerenciamento do estado do kernel. |

Esses coprocessadores participam da cadeia de confiança da plataforma. A Apple documenta processos de inicialização segura distintos para o chip T2 e o Secure Enclave, a autorização de atualizações de software assinadas pela Apple e a proteção da integridade do firmware dos coprocessadores. Componentes estudados por engenharia reversa também podem usar protocolos autenticados nos canais de mensagens ou nos drivers. Verifique qualquer protocolo de desafio e resposta no hardware e no firmware exatos, pois não há garantia de que um mecanismo genérico se aplique a todos os casos. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC - Comunicação entre Processos

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Extensões do Kernel do macOS

O macOS **restringe fortemente o carregamento de extensões do kernel** (.kext), devido aos privilégios elevados com que o código seria executado. Na configuração padrão, o carregamento é praticamente impossível sem contornar as restrições.

A página a seguir também explica como recuperar os arquivos `.kext` que o macOS carrega no **cache do kernel**:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>System Extensions do macOS

O macOS oferece extensões de sistema e DriverKit para permitir que muitos componentes de segurança, rede e drivers sejam executados no espaço de usuário em vez de no kernel. A Apple recomenda esses mecanismos quando eles atendem aos requisitos de funcionalidade. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span>Cryptexes e RSR (Rapid Security Response)

Um **cryptex** (extensão selada criptograficamente) é uma imagem de disco selada que permite à Apple distribuir e montar partes do sistema operacional separadamente do volume de sistema selado. As Rapid Security Responses usavam esse mecanismo para distribuir correções importantes entre atualizações completas nas versões compatíveis do sistema operacional. O layout do cryptex, sua integração com a inicialização e a disponibilidade das respostas dependem da versão. Confirme esses detalhes no sistema analisado antes de tomar uma implementação histórica como referência. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Entre os detalhes de implementação documentados nos sistemas operacionais da Apple compatíveis com RSR estão os seguintes:

- Frameworks, bibliotecas compartilhadas e aplicativos que podiam receber uma Rapid Security Response foram transferidos para imagens de disco otimizadas e seladas criptograficamente no volume Preboot.
- Uma RSR pode aplicar um patch à imagem subjacente ao cryptex sem selar novamente todo o volume de sistema.
- O conteúdo do cryptex é inicializado depois do kernel. Os selos do sistema de arquivos, as medições e os caches de confiança são representados em um ticket Image4 separado.
- Em tempo de execução, o conteúdo validado do cryptex é montado ou incorporado ao namespace do sistema operacional, para que os aplicativos encontrem as versões fornecidas pelo cryptex. Descrições técnicas do processo de boot também registram a validação do manifesto e do hash raiz antes de todos os serviços de sistema estarem disponíveis.
- Durante a instalação de uma RSR, o dispositivo solicita ao serviço de assinatura da Apple um manifesto Image4 de Cryptex1 vinculado a ele. O ticket de inicialização existente do processador de aplicações é preservado.
- No macOS, alguns componentes atualizados, como os do Safari, podem passar a ser usados após reabrir o aplicativo, sem reiniciar o computador.
- A Apple pode remover uma resposta problemática. Em versões compatíveis, o usuário também pode remover uma RSR e reaplicá-la depois.
- Descrições técnicas das primeiras versões de RSR chamam o componente de reversão de **antipatch**. Ele devolve o conteúdo do cryptex à forma presente na versão base do sistema operacional.
- Os downloads de RSR costumam ser menores que as atualizações completas do sistema. Historicamente, tinham requisitos menos restritivos de instalação, como níveis mínimos de bateria mais baixos. Essas regras podem mudar.


## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Segurança da plataforma Apple - Visão geral de segurança de hardware](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - Extensões de sistema](https://developer.apple.com/documentation/systemextensions)
- [4] [Suporte da Apple - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Documentação da plataforma Apple silicon](https://asahilinux.org/docs/)
- [8] [Asahi Linux - Ferramentas `m1n1` para experimentação com Apple silicon](https://github.com/AsahiLinux/m1n1)
- [9] [Segurança da plataforma Apple - Rapid Security Responses nos sistemas operacionais da Apple](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Segurança da plataforma Apple - Atualizações de software seguras](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Segurança da plataforma Apple - Integridade do sistema operacional](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
