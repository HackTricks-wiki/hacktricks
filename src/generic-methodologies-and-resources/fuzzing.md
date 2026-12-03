# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Metodologia de fuzzing

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzzing gramatical por mutação: cobertura vs. semântica

No **fuzzing gramatical por mutação**, as entradas são mutadas sem deixar de ser **válidas segundo a gramática**. No modo guiado por cobertura, somente as amostras que acionam **novas áreas de cobertura** são salvas como sementes do corpus. Para **alvos de linguagem** (analisadores, interpretadores, mecanismos), isso pode deixar passar bugs que exigem **cadeias semânticas/de fluxo de dados** , nas quais a saída de uma construção se torna a entrada de outra.<sup>[[1]](#references)</sup>

**Modo de falha:** o fuzzer encontra sementes que exercitam individualmente `document()` e `generate-id()` (ou primitivas semelhantes), mas **não preserva o fluxo de dados encadeado**; assim, a amostra “mais próxima do bug” é descartada por não aumentar a cobertura. Com **3 ou mais etapas dependentes**, a recombinação aleatória se torna custosa e o feedback de cobertura não orienta a busca.<sup>[[1]](#references)</sup>

**Implicação:** para gramáticas com muitas dependências, considere **combinar fases de mutação e geração** ou direcionar a geração para padrões de **encadeamento de funções** (não apenas para a cobertura).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Armadilhas da diversidade do corpus

A mutação guiada por cobertura é **gulosa**: uma amostra que aumenta a cobertura é salva imediatamente, muitas vezes mantendo grandes regiões inalteradas. Com o tempo, os corpora se tornam **quase duplicatas** , com pouca diversidade estrutural. Uma minimização agressiva pode remover contexto útil; por isso, um meio-termo prático é a **minimização sensível à gramática** , que **para ao atingir um limite mínimo de tokens** (reduzindo o ruído sem eliminar estrutura circundante suficiente para permitir mutações).<sup>[[1]](#references)</sup>

Uma regra prática para o corpus em fuzzing por mutação é: **prefira um pequeno conjunto de sementes estruturalmente diferentes que maximize a cobertura** a uma grande pilha de quase duplicatas. Na prática, isso geralmente significa o seguinte.<sup>[[1]](#references)[[3]](#references)</sup>

- Comece com **amostras do mundo real** (corpora públicos, rastreamento da web, tráfego capturado, conjuntos de arquivos do ecossistema do alvo).
- Refine-as com **minimização do corpus baseada em cobertura** , em vez de manter todas as amostras válidas.
- Mantenha as sementes **pequenas o suficiente** para que as mutações atinjam campos significativos, em vez de gastar a maior parte dos ciclos em bytes irrelevantes.
- Execute novamente a minimização do corpus após mudanças importantes no harness ou na instrumentação, pois o corpus “ideal” muda quando a alcançabilidade muda.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Programas gerados grandes e viés de timeout

No fuzzing de compiladores e interpretadores, talvez a entrada precise ultrapassar um **limite de tamanho do código gerado** , em vez de alcançar um novo ramo do analisador. No [exemplo do deslocamento do manipulador de exceções no V8](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size), um caso de teste válido precisava de mais de 256 MiB de bytecode para que o deslocamento truncado do manipulador tivesse efeito. Construções `yield*` repetidas podiam atingir esse limite, mas compilar o caso de teste levava segundos em uma compilação de depuração. Preferências por entradas pequenas e timeouts curtos de execução podem desfavorecer essa classe, mesmo quando a cobertura da gramática é alta. Ao auditar deslocamentos compactados ou outros metadados sensíveis ao comprimento, considere separadamente os limites de tamanho e a política de timeout; essa recomendação para a campanha é uma inferência baseada no modo de falha relatado.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Mutação sensível a comparações para valores mágicos

Um motivo comum para os fuzzers estagnarem não é a sintaxe, mas as **comparações difíceis**: bytes mágicos, verificações de comprimento, strings de enumeração, somas de verificação ou valores de despacho do analisador protegidos por `memcmp`, tabelas switch ou comparações em cascata. A mutação puramente aleatória desperdiça ciclos tentando adivinhar esses valores byte a byte.

Para esses alvos, use **rastreamento de comparações** (por exemplo, fluxos de trabalho no estilo AFL++ `CMPLOG` / Redqueen) para que o fuzzer possa observar os operandos das comparações malsucedidas e direcionar as mutações para valores que as satisfaçam.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Observações práticas:**

- Isso é especialmente útil quando o alvo bloqueia a lógica mais profunda por trás de **assinaturas de arquivo**, **verbos de protocolo**, **etiquetas de tipo** ou **bits de recursos dependentes da versão**.
- Combine isso com **dicionários** extraídos de amostras reais, especificações de protocolo ou registros de depuração. Um dicionário pequeno com tokens gramaticais, nomes de blocos, verbos e delimitadores costuma ser mais valioso do que uma lista genérica enorme de palavras.
- Se o alvo executar muitas verificações sequenciais, resolva primeiro as comparações “mágicas” iniciais e depois minimize novamente o corpus resultante, para que as etapas posteriores comecem com prefixos já válidos.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Fuzzing de APIs de arquivo que ocultam uma linguagem de nomes de arquivo

Um parâmetro chamado `filename`, `path` ou `URL` pode ser um ponto de entrada de interpretador, e não uma busca literal por arquivo. Por exemplo, a sintaxe de nomes de arquivo estendidos (EFS) do CFITSIO avalia seletores entre colchetes, expressões de linhas/pixels, colunas calculadas, histogramas e transformações antes de retornar o objeto aberto; algumas formas também criam cópias temporárias. Durante o mapeamento da superfície de ataque, classifique cada API de abertura/importação como **caminho literal** ou **caminho interpretado** e, em seguida, aplique fuzzing ao ponto de entrada de produção que os aplicativos realmente chamam.<sup>[[20]](#references)[[22]](#references)</sup>

Para as primitivas de SSRF, cópia de arquivos e manipuladores de protocolo resultantes — e para APIs de caminho literal mais seguras —, consulte [Minilinguagens de nomes de arquivo como primitivas de SSRF/arquivo](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Mantenha o objeto de apoio separado do programa submetido ao fuzzing

Quando a gramática está em um sufixo do nome do arquivo, mutar apenas os bytes do arquivo referenciado não atinge o analisador. Em vez disso, um harness pequeno pode ler um caso de teste como string e passá-lo à API de abertura interpretada; a campanha do CFITSIO alcançou a maioria dos analisadores e avaliadores de EFS chamando `fits_open_file()` em modo somente leitura. Mantenha arquivos de apoio válidos disponíveis separadamente para que as mutações possam se concentrar na linguagem de seletores/expressões, em vez de danificar continuamente o caminho base.<sup>[[22]](#references)</sup>

Use sementes que alcancem, cada uma, uma família gramatical diferente e, em seguida, derive um dicionário compacto tanto da especificação quanto do código-fonte do lexer/analisador. Se a cobertura estagnar enquanto as entradas falham repetidamente no mesmo caminho de erro de sintaxe, preserve os prefixos válidos e adicione delimitadores, operadores, palavras-chave, nomes de funções e nomes de campos representativos, em vez de apenas aumentar o tempo de mutação aleatória.<sup>[[22]](#references)</sup>

Execute o harness com o dicionário gramatical, por exemplo:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Conter os efeitos colaterais do harness “somente leitura”

Uma opção de biblioteca somente leitura não garante um caso de teste sem efeitos colaterais: a linguagem de nomes de arquivo pode reescrever a entrada, criar arquivos de saída ou materializar objetos temporários. A campanha do CFITSIO inicialmente destruiu arquivos-semente e deixou arquivos inesperados espalhados pelo sistema de arquivos, por isso foram necessários limpeza e isolamento.<sup>[[22]](#references)</sup>

- Dê a cada worker um diretório de trabalho descartável e um diretório temporário privado.
- Disponibilize cópias dos arquivos de apoio canônicos; nunca permita que o alvo altere a única cópia do corpus.
- Desative o acesso à rede, a menos que back-ends remotos sejam o alvo pretendido, e restrinja os caminhos graváveis usando um contêiner, um namespace de montagem ou uma sandbox equivalente.
- Redefina o diretório após cada execução ou lote de trabalho e trate alterações inesperadas no sistema de arquivos como novas descobertas.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Ciclo de falha, correção e fuzzing

Agrupe as falhas antes de corrigi-las para que milhares de artefatos não se transformem em milhares de tarefas de correção. Na avaliação do CFITSIO, o AFLTriage reduziu o conjunto inicial de falhas a algumas causas-raiz; o comunicado resultante mostra falhas distintas, incluindo verificações incorretas do tamanho do destino e ponteiros obsoletos após `realloc()`, erros aritméticos e caminhos inseguros de limpeza do analisador sintático.<sup>[[21]](#references)[[22]](#references)</sup>

1. Minimize uma entrada representativa para cada grupo e reproduza-a com o AddressSanitizer.
2. Registre o acesso exato que falhou, a localização no código-fonte, o histórico de alocação/liberação e o estado do analisador sintático que tornou falsa a invariável.
3. Aplique uma correção candidata de escopo restrito e recompile com a mesma instrumentação de cobertura e sanitização.
4. Reproduza o caso original **e todas as entradas do grupo**; ative também a detecção de vazamentos, pois uma correção de segurança de memória pode comprometer o gerenciamento de memória em um caminho de erro.
5. Execute testes funcionais com arquivos reais e, em seguida, retome a partir da fila acumulada (ou reimporte essa fila se o mecanismo exigir um novo diretório de saída após a alteração do binário).
6. Repita: remover a primeira falha superficial muitas vezes permite que as sementes existentes avancem para um estado mais profundo do analisador sintático.

Um LLM pode acelerar a etapa 2 e elaborar um rascunho para a etapa 3 quando recebe a entrada que causa a falha, o relatório do sanitizador, o harness e o código-fonte relevante, mas sua correção continua sendo não confiável. A reprodução com o sanitizador e os critérios de regressão — não a explicação do modelo — determinam se a correção será aceita.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Feedback mais rico quando a cobertura de arestas não distingue caminhos diferentes

A cobertura normal de arestas não consegue distinguir duas execuções que percorrem o mesmo auxiliar por meio de chamadores diferentes ou seguem combinações diferentes de ramificações dentro de uma função. Isso importa em decodificadores compartilhados, despachantes de protocolo e auxiliares de interpretadores, nos quais a **rota** até uma aresta determina o estado ativo. Rastrear ingenuamente cada contexto de chamada também é perigoso: o mapa de cobertura e a fila podem crescer descontroladamente. Por isso, pesquisas sobre fuzzing sensível ao contexto recomendam refinar apenas os contextos promissores, em vez de tratar todo o grafo de chamadas como sensível ao contexto.<sup>[[14]](#references)</sup>

As versões recentes do AFL++ oferecem **cobertura de caminhos por função de Ball-Larus** , além da cobertura normal de arestas. Ela atribui um recurso a cada caminho acíclico dentro de uma função; as arestas de retorno dos laços são removidas, portanto esse feedback distingue combinações de ramificações, mas **não a quantidade de iterações dos laços**. Comece com o nível flexível `1` e, em seguida, restrinja os modos mais rigorosos ao código suspeito de analisadores sintáticos/máquinas de estado, pois o número de caminhos pode crescer exponencialmente.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Para um auxiliar chamado em muitos locais relevantes para a segurança, o modo LTO pode combinar cada caminho da função com o local de chamada imediato:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Orientação para a campanha:** aplique feedback mais rico com cautela e monitore o custo do mapa de cobertura e da fila.<sup>[[13]](#references)[[14]](#references)</sup>

- Execute em paralelo uma instância comum com cobertura de arestas; o feedback mais rico só é útil se o custo adicional da fila/do mapa não reduzir as execuções por segundo.
- Use `AFL_LLVM_ALLOWLIST` para restringir a instrumentação de caminhos/chamadores quando bibliotecas grandes e cheias de templates ou código utilitário genérico dominarem o mapa.
- Funções com caminhos acíclicos excessivos podem ser ignoradas pelo AFL++; avisos durante a compilação indicam que o alvo precisa ser incluído na lista de permissões ou que se deve usar um nível menos rigoroso.
- A cobertura de chamador + caminho suporta apenas um nível de chamador. Não a combine com pilhas de contexto mais profundas.
- Os IDs de caminho podem mudar entre versões principais do LLVM. Mantenha a cadeia de ferramentas fixa durante uma campanha e não sincronize corpora baseados em PATH como se os IDs dos recursos fossem estáveis entre compilações.
- Esse feedback complementa o `CMPLOG`: o rastreamento de comparações resolve **qual valor passa por uma verificação**, enquanto o feedback de caminho/chamador preserva **qual rota e combinação de ramificações chegaram até ela**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Fuzzing com estado: sequências são sementes

Para **protocolos**, **fluxos de trabalho autenticados** e **analisadores em várias etapas**, a unidade interessante muitas vezes não é um único bloco de dados, mas uma **sequência de mensagens**. Concatenar toda a transcrição em um único arquivo e mutá-la às cegas costuma ser ineficiente, pois o fuzzer altera todas as etapas igualmente, mesmo quando apenas a mensagem posterior alcança o estado vulnerável.<sup>[[4]](#references)</sup>

Uma abordagem mais eficaz é tratar a **própria sequência como semente** e usar o **estado observável** (códigos de resposta, estados do protocolo, fases do analisador, tipos dos objetos retornados) como feedback adicional.<sup>[[4]](#references)</sup>

- Mantenha estáveis as **mensagens de prefixo válidas** e concentre as mutações na mensagem que **aciona a transição** .
- Armazene em cache os identificadores e valores gerados pelo servidor nas respostas anteriores quando a próxima etapa depender deles.
- Prefira mutação e combinação por mensagem a mutar toda a transcrição serializada como um bloco opaco.
- Se o protocolo expõe códigos de resposta significativos, use-os como um **oráculo de estado barato** para priorizar sequências que avançam mais.

É por esse mesmo motivo que bugs autenticados, transições ocultas ou bugs de analisador que ocorrem “somente após o handshake” costumam passar despercebidos no fuzzing convencional baseado em arquivos: o fuzzer precisa preservar **a ordem, o estado e as dependências**, não apenas a estrutura.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: fuzzing de drivers com vários clientes

Uma alta cobertura de arestas ainda pode deixar passar bugs em drivers IPC, pois a cobertura não descreve **a propriedade de objetos, as contagens de referências, as mensagens pendentes, a ordem de limpeza ou as intercalações de threads**. A página [Internos do IPC do Android Binder](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) aborda o modelo de objetos do driver; este exemplo se concentra no harness do fuzzer. O Android Binder é um modelo útil: alcançar os caminhos de alocação e liberação não basta se o fuzzer não consegue fazer vários processos operarem sobre o mesmo objeto do kernel na ordem necessária.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Modele o protocolo, não buffers `ioctl` isolados

Represente um caso de teste como uma gramática ordenada de **identidade do cliente + operação + argumentos estruturados**. O fuzzer Binder LKL usa protobuf e `libprotobuf-mutator`, com um cliente persistente de gerenciador de contexto e dois clientes comuns. Um harness semântico preserva então as relações que a mutação cega de bytes destruiria.<sup>[[15]](#references)</sup>

- Armazene em cache os valores retornados por operações anteriores. Por exemplo, `BC_FREE_BUFFER` precisa reutilizar um ponteiro para o buffer de transação retornado por um `ioctl` anterior.
- Gere respostas padrão válidas para que as transações síncronas possam terminar e as operações posteriores continuem acessíveis.
- Rejeite transições impossíveis, como transações para si mesmo ou várias transações pendentes destinadas ao mesmo alvo.
- Mantenha o estado singleton de inicialização fora da redefinição por entrada. O Binder permite apenas um registro de `BINDER_SET_CONTEXT_MGR` por inicialização, portanto destruir e recriar esse cliente repetidamente invalidaria as entradas posteriores.

Um modelo útil para uma corrida de ciclo de vida é fazer um cliente transferir um objeto, iniciar a limpeza de uma thread ou processo e, ao mesmo tempo, fazer o cliente receptor liberar o buffer da transação. No exemplo CVE-2020-0423, uma transferência de `BINDER_TYPE_WEAK_BINDER` seguida por `BINDER_THREAD_EXIT` em disputa com `BC_FREE_BUFFER` poderia liberar um `binder_work` incorporado enquanto o caminho de limpeza da thread em encerramento ainda o usava.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Reintroduza intercalações controladas em um kernel em espaço de usuário

A [Linux Kernel Library (LKL)](https://github.com/lkl/linux) vincula o código real do kernel a um harness em espaço de usuário e expõe sua interface de chamadas de sistema por meio de `lkl_syscall`. Isso facilita coordenar o estado do protobuf, a cobertura e o KASAN em um único processo. No entanto, normalmente o LKL executa uma chamada de sistema sem que outra thread do kernel a interrompa. Para campanhas de corrida, insira pontos de `schedule()` em torno de limites selecionados de bloqueio/desbloqueio e ciclo de vida e, em seguida, deixe o harness escolher aleatoriamente o próximo cliente a cada suspensão. Mantenha esses pontos direcionados, pois cada um multiplica o espaço de busca do escalonamento. O escalonador aleatório descrito pelos pesquisadores **não** faz parte do fuzzer upstream do Binder.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Compile e reproduza sementes de regressão serializadas

O harness upstream fixa uma versão compatível de `libprotobuf-mutator`, habilita a instrumentação de fuzzing do LKL e o KASAN com `LKL_FUZZING=1` e habilita `CONFIG_MMU` para o Binder com `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Depois de verificar uma revisão deliberadamente vulnerável ou aplicar os patches de reversão documentados upstream, uma semente serializada pode reproduzir toda a transição de estado entre vários clientes sem reconstruí-la em uma prova de conceito C improvisada:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Trate o use-after-free resultante no KASAN como confirmação de que a semente alcançou o caminho vulnerável do ciclo de vida. Isso **não** demonstra as primitivas posteriores necessárias para executar código no kernel ou elevar privilégios.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Truque de diversidade em uma única máquina (estilo Jackalope)

Uma forma prática de combinar **novidade generativa** com **reaproveitamento da cobertura** é **reiniciar workers de curta duração** diante de um servidor persistente. Cada worker começa com um corpus vazio, sincroniza após `T` segundos, executa por mais `T` segundos usando o corpus combinado, sincroniza novamente e então encerra. Isso proporciona **estruturas novas a cada geração** sem deixar de aproveitar a cobertura acumulada.<sup>[[1]](#references)[[2]](#references)</sup>

**Servidor:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Workers sequenciais (exemplo de loop):**

<details>
<summary>Loop de reinicialização de workers do Jackalope</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Observações:**

- `-in empty` força um **corpus novo** a cada geração.
- `-server_update_interval T` aproxima uma **sincronização atrasada** (novidade primeiro, reaproveitamento depois).
- No modo de fuzzing gramatical, **a sincronização inicial com o servidor é ignorada por padrão** (não é necessário usar `-skip_initial_server_sync`).
- O `T` ideal **depende do alvo**; geralmente, o melhor é mudar depois que o worker encontrar a maior parte da cobertura “fácil”.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzing com snapshots para alvos difíceis de instrumentar

Quando o código que você quer testar só se torna acessível **após um grande custo de configuração** (inicializar uma VM, concluir um login, receber um pacote, analisar um contêiner, inicializar um serviço), uma alternativa útil é o **fuzzing com snapshots**: capturar o estado do processo ou da VM pronta, injetar cada caso de teste no caminho de entrada do alvo, executar até ocorrer uma falha ou um timeout e restaurar o snapshot. Isso evita repetir a inicialização ou os prefixos do protocolo e é útil para **serviços de rede**, **firmware**, **superfícies de ataque pós-autenticação** e **alvos somente binários**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Execute o alvo até que o estado de interesse esteja pronto.
2. Capture um snapshot de **memória + registradores** nesse momento.
3. Para cada caso de teste, grave a entrada mutada diretamente no buffer relevante do guest/processo.
4. Execute até ocorrer uma falha, um timeout ou uma reinicialização.
5. Restaure o snapshot; para alvos em VM, restaure apenas as **páginas sujas** , quando houver suporte, e repita.

Posicione o snapshot o mais perto possível da primeira etapa dispendiosa de análise ou despacho, como após um `recv`/`read` ou um ponto de desserialização de pacotes, e registre o buffer de entrada usado pelo alvo. Isso segue o princípio de posicionamento adaptativo: mover o snapshot para mais perto do processamento da entrada a fim de evitar repetir trabalho.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Snapshots incrementais para estados de protocolo

Um snapshot fixo evita o custo de configuração, mas, por si só, não explora transições que exigem várias mensagens válidas. Um harness do LibAFL-Qemu pode monitorar gravações em um campo de estado do protocolo e salvar um novo snapshot quando o estado mudar. No [harness TCP do libslirp](https://github.com/quarkslab/slirp_snapshots_stateful), ele monitora `tcpcb.t_state`, calcula hashes do estado e das flags de resposta para eliminar snapshots duplicados e armazena páginas sujas em relação a um snapshot pai. Antes de mutar a próxima mensagem estruturada, ele restaura o snapshot selecionado por meio da cadeia de snapshots ancestrais. O caso de teste mantém um `SnapshotId` e os bytes de entrada gerados (`gen_bytes`); o gerenciador de snapshots acompanha a relação com o snapshot pai necessária para a reprodução.<sup>[[27]](#references)[[28]](#references)</sup>

O `SnapshotModule` de modo usuário do LibAFL-Qemu salva os mapeamentos e a memória do alvo, mas não os registradores da CPU; quando necessário, preserve-os separadamente. O gerenciador descrito oferece suporte a uma única árvore de snapshots raiz e não pode compartilhar IDs de snapshots entre workers. Seu modo de múltiplos snapshots também não pode reutilizar diretamente o estado shadow do QASAN. Para triagem offline, reconstrua a cadeia de entrada em um processo instrumentado separado. Ao usar `AsanHostModule` e `DrCovModule`, `fuzzer.evaluate_input` executa os callbacks necessários `pre_exec`/`post_exec`; apenas `qemu.run` não faz isso.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Detectar leituras além dos limites lógicos de buffers circulares

Uma leitura além da *quantidade de dados válidos* de um buffer pode permanecer dentro da alocação que o contém e escapar à detecção do ASAN comum. O [exemplo de dados urgentes do libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) também causa underflow em uma contagem de bytes sem sinal. Quando o código-fonte está disponível, a instrumentação de overflow de inteiros com sinal/sem sinal pode detectar esse efeito colateral; diferencie o wrap intencional dos números de sequência TCP antes de suprimir os relatórios. Uma estratégia de detecção proposta, mais robusta, consiste em envenenar a alocação do buffer circular personalizado, remover o envenenamento apenas dos intervalos válidos à medida que o alocador interno avança e envenenar novamente os intervalos liberados. O LibAFL-Qemu oferece uma API de envenenamento do ASAN para alvos nos quais a instrumentação do código-fonte é impraticável.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Exploração de condições de corrida no kernel Linux com MAccConc

O [MAccConc](https://github.com/googleprojectzero/MAccConc) transforma condições de corrida sensíveis ao tempo no kernel Linux em sequências de acessos à memória reproduzíveis. Ele pode enumerar automaticamente execuções **A-B-A** em dois contextos ou permitir que um analista imponha restrições de ordenação em uma interface de terminal/GUI. Esta é uma ferramenta experimental de pesquisa, não um fuzzer de concorrência completo: atualmente, ela exige LLVM 23+ e o kernel corrigido do projeto; as ferramentas de linha de comando oferecem suporte a duas threads de teste, e a camada proposta de fuzzing em espaço de usuário ainda não foi implementada.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Coletar pontos de comunicação entre contextos

Compile o kernel instrumentado com callbacks outline do KASAN e o suporte a registros de memória do KCOV com patches. O README do projeto também recomenda desativar a otimização de chamadas entre irmãos para que as pilhas de chamadas continuem utilizáveis.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

O modo outline do KASAN (`asan-instrumentation-with-call-threshold=0`) converte os acessos instrumentados em chamadas auxiliares. Os patches do kernel MAccConc desativam `asan-opt-same-temp` para impedir que acessos consecutivos sejam combinados; desative também a otimização `asan-opt-globals` quando for necessário detectar condições de corrida em variáveis globais. O KCOV encaminha os registros resultantes ao espaço de usuário. Compare os acessos de diferentes contextos de execução e retenha os pares cujos intervalos de bytes se sobrepõem e nos quais pelo menos um lado grava; trate `kfree()` como uma gravação para que as transições de ciclo de vida também sejam consideradas candidatas.<sup>[[17]](#references)</sup>

Para o trabalho que se desvincula da tarefa iniciadora, como o processamento de pacotes ou callbacks de RCU, o subsistema precisa propagar um identificador de cobertura remota do KCOV. O KCOV remoto upstream é opt-in e não fica disponível automaticamente para qualquer trabalho em segundo plano; portanto, a falta de propagação pode tornar invisível uma interação real.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Identificar o mesmo acesso dinâmico em todas as execuções

Não reproduza usando um endereço concreto do heap, que pode mudar após cada alocação, nem apenas um endereço de instrução, que é ambíguo dentro de auxiliares como `memcpy()` e `spin_lock()`. O MAccConc usa um **rastro de pilha com contagem**: cada quadro identifica uma função chamada e a contagem de invocações dentro da função chamadora, e o elemento final identifica a instrução de acesso à memória. Os registros de entrada/saída de funções do SanitizerCoverage permitem que o espaço de usuário reconstrua esse identificador dinâmico, que permanece estável mesmo quando os endereços mudam ou há ruído de fluxo de controle não relacionado.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Converter pares candidatos em sequências forçadas

O ioctl corrigido `KCOV_SET_DI` associa um identificador de acesso com contador a uma ação de sinalizador compartilhado.<sup>[[17]](#references)</sup>

| Ação | Semântica |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Define o sinalizador *N* imediatamente antes do acesso selecionado. |
| `DI_STACK_WAIT` | Antes do acesso selecionado, aguarda em loop até que o sinalizador *N* seja definido ou o limite configurado expire. |
| `DI_STACK_WAKE_POST` | Define o sinalizador *N* imediatamente após o acesso selecionado. |

Para uma restrição parcial **A-acontece-antes-de-B** , associe `DI_STACK_WAKE_POST` a A e `DI_STACK_WAIT` a B usando o mesmo sinalizador. Para um agendamento de dois contextos totalmente especificado, inicie B bloqueado; em seguida, faça A despertar B e aguardar no primeiro ponto de transferência. B executa a operação inversa na transferência seguinte. A última opção funciona como uma troca determinística de contexto e é usada pelo explorador automático A-B-A.<sup>[[17]](#references)</sup>

Uma campanha mínima consiste em compilar o caso de teste com quatro hooks (`test_setup`, duas funções de thread e `test_end`) como uma biblioteca compartilhada, coletar um rastreamento sem restrições e, em seguida, enumerar candidatos A-B-A ou adicionar restrições manuais em torno de acessos suspeitos.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Interprete os tempos limite separadamente dos reordenamentos bem-sucedidos: a ordem solicitada pode ser impossível porque um bloqueio ou uma dependência de inicialização/publicação impede que o segundo contexto alcance seu ponto de injeção. Lembre-se também dos pontos cegos do KASAN: em geral, os acessos diretos à pilha não são interceptados, a menos que possam estar fora dos limites; as variáveis globais são omitidas com a otimização padrão; e os compiladores atuais não conseguem emitir hooks de ASAN e TSAN simultaneamente. Por fim, o protótipo perde o buffer do KCOV quando uma máquina virtual convidada entra em pânico; portanto, mantenha um console/oráculo de falhas independente.<sup>[[17]](#references)</sup>

Para orientar fuzzing de concorrência no futuro, registre resumos de acesso à memória por entrada ou chamada de sistema, associe operações que formariam pontos de comunicação entre contextos e, então, explore apenas essas combinações. Os snapshots de máquinas virtuais estabilizam o estado global e os endereços; sem snapshots, os metadados do ponto de alocação podem abstrair objetos entre execuções. Esta é uma extensão proposta, não um recurso das ferramentas de espaço de usuário atuais do MAccConc.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Introspecção do harness: identifique fuzzers superficiais desde cedo

Quando uma campanha estagna, muitas vezes o problema não está no mutador, mas no **harness**. Use a **introspecção de alcançabilidade/cobertura** para encontrar funções estaticamente alcançáveis a partir do alvo de fuzzing, mas raramente ou nunca cobertas dinamicamente. Essas funções geralmente indicam um de três problemas.<sup>[[12]](#references)</sup>

- O harness entra no alvo tarde ou cedo demais.
- O corpus de sementes não inclui uma família inteira de funcionalidades.
- O alvo realmente precisa de um **segundo harness** , em vez de um único harness enorme que “faz tudo”.

Se você usa fluxos de trabalho no estilo OSS-Fuzz/ClusterFuzz, o Fuzz Introspector pode comparar a alcançabilidade estática com a cobertura em tempo de execução e gerar relatórios a partir de uma execução cronometrada ou de um corpus público.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Use o relatório para decidir se deve adicionar um novo harness para um caminho do analisador sintático ainda não testado, ampliar o corpus para um recurso específico ou dividir um harness monolítico em pontos de entrada menores.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Seleção de alvos de fuzzing com foco no grafo e triagem de mutações

Se você já tem **resultados da análise estática**, **mutantes sobreviventes nos testes de mutação** e **relatórios de cobertura**, não os avalie como listas independentes. Primeiro, crie um **grafo de chamadas** , anote os nós com a **complexidade ciclomática**, a **alcançabilidade a partir de pontos de entrada/dados não confiáveis** e quaisquer resultados externos; em seguida, faça perguntas sobre o grafo.<sup>[[5]](#references)[[6]](#references)</sup>

- Quais funções de alta complexidade podem ser alcançadas a partir de dados não confiáveis?
- Quais mutantes sobreviventes estão em caminhos que vão de analisadores sintáticos/handlers até código crítico para a segurança?
- Quais funções são pontos de estrangulamento arquiteturais com um **raio de impacto** excepcionalmente grande?

Em geral, isso revela alvos de fuzzing melhores do que considerar apenas a "menor cobertura". Um analisador sintático/decodificador com **alta complexidade** e **alcançabilidade externa** confirmada é um candidato mais forte a harness do que um auxiliar interno isolado, com cobertura baixa, mas sem um caminho controlado por um atacante.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Fluxo de trabalho prático para triagem

1. Crie um **grafo do código** a partir da base de código e extraia métricas de complexidade e ramificações por função.
2. Enumere os **pontos de entrada** que aceitam dados controlados por um atacante: handlers de requisições, decodificadores, importadores, analisadores de protocolos e leitores de arquivos/CLI.
3. Execute **consultas de caminho** desses pontos de entrada até as funções candidatas para separar a superfície de ataque alcançável do código morto ou apenas interno.
4. Priorize os nós que combinam:
   - **alta complexidade ciclomática**
   - **alcançabilidade confirmada a partir de dados não confiáveis**
   - **grande raio de impacto** ou muitas dependências downstream
   - evidências corroborantes, como resultados de **SARIF** , notas de auditoria ou mutantes sobreviventes
5. Escreva primeiro harnesses específicos para os nós com as melhores pontuações, especialmente **analisadores sintáticos/codecs** , como decodificadores de hexadecimal/Base64/IP/mensagens.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutantes sobreviventes: equivalentes ou acionáveis

Os testes de mutação costumam gerar uma lista ruidosa de mutantes sobreviventes. Antes de tratar cada sobrevivente como uma falha de segurança, use o grafo para perguntar:

- A função modificada pode ser alcançada a partir de um ponto de entrada controlado por um atacante?
- Todos os caminhos de chamada são restringidos por invariantes mais fortes do que a verificação modificada?
- O nó está em código morto, em lógica que afeta apenas a formatação ou em um caminho de alto impacto envolvendo aritmética/análise sintática?

Os mutantes sobreviventes que continuam inalcançáveis ou estruturalmente restritos costumam ser **mutantes equivalentes**. Os sobreviventes que permanecem **alcançáveis** e tocam em **condições de contorno**, **caminhos de overflow/carry** ou **aritmética/análise sintática crítica para a segurança** devem ser promovidos a:

- novos harnesses de fuzzing
- testes diretos de propriedades/invariantes
- vetores direcionados de casos extremos

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Correlacione descobertas externas com o grafo

Se o seu pipeline SAST exporta **SARIF**, projete as descobertas nos nós do grafo por **arquivo + intervalo de linhas** e use o grafo para ampliar o impacto.<sup>[[6]](#references)</sup>

- calcule o **raio de impacto** da função sinalizada
- verifique se a descoberta está em algum caminho a partir de um ponto de entrada
- agrupe descobertas próximas que convergem para o mesmo gargalo

Isso é útil ao decidir se vale a pena dedicar tempo de fuzzing a uma função específica: um nó **alcançável**, **complexo** e que já apresenta **resultados do SAST** costuma ser um alvo melhor do que um nó apenas complexo, sem caminho de ataque.

Exemplo de fluxo de trabalho com Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

A metodologia importante é a interseção: **complexidade x exposição x impacto**. Use o grafo para escolher alvos de fuzzing com o maior valor de segurança esperado e, em seguida, use os sobreviventes da mutação para decidir quais limites e invariantes o seu harness deve testar sob pressão.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Fuzzing diferencial de codificações de chaves criptográficas

Comece com chaves serializadas válidas ou vetores de teste padrão. Mute campos codificados sem comprometer o comprimento e a estrutura necessários para alcançar os caminhos de importação e operação; depois, envie os mesmos bytes a implementações independentes. Compare a aceitação e os erros. Assinaturas e textos cifrados aleatorizados precisam de oráculos de correção, não de uma comparação byte a byte: verifique as assinaturas ou compare os segredos compartilhados obtidos em uma ida e volta de encapsulamento/decapsulamento. Os vetores de teste estabelecem a conformidade para casos conhecidos; a mutação diferencial investiga codificações malformadas além desses casos.<sup>[[23]](#references)[[26]](#references)</sup>

Para esses formatos de chave, use oráculos específicos para cada formato:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Chaves de assinatura expandidas ML-DSA:** altere os coeficientes compactados `s1` ou `s2` para valores fora de `[-η, η]`, mantendo a chave analisável. Verifique se a importação ou a assinatura rejeita a chave e se alguma assinatura resultante é validada. Diferenças na aceitação, por si só, não constituem violações dos padrões, pois a FIPS 204 não exige verificações adicionais de chave privada. Consulte o [mecanismo de vazamento condicional](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Pares de chaves ML-KEM:** diferencie as verificações obrigatórias da chave de encapsulamento e da entrada de decapsulamento da verificação opcional de consistência do par (PCT) em um par importado. Faça o encapsulamento com a chave pública, o decapsulamento com a chave privada e compare os segredos compartilhados; uma divergência pode interromper a comunicação criptografada mesmo quando as chaves individuais passam nas verificações de entrada. Verifique se a API valida as entradas durante a operação ou por meio de uma chamada separada; o libcrux expõe `validate_public_key(pk)` e `validate_private_key(sk, ct)`, que não substituem um PCT.
- **Chaves brutas XMSS/XMSSMT:** teste as conversões de ida e volta de chaves **de assinatura e verificação** serializadas em diferentes conjuntos de parâmetros, não apenas operações com chaves na memória. XMSS e XMSSMT têm namespaces de OID de quatro bytes separados; portanto, um analisador que usa apenas OID e tenta XMSS primeiro pode classificar incorretamente uma chave XMSSMT com OID coincidente e rejeitar a importação. O analisador RustCrypto relatado exemplifica uma falha de interoperabilidade/disponibilidade, não uma falsificação de assinatura.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Fuzzing em Go com gosentry: mecanismo mais robusto, entradas tipadas e verificações diferenciais

Se um alvo em Go já tiver um harness nativo `testing.F`, um caminho prático de atualização é executar o mesmo harness com [gosentry](https://github.com/trailofbits/gosentry), uma cadeia de ferramentas Go bifurcada que mantém `go test -fuzz`, mas troca o backend por **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Isso é útil quando o fuzzer nativo do Go fica parado diante de **comparações difíceis**, **entradas tipadas** ou **formatos com muitos analisadores**. A metodologia permanece a mesma:

- Continue usando `f.Add(...)` para as sementes e `f.Fuzz(...)` para o callback.
- Reutilize o mesmo harness, mas execute-o com o binário `go` do gosentry em vez da cadeia de ferramentas padrão.
- Trate a campanha resultante como uma execução normal guiada por cobertura, mas com escalonamento/mutação do LibAFL e melhores detectores auxiliares.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Transforme falhas silenciosas em descobertas de fuzzing

Um problema recorrente em avaliações de Go é que comportamentos perigosos muitas vezes **não** causam falha por padrão. Com o gosentry, você pode transformar várias classes de estados “ruins, mas silenciosos” em descobertas.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` para fazer com que caminhos selecionados de registro de logs/erros se comportem como falhas (útil para caminhos de código no estilo `log.Fatal` que, de outra forma, apenas registram a mensagem e continuam).
- `--catch-races=true` para reproduzir entradas recém-descobertas da fila com o detector de condições de corrida do Go.
- `--catch-leaks=true` para reproduzir novas entradas da fila com `goleak` e interromper a execução quando houver vazamentos de goroutines.
- O tratamento de travamentos do LibAFL mantém **loops infinitos / entradas muito lentas** como descobertas de fuzzing, em vez de deixá-los desaparecer como timeouts.
- Verificações integradas de estouro aritmético ativadas por padrão, além de verificações opcionais de truncamento por meio de instrumentação no estilo go-panikint.

Isso é especialmente valioso para alvos em que o impacto na segurança consiste em uma **falha de analisador sem panic**, um **bug de concorrência** ou um **travamento que causa apenas DoS** , em vez de corrupção de memória.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Fuzzing com reconhecimento de estruturas para APIs Go tipadas

O fuzzing nativo do Go espera principalmente escalares como `[]byte`, `string` e números. Se o código em teste consumir objetos tipados, o gosentry pode aplicar fuzzing diretamente a **valores compostos** (structs, slices, arrays, ponteiros), continuando a mutar os bytes subjacentes.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Use essa abordagem quando criar um formato de transmissão fictício apenas para fuzzing ocultaria bugs de lógica por trás de código de análise exclusivo do harness. Em campanhas diferenciais ou baseadas em gramática, mantenha a entrada do harness como um único `[]byte` ou `string` e faça a análise dentro do callback.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Fuzzing baseado em gramática para analisadores e entradas de protocolo

Para analisadores, formatos e linguagens de entrada, o gosentry pode executar **fuzzing gramatical Nautilus** com base no LibAFL. A gramática é um array JSON de regras de produção, e, em geral, o harness deve receber um único argumento `[]byte` ou `string`.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Observações sobre a metodologia:

- Use o modo de gramática quando as mutações em nível de byte falharem principalmente nas verificações sintáticas iniciais.
- Mantenha a gramática focada no **subconjunto relevante para a segurança** da linguagem/protocolo, em vez de modelar a especificação completa.
- Use valores de limite elevados em terminais/não terminais para testar os limites de inteiros, comprimentos e máquinas de estado.
- O modo de gramática mantém as entradas válidas segundo a gramática, mas o alvo ainda recebe **bytes/strings**; portanto, a análise sintática e as verificações semânticas continuam dentro do código instrumentado.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Fuzzing diferencial: compare implementações, não apenas falhas

Um padrão eficaz para ecossistemas Go é o **fuzzing diferencial baseado em gramática**: gere entradas estruturadas válidas e forneça-as a dois analisadores, clientes ou mecanismos de transição de estado.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Considere os seguintes casos como descobertas:

- uma implementação entra em pânico enquanto a outra rejeita a entrada corretamente
- divergências entre entradas aceitas/rejeitadas
- árvores sintáticas ou objetos decodificados diferentes
- transições de estado, nonces, saldos ou raízes de estado divergentes

Esta é uma forma prática de encontrar **divergências de consenso**, **ambiguidades na análise sintática** e **desvios entre especificação e implementação** que o fuzzing focado apenas em falhas costuma não detectar.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Reutilize o corpus da campanha para gerar relatórios de cobertura

Após uma campanha, reproduza o corpus da fila salvo para gerar um relatório de cobertura do Go, sem exportar manualmente um corpus separado.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Execute o comando no **mesmo pacote** e com o **mesmo alvo `-fuzz`** para que o gosentry encontre o estado em cache correto da campanha.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Fuzzing mutacional baseado em gramática](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [Fuzzing com AFL++ em profundidade](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet cinco anos depois: fuzzing de protocolos guiado por cobertura](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark transforma código em grafos](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Faltava metade do kit de ferramentas para o fuzzing em Go. Fizemos um fork da toolchain para corrigir isso.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: um fuzzer greybox rápido para protocolos de rede com estado usando snapshots](https://arxiv.org/abs/2202.03643)
- [10] [Sem gramática, sem problema: rumo ao fuzzing do kernel Linux sem descrições de chamadas de sistema](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: fuzzing eficiente com snapshots adaptáveis e mutáveis](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [Instrumentação do LLVM para AFL++: cobertura de caminhos e chamadores](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Fuzzing preditivo sensível ao contexto](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Blog de segurança ofensiva do Android - fuzzing do Binder](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [Fuzzer LKL do Binder do Android - documentação de compilação e sementes de regressão](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: explorando condições de corrida no kernel do Linux com intercalações controladas de acessos à memória](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: cobertura de código para fuzzing](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Sintaxe de nomes de arquivo estendidos do CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Comunicado da Doyensec: CFITSIO, 4.º trimestre de 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Fuzzing da sintaxe de nomes de arquivo estendidos do CFITSIO: 16 vulnerabilidades de segurança de memória e triagem assistida pelo Codex](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Fuzzing diferencial para criptografia](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: padrão de mecanismo de encapsulamento de chaves baseado em reticulado modular](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Bug de análise de OID do XMSSMT - problema #1442 do RustCrypto](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Estado das implementações de criptografia pós-quântica](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Como chegamos ao CVE-2026-9539 com snapshots](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab snapshots com estado do slirp](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - Fuzzers vs. IA: comparação entre Fuzzilli e BigSleep em mecanismos JavaScript](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
