# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Exploração de condições de corrida no kernel por meio de caminhos lentos do Gerenciador de Objetos

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Por que ampliar a janela de corrida é importante

Muitas vulnerabilidades de LPE no kernel do Windows seguem o padrão clássico `check_state(); NtOpenX("name"); privileged_action();`. Em hardware moderno, uma chamada fria a `NtOpenEvent`/`NtOpenSection` resolve um nome curto em ~2 µs, deixando quase nenhum tempo para alterar o estado verificado antes da ação privilegiada. Ao forçar deliberadamente a consulta ao Namespace do Gerenciador de Objetos (OMNS) na etapa 2 a levar dezenas de microssegundos, o atacante ganha tempo suficiente para vencer de forma consistente corridas que, de outra forma, seriam instáveis, sem precisar de milhares de tentativas.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Noções básicas sobre os detalhes internos das consultas do Gerenciador de Objetos

* **Estrutura do OMNS** – Nomes como `\BaseNamedObjects\Foo` são resolvidos diretório por diretório. Cada componente faz com que o kernel encontre/abra um *Diretório de Objetos* e compare cadeias Unicode. Links simbólicos (por exemplo, letras de unidade) podem ser percorridos no caminho.
* **Limite de UNICODE_STRING** – Os caminhos do OM são armazenados em uma `UNICODE_STRING`, cujo `Length` é um valor de 16 bits. O limite absoluto é 65 535 bytes (32 767 pontos de código UTF-16). Com prefixos como `\BaseNamedObjects\`, o atacante ainda controla ≈32 000 caracteres.
* **Pré-requisitos do atacante** – Qualquer usuário pode criar objetos em diretórios graváveis, como `\BaseNamedObjects`. Quando o código vulnerável usa um nome dentro desse diretório ou segue um link simbólico que leva até lá, o atacante controla o desempenho da consulta sem precisar de privilégios especiais.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Primitiva de lentidão nº 1 – Um único componente de comprimento máximo

O custo de resolver um componente é aproximadamente linear em relação ao seu comprimento, pois o kernel precisa realizar uma comparação Unicode com cada entrada no diretório pai. Criar um evento com um nome de 32 kB aumenta imediatamente a latência de `NtOpenEvent` de ~2 µs para ~35 µs no Windows 11 24H2 (plataforma de teste Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Observações práticas*

- É possível atingir o limite de comprimento usando qualquer objeto nomeado do kernel (eventos, seções, semáforos…).
- Links simbólicos ou pontos de nova análise podem direcionar um nome curto de “vítima” para esse componente gigantesco, aplicando a lentidão de forma transparente.
- Como tudo fica em namespaces graváveis pelo usuário, a carga útil funciona com um nível de integridade de usuário padrão.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Primitiva de lentidão nº 2 – Diretórios recursivos profundos

Uma variante mais agressiva aloca uma cadeia de milhares de diretórios (`\BaseNamedObjects\A\A\...\X`). Cada salto aciona a lógica de resolução de diretórios (verificações de ACL, consultas de hash, contagem de referências), portanto a latência por nível é maior do que a de uma única comparação de cadeias. Com ~16 000 níveis (limitados pelo mesmo tamanho de `UNICODE_STRING`), as medições empíricas ultrapassam a barreira de 35 µs alcançada por componentes únicos longos.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Alterne o caractere a cada nível (`A/B/C/...`) se o diretório pai começar a rejeitar duplicatas.
* Mantenha uma matriz de identificadores para poder excluir a cadeia corretamente após a exploração e evitar poluir o namespace.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Primitiva de lentidão nº 3 – Diretórios sombra, colisões de hash e reanálises de links simbólicos (minutos em vez de microssegundos)

Os diretórios de objetos oferecem suporte a **diretórios sombra** (consultas de fallback) e tabelas hash particionadas em buckets para entradas. Abuse de ambos, além do limite de reanálise de links simbólicos de 64 componentes, para multiplicar a lentidão sem exceder o tamanho de `UNICODE_STRING`:

1. Crie dois diretórios em `\BaseNamedObjects`, por exemplo, `A` (sombra) e `A\A` (destino). Crie o segundo usando o primeiro como diretório de sombra (`NtCreateDirectoryObjectEx`), para que as pesquisas sem correspondência em `A` continuem em `A\A`.
2. Preencha cada diretório com milhares de **nomes em colisão** que caiam no mesmo bucket de hash (por exemplo, variando os dígitos finais e mantendo o mesmo valor de `RtlHashUnicodeString`). As pesquisas passam então a se degradar para varreduras lineares O(n) dentro de um único diretório.
3. Construa uma cadeia de aproximadamente 63 **links simbólicos do Object Manager** que redirecionam repetidamente para o sufixo longo `A\A\…`, consumindo o limite de redirecionamentos. Cada redirecionamento reinicia a análise desde o início, multiplicando o custo das colisões.
4. A pesquisa do componente final (`...\\0`) agora leva **minutos** no Windows 11 quando há 16 000 colisões por diretório, proporcionando uma vitória praticamente garantida na corrida para LPEs de kernel de tentativa única.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Por que isso importa*: uma lentidão de vários minutos transforma LPEs de tentativa única baseadas em corrida em exploits determinísticos.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Notas do novo teste de 2025 e ferramentas prontas para uso

- James Forshaw republicou a técnica com medições atualizadas no Windows 11 24H2 (ARM64). As aberturas em condições normais continuam em aproximadamente 2 µs; um componente de 32 kB eleva esse valor para aproximadamente 35 µs, e as cadeias com diretório de sombra, colisões e 63 redirecionamentos ainda chegam a aproximadamente 3 minutos, confirmando que as primitivas continuam funcionando nas versões atuais. O código-fonte e o harness de desempenho estão na publicação atualizada do Project Zero.<sup>[[1]](#references)</sup>
- Você pode automatizar a configuração usando o pacote público `symboliclink-testing-tools`: `CreateObjectDirectory.exe` para criar o par de diretórios de sombra e destino e `NativeSymlink.exe` em um loop para gerar a cadeia de 63 saltos. Isso evita escrever wrappers `NtCreate*` manualmente e mantém as ACLs consistentes.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Medindo a janela da corrida

Inclua um harness rápido no exploit para medir o tamanho da janela no hardware da vítima. O trecho abaixo abre o objeto de destino `iterations` vezes e retorna o custo médio por abertura usando `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Os resultados alimentam diretamente sua estratégia de coordenação da corrida (por exemplo, o número de threads de trabalho necessários, os intervalos de espera e com quanta antecedência é preciso alterar o estado compartilhado).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Fluxo de trabalho da exploração

1. **Localize a abertura vulnerável** – Rastreie o caminho no kernel (usando símbolos, ETW, rastreamento por hipervisor ou engenharia reversa) até encontrar uma chamada `NtOpen*`/`ObOpenObjectByName` que percorra um nome controlado pelo atacante ou um link simbólico em um diretório gravável pelo usuário.
2. **Substitua esse nome por um caminho lento**
   - Crie o componente longo ou a cadeia de diretórios em `\BaseNamedObjects` (ou em outra raiz gravável do Object Manager).
   - Crie um link simbólico para que o nome esperado pelo kernel passe a apontar para o caminho lento. Você pode direcionar a pesquisa de diretório do driver vulnerável para sua estrutura sem tocar no destino original.
3. **Dispare a corrida**
   - Thread A (vítima) executa o código vulnerável e fica bloqueada durante a pesquisa lenta.
   - Thread B (atacante) altera o estado protegido (por exemplo, troca um identificador de arquivo, reescreve um link simbólico ou alterna a segurança do objeto) enquanto a Thread A está ocupada.
   - Quando a Thread A retoma a execução e realiza a ação privilegiada, ela observa um estado desatualizado e executa a operação controlada pelo atacante.
4. **Limpe os artefatos** – Exclua a cadeia de diretórios e os links simbólicos para não deixar vestígios suspeitos nem interromper usuários legítimos de IPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Cadeia aplicada: placeholders mutáveis do Cloud Files + comutação de caminhos do Object Manager

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), publicado como bypass para RoguePlanet (CVE-2026-50656), demonstra um padrão de exploração mais amplo: fazer com que um scanner privilegiado classifique uma representação de um arquivo lógico, e então alterar tanto seus bytes quanto a resolução do namespace antes que a remediação o utilize. A prova de conceito combina uma condição TOCTOU na hidratação do Cloud Files, um fallback de diretório sombra do Object Manager, a captura de nomes gerados pelo CLFS e um link para um compartilhamento administrativo local, transformando a limpeza do Defender em uma gravação de DLL protegida.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Substituir o conteúdo durante a hidratação do Cloud Files

Registre um diretório gravável pelo invasor como raiz de sincronização do Cloud Files, conecte um callback `CF_CALLBACK_TYPE_FETCH_DATA` e crie um placeholder cujo tamanho anunciado corresponda a um gatilho de detecção determinístico, como o ZIP do EICAR. A primeira busca retorna o gatilho e altera o estado do callback; as buscas posteriores retornam o payload. Depois que o scanner classificar a primeira representação, obtenha a chave de transferência e reinicie a hidratação com metadados do tamanho do payload; em seguida, force a hidratação até o EOF.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

O limite de segurança falha se a verificação, a decisão e a remediação se referirem apenas a um caminho ou à identidade do placeholder: nenhum dos dois garante que uma hidratação posterior retorne os bytes que foram inspecionados.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Alterar um caminho invariável usando um fallback de diretório sombra

Crie um diretório de destino do Object Manager e um segundo diretório com `NtCreateDirectoryObjectEx`, passando o identificador do destino como diretório sombra/de fallback. Insira uma entrada `WD_SCAN` com o mesmo nome em ambas as camadas de resolução: a entrada visível aponta para o diretório de trabalho normal, enquanto a entrada de fallback aponta para `\CLFS\??\<working-directory>`. Forneça ao Defender apenas o caminho invariável abaixo; excluir o link visível enquanto a operação está ativa faz com que a mesma string seja resolvida pela entrada com suporte do CLFS.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Isso é diferente de usar diretórios sombra apenas para desacelerar a busca: o invasor altera o **significado** de um caminho previamente aceito sem modificar sua string.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Capturar o nome gerado e instalar um link específico para o nome do arquivo

Monitore o diretório de trabalho com `ReadDirectoryChangesW`. Na primeira ocorrência de `FILE_ACTION_ADDED`, remova o link visível `WD_SCAN` para ativar a busca de fallback. Capture o segundo nome de arquivo gerado, abra esse arquivo relacionado ao CLFS e bloqueie o intervalo `0..MAXLONGLONG` com `LockFileEx`. Enquanto a operação privilegiada estiver suspensa, substitua `WD_SCAN` no diretório visível por um diretório real do Object Manager e crie um link simbólico filho com o nome derivado do arquivo observado (a prova de conceito remove seus quatro caracteres finais). Aponte-o para o destino protegido por SMB local:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

O processo sem privilégios não pode gravar nesse destino por conta própria, mas o contexto SYSTEM do Defender pode acessar o compartilhamento administrativo de loopback. Combinar a observação de nomes gerados com um link do Object Manager específico para o nome do arquivo evita ter de prever antecipadamente o artefato de remediação.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Estabilizar a corrida de limpeza e acionar um carregador privilegiado

Antes da verificação, a prova de conceito armazena um PE válido (`ntdll.dll`) no fluxo de dados alternativo NTFS `:stream` do placeholder. Depois que o redirecionamento cria o arquivo base protegido, ele abre `phoneinfo.dll:stream` com acesso de execução e mantém ativa uma associação `PAGE_EXECUTE_READ | SEC_IMAGE` enquanto a limpeza é retomada; os objetos de arquivo/seção ativos restringem a exclusão ou substituição durante a corrida final. A hidratação reiniciada agora retorna a DLL de payload em vez do EICAR, portanto o arquivo base protegido contém código controlado pelo invasor.<sup>[[4]](#references)</sup>

Uma gravação protegida é então convertida em execução como SYSTEM colocando um `Report.wer` criado para esse fim em `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` e invocando `\Microsoft\Windows\Windows Error Reporting\QueueReporting` por meio da API COM do Agendador de Tarefas. Nesta cadeia, o processamento privilegiado do WER carrega o `C:\Windows\System32\phoneinfo.dll` implantado; uma conexão de named pipe é usada como sinal de execução da carga.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Pontos de detecção

Correlações úteis são mais específicas do que qualquer nome de arquivo temporário isolado e abrangem todas as transições de namespace na cadeia:<sup>[[4]](#references)</sup>

- Um provedor de Cloud Files recém-registrado, seguido pela detecção do EICAR e de `CF_OPERATION_TYPE_RESTART_HYDRATION` no mesmo espaço reservado.
- Caminhos do Object Manager contendo `WD_TARGET_*`, `WD_SHADOW_*` ou `WD_SCAN`, especialmente um caminho de verificação abaixo de `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Criação de arquivo CLFS seguida de um bloqueio exclusivo do arquivo inteiro e acesso por loopback a `\\127.0.0.1\C$\Windows\System32\*.dll` a partir de um processo de segurança privilegiado.
- Criação de uma DLL em System32 junto com um ADS NTFS, seguida pelo mapeamento do fluxo com `SEC_IMAGE`.
- Uma entrada na fila do WER criada pelo atacante, seguida por uma execução manual incomum de `\Microsoft\Windows\Windows Error Reporting\QueueReporting` e pelo carregamento da imagem da DLL implantada.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Cadeia aplicada: alternância de ponto de montagem sincronizada por oplock contra remediação privilegiada

Um padrão de LPE reutilizável surge quando um scanner privilegiado verifica um arquivo controlado pelo atacante e depois o remedia reabrindo o **caminho** , em vez de continuar usando identificadores validados. FalconFlank é um exemplo público direcionado ao fluxo de trabalho de remoção de macros do Office do CrowdStrike Falcon; o repositório afirma ter realizado testes no Windows 11 25H2 e no Windows Server 2025 com a política relevante habilitada, mas não publica nenhum CVE, intervalo de builds afetados, comunicado do fornecedor ou status de correção; portanto, considere a alegação específica sobre o produto não verificada e dependente da build.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Configuração da corrida

1. Crie uma árvore gravável cujo nome relativo final seja útil no destino pretendido. O exemplo usa `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, mas inicialmente grava em `bcrypt.dll` um documento de macro OLE — não uma DLL PE. A detecção baseada no conteúdo aciona a remediação, enquanto o nome base controlado pelo atacante é preservado para o carregamento lateral posterior.<sup>[[5]](#references)</sup>
2. Abra os diretórios com compartilhamento amplo e `FILE_OPEN_REPARSE_POINT`; em seguida, solicite um oplock RH assíncrono no arquivo de disparo com `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` e `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Aguarde o evento sobreposto e use sua conclusão como indicação para alternar o caminho. Uma notificação de quebra de oplock RH é apenas indicativa, não prova que todas as operações conflitantes estejam bloqueadas; portanto, a explorabilidade ainda depende da sequência exata de abertura/remediação do processo vítima.<sup>[[5]](#references)[[7]](#references)</sup>
3. Após a quebra, remova o diretório folha com `FileDispositionInformationEx` (classe de informação 64), usando os sinalizadores de exclusão e semântica POSIX; feche seu identificador e aplique um `IO_REPARSE_TAG_MOUNT_POINT` ao diretório pai, agora vazio, com `FSCTL_SET_REPARSE_POINT_EX`. O ponto de montagem redireciona o sufixo inalterado para uma árvore protegida, como `\\SystemRoot\\System32\\WindowsPowerShell`; definir um ponto de nova análise falha se o diretório não estiver vazio, o que explica a etapa de exclusão anterior.<sup>[[5]](#references)[[8]](#references)</sup>
4. Retome o fluxo de trabalho privilegiado. Se ele resolver a cadeia de caracteres novamente sem comprovar que a cadeia de diretórios e o objeto final são os mesmos que foram inspecionados anteriormente, o mesmo caminho lógico agora leva ao diretório protegido escolhido pelo atacante. No exemplo, o sucesso é testado reabrindo `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` com acesso de leitura/gravação a partir do processo original; isso distingue a primitiva de gravação por confusão do agente privilegiado da etapa posterior de execução de código.<sup>[[5]](#references)</sup>
5. Substitua o arquivo resultante pela DLL real e ative um carregador privilegiado. O PoC usa `CreateTransaction` + `CreateFileTransacted`, trunca o arquivo, mapeia a substituição do tamanho da DLL, copia o PE e confirma; o TxF vincula o identificador do arquivo e as operações subsequentes baseadas em identificadores à transação, mas é um mecanismo de substituição posterior à corrida, e não a origem da falha no limite de privilégios.<sup>[[5]](#references)[[9]](#references)</sup>
6. Por fim, execute uma tarefa agendada privilegiada existente cujo executável procure o nome de arquivo adjacente plantado. O FalconFlank invoca `\\Microsoft\\Windows\\Application Experience\\MareBackup`, aguarda a DLL se conectar a `\\??\\pipe\\FALCONFLANK` e, em seguida, exclui o arquivo plantado. Não presuma um token específico resultante apenas pelo nome da tarefa — verifique o processo iniciado, o caminho do módulo, o nível de integridade e o token na compilação testada.<sup>[[5]](#references)</sup>

A pergunta central da auditoria, portanto, não é “o serviço valida o caminho de entrada original?”, mas sim “toda mutação privilegiada permanece vinculada aos mesmos objetos de arquivo e diretório abertos que foram validados?” Manter os identificadores abertos durante a verificação e o uso, abrir objetos filhos relativamente a um identificador de diretório confiável, rejeitar tags de reanálise inesperadas e revalidar a identidade do arquivo antes da mutação elimina essa classe de bugs de substituição de nomes de caminho.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Detecção e triagem do PoC

Uma detecção de alta confiabilidade correlaciona a transição do espaço de nomes com o consumidor privilegiado: um cabeçalho OLE sob um nome-base de DLL em uma árvore temporária com nome GUID, uma interrupção de oplock, a remoção do diretório folha no estilo POSIX, a criação de um ponto de montagem direcionado a um diretório protegido do Windows e a criação ou modificação do mesmo nome-base abaixo desse destino. Para o exemplo público, acrescente `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, a execução manual de `MareBackup` e o pipe nomeado `FALCONFLANK` como indicadores mais específicos; nenhum deles é suficiente isoladamente.<sup>[[5]](#references)</sup>

Ao reproduzir o PoC, leve em conta três falhas de confiabilidade no código-fonte publicado: ele chama `FlushFileBuffers` com o ponteiro para a matriz de bytes incorporada, em vez do identificador do arquivo, testa um `HRESULT` obsoleto após `GetFolder`, `GetTask` e `Run`, e usa loops de repetição/espera sem limite para a exclusão do diretório, a criação da reanálise, o evento de oplock e a conexão do pipe.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Considerações operacionais

- **Combinar primitivas** – Você pode usar um nome longo *por nível* em uma cadeia de diretórios para obter ainda mais latência, até esgotar o tamanho de `UNICODE_STRING`.
- **Falhas de disparo único** – A janela ampliada (dezenas de microssegundos a minutos) torna realistas as falhas de “disparo único” quando combinadas com a fixação da afinidade da CPU ou a preempção assistida por hipervisor.
- **Efeitos colaterais** – A desaceleração afeta apenas o caminho malicioso, portanto, o desempenho geral do sistema não é afetado; os defensores raramente notarão isso, a menos que monitorem o crescimento do espaço de nomes.
- **Limpeza** – Mantenha os identificadores de todos os diretórios/objetos que criar para poder chamar `NtMakeTemporaryObject`/`NtClose` depois. Caso contrário, cadeias de diretórios sem limite podem persistir após reinicializações.
- **Corridas no sistema de arquivos** – Se o caminho vulnerável acabar sendo resolvido pelo NTFS, você pode aplicar um Oplock (por exemplo, `SetOpLock.exe` do mesmo conjunto de ferramentas) ao arquivo subjacente enquanto a desaceleração do OM ocorre, congelando o consumidor por milissegundos adicionais sem alterar o grafo do OM.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Recomendações de defesa

- O código do kernel que depende de objetos nomeados deve revalidar o estado sensível à segurança *após* a abertura, ou obter uma referência antes da verificação (fechando a lacuna TOCTOU).
- Imponha limites máximos à profundidade/comprimento dos caminhos do OM antes de desreferenciar nomes controlados pelo usuário. Rejeitar nomes longos demais força os atacantes a voltar à janela de microssegundos.
- Instrumente o crescimento do espaço de nomes do gerenciador de objetos (ETW `Microsoft-Windows-Kernel-Object`) para detectar cadeias suspeitas com milhares de componentes em `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Project Zero – Técnicas de exploração do Windows: vencendo condições de corrida com consultas de caminho](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (revisão be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (alteração 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Documentação da Microsoft - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Documentação da Microsoft - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Como usar o NTFS transacional](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
