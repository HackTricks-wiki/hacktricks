# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Despejo de memória do macOS

{{#include ../../../banners/hacktricks-training.md}}

Para imagens adquiridas da memória do sistema ou pequenos despejos de memória, use o [índice de análise de memória multiplataforma](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Esta página reúne a aquisição no macOS e a inspeção de processos e heap.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefatos de memória

### <span class="translation-source-anchor" id="swap-files"></span>Arquivos de swap

Arquivos de swap, como `/private/var/vm/swapfile0`, funcionam como **caches quando a memória física está cheia**. Quando não há mais espaço na memória física, os dados são transferidos para um arquivo de swap e depois retornam à memória física conforme necessário. Pode haver vários arquivos de swap, com nomes como swapfile0, swapfile1 e assim por diante.

### <span class="translation-source-anchor" id="hibernate-image"></span>Imagem de hibernação

O arquivo localizado em `/private/var/vm/sleepimage` é essencial durante o **modo de hibernação**. **Os dados da memória são armazenados nesse arquivo quando o OS X hiberna**. Ao reativar o computador, o sistema recupera os dados da memória desse arquivo, permitindo que o usuário continue de onde parou.

Nos sistemas macOS modernos, esse arquivo geralmente é criptografado, o que dificulta a recuperação.

- Para verificar se a criptografia está ativada para o sleepimage, é possível executar o comando `sysctl vm.swapusage`. Isso mostrará se o arquivo está criptografado.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Registros de pressão de memória

Outro artefato relacionado à memória no macOS é o **registro de pressão de memória**. Esses registros contêm informações sobre o uso de memória e eventos de pressão, e podem ajudar a explicar como o sistema gerenciou a memória ao longo do tempo. Versões antigas podem armazenar arquivos relevantes em `/var/log`; as versões atuais também disponibilizam informações sobre pressão de memória por meio do log unificado e de relatórios de diagnóstico.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Despejando memória com osxpmem

Para despejar a memória física em versões antigas compatíveis do macOS, você pode usar [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Observação**: atualmente, este é principalmente um **fluxo de trabalho legado** . `osxpmem` depende do carregamento de uma extensão do kernel; o projeto [Rekall](https://github.com/google/rekall) está arquivado, a versão mais recente é de **2017**, e o binário publicado é destinado a **Macs Intel**. Nas versões atuais do macOS, especialmente no **Apple Silicon**, a aquisição de toda a RAM baseada em kext geralmente é bloqueada pelas restrições modernas de extensões do kernel, pelo SIP e pelos requisitos de assinatura da plataforma. Na prática, em sistemas modernos, é mais provável que você acabe fazendo um **despejo limitado ao processo** em vez de uma imagem de toda a RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Se você encontrar este erro: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Você pode corrigi-lo fazendo o seguinte:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Outros erros** podem ser corrigidos **permitindo o carregamento da kext** em “Segurança e Privacidade --> Geral”; basta **permitir** .

Você também pode usar esta **linha única** para baixar o aplicativo, carregar a kext e despejar a memória:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Despejo de processos em tempo real com LLDB

Para **versões recentes do macOS**, a abordagem mais prática costuma ser despejar a memória de um **processo específico** , em vez de tentar criar uma imagem de toda a memória física.

O LLDB pode salvar um arquivo core Mach-O de um alvo em execução:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Por padrão, isso geralmente cria um **core enxuto**. Para forçar o LLDB a incluir toda a memória mapeada do processo:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Comandos úteis para executar antes do despejo:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Isso costuma ser suficiente quando o objetivo é recuperar:

- Blobs de configuração descriptografados
- Tokens, cookies ou credenciais na memória
- Segredos em texto simples protegidos apenas quando armazenados
- Páginas Mach-O descriptografadas após descompactação / JIT / aplicação de patches em tempo de execução

Se o alvo estiver protegido pelo **runtime reforçado**, ou se `taskgated` negar a conexão, normalmente você precisará de uma destas condições:

- O alvo tem **`get-task-allow`**
- Seu depurador está assinado com a **permissão de depurador** adequada
- Você é **root** e o alvo é um processo de terceiros sem runtime reforçado

Para saber mais sobre como obter uma porta de tarefa e o que é possível fazer com ela:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Verificações rápidas antes da conexão

Antes de dedicar tempo ao LLDB/Frida, verifique rapidamente se é realista **despejar** o alvo:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

Na prática, isso geralmente significa:

- Um app de terceiros distribuído com **`get-task-allow`** muitas vezes pode ser despejado diretamente com LLDB, e o despejo resultante pode expor dados protegidos pelo TCC aos quais o app já teve acesso.<sup>[[1]](#references)</sup>
- Um alvo **reforçado** sem `get-task-allow` geralmente rejeitará conexões, mesmo como `root`, a menos que você controle as permissões do depurador pertinentes ou o caminho de políticas.
- Processos de terceiros sem runtime reforçado continuam sendo os alvos mais fáceis para usar `lldb`, `vmmap`, Frida ou leitores personalizados de `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Procure auxiliares aninhados que possam ser despejados

Pesquisas recentes sobre apps do macOS notarizados continuam encontrando **`get-task-allow` em auxiliares aninhados** , em vez de no binário da interface principal. Quando um app de nível superior parecer reforçado, enumere seus **serviços XPC**, **itens de início de sessão**, **ferramentas auxiliares** e CLIs incluídas antes de desistir:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Um executável aninhado com `get-task-allow` costuma ser o alvo mais fácil para se conectar com `lldb`, despejar um core ou extrair memória com um cliente personalizado de `task_for_pid`, mesmo quando o app principal tem proteções mais robustas.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Despejos seletivos com Frida ou ferramentas de leitura em userland

Quando um core completo gera ruído demais, despejar apenas **intervalos legíveis interessantes** costuma ser mais rápido. O Frida é especialmente útil porque funciona bem para **extração direcionada** quando você consegue se conectar ao processo.

Abordagem de exemplo:

1. Enumerar intervalos legíveis/graváveis
2. Filtrar por módulo, heap, pilha ou memória anônima
3. Despejar apenas as regiões que contêm strings candidatas, chaves, protobufs, blobs plist/XML ou código/dados descriptografados

Exemplo mínimo de Frida para despejar todos os intervalos anônimos legíveis:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Isso é útil quando você quer evitar arquivos core enormes e coletar apenas:

- Blocos do heap do app que contêm segredos
- Regiões anônimas criadas por empacotadores ou carregadores personalizados
- Páginas de código JIT/desempacotado após a alteração das proteções

Quando o alvo continua **alocando/liberando** memória enquanto você faz o despejo, prefira a primitiva **`readVolatile()`** do Frida em vez de `readByteArray()` para intervalos instáveis. É mais lenta, mas evita encerrar o alvo se uma página se tornar ilegível durante a leitura. Para aquisições maiores, também pode ser mais simples transmitir blocos de volta com `send(..., data)` e compactá-los no lado do controlador, em vez de criar milhares de arquivos pequenos no alvo.

Ferramentas userland mais antigas, como [`readmem`](https://github.com/gdbinit/readmem), também existem, mas são úteis principalmente como **referências de código-fonte** para despejos diretos no estilo `task_for_pid`/`vm_read` e não são bem mantidas para fluxos de trabalho modernos com Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Snapshots do heap/VM com `.memgraph`

Se seu foco principal são **objetos do heap**, a **proveniência das alocações** ou um snapshot que possa ser transferido para outra máquina, um `.memgraph` costuma ser mais prático do que um core Mach-O enorme. As ferramentas `leaks` podem gerar um a partir de um processo em execução:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Depois, faça a triagem offline com as ferramentas padrão da Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` é o principal motivo para manter uma captura `-fullContent`, pois os rótulos que descrevem o conteúdo da memória são omitidos de um `.memgraph` mínimo.

Isso é especialmente útil quando:

- Você quer um **snapshot menor e fácil de compartilhar** em vez de um core completo
- `MallocStackLogging` estava ativado e você quer **rastreamentos de pilha das alocações**
- Você já conhece um **endereço interessante do heap** e quer investigar a partir dele com `malloc_history`
- Você precisa de uma **análise rápida da VM/do heap** antes de decidir se vale a pena lidar com o ruído de um despejo completo

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Triagem diferencial de memgraphs

Se você controla como o alvo é iniciado, habilite o **registro histórico de alocações** antes da inicialização, para que os snapshots posteriores preservem rastreamentos úteis de alocação e liberação:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Em seguida, capture snapshots antes e depois da ação relevante e compare-os offline:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Esta é uma maneira prática de isolar **objetos pós-autenticação**, **grandes buffers de `CFData`** ou **regiões de VM anônimas** que só aparecem após uma etapa de descriptografia, descompactação ou recuperação de segredos.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Alvos com uso intenso de Swift: `swift-inspect`

Para aplicativos que mantêm dados de alto valor dentro de **objetos do runtime Swift**, `swift-inspect` pode ser um bom complemento ao LLDB ou ao Frida. Em vez de despejar tudo primeiro, você pode consultar estruturas específicas do runtime Swift em um processo ativo:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Isso é útil para identificar:

- Grandes arrays Swift que armazenam dados relevantes em buffer
- Alocações de metadados que revelam tipos carregados em tempo de execução
- Estado de concorrência do Swift (`Task`, relações entre atores e threads) antes de fazer um dump mais direcionado

Para uma triagem do runtime no nível de objetos, depois que você já puder inspecionar o processo, consulte [a página dedicada a objetos na memória](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Notas rápidas de triagem

- `sysctl vm.swapusage` ainda é uma forma rápida de verificar o **uso de swap** e se o swap está **criptografado**.
- `sleepimage` continua sendo relevante principalmente em cenários de **hibernação/suspensão segura** , mas os sistemas modernos costumam protegê-lo. Portanto, deve ser tratado como uma **fonte de artefatos a verificar**, não como um método confiável de aquisição.
- Nas versões recentes do macOS, o **dump no nível do processo** costuma ser mais viável do que a **captura integral da memória física** , a menos que você controle a política de inicialização, o estado do SIP e o carregamento de kexts.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Permitir ou não get-task-allow: análise de segurança do macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [página de manual de leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
