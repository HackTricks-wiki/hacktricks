# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Análise de despejo de memória

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Escolha por evidência ou tarefa

Escolha um caminho de análise para as evidências que você já tem ou siga os links de aquisição específicos da plataforma. Os pré-requisitos e as limitações da coleta são informados em cada fluxo de trabalho.

| Evidência ou tarefa | Comece aqui |
| --- | --- |
| Imagem de memória do sistema adquirida | [Visão geral do Volatility](#volatility) e [Símbolos e perfis de sistemas operacionais](volatility-cheatsheet.md#os-profiles) |
| Pequeno despejo de falha | [Inspeção de relatórios de falha Minidump](#mini-dump-crash-report) |
| Adquirir memória de um sistema Linux em execução | [Aquisição com LiME, cabeçalhos do kernel correspondentes e formatos de saída](../linux-forensics.md#memory-dump) |
| Adquirir memória física do Android | [Aquisição com LiME e pré-requisitos do dispositivo/kernel](../android-forensics.md#memory) |
| Adquirir memória física de um Mac Intel legado compatível | [Fluxo de trabalho do osxpmem e limitações das versões modernas do macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Capturar o núcleo de um processo do macOS | [Despejo de processo com LLDB e pré-requisitos para anexação](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Capturar ou inspecionar um instantâneo do heap/VM do macOS | [Captura de `.memgraph`, inspeção offline e triagem diferencial](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**O Volatility é uma estrutura de código aberto para análise de despejos de memória**. Essa ferramenta Python analisa despejos de fontes externas ou de máquinas virtuais VMware, identificando dados como processos e senhas com base no perfil do sistema operacional do despejo. Ela pode ser ampliada com plugins, o que a torna altamente versátil para investigações forenses.<sup>[[1]](#references)[[2]](#references)</sup>

[**Encontre uma folha de consulta aqui**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Relatório de crash de minidump

Quando o dump é pequeno (apenas alguns KB, talvez alguns MB), pode ser um relatório de crash de minidump, e não um dump completo da memória.<sup>[[3]](#references)</sup>

![Volatility - Relatório de crash de minidump: um arquivo de dump pequeno identificado como um relatório de crash Mini DuMP](<../../../images/image (532).png>)

Se você tiver o Visual Studio instalado, poderá abrir esse arquivo para ver informações básicas, como o nome do processo, a arquitetura, os detalhes da exceção e os módulos carregados:<sup>[[4]](#references)</sup>

![Volatility - Relatório de crash de minidump: se você tiver o Visual Studio instalado, poderá abrir esse arquivo e consultar algumas informações básicas, como o nome do processo, a arquitetura, as informações da exceção e...](<../../../images/image (263).png>)

Você também pode inspecionar a exceção e ver a desmontagem do módulo.<sup>[[4]](#references)</sup>

![Painel Ações do Visual Studio para minidump, com opções para depurar nativamente e definir caminhos de símbolos](<../../../images/image (142).png>)

![Desmontagem no Visual Studio das instruções da exceção do minidump](<../../../images/image (610).png>)

De qualquer forma, o Visual Studio não é a melhor ferramenta para fazer uma análise aprofundada do dump.

Você deve **abri-lo** com o **IDA** ou o **Radare** para inspecioná-lo em **profundidade**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Evidências de PCAP relacionadas

Comece **procurando** por **malware** no PCAP. Use as **ferramentas** mencionadas em [**Análise de malware**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Framework Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Como usar o Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Arquivos de minidump](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Usar arquivos de dump no depurador do Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
