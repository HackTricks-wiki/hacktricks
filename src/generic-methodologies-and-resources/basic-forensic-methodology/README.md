# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Metodologia básica de perícia forense

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Escolha por tipo de evidência

Use a seção **Forense Digital** na navegação do livro ou escolha um ponto de partida para as evidências que você já tem. As seções abaixo também contêm links para artefatos específicos de plataformas e análise de malware.

| Evidência ou tarefa | Comece aqui |
| --- | --- |
| Dispositivo ou imagem de disco para aquisição | [Aquisição e verificação de imagens](image-acquisition-and-mount.md#acquisition) |
| Imagem para montar para exame | [Montagem de imagens e tratamento de sistemas de arquivos hostis](image-acquisition-and-mount.md#mount) |
| Memória do sistema em execução a ser adquirida | [Pontos de entrada para aquisição de memória por plataforma](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Imagem de memória | [Análise de despejos de memória e Volatility](memory-dump-analysis/README.md#volatility) |
| Pequeno despejo de falha | [Inspeção de relatórios de falha Minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Captura de rede | [Inspeção de PCAP e extração de informações](pcap-inspection/README.md#extract-information) |
| Logs do Zeek | [Análise de logs de conexão e DNS do Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Evidências do sistema de arquivos, aplicativos ou registro do Windows | [Catálogo de artefatos do Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Logs de eventos do Windows (EVTX) | [Locais dos logs, visualizadores e análise de eventos](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Registros do sistema/autenticação e históricos do Linux | [Arquivos de log e artefatos de histórico do Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Journals do systemd do Linux ou registros de auditoria | [Preservação de logs, inspeção offline e filtragem](linux-log-analysis.md#systemd-journal-triage-journalctl); [atribuição do auditd e pesquisas por chave](linux-log-analysis.md#audit-framework-triage-auditd) |
| Alterações nos arquivos ou desvio da linha de base | [Monitoramento da integridade de arquivos (FIM) e comparação com a linha de base](file-integrity-monitoring.md#baseline) |
| Artefato recuperado de aplicativo ou formato de arquivo | [Inspeção específica de software e tipo de arquivo](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Criar e montar uma imagem


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Análise de malware

Isso **não é necessariamente a primeira etapa a realizar depois de obter a imagem**. Mas você pode usar estas técnicas de análise de malware de forma independente se tiver um arquivo, uma imagem de sistema de arquivos, uma imagem de memória, um pcap... por isso é bom **manter estas ações em mente**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Inspecionar uma imagem

se você receber uma **imagem forense** de um dispositivo, pode começar **analisando as partições e o sistema de arquivos** usados e **recuperando** **arquivos potencialmente interessantes** (até mesmo os excluídos). Saiba como em:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Dependendo dos sistemas operacionais usados e até mesmo da plataforma, diferentes artefatos interessantes devem ser procurados:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Para obter informações sobre um dispositivo Android bloqueado, métodos de aquisição e criação de imagens da memória, consulte [perícia forense em Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Inspeção detalhada de tipos de arquivo e softwares específicos

Se você tiver um **arquivo** muito **suspeito**, então, **dependendo do tipo de arquivo e do software** que o criou, vários **truques** podem ser úteis.\
Leia a página a seguir para conhecer alguns truques interessantes:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Para uma imagem, áudio, documento ou outro arquivo recuperado que possa ocultar dados, use o [fluxo de trabalho de triagem de esteganografia](../../stego/workflow/README.md#quick-triage-checklist) antes da extração específica do formato.

Quero dar destaque especial à página:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Inspeção de despejo de memória


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Inspeção de Pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Técnicas antiforenses**

Tenha em mente o possível uso de técnicas antiforenses:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Monitoramento de Integridade de Arquivos e Linhas de Base


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

{{#include ../../banners/hacktricks-training.md}}
