# <span class="translation-source-anchor" id="masked-paths"></span>Caminhos mascarados

{{#include ../../../../banners/hacktricks-training.md}}

Caminhos mascarados são proteções em tempo de execução que ocultam do contêiner locais do sistema de arquivos especialmente sensíveis, voltados ao kernel, montando algo sobre eles por bind ou tornando-os inacessíveis de outra forma. A especificação OCI Runtime define `maskedPaths` como caminhos absolutos que não podem ser lidos dentro do contêiner. <sup>[[1]](#references)</sup>

Isso é importante porque muitos escapes de contêiner e técnicas que afetam o host começam pela leitura ou gravação de arquivos especiais em `/proc` ou `/sys`. Quando esses locais são mascarados, o invasor perde o acesso direto a uma parte útil da superfície de controle do kernel, mesmo depois de conseguir executar código dentro do contêiner.

## <span class="translation-source-anchor" id="operation"></span>Funcionamento

Os runtimes geralmente mascaram caminhos selecionados, como:

- `/proc/kcore`
- `/proc/keys`
- `/proc/latency_stats`
- `/proc/timer_list`
- `/proc/sched_debug`
- `/sys/firmware`

A lista exata depende do runtime e da configuração do host. O aspecto importante é que, do ponto de vista do contêiner, o caminho se torna inacessível ou é substituído, embora continue existindo no host.

## <span class="translation-source-anchor" id="lab"></span>Laboratório

Inspecione a configuração de caminhos mascarados disponibilizada pelo Docker:

```bash
docker inspect <container> | jq '.[0].HostConfig.MaskedPaths'
```

Inspecione o comportamento real das montagens dentro da carga de trabalho:

```bash
mount | grep -E '/proc|/sys'
ls -ld /proc/kcore /proc/keys /sys/firmware 2>/dev/null
```

Um caminho listado não é necessariamente legível: o runc pode mascarar um arquivo com uma montagem por bind de `/dev/null` e um diretório com um tmpfs vazio, somente leitura. Verifique o ponto de montagem exato, não apenas se `ls` funciona. <sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-impact"></span>Impacto na segurança

O mascaramento não cria a principal barreira de isolamento, mas remove vários alvos de alto valor após uma exploração. Sem o mascaramento, um contêiner comprometido pode conseguir inspecionar o estado do kernel, ler informações sensíveis sobre processos ou chaves, ou interagir com objetos de procfs/sysfs que nunca deveriam estar visíveis para a aplicação.

## <span class="translation-source-anchor" id="misconfigurations"></span>Configurações incorretas

O principal erro é desmascarar categorias amplas de caminhos por conveniência ou para depuração. No Podman, isso pode aparecer como `--security-opt unmask=ALL` ou como desmascaramento direcionado. <sup>[[2]](#references)</sup> No Kubernetes, a exposição excessivamente ampla de proc pode ocorrer por meio de `procMount: Unmasked`; Atualmente, o Kubernetes exige `spec.hostUsers: false` (um namespace de usuário) para essa configuração, enquanto as versões 1.12–1.29 não impunham esse requisito. <sup>[[3]](#references)</sup> Outro problema grave é expor o `/proc` ou o `/sys` do host por meio de uma montagem por bind, o que contorna completamente a ideia de uma visão reduzida do contêiner.

## <span class="translation-source-anchor" id="abuse"></span>Exploração

Se o mascaramento for fraco ou inexistente, comece identificando quais caminhos sensíveis de procfs/sysfs podem ser acessados diretamente:

```bash
for p in /proc/kcore /proc/keys /proc/timer_list /sys/firmware; do
  printf "%s: " "$p"
  findmnt -M "$p" -n -o TARGET,SOURCE,FSTYPE,OPTIONS
done
mount | grep -E '/proc|/sys'  # Review the wider procfs/sysfs layout
```

Se um caminho supostamente mascarado estiver acessível, inspecione-o com cuidado:

```bash
head -n 20 /proc/timer_list 2>/dev/null   # Scheduler / timer internals, useful for host fingerprinting and confirming kernel data exposure
head /proc/keys 2>/dev/null             # View-permitted key metadata, not key payloads
ls -la /sys/firmware 2>/dev/null          # Firmware / boot environment metadata; useful for host fingerprinting and low-level platform recon
zcat /proc/config.gz 2>/dev/null | head   # Kernel build configuration; useful to confirm enabled subsystems and exploit preconditions
head -n 50 /proc/sched_debug 2>/dev/null  # Scheduler and process metadata; may reveal host tasks and cgroup relationships
```

O que esses comandos podem revelar:

- `/proc/timer_list` pode expor dados de temporizadores e do escalonador do host. Isso serve principalmente para reconhecimento, mas confirma que o contêiner consegue ler informações voltadas ao kernel que normalmente ficam ocultas.
- `/proc/keys` lista apenas metadados das chaves para as quais o leitor tem permissão de **visualização** , sujeito às verificações do LSM. Pode revelar tipos e descrições de chaves, mas não despeja o conteúdo delas. <sup>[[6]](#references)</sup>
- `/sys/firmware` ajuda a identificar o modo de inicialização, as interfaces de firmware e detalhes da plataforma úteis para a identificação do host e para entender se a carga de trabalho está vendo o estado do nível do host.
- `/proc/config.gz` pode revelar a configuração do kernel em execução, o que é valioso para verificar os pré-requisitos de exploits públicos do kernel ou entender por que um recurso específico está acessível.
- `/proc/sched_debug` expõe o estado do escalonador e muitas vezes contraria a expectativa intuitiva de que o namespace de PID deveria ocultar completamente informações sobre processos não relacionados.

Resultados interessantes incluem leituras diretas desses arquivos, evidências de que os dados pertencem ao host e não a uma visão restrita do contêiner, ou acesso a outros locais de procfs/sysfs que normalmente são mascarados por padrão.

### <span class="translation-source-anchor" id="mask-source-race-during-container-startup"></span>Condição de corrida na origem da máscara durante a inicialização do contêiner

Nas implementações vulneráveis do runc, as máscaras de arquivos dependem do inode de `/dev/null` do contêiner. Um invasor capaz de organizar contêineres concorrentes com montagens compartilhadas, incluindo etapas paralelas do BuildKit, pode provocar uma condição de corrida durante a inicialização e remover `/dev/null` antes que o runc o monte sobre os arquivos de procfs mascarados. Então, o runtime trata a **origem** ausente como se o destino da máscara não existisse e simplesmente ignora essas máscaras de arquivos. A falha depende de uma condição de corrida durante a configuração do runtime; remover `/dev/null` após a inicialização não desfaz uma máscara já instalada. <sup>[[4]](#references)</sup>

Após um teste controlado, compare a lista de máscaras solicitadas com os pontos de montagem exatos dentro do novo contêiner. <sup>[[4]](#references)</sup> `findmnt -M` verifica o ponto de montagem especificado em vez de recorrer a uma montagem pai; se `findmnt` não estiver disponível, inspecione `/proc/self/mountinfo`. <sup>[[5]](#references)</sup> Uma execução bem-sucedida de `ls` ou um `cat` vazio não prova que a máscara está ausente. <sup>[[4]](#references)</sup>

Use as [verificações abaixo](#checks) para comparar as máscaras solicitadas com as montagens exatas no novo contêiner.

Uma máscara de arquivo ignorada pode expor dados do procfs se as permissões normais e a política do LSM permitirem. Isso, por si só, **não** torna `/proc/sys` gravável: esse é um controle separado de [caminhos somente para leitura](read-only-paths.md). A substituição distinta do link simbólico `/dev/null`, que pode redirecionar uma montagem bind para um destino gravável do procfs, é abordada em [condição de corrida do runtime no namespace de PID](namespaces/pid-namespace.md#maskedpaths-race-to-host-procfs). <sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="checks"></span>Verificações

O objetivo dessas verificações é determinar quais caminhos o runtime ocultou intencionalmente e se a carga de trabalho atual ainda vê um sistema de arquivos com visibilidade reduzida do kernel.

```bash
docker inspect <container> | jq '.[0].HostConfig.MaskedPaths'   # Runtime-declared masked paths
mount | grep -E '/proc|/sys'                                    # Actual procfs/sysfs mount layout
for p in /proc/kcore /proc/keys /proc/timer_list /sys/firmware; do
  printf "%s: " "$p"
  findmnt -M "$p" -n -o TARGET,SOURCE,FSTYPE,OPTIONS
done
```

Use uma verificação de montagem exata, pois um arquivo mascarado ainda pode existir e uma leitura pode retornar um resultado vazio vindo de `/dev/null`. A ausência de um ponto de montagem é algo a investigar, não uma prova, por si só, de que os dados do host podem ser lidos. <sup>[[4]](#references)[[5]](#references)</sup>

O que é interessante aqui:

- Uma longa lista de caminhos mascarados é normal em runtimes reforçados.
- A falta de mascaramento em entradas sensíveis do procfs merece uma análise mais detalhada.
- Se um caminho sensível estiver acessível e o contêiner também tiver recursos poderosos ou montagens abrangentes, a exposição é mais significativa.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Padrões do runtime

| Tempo de execução / plataforma | Estado padrão | Comportamento padrão | Enfraquecimento manual comum |
| --- | --- | --- | --- |
| Docker Engine | Ativado por padrão | O Docker define uma lista padrão de caminhos mascarados | expondo montagens proc/sys do host, `--privileged` |
| Podman | Ativado por padrão | O Podman aplica caminhos mascarados padrão, a menos que sejam desmascarados manualmente | `--security-opt unmask=ALL`, desmascaramento direcionado, `--privileged` |
| Kubernetes | Herda os padrões do runtime | Usa o comportamento de mascaramento do runtime subjacente, a menos que as configurações do Pod enfraqueçam a exposição de proc | `procMount: Unmasked` (requer `hostUsers: false` nas versões atuais), padrões de cargas de trabalho privilegiadas, montagens amplas do host |
| containerd / CRI-O no Kubernetes | Padrão do runtime | Geralmente aplica caminhos mascarados de OCI/runtime, a menos que sejam substituídos | alterações diretas na configuração do runtime, os mesmos caminhos de enfraquecimento do Kubernetes |

Os caminhos mascarados geralmente estão presentes por padrão. O principal problema operacional não é sua ausência no runtime, mas o desmascaramento deliberado ou as montagens bind do host que anulam a proteção.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Open Container Initiative - Configuração de contêineres Linux: caminhos mascarados](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#masked-paths)
- [2] [Documentação do Podman - opções de segurança de `podman run`](https://docs.podman.io/en/latest/markdown/podman-run.1.html#security-opt-option)
- [3] [Documentação do Kubernetes - ProcMount](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-proc-mount-type-for-a-container)
- [4] [Aviso do runc: condição de corrida na origem da montagem com caminho mascarado](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2)
- [5] [manual do findmnt(8)](https://man7.org/linux/man-pages/man8/findmnt.8.html)
- [6] [manual do keyrings(7)](https://man7.org/linux/man-pages/man7/keyrings.7.html)

{{#include ../../../../banners/hacktricks-training.md}}
