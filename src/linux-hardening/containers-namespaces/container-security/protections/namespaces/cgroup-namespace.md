# <span class="translation-source-anchor" id="cgroup-namespace"></span>Namespace cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Visão geral

O namespace cgroup não substitui os cgroups nem impõe limites de recursos por si só. Em vez disso, ele altera **como a hierarquia de cgroups aparece** para o processo. Em outras palavras, virtualiza as informações visíveis dos caminhos de cgroup para que a carga de trabalho veja uma visão restrita ao contêiner, em vez da hierarquia completa do host.

Esse recurso serve principalmente para visibilidade e redução de informações. Ele ajuda a fazer com que o ambiente pareça autocontido e revela menos sobre a organização de cgroups do host. Isso pode parecer pouco, mas ainda é importante, pois a visibilidade desnecessária da estrutura do host pode ajudar no reconhecimento e simplificar cadeias de exploração dependentes do ambiente.

## <span class="translation-source-anchor" id="operation"></span>Funcionamento

Sem um namespace cgroup privado, um processo pode ver caminhos de cgroup relativos ao host, que expõem mais da hierarquia da máquina do que é útil. Com um namespace cgroup privado, `/proc/self/cgroup` e observações relacionadas ficam mais restritos à visão do próprio contêiner. Isso é particularmente útil em pilhas de execução modernas que querem que a carga de trabalho veja um ambiente mais limpo e que revele menos sobre o host.

A virtualização também afeta `/proc/<pid>/mountinfo`, não apenas `/proc/<pid>/cgroup`. Ao consultar outro processo de uma perspectiva de namespace cgroup diferente, os caminhos fora da raiz do seu namespace são exibidos com componentes `../` iniciais, uma indicação útil de que você está olhando para além da sua subárvore delegada. Uma observação útil para laboratórios e pós-exploração é que um namespace cgroup recém-criado geralmente precisa de uma **nova montagem do cgroupfs de dentro desse namespace** antes que `mountinfo` reflita claramente a nova raiz. Caso contrário, você ainda poderá ver uma raiz de montagem como `/..`, o que significa que a montagem herdada ainda expõe uma visão com raiz em um ancestral, embora o próprio namespace já tenha mudado.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Laboratório

Você pode inspecionar um namespace cgroup com:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Se quiser que `mountinfo` mostre com mais clareza a nova raiz do namespace cgroup, monte novamente o sistema de arquivos cgroup de dentro do novo namespace e compare outra vez:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

E compare o comportamento em tempo de execução com:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

A mudança diz respeito principalmente ao que o processo pode ver, não à existência ou não da aplicação de regras de cgroup.

## <span class="translation-source-anchor" id="security-impact"></span>Impacto na segurança

É melhor entender o namespace cgroup como uma **camada de reforço da privacidade da visibilidade**. Por si só, ele não impedirá uma fuga do contêiner se houver montagens de cgroup graváveis, recursos amplos ou um ambiente cgroup v1 perigoso. No entanto, se o namespace cgroup do host for compartilhado, o processo aprende mais sobre a organização do sistema e pode achar mais fácil relacionar caminhos de cgroup relativos ao host com outras observações.

No **cgroup v2**, o namespace começa a ter um pouco mais de importância porque as regras de delegação são mais restritas. Se a hierarquia for montada com `nsdelegate`, o kernel trata os namespaces de cgroup como limites de delegação: espera-se que os arquivos de controle dos ancestrais permaneçam fora do alcance do delegado, e que as gravações na raiz do namespace se restrinjam a arquivos seguros para delegação, como `cgroup.procs`, `cgroup.threads` e `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Isso ainda não torna o namespace, por si só, um recurso de escape, mas altera o que uma carga de trabalho comprometida pode inspecionar e onde pode criar subgrupos de cgroup com segurança.

Portanto, embora esse namespace geralmente não seja o protagonista dos relatos de escape de contêineres, ele ainda contribui para o objetivo mais amplo de minimizar o vazamento de informações do host e restringir a delegação de cgroup.

## <span class="translation-source-anchor" id="abuse"></span>Abuso

O principal valor para abuso imediato é o reconhecimento. Se o namespace de cgroup do host for compartilhado, compare os caminhos visíveis e procure detalhes da hierarquia que revelem informações sobre o host:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Se também houver caminhos de cgroup expostos com permissão de escrita, combine essa visibilidade com uma busca por interfaces legadas perigosas:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

O namespace raramente proporciona um escape instantâneo, mas muitas vezes facilita o mapeamento do ambiente antes de testar primitivas de abuso baseadas em cgroup.

Uma verificação rápida do ambiente de execução também ajuda a priorizar o caminho de ataque. O Docker expõe `--cgroupns=host|private`, enquanto o Podman oferece suporte a `host`, `private`, `container:<id>` e `ns:<path>`. Especificamente no Podman, o padrão geralmente é **`host` no cgroup v1** e **`private` no cgroup v2**; portanto, identificar apenas a versão do cgroup já indica qual configuração de namespace é mais provável, antes mesmo de inspecionar a configuração OCI completa.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Reconhecimento moderno do v2: esta é uma subárvore delegada?

Em hosts modernos, a pergunta interessante muitas vezes não é sobre `release_agent`, mas sim se o processo atual está em uma subárvore delegada de **cgroup v2** , com visibilidade ou acesso de escrita suficientes para criar grupos aninhados:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Interpretação útil:

- `cgroup2fs` significa que você está na hierarquia unificada v2; portanto, as cadeias clássicas de `release_agent`, exclusivas do v1, não devem ser sua primeira hipótese.
- `cgroup.controllers` mostra quais controladores estão disponíveis no elemento pai e, portanto, quais deles a subárvore atual poderia potencialmente propagar para os filhos.
- `cgroup.subtree_control` mostra quais controladores estão efetivamente habilitados para os descendentes.
- `cgroup.events` expõe `populated=0/1`, o que é útil para observar se uma subárvore ficou vazia, mas **não** é uma primitiva de execução de código no host como o `release_agent` do v1.

Se você já tiver privilégios suficientes para inspecionar diretamente o namespace de outro processo, compare as visualizações com:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Descritores de migração herdados do cgroup v2

Um **descritor de arquivo gravável de `cgroup.procs`, aberto por um processo mais privilegiado** , pode manter sua autoridade de migração mesmo após a alteração das credenciais; criar um namespace de cgroup privado não revoga esse descritor. Verifique esse caso quando um administrador entra em um namespace controlado por um atacante com `nsenter --join-cgroup` e executa um programa nele: diferentemente de `nsenter -C`, `--join-cgroup` também move o novo processo para o cgroup do alvo. Em versões não corrigidas do util-linux, esse descritor aberto com privilégios pode continuar disponível após a redução das credenciais e a execução do programa-alvo. O kernel verifica a migração usando as credenciais do abridor armazenadas com esse descritor, e não simplesmente o UID atual de quem grava.<sup>[[3]](#references)[[4]](#references)</sup>

No programa executado, primeiro procure um descritor herdado e, em seguida, teste com um **PID descartável visível no namespace de PID do processo que grava**. Grave no descritor existente; reabrir `/proc/self/fd/N` ou o caminho do cgroup usaria as credenciais atuais e poderia falhar mesmo quando o descritor herdado funciona.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Se o alvo estiver fora do namespace de PID atual, um processo do host precisará receber o descritor (por exemplo, por meio de `SCM_RIGHTS`) e fornecer um PID visível no host. Uma migração bem-sucedida pode colocar um processo do host sob os controles de recursos ou de congelamento do cgroup de destino; isso **não** é execução de código no host nem escalonamento autônomo de privilégios. Isso exige que um operador privilegiado invoque um auxiliar que vaze o descritor.<sup>[[3]](#references)</sup>

Com `nsdelegate`, o cgroup v2 rejeita a migração através do limite do namespace de cgroup quando ela é iniciada de dentro desse namespace; o intermediário no host é necessário para o efeito entre limites demonstrado.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Exemplo completo: namespace de cgroup compartilhado + cgroup v1 gravável

O namespace de cgroup, por si só, geralmente não é suficiente para escapar. A escalada prática ocorre quando caminhos de cgroup que revelam informações do host são combinados com interfaces graváveis do cgroup v1:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Se esses arquivos estiverem acessíveis e puderem ser gravados, passe imediatamente ao fluxo completo de exploração de `release_agent` em [cgroups.md](../cgroups.md). O impacto é a execução de código no host a partir de dentro do contêiner.

Sem interfaces de cgroup graváveis, o impacto geralmente se limita ao reconhecimento.

## <span class="translation-source-anchor" id="checks"></span>Verificações

O objetivo desses comandos é verificar se o processo tem uma visão privada do namespace de cgroup ou se está aprendendo mais sobre a hierarquia do host do que realmente precisa.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

O que chama a atenção aqui:

- Se o identificador do namespace corresponder a um processo do host que lhe interesse, o namespace de cgroup pode estar compartilhado.
- Caminhos que revelam informações do host em `/proc/self/cgroup` ou entradas com raiz em ancestrais em `mountinfo` são úteis para reconhecimento, mesmo quando não são diretamente exploráveis.
- Se `cgroup2fs` estiver em uso, concentre-se na delegação, nos controladores visíveis e nas subárvores graváveis, em vez de presumir que as primitivas antigas do v1 ainda existem.
- Se as montagens de cgroup também puderem ser gravadas, a questão da visibilidade se torna muito mais importante.

O namespace de cgroup deve ser tratado como uma camada de reforço da privacidade, e não como um mecanismo primário de prevenção de escapes. Expor desnecessariamente a estrutura de cgroup do host agrega valor de reconhecimento para o invasor.



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [cgroup_namespaces(7) — página de manual do Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — documentação do kernel Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup vaza autoridade para migrar para o cgroup raiz](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: fechar o descritor de cgroup.procs após a junção para evitar vazamento de autoridade](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
