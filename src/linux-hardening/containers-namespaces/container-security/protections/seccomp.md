# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Visão geral

**seccomp** é o mecanismo que permite ao kernel aplicar um filtro às chamadas de sistema que um processo pode invocar. Em ambientes conteinerizados, o seccomp normalmente é usado no modo de filtro, para que o processo não seja simplesmente marcado como "restrito" de forma vaga, mas fique sujeito a uma política concreta de chamadas de sistema. Isso é importante porque muitas fugas de contêineres exigem o acesso a interfaces muito específicas do kernel. Se o processo não conseguir invocar com êxito as chamadas de sistema relevantes, uma grande classe de ataques é eliminada antes mesmo que qualquer nuance de namespace ou capacidade se torne pertinente.

O modelo mental fundamental é simples: os namespaces decidem **o que o processo pode ver**, as capacidades decidem **quais ações privilegiadas o processo tem permissão nominal para tentar**, e o seccomp decide **se o kernel sequer aceitará o ponto de entrada da chamada de sistema para a ação tentada**. É por isso que o seccomp frequentemente impede ataques que, de outra forma, pareceriam possíveis com base apenas nas capacidades.

## <span class="translation-source-anchor" id="security-impact"></span>Impacto na segurança

Grande parte da superfície perigosa do kernel só é acessível por meio de um conjunto relativamente pequeno de chamadas de sistema. Entre os exemplos que são frequentemente importantes para reforçar a segurança de contêineres estão `mount`, `unshare`, `clone` ou `clone3` com determinadas flags, `bpf`, `ptrace`, `keyctl` e `perf_event_open`. Um invasor que consiga acessar essas chamadas de sistema pode ser capaz de criar novos namespaces, manipular subsistemas do kernel ou interagir com uma superfície de ataque de que um contêiner de aplicação comum não precisa.

É por isso que os perfis seccomp padrão dos runtimes são tão importantes. Eles não são apenas uma "camada extra de defesa". Em muitos ambientes, são o que diferencia um contêiner capaz de usar uma ampla parte das funcionalidades do kernel de outro limitado a uma superfície de chamadas de sistema mais próxima do que a aplicação realmente precisa.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>Modos e construção de filtros

Historicamente, o seccomp tinha um modo estrito no qual apenas um conjunto mínimo de chamadas de sistema permanecia disponível, mas o modo relevante para os runtimes de contêiner modernos é o modo de filtro do seccomp, frequentemente chamado de **seccomp-bpf**. Nesse modelo, o kernel avalia um programa de filtro que decide se uma chamada de sistema deve ser permitida, negada com um errno, interceptada ou registrada, ou se o processo deve ser encerrado.<sup>[[1]](#references)</sup> Os runtimes de contêiner usam esse mecanismo porque ele é suficientemente expressivo para bloquear classes amplas de chamadas de sistema perigosas, permitindo ao mesmo tempo o comportamento normal das aplicações.

Dois exemplos de baixo nível são úteis porque tornam o mecanismo concreto, em vez de mágico. O modo estrito demonstra o antigo modelo de "apenas um conjunto mínimo de chamadas de sistema permanece disponível":

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

A chamada final a `open` faz com que o processo seja encerrado, porque ela não faz parte do conjunto mínimo do modo estrito.

Um exemplo de filtro libseccomp ilustra com mais clareza o modelo moderno de políticas:

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

É esse tipo de política que a maioria dos leitores deve imaginar ao pensar nos perfis seccomp dos runtimes.

## <span class="translation-source-anchor" id="lab"></span>Laboratório

Uma maneira simples de confirmar que o seccomp está ativo em um contêiner é:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Você também pode tentar uma operação que os perfis padrão costumam restringir:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Se o contêiner estiver sendo executado com um perfil seccomp padrão, operações do tipo `unshare` costumam ser bloqueadas. Esta é uma demonstração útil porque mostra que, mesmo que a ferramenta de espaço de usuário exista dentro da imagem, o caminho do kernel de que ela precisa ainda pode estar indisponível.
Se o contêiner estiver sendo executado com um perfil seccomp padrão, operações do tipo `unshare` costumam ser bloqueadas, mesmo quando a ferramenta de espaço de usuário existe dentro da imagem.

Para inspecionar o estado do processo de forma mais geral, execute:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>Uso em tempo de execução

O Docker oferece suporte a perfis seccomp padrão e personalizados e permite que os administradores os desativem com `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> O Podman oferece suporte semelhante e costuma combinar seccomp com execução sem privilégios de root em uma configuração padrão bastante sensata. O Kubernetes expõe o seccomp por meio da configuração da carga de trabalho, na qual `RuntimeDefault` costuma ser a opção de referência sensata, e `Unconfined` deve ser tratado como uma exceção que exige justificativa, não como uma opção conveniente de ativar ou desativar.<sup>[[3]](#references)</sup>

Em ambientes baseados em containerd e CRI-O, o caminho exato tem mais camadas, mas o princípio é o mesmo: o mecanismo ou orquestrador de nível superior decide o que deve acontecer, e o runtime acaba instalando a política seccomp resultante para o processo do contêiner. O resultado ainda depende da configuração final do runtime aplicada ao kernel.

### <span class="translation-source-anchor" id="custom-policy-example"></span>Exemplo de política personalizada

O Docker e mecanismos semelhantes podem carregar um perfil seccomp personalizado em JSON. Um exemplo mínimo que nega `chmod` enquanto permite todo o restante é assim:

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

Aplicado com:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

O comando falha com `Operation not permitted`, demonstrando que a restrição vem da política de chamadas de sistema, e não apenas das permissões comuns de arquivos. Em um reforço de segurança real, listas de permissões são, em geral, mais fortes do que padrões permissivos com uma pequena lista de bloqueio.

## <span class="translation-source-anchor" id="misconfigurations"></span>Configurações incorretas

O erro mais grosseiro é definir o seccomp como **sem restrições** porque um aplicativo falhou com a política padrão. Isso é comum durante a resolução de problemas e muito perigoso como solução permanente. Quando o filtro é removido, muitas técnicas de escape baseadas em chamadas de sistema voltam a ficar acessíveis, sobretudo quando também estão presentes recursos poderosos ou o compartilhamento do namespace do host.

Outro problema frequente é usar um **perfil personalizado permissivo** copiado de algum blog ou solução alternativa interna sem uma revisão cuidadosa. Às vezes, as equipes mantêm quase todas as chamadas de sistema perigosas simplesmente porque o perfil foi criado com o objetivo de "impedir que o aplicativo pare de funcionar", em vez de "conceder apenas o que o aplicativo realmente precisa". Um terceiro equívoco é presumir que o seccomp é menos importante para contêineres sem privilégios de root. Na realidade, uma grande parte da superfície de ataque do kernel continua relevante mesmo quando o processo não está em UID 0.

## <span class="translation-source-anchor" id="abuse"></span>Abuso

Se o seccomp estiver ausente ou muito enfraquecido, um invasor poderá invocar chamadas de sistema para criar namespaces, ampliar a superfície de ataque do kernel acessível por meio de `bpf` ou `perf_event_open`, abusar de `keyctl`, ou combinar esses caminhos de chamadas de sistema com recursos perigosos, como `CAP_SYS_ADMIN`. Em muitos ataques reais, o seccomp não é o único controle ausente, mas sua ausência encurta drasticamente o caminho de exploração, pois remove uma das poucas defesas capazes de bloquear uma chamada de sistema arriscada antes mesmo que o restante do modelo de privilégios entre em jogo.

O teste prático mais útil é tentar as famílias exatas de chamadas de sistema que os perfis padrão normalmente bloqueiam. Se elas começarem a funcionar, a postura de segurança do contêiner mudou bastante:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

Se `CAP_SYS_ADMIN` ou outro recurso poderoso estiver presente, teste se o seccomp é a única barreira ausente contra abusos baseados em montagem:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

Em alguns alvos, o benefício imediato não é escapar por completo, mas coletar informações e ampliar a superfície de ataque do kernel. Estes comandos ajudam a determinar se caminhos de chamadas de sistema especialmente sensíveis estão acessíveis:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

Se o seccomp estiver ausente e o contêiner também tiver privilégios elevados de outras formas, faz sentido então avançar para as técnicas de escape mais específicas já documentadas nas páginas legadas sobre escape de contêineres.

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Exemplo completo: o seccomp era a única barreira contra `unshare`

Em muitos alvos, o efeito prático de remover o seccomp é que chamadas de sistema para criar namespaces ou montar sistemas de arquivos começam a funcionar de repente. Se o contêiner também tiver `CAP_SYS_ADMIN`, a sequência a seguir poderá se tornar possível:

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

Isso, por si só, ainda não permite escapar do host, mas demonstra que o seccomp era a barreira que impedia a exploração relacionada a montagens.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Exemplo completo: seccomp desativado + `release_agent` do cgroup v1

Se o seccomp estiver desativado e o contêiner puder montar hierarquias do cgroup v1, a técnica `release_agent` da seção sobre cgroups passa a estar ao alcance:

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

Este não é um exploit que dependa apenas do seccomp. O ponto é que, quando o seccomp está sem restrições, cadeias de escape que dependem intensamente de chamadas de sistema e que antes eram bloqueadas podem começar a funcionar exatamente como descritas.

## <span class="translation-source-anchor" id="checks"></span>Verificações

O objetivo destas verificações é determinar se o seccomp está ativo, se vem acompanhado de `no_new_privs` e se a configuração do ambiente de execução indica que o seccomp foi explicitamente desativado.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

O que chama a atenção aqui:

- Um valor diferente de zero em `Seccomp` significa que a filtragem está ativa; `0` geralmente significa que não há proteção do seccomp.
- Se as opções de segurança do ambiente de execução incluírem `seccomp=unconfined`, a carga de trabalho perdeu uma de suas defesas mais úteis no nível das chamadas de sistema.
- `NoNewPrivs` não é o seccomp em si, mas a presença de ambos geralmente indica uma postura de segurança reforçada mais cuidadosa do que a ausência dos dois.

Se um contêiner já tiver montagens suspeitas, recursos amplos ou namespaces do host compartilhados, e o seccomp também estiver sem restrições, essa combinação deve ser tratada como um forte sinal de escalada. Talvez ainda não seja trivial escapar do contêiner, mas o número de pontos de entrada do kernel disponíveis para o invasor aumentou drasticamente.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Padrões do ambiente de execução

| Ambiente de execução / plataforma | Estado padrão | Comportamento padrão | Formas comuns de enfraquecimento manual |
| --- | --- | --- | --- |
| Docker Engine | Geralmente ativado por padrão | Usa o perfil seccomp padrão integrado ao Docker, a menos que seja substituído | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Geralmente ativado por padrão | Aplica o perfil seccomp padrão do ambiente de execução, a menos que seja substituído | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Não é garantido por padrão** | Se `securityContext.seccompProfile` não estiver definido, o padrão é `Unconfined`, a menos que o kubelet habilite `--seccomp-default`; caso contrário, `RuntimeDefault` ou `Localhost` deve ser definido explicitamente | `securityContext.seccompProfile.type: Unconfined`, deixando o seccomp não definido em clusters sem `seccompDefault`, `privileged: true` |
| containerd / CRI-O no Kubernetes | Segue as configurações do nó e do Pod do Kubernetes | O perfil do ambiente de execução é usado quando o Kubernetes solicita `RuntimeDefault` ou quando a configuração padrão do seccomp do kubelet está habilitada | Igual à linha do Kubernetes; a configuração direta de CRI/OCI também pode omitir o seccomp por completo |

O comportamento do Kubernetes é o que mais costuma surpreender os operadores. Em muitos clusters, o seccomp continua ausente, a menos que o Pod o solicite ou que o kubelet esteja configurado para usar `RuntimeDefault` como padrão.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Documentação do kernel Linux: Seccomp BPF (computação segura com filtros)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Documentação do Kubernetes: Restringir as chamadas de sistema de um contêiner com seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
