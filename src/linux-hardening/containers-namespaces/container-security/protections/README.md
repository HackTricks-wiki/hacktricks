# <span class="translation-source-anchor" id="visão-geral-das-proteções-de-containers"></span><span class="translation-source-anchor" id="container-protections-overview"></span>Visão geral das proteções de contêineres

{{#include ../../../../banners/hacktricks-training.md}}

A ideia mais importante no fortalecimento da segurança de contêineres é que não existe um controle único chamado "segurança de contêineres". O que as pessoas chamam de isolamento de contêineres é, na verdade, o resultado de vários mecanismos do Linux de segurança e gerenciamento de recursos trabalhando em conjunto. Se a documentação descrever apenas um deles, os leitores tendem a superestimar sua eficácia. Se a documentação listar todos eles sem explicar como interagem, os leitores terão um catálogo de nomes, mas nenhum modelo real. Esta seção tenta evitar ambos os erros.

No centro do modelo estão os **namespaces**, que isolam aquilo que a carga de trabalho pode ver. Eles dão ao processo uma visão privada ou parcialmente privada das montagens do sistema de arquivos, dos PIDs, da rede, dos objetos IPC, dos nomes de host, dos mapeamentos de usuários/grupos, dos caminhos de cgroup e de alguns relógios. Mas os namespaces, por si só, não determinam o que um processo pode fazer. É aí que entram as camadas seguintes. <sup>[[1]](#references)</sup>

Os **cgroups** controlam o uso de recursos. Eles não são principalmente uma fronteira de isolamento no mesmo sentido que os namespaces de montagem ou de PID, mas são operacionalmente cruciais porque limitam memória, CPU, PIDs, E/S e acesso a dispositivos. Eles também são relevantes para a segurança porque técnicas históricas de escape abusaram de recursos graváveis de cgroup, especialmente em ambientes com cgroup v1. <sup>[[2]](#references)</sup>

As **capabilities** dividem o antigo modelo de root com poderes absolutos em unidades menores de privilégio. Isso é fundamental para contêineres porque muitas cargas de trabalho ainda são executadas como UID 0 dentro do contêiner. Portanto, a questão não é simplesmente "o processo é root?", mas sim "quais capabilities permaneceram, em quais namespaces, sob quais restrições de seccomp e MAC?" É por isso que um processo root em um contêiner pode ser relativamente limitado, enquanto um processo root em outro contêiner pode ser, na prática, quase indistinguível do root do host. <sup>[[3]](#references)</sup>

O **seccomp** filtra syscalls e reduz a superfície de ataque do kernel exposta à carga de trabalho. Geralmente, esse é o mecanismo que bloqueia chamadas perigosas como `unshare`, `mount`, `keyctl` e outras syscalls usadas em cadeias de escape quando o perfil ativo as nega. Mesmo que um processo tenha uma capability que, de outra forma, permitiria uma operação, o seccomp ainda pode bloquear o caminho da syscall antes que o kernel a processe por completo. <sup>[[4]](#references)</sup>

O **AppArmor** e o **SELinux** adicionam Controle de Acesso Obrigatório (MAC) às verificações normais de sistema de arquivos e privilégios. Eles são particularmente importantes porque continuam sendo relevantes mesmo quando um contêiner tem mais capabilities do que deveria. Uma carga de trabalho pode possuir o privilégio teórico para tentar uma ação, mas ainda assim ser impedida de executá-la porque seu rótulo ou perfil proíbe o acesso ao caminho, objeto ou operação relevante.

Por fim, há camadas adicionais de fortalecimento da segurança que recebem menos atenção, mas são importantes regularmente em ataques reais: `no_new_privs`, caminhos mascarados do procfs, caminhos do sistema somente leitura, sistemas de arquivos raiz somente leitura e padrões cuidadosos de runtime. Esses mecanismos muitas vezes impedem a "última etapa" de um comprometimento, especialmente quando um invasor tenta transformar a execução de código em um aumento mais amplo de privilégios.

O restante desta pasta explica cada um desses mecanismos com mais detalhes, incluindo o que a primitiva do kernel realmente faz, como observá-la localmente, como os runtimes comuns a utilizam e como os operadores a enfraquecem acidentalmente.

## <span class="translation-source-anchor" id="read-next"></span>Leia a seguir

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

Muitos escapes reais também dependem do conteúdo do host montado na carga de trabalho; portanto, depois de ler sobre as proteções principais, é útil continuar com:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [namespaces(7) - página de manual do Linux](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - documentação do kernel Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - página de manual do Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - documentação do kernel Linux](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
