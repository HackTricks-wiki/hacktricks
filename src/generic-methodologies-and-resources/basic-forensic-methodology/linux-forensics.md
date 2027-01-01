# <span class="translation-source-anchor" id="linux-forensics"></span>Perícia forense em Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Escolha por evidência ou tarefa

| Evidência ou tarefa | Comece aqui |
| --- | --- |
| Host Linux em execução | [Coleta inicial de informações](#initial-information-gathering) |
| Programas ou mapas BPF inesperados | [Telemetria eBPF e busca por rootkits](#ebpf-telemetry-and-rootkit-hunting) |
| Arquivos de log do sistema ou de autenticação | [Análise de logs do Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Journals do systemd, ativos ou copiados | [Preservação de journals e inspeção offline](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Registros de auditoria | [Atribuição com auditd e buscas por chave](linux-log-analysis.md#audit-framework-triage-auditd) |
| Rastreamento de chamadas de sistema de processos | [Triagem com strace, SQLite e FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Imagem de disco | [Pré-análise de imagem de disco](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Coleta inicial de informações

### <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

Antes de tudo, recomenda-se ter um **USB** com **binários e bibliotecas confiáveis** (você pode simplesmente obter o Ubuntu e copiar as pastas _/bin_, _/sbin_, _/lib,_ e _/lib64_); depois, monte o USB, e modifique as variáveis de ambiente para usar esses binários:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Depois de configurar o sistema para usar binários confiáveis e conhecidos, você pode começar a **extrair algumas informações básicas**:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Informações suspeitas

Ao coletar as informações básicas, você deve verificar se há coisas estranhas, como:

- **Processos do root** geralmente são executados com PIDs baixos; portanto, se você encontrar um processo do root com um PID alto, pode suspeitar
- Verifique os **logins registrados** de usuários sem shell em `/etc/passwd`
- Verifique se há **hashes de senhas** em `/etc/shadow` para usuários sem shell

### <span class="translation-source-anchor" id="memory-dump"></span>Despejo de memória

Para obter a memória do sistema em execução, recomenda-se usar o [**LiME**](https://github.com/504ensicsLabs/LiME).\
Para **compilá-lo** , você precisa usar o **mesmo kernel** que a máquina da vítima está usando.

> [!TIP]
> Lembre-se de que você **não pode instalar o LiME nem qualquer outra coisa** na máquina da vítima, pois isso fará várias alterações nela

Então, se você tiver uma versão idêntica do Ubuntu, poderá usar `apt-get install lime-forensics-dkms`\
Nos outros casos, você precisa baixar o [**LiME**](https://github.com/504ensicsLabs/LiME) do GitHub e compilá-lo com os cabeçalhos corretos do kernel. Para **obter os cabeçalhos exatos do kernel** da máquina da vítima, basta **copiar o diretório** `/lib/modules/<kernel version>` para sua máquina e, em seguida, **compilar** o LiME usando-os:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

O LiME é compatível com 3 **formatos**:

- Raw (todos os segmentos concatenados)
- Padded (igual ao raw, mas com zeros nos bits à direita)
- Lime (formato recomendado, com metadados

O LiME também pode ser usado para **enviar o despejo pela rede** , em vez de armazená-lo no sistema, usando algo como: `path=tcp:4444`

Para analisar a imagem de memória do sistema adquirida, continue com [símbolos e perfis de sistema operacional do Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Criação de imagem de disco

#### <span class="translation-source-anchor" id="shutting-down"></span>Desligamento

Antes de tudo, você precisará **desligar o sistema**. Isso nem sempre é uma opção, pois às vezes o sistema será um servidor de produção que a empresa não pode se dar ao luxo de desligar.\
Há **2 maneiras** de desligar o sistema: um **desligamento normal** e um **desligamento "puxando o plugue da tomada"**. A primeira opção permitirá que os **processos sejam encerrados normalmente** e que o **sistema de arquivos** seja **sincronizado**, mas também dará à possível **malware** a oportunidade de **destruir evidências**. A abordagem de "puxar o plugue da tomada" pode causar **alguma perda de informações** (não se perderá muita informação, pois já fizemos uma imagem da memória) e o **malware não terá oportunidade** de fazer nada a respeito. Portanto, se você **suspeitar** que pode haver um **malware**, basta executar o **`sync`** **comando** no sistema e puxar o plugue da tomada.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Criando uma imagem do disco

É importante observar que **antes de conectar seu computador a qualquer dispositivo relacionado ao caso**, você precisa ter certeza de que ele será **montado como somente leitura** para evitar modificar qualquer informação.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Pré-análise da imagem de disco

Criando uma imagem de disco sem acrescentar mais dados.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Pesquisar malware conhecido

### <span class="translation-source-anchor" id="modified-system-files"></span>Arquivos de sistema modificados

O Linux oferece ferramentas para garantir a integridade dos componentes do sistema, essenciais para identificar arquivos potencialmente problemáticos.<sup>[[1]](#references)</sup>

- **Sistemas baseados em RedHat**: use `rpm -Va` para uma verificação abrangente.
- **Sistemas baseados em Debian**: use `dpkg --verify` para uma verificação inicial, seguida de `debsums | grep -v "OK$"` (após instalar o `debsums` com `apt-get install debsums`) para identificar possíveis problemas.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Telemetria eBPF e busca por rootkits

Pesquisas sobre rootkits demonstraram tanto implantes baseados em eBPF, como o TripleCross, quanto backdoors baseados em BPF, como as variantes do BPFDoor. Trate programas, anexos ou mapas BPF inesperados como pistas para investigação, não como prova de comprometimento.<sup>[[8]](#references)[[9]](#references)</sup> Estabeleça uma linha de base em sistemas autorizados com `bpftool` ou `eBPFmon`: O `bpftool` pode enumerar programas e mapas, despejar instruções de programas e consultar recursos compatíveis, enquanto o eBPFmon apresenta essas informações em uma TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Correlacione a saída de `bpftool` com os anexos NIC/cgroup esperados; um programa `xdp` ou `kprobe` repentino, pertencente a um PID não autorizado, é uma pista para investigação, não uma prova conclusiva de uma carga útil injetada.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Detectores de malware/rootkit

Leia a página a seguir para conhecer ferramentas que podem ser úteis para encontrar malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Pesquisar programas instalados

Para pesquisar programas instalados com eficácia em sistemas Debian e RedHat, considere usar registros e bancos de dados do sistema, além de verificações manuais em diretórios comuns.<sup>[[1]](#references)</sup>

- No Debian, examine _**`/var/lib/dpkg/status`**_ e _**`/var/log/dpkg.log`**_ para obter detalhes sobre a instalação de pacotes usando `grep` para filtrar informações específicas.
- Usuários do RedHat podem consultar o banco de dados RPM com `rpm -qa --root=/mntpath/var/lib/rpm` para listar os pacotes instalados.

Para encontrar softwares instalados manualmente ou fora desses gerenciadores de pacotes, explore diretórios como _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ e _**`/sbin`**_. Combine listagens de diretórios com comandos específicos do sistema para identificar executáveis que não estejam associados a pacotes conhecidos, ampliando sua busca por todos os programas instalados.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Recuperar binários em execução excluídos

Imagine um processo que foi executado a partir de /tmp/exec e depois excluído. É possível extraí-lo

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triagem de rastreamento de chamadas de sistema com SQLite e FTS5

Quando um processo ainda está em execução ou pode ser executado novamente em um laboratório, **`strace`** pode fornecer rapidamente um rastreamento comportamental sem exigir módulos do kernel nem a telemetria completa de um EDR. Para rastreamentos grandes, evite ler o log bruto diretamente ou colá-lo em um LLM: armazene-o em um banco de dados **SQLite** e consulte apenas o subconjunto mínimo necessário.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Anexar o `strace` altera o tempo de execução do processo e pode afetar condições de corrida ou outros bugs frágeis. Sempre que possível, prefira reproduzir o problema em uma cópia ou em um sistema de laboratório.

### <span class="translation-source-anchor" id="capture"></span>Capturar

Para um processo novo:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Para um processo em execução:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Opções úteis:

- `-ff`: acompanha bifurcações/threads e mantém saídas por processo
- `-ttt`: timestamps no formato epoch para facilitar a correlação da linha do tempo
- `-yy`: resolve descritores de arquivo para os caminhos/soquetes correspondentes, quando possível
- `-s 4096`: evita o truncamento de argumentos longos de caminhos e buffers

### <span class="translation-source-anchor" id="normalize"></span>Normalizar

Um esquema prático é ter uma linha por chamada de sistema e uma linha por argumento:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Isso evita tentar achatar linhas heterogêneas de chamadas de sistema em uma única tabela larga e mantém as junções previsíveis durante a triagem.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indexar argumentos com muito texto usando FTS5

A busca ingênua por caminhos com `LIKE "%...%"` fica muito lenta em rastreamentos grandes. Crie um índice FTS5 para o texto dos argumentos e pesquise nele:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Exemplo: recuperar atividades de arquivos em `/tmp` sem examinar todas as linhas:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Investigações com alto potencial de detecção

- **Sequestro de PATH / sudo falso**: procure gravações e atividades de `chmod`/`rename` em `~/.local/bin/` e depois correlacione com chamadas posteriores a `execve` de nomes com aparência privilegiada, como `sudo`.
- **TOCTOU em arquivos temporários**: rastreie o mesmo caminho `/tmp/...` em `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` e `execve` para identificar lacunas entre verificação e uso.
- **Causa raiz de falha**: correlacione o `mmap` de um arquivo com gravações ou truncamentos do mesmo inode/caminho por outro processo e, em seguida, inspecione a sequência de sinais/encerramento em busca de `SIGBUS`.
- **Recuperação do destino da rede**: filtre `connect`, `sendto`, `sendmsg`, `recvfrom` e argumentos relacionados a sockets para extrair IPs e portas dos pares.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Análise de rastreamento assistida por LLM

Se quiser que um LLM ajude, disponibilize um identificador SQLite de **somente leitura** e forneça a ele o esquema completo. Permita que ele execute SQL bruto, em vez de encapsular o banco de dados em funções auxiliares restritas. Isso costuma funcionar melhor para junções, correlação temporal e consultas FTS.

Regras práticas:

- Mantenha o banco de dados como somente leitura, por exemplo, com `sqlite3 'file:trace.db?mode=ro'`.
- Forneça ao modelo exemplos de consultas válidas com `JOIN` e `FTS5 MATCH`.
- **Não** cole logs brutos de vários GB do `strace` no prompt.
- Faça perguntas específicas, como:
  - "Liste os arquivos persistentes gravados por este programa."
  - "Ele criou ou substituiu executáveis em diretórios PATH controlados pelo usuário?"
  - "Explique por que este rastreamento termina em SIGBUS."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Inspecionar locais de inicialização automática

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tarefas agendadas

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Investigação: abuso de Cron/Anacron por meio de 0anacron e scripts suspeitos
Os invasores costumam editar o script stub 0anacron presente em cada diretório /etc/cron.*/ para garantir a execução periódica.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Investigação: reversão do endurecimento do SSH e shells de backdoor
Alterações no sshd_config e nos shells de contas do sistema são comuns após a exploração para preservar o acesso.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Investigação: indicadores de C2 na nuvem (Dropbox/Cloudflare Tunnel)
- Os beacons da API do Dropbox normalmente usam api.dropboxapi.com ou content.dropboxapi.com via HTTPS com tokens Authorization: Bearer.
  - Procure no proxy/Zeek/NetFlow por tráfego de saída inesperado para o Dropbox vindo de servidores.
- O Cloudflare Tunnel (`cloudflared`) oferece um C2 de backup por meio de conexões de saída na porta 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Serviços

Caminhos onde um malware pode ser instalado como serviço:

- **/etc/inittab**: chama scripts de inicialização como rc.sysinit, que encaminha a execução para outros scripts de inicialização.
- **/etc/rc.d/** e **/etc/rc.boot/**: contêm scripts de inicialização de serviços; o segundo diretório é encontrado em versões mais antigas do Linux.
- **/etc/init.d/**: usado em algumas versões do Linux, como o Debian, para armazenar scripts de inicialização.
- Os serviços também podem ser ativados por meio de **/etc/inetd.conf** ou **/etc/xinetd/**, dependendo da variante do Linux.
- **/etc/systemd/system**: diretório de scripts do gerenciador de sistema e serviços.
- **/etc/systemd/system/multi-user.target.wants/**: contém links para serviços que devem ser iniciados em um nível de execução multiusuário.
- **/usr/local/etc/rc.d/**: usado para serviços personalizados ou de terceiros.
- **\~/.config/autostart/**: usado para aplicativos de inicialização automática específicos do usuário; pode servir de esconderijo para malware direcionado a usuários.
- **/lib/systemd/system/**: arquivos de unidade padrão de todo o sistema, fornecidos pelos pacotes instalados.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Investigue: temporizadores e unidades transitórias do systemd

A persistência do systemd não se limita a arquivos `.service`. Investigue unidades `.timer`, unidades no nível do usuário e **unidades transitórias** criadas em tempo de execução.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

É fácil não perceber as unidades transitórias, pois `/run/systemd/transient/` é **não persistente**. Se estiver coletando uma imagem ao vivo, capture-a antes do desligamento.

### <span class="translation-source-anchor" id="kernel-modules"></span>Módulos do kernel

Os módulos do kernel Linux, frequentemente utilizados por malware como componentes de rootkit, são carregados durante a inicialização do sistema. Os diretórios e arquivos essenciais para esses módulos incluem:

- **/lib/modules/$(uname -r)**: armazena os módulos da versão do kernel em execução.
- **/etc/modprobe.d**: contém arquivos de configuração para controlar o carregamento de módulos.
- **/etc/modprobe** e **/etc/modprobe.conf**: arquivos de configurações globais dos módulos.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Outros locais de inicialização automática

O Linux usa vários arquivos para executar programas automaticamente quando um usuário faz login, que podem estar abrigando malware:

- **/etc/profile.d/**\*, **/etc/profile** e **/etc/bash.bashrc**: executados no login de qualquer usuário.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** e **\~/.config/autostart**: arquivos específicos do usuário, executados quando ele faz login.
- **/etc/rc.local**: é executado depois que todos os serviços do sistema são iniciados, marcando o fim da transição para um ambiente multiusuário.

## <span class="translation-source-anchor" id="examine-logs"></span>Examine os logs

Para analisar logs do sistema e de autenticação, journald, auditd, históricos de comandos e aplicativos e o histórico de eventos USB, use [Análise de logs do Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Revise as contas de usuário e as atividades de login

Examine _**/etc/passwd**_, _**/etc/shadow**_ e **registros de segurança** em busca de nomes incomuns ou contas criadas e/ou usadas perto de eventos não autorizados conhecidos. Verifique também possíveis ataques de força bruta ao sudo.\
Além disso, confira arquivos como _**/etc/sudoers**_ e _**/etc/groups**_ em busca de privilégios inesperados concedidos a usuários.\
Por fim, procure contas **sem senhas** ou com senhas **fáceis de adivinhar** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Examine o sistema de arquivos

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Análise das estruturas do sistema de arquivos na investigação de malware

Ao investigar incidentes de malware, a estrutura do sistema de arquivos é uma fonte crucial de informações, pois revela tanto a sequência de eventos quanto o conteúdo do malware. No entanto, os autores de malware estão desenvolvendo técnicas para dificultar essa análise, como modificar os registros de data e hora dos arquivos ou evitar o sistema de arquivos para armazenar dados.<sup>[[1]](#references)</sup>

Para combater esses métodos antiforenses, é essencial:

- **Realizar uma análise minuciosa da linha do tempo** usando ferramentas como o **Autopsy** para visualizar cronologias de eventos ou o **Sleuth Kit** `mactime` para obter dados detalhados da linha do tempo.
- **Investigar scripts inesperados** no $PATH do sistema, que podem incluir scripts de shell ou PHP usados por invasores.
- **Examinar `/dev` em busca de arquivos atípicos**, pois esse diretório normalmente contém arquivos especiais, mas pode abrigar arquivos relacionados a malware.
- **Procurar arquivos ou diretórios ocultos** com nomes como ".. " (dois pontos e um espaço) ou "..^G" (dois pontos e um caractere de controle-G), que podem ocultar conteúdo malicioso.
- **Identificar arquivos setuid do root** usando o comando: `find / -user root -perm -04000 -print` Esse comando encontra arquivos com permissões elevadas, que podem ser usados indevidamente por invasores.
- **Verificar os registros de data e hora de exclusão** nas tabelas de inode para detectar exclusões em massa de arquivos, possivelmente indicativas da presença de rootkits ou cavalos de Troia.
- **Inspecionar inodes consecutivos** em busca de arquivos maliciosos próximos após identificar um deles, pois eles podem ter sido colocados juntos.
- **Verificar os diretórios de binários comuns** (_/bin_, _/sbin_) em busca de arquivos modificados recentemente, pois eles podem ter sido alterados por malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Observe que um **invasor** pode **modificar** a **hora** para fazer os **arquivos parecerem** **legítimos**, mas não **pode** modificar o **inode**. Se você descobrir que um **arquivo** indica que foi criado e modificado ao **mesmo tempo** que os demais arquivos da mesma pasta, mas que o **inode** é **inesperadamente maior**, então os **registros de data e hora desse arquivo foram modificados**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triagem rápida focada em inodes

Se você suspeitar de técnicas antiforenses, execute estas verificações focadas em inodes logo no início:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Quando um inode suspeito estiver em uma imagem/dispositivo com sistema de arquivos EXT, inspecione diretamente os metadados do inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Campos úteis:
- **Links**: se o valor for `0`, nenhuma entrada de diretório faz referência ao inode no momento.
- **dtime**: timestamp de exclusão definido quando o inode foi desvinculado.
- **ctime/mtime**: ajuda a correlacionar alterações nos metadados/conteúdo com a linha do tempo do incidente.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Recursos, atributos estendidos e rootkits de espaço do usuário baseados em pré-carregamento

A persistência moderna no Linux costuma evitar binários `setuid` óbvios e, em vez disso, abusar de **recursos de arquivo**, **atributos estendidos** e do carregador dinâmico.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Preste atenção especial às bibliotecas referenciadas em caminhos **graváveis** , como `/tmp`, `/dev/shm`, `/var/tmp` ou locais incomuns em `/usr/local/lib`. Verifique também se há binários com recursos fora da propriedade normal dos pacotes e correlacione-os com os resultados da verificação de pacotes (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Comparar versões diferentes do sistema de arquivos

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Resumo da comparação de versões do sistema de arquivos

Para comparar versões do sistema de arquivos e identificar alterações, usamos comandos simplificados de `git diff`:<sup>[[2]](#references)</sup>

- **Para encontrar arquivos novos**, compare dois diretórios:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Para conteúdo modificado**, liste as alterações ignorando linhas específicas:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Para detectar arquivos excluídos**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **As opções de filtro** (`--diff-filter`) ajudam a restringir a busca a alterações específicas, como arquivos adicionados (`A`), excluídos (`D`) ou modificados (`M`).
  - `A`: Arquivos adicionados
  - `C`: Arquivos copiados
  - `D`: Arquivos excluídos
  - `M`: Arquivos modificados
  - `R`: Arquivos renomeados
  - `T`: Alterações de tipo (por exemplo, arquivo para link simbólico)
  - `U`: Arquivos não mesclados
  - `X`: Arquivos desconhecidos
  - `B`: Arquivos corrompidos

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia de campo de perícia de malware para sistemas Linux: Guias de perícia digital – Capítulo 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Correções para persistência: como o malware Linux DripDropper se propaga pela nuvem](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Diga oi ao Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Extensão SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: uma nova ferramenta para explorar e interagir com aplicativos eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor em redes de telecomunicações](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Documentação do BPF — documentação do kernel do Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
