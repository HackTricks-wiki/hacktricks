# <span class="translation-source-anchor" id="forense-em-linux"></span><span class="translation-source-anchor" id="linux-forensics"></span>Análise forense do Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Coleta inicial de informações

### <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

Antes de tudo, recomenda-se ter algum **USB** com **binários e bibliotecas confiáveis** (você pode simplesmente obter o ubuntu e copiar as pastas _/bin_, _/sbin_, _/lib,_ e _/lib64_), depois montar o USB e modificar as variáveis de ambiente para usar esses binários:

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

Ao obter as informações básicas, você deve verificar se há coisas estranhas, como:

- **Processos root** geralmente são executados com PIDs baixos, então, se encontrar um processo root com um PID alto, você pode suspeitar
- Verifique os **logins registrados** de usuários sem shell dentro de `/etc/passwd`
- Verifique se há **hashes de senha** dentro de `/etc/shadow` para usuários sem shell

### <span class="translation-source-anchor" id="dump-de-memória"></span><span class="translation-source-anchor" id="memory-dump"></span>Despejo de memória

Para obter a memória do sistema em execução, recomenda-se usar [**LiME**](https://github.com/504ensicsLabs/LiME).\
Para **compilá-lo**, você precisa usar o **mesmo kernel** que a máquina vítima está usando.

> [!TIP]
> Lembre-se de que você **não pode instalar o LiME nem qualquer outra coisa** na máquina vítima, pois isso fará várias alterações nela

Então, se você tiver uma versão idêntica do Ubuntu, pode usar `apt-get install lime-forensics-dkms`\
Em outros casos, você precisa baixar o [**LiME**](https://github.com/504ensicsLabs/LiME) do GitHub e compilá-lo com os headers corretos do kernel. Para **obter os headers exatos do kernel** da máquina vítima, você pode simplesmente **copiar o diretório** `/lib/modules/<kernel version>` para sua máquina e, em seguida, **compilar** o LiME usando-os:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME suporta 3 **formatos**:

- Raw (cada segmento concatenado)
- Padded (igual ao raw, mas com zeros nos bits à direita)
- Lime (formato recomendado com metadados

O LiME também pode ser usado para **enviar o dump pela rede** em vez de armazená-lo no sistema, usando algo como: `path=tcp:4444`

### <span class="translation-source-anchor" id="imagem-do-disco"></span><span class="translation-source-anchor" id="disk-imaging"></span>Imagem de disco

#### <span class="translation-source-anchor" id="shutting-down"></span>Desligamento

Antes de tudo, você precisará **desligar o sistema**. Isso nem sempre é uma opção, pois às vezes o sistema pode ser um servidor de produção que a empresa não pode se dar ao luxo de desligar.\
Há **2 maneiras** de desligar o sistema: um **desligamento normal** e um desligamento **“puxando o cabo da tomada”**. A primeira opção permitirá que os **processos sejam encerrados como de costume** e que o **sistema de arquivos** seja **sincronizado**, mas também permitirá que o possível **malware** **destrua evidências**. A abordagem de “puxar o cabo da tomada” pode causar **alguma perda de informações** (não muitas informações serão perdidas, pois já fizemos uma imagem da memória) e o **malware não terá nenhuma oportunidade** de fazer nada a respeito. Portanto, se você **suspeitar** que pode haver um **malware**, basta executar o **comando** **`sync`** no sistema e puxar o cabo da tomada.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Criando uma imagem do disco

É importante observar que, **antes de conectar seu computador a qualquer coisa relacionada ao caso**, você precisa ter certeza de que ele será **montado como somente leitura** para evitar modificar qualquer informação.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="pré-análise-da-imagem-de-disco"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Análise prévia da imagem de disco

Criando uma imagem de disco sem mais dados.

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

## <span class="translation-source-anchor" id="procurar-por-malware-conhecido"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Pesquisa por malware conhecido

### <span class="translation-source-anchor" id="arquivos-do-sistema-modificados"></span><span class="translation-source-anchor" id="modified-system-files"></span>Arquivos de sistema modificados

O Linux oferece ferramentas para garantir a integridade dos componentes do sistema, algo crucial para detectar arquivos potencialmente problemáticos.<sup>[[1]](#references)</sup>

- **Sistemas baseados em RedHat**: use `rpm -Va` para uma verificação abrangente.
- **Sistemas baseados em Debian**: use `dpkg --verify` para uma verificação inicial, seguida de `debsums | grep -v "OK$"` (após instalar `debsums` com `apt-get install debsums`) para identificar quaisquer problemas.

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Detectores de malware/rootkit

Leia a página a seguir para conhecer ferramentas que podem ser úteis para encontrar malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="procurar-por-programas-instalados"></span><span class="translation-source-anchor" id="search-installed-programs"></span>Pesquisar programas instalados

Para pesquisar programas instalados com eficácia em sistemas Debian e RedHat, considere usar logs e bancos de dados do sistema junto com verificações manuais em diretórios comuns.<sup>[[1]](#references)</sup>

- No Debian, inspecione _**`/var/lib/dpkg/status`**_ e _**`/var/log/dpkg.log`**_ para obter detalhes sobre as instalações de pacotes, usando `grep` para filtrar informações específicas.
- Usuários de RedHat podem consultar o banco de dados RPM com `rpm -qa --root=/mntpath/var/lib/rpm` para listar os pacotes instalados.

Para descobrir softwares instalados manualmente ou fora desses gerenciadores de pacotes, explore diretórios como _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ e _**`/sbin`**_. Combine listagens de diretórios com comandos específicos do sistema para identificar executáveis não associados a pacotes conhecidos, ampliando sua busca por todos os programas instalados.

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

## <span class="translation-source-anchor" id="triagem-de-syscall-trace-com-sqlite-e-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triagem de rastreamento de chamadas de sistema com SQLite e FTS5

Quando um processo ainda está em execução ou pode ser reexecutado em um laboratório, **`strace`** pode fornecer um rastreamento comportamental rápido sem precisar de módulos do kernel ou de telemetria completa de EDR. Para rastreamentos grandes, evite ler o log bruto diretamente ou colá-lo em um LLM: armazene-o em um banco de dados **SQLite** e consulte apenas o subconjunto mínimo de que você precisa.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Anexar o `strace` altera o tempo de execução do processo e pode afetar condições de corrida ou outros bugs frágeis. Sempre que possível, prefira reproduzir o problema em uma cópia ou em um sistema de laboratório.

### <span class="translation-source-anchor" id="capture"></span>Captura

Para um processo novo:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Para um processo em execução:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Opções úteis:

- `-ff`: acompanhar forks/threads e manter saídas por processo
- `-ttt`: timestamps de época para facilitar a correlação da timeline
- `-yy`: resolver descritores de arquivo para caminhos/soquetes de apoio quando possível
- `-s 4096`: evitar que argumentos longos de caminhos e buffers sejam truncados

### <span class="translation-source-anchor" id="normalize"></span>Normalizar

Um esquema prático tem uma linha por syscall e uma linha por argumento:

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

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indexe argumentos com muito texto usando FTS5

A busca ingênua por caminhos com `LIKE "%...%"` fica muito lenta em rastreamentos grandes. Crie um índice FTS5 para o texto dos argumentos e pesquise nele:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Exemplo: recuperar a atividade de arquivos em `/tmp` sem verificar cada linha:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="investigações-de-alto-sinal"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Investigações com alto sinal

- **Sequestro de PATH / sudo falso**: procure gravações e atividades de `chmod`/`rename` em `~/.local/bin/` e, em seguida, correlacione-as com chamadas posteriores a `execve` de nomes que parecem privilegiados, como `sudo`.
- **TOCTOU em arquivos temporários**: use o mesmo caminho `/tmp/...` como pivô em `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` e `execve` para identificar lacunas entre verificação e uso.
- **Causa raiz de uma falha**: correlacione um `mmap` de um arquivo com gravações ou truncamentos do mesmo inode/caminho por outro processo e, em seguida, examine a sequência de sinais/saída em busca de `SIGBUS`.
- **Recuperação do destino de rede**: filtre `connect`, `sendto`, `sendmsg`, `recvfrom` e argumentos relacionados a sockets para extrair IPs e portas dos pares.

### <span class="translation-source-anchor" id="análise-de-traces-assistida-por-llm"></span><span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Análise de rastreamento assistida por LLM

Se quiser que um LLM ajude, disponibilize um handle SQLite **somente leitura** e forneça a ele o esquema completo. Deixe-o executar SQL bruto em vez de ocultar o banco de dados por trás de funções auxiliares restritas. Isso geralmente funciona melhor para junções, correlação temporal e consultas FTS.

Regras práticas:

- Mantenha o banco de dados somente leitura, por exemplo, com `sqlite3 'file:trace.db?mode=ro'`.
- Forneça ao modelo exemplos de consultas válidas com `JOIN` e `FTS5 MATCH`.
- **Não** cole logs brutos de vários GB do `strace` no prompt.
- Faça perguntas específicas, como:
  - "Liste os arquivos persistentes gravados por este programa."
  - "Ele criou ou substituiu executáveis em diretórios PATH controlados pelo usuário?"
  - "Explique por que este rastreamento termina em SIGBUS."

## <span class="translation-source-anchor" id="inspecionar-locais-de-autostart"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Inspecionar locais de inicialização automática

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

#### <span class="translation-source-anchor" id="hunt-abuso-de-cronanacron-via-0anacron-e-stubs-suspeitos"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Caça: abuso de Cron/Anacron via 0anacron e stubs suspeitos
Os atacantes frequentemente editam o stub 0anacron presente em cada diretório /etc/cron.*/ para garantir a execução periódica.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-reversão-do-hardening-de-ssh-e-shells-de-backdoor"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Investigação: reversão do hardening do SSH e shells de backdoor
Alterações em sshd_config e nos shells das contas do sistema são comuns após a exploração para preservar o acesso.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="caça-marcadores-de-c2-na-cloud-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Caça: Marcadores de C2 na nuvem (Dropbox/Cloudflare Tunnel)
- Beacons da API do Dropbox normalmente usam api.dropboxapi.com ou content.dropboxapi.com via HTTPS com tokens Authorization: Bearer.
  - Procure no proxy/Zeek/NetFlow por tráfego de saída inesperado do Dropbox vindo de servidores.
- O Cloudflare Tunnel (`cloudflared`) fornece C2 de backup pela porta 443 de saída.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Serviços

Caminhos onde um malware pode ser instalado como serviço:

- **/etc/inittab**: Chama scripts de inicialização, como rc.sysinit, que direcionam para outros scripts de inicialização.
- **/etc/rc.d/** e **/etc/rc.boot/**: Contêm scripts para inicialização de serviços; o último é encontrado em versões mais antigas do Linux.
- **/etc/init.d/**: Usado em certas versões do Linux, como Debian, para armazenar scripts de inicialização.
- Os serviços também podem ser ativados por meio de **/etc/inetd.conf** ou **/etc/xinetd/**, dependendo da variante do Linux.
- **/etc/systemd/system**: Um diretório para scripts do gerenciador de sistemas e serviços.
- **/etc/systemd/system/multi-user.target.wants/**: Contém links para serviços que devem ser iniciados em um nível de execução multiusuário.
- **/usr/local/etc/rc.d/**: Para serviços personalizados ou de terceiros.
- **\~/.config/autostart/**: Para aplicativos de inicialização automática específicos do usuário, que podem servir de esconderijo para malware direcionado a usuários.
- **/lib/systemd/system/**: Arquivos de unidade padrão de todo o sistema fornecidos por pacotes instalados.

#### <span class="translation-source-anchor" id="busca-systemd-timers-e-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Investigue: temporizadores do systemd e unidades transitórias

A persistência do systemd não se limita a arquivos `.service`. Investigue unidades `.timer`, unidades em nível de usuário e **unidades transitórias** criadas em tempo de execução.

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

Unidades transitórias são fáceis de não perceber porque `/run/systemd/transient/` é **não persistente**. Se estiver coletando uma imagem ao vivo, capture-a antes do desligamento.

### <span class="translation-source-anchor" id="kernel-modules"></span>Módulos do kernel

Os módulos do kernel Linux, frequentemente utilizados por malware como componentes de rootkits, são carregados durante a inicialização do sistema. Os diretórios e arquivos críticos para esses módulos incluem:

- **/lib/modules/$(uname -r)**: Armazena módulos para a versão do kernel em execução.
- **/etc/modprobe.d**: Contém arquivos de configuração para controlar o carregamento de módulos.
- **/etc/modprobe** e **/etc/modprobe.conf**: Arquivos para configurações globais de módulos.

### <span class="translation-source-anchor" id="outros-locais-de-autostart"></span><span class="translation-source-anchor" id="other-autostart-locations"></span>Outros locais de inicialização automática

O Linux emprega vários arquivos para executar programas automaticamente quando um usuário faz login, que podem abrigar malware:

- **/etc/profile.d/**\*, **/etc/profile** e **/etc/bash.bashrc**: Executados no login de qualquer usuário.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** e **\~/.config/autostart**: Arquivos específicos do usuário, executados quando ele faz login.
- **/etc/rc.local**: Executado após a inicialização de todos os serviços do sistema, marcando o fim da transição para um ambiente multiusuário.

## <span class="translation-source-anchor" id="examine-os-logs"></span><span class="translation-source-anchor" id="examine-logs"></span>Examinar logs

Os sistemas Linux registram atividades de usuários e eventos do sistema em vários arquivos de log. Esses logs são fundamentais para identificar acesso não autorizado, infecções por malware e outros incidentes de segurança.<sup>[[2]](#references)</sup> Entre os principais arquivos de log estão:

- **/var/log/syslog** (Debian) ou **/var/log/messages** (RedHat): Capturam mensagens e atividades de todo o sistema.
- **/var/log/auth.log** (Debian) ou **/var/log/secure** (RedHat): Registram tentativas de autenticação e logins bem-sucedidos e malsucedidos.
  - Use `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` para filtrar eventos de autenticação relevantes.
- **/var/log/boot.log**: Contém mensagens de inicialização do sistema.
- **/var/log/maillog** ou **/var/log/mail.log**: Registram atividades do servidor de e-mail, sendo úteis para rastrear serviços relacionados a e-mail.
- **/var/log/kern.log**: Armazena mensagens do kernel, incluindo erros e avisos.
- **/var/log/dmesg**: Contém mensagens de drivers de dispositivos.
- **/var/log/faillog**: Registra tentativas de login malsucedidas, auxiliando em investigações de violações de segurança.
- **/var/log/cron**: Registra execuções de tarefas do cron.
- **/var/log/daemon.log**: Rastreia atividades de serviços em segundo plano.
- **/var/log/btmp**: Registra tentativas de login malsucedidas.
- **/var/log/httpd/**: Contém logs de erro e de acesso do Apache HTTPD.
- **/var/log/mysqld.log** ou **/var/log/mysql.log**: Registram atividades do banco de dados MySQL.
- **/var/log/xferlog**: Registra transferências de arquivos FTP.
- **/var/log/**: Sempre verifique se há logs inesperados aqui.

> [!TIP]
> Os logs do sistema Linux e os subsistemas de auditoria podem ser desativados ou excluídos durante uma intrusão ou um incidente de malware. Como os logs dos sistemas Linux geralmente contêm algumas das informações mais úteis sobre atividades maliciosas, invasores os excluem rotineiramente. Portanto, ao examinar os arquivos de log disponíveis, é importante procurar lacunas ou entradas fora de ordem que possam indicar exclusão ou adulteração.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Triagem do Journald (`journalctl`)

Em hosts Linux modernos, o **journal do systemd** costuma ser a fonte mais valiosa para **execução de serviços**, **eventos de autenticação**, **operações de pacotes** e **mensagens do kernel e do espaço do usuário**. Durante a resposta ao vivo, tente preservar tanto o journal **persistente** (`/var/log/journal/`) quanto o journal de **runtime** (`/run/log/journal/`), pois atividades de curta duração do invasor podem existir apenas neste último.<sup>[[5]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Campos úteis do journal para triagem incluem `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` e `MESSAGE`. Se o journald tiver sido configurado sem armazenamento persistente, espere encontrar apenas dados recentes em `/run/log/journal/`.

### <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triagem do framework de auditoria (`auditd`)

Se o `auditd` estiver habilitado, prefira-o sempre que precisar de **atribuição de processos** para alterações em arquivos, execução de comandos, atividade de login ou instalação de pacotes.<sup>[[6]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Quando as regras foram implantadas com chaves, pivote a partir delas em vez de fazer grep nos logs brutos:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**O Linux mantém um histórico de comandos para cada usuário**, armazenado em:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Além disso, o comando `last -Faiwx` fornece uma lista de logins de usuários. Verifique se há logins desconhecidos ou inesperados.

Verifique os arquivos que podem conceder privilégios adicionais:

- Revise `/etc/sudoers` para identificar privilégios de usuário inesperados que possam ter sido concedidos.
- Revise `/etc/sudoers.d/` para identificar privilégios de usuário inesperados que possam ter sido concedidos.
- Examine `/etc/groups` para identificar associações a grupos ou permissões incomuns.
- Examine `/etc/passwd` para identificar associações a grupos ou permissões incomuns.

Alguns aplicativos também geram seus próprios logs:

- **SSH**: Examine _\~/.ssh/authorized_keys_ e _\~/.ssh/known_hosts_ para identificar conexões remotas não autorizadas.
- **Gnome Desktop**: Verifique _\~/.recently-used.xbel_ para encontrar arquivos acessados recentemente por meio de aplicativos Gnome.
- **Firefox/Chrome**: Verifique o histórico e os downloads do navegador em _\~/.mozilla/firefox_ ou _\~/.config/google-chrome_ para identificar atividades suspeitas.
- **VIM**: Revise _\~/.viminfo_ para obter detalhes de uso, como caminhos de arquivos acessados e histórico de buscas.
- **Open Office**: Verifique o acesso recente a documentos que possa indicar arquivos comprometidos.
- **FTP/SFTP**: Revise os logs em _\~/.ftp_history_ ou _\~/.sftp_history_ para identificar transferências de arquivos que possam não ter sido autorizadas.
- **MySQL**: Investigue _\~/.mysql_history_ para encontrar consultas MySQL executadas, que podem revelar atividades não autorizadas no banco de dados.
- **Less**: Analise _\~/.lesshst_ para consultar o histórico de uso, incluindo arquivos visualizados e comandos executados.
- **Git**: Examine _\~/.gitconfig_ e _.git/logs_ dos projetos para verificar alterações nos repositórios.

### <span class="translation-source-anchor" id="registros-de-usb"></span><span class="translation-source-anchor" id="usb-logs"></span>Logs USB

[**usbrip**](https://github.com/snovvcrash/usbrip) é um pequeno software escrito inteiramente em Python 3 que analisa arquivos de log do Linux (`/var/log/syslog*` ou `/var/log/messages*`, dependendo da distribuição) para construir tabelas do histórico de eventos USB.

É interessante **saber quais dispositivos USB foram usados**, e isso será mais útil se você tiver uma lista autorizada de dispositivos USB para encontrar “eventos de violação” (o uso de dispositivos USB que não estão nessa lista).

### <span class="translation-source-anchor" id="installation"></span>Instalação

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Exemplos

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Mais exemplos e informações no github: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="revisar-contas-de-usuários-e-atividades-de-logon"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Revisar contas de usuário e atividades de logon

Examine _**/etc/passwd**_, _**/etc/shadow**_ e **logs de segurança** em busca de nomes incomuns ou contas criadas e/ou usadas próximo a eventos não autorizados conhecidos. Além disso, verifique possíveis ataques de força bruta ao sudo.\
Além disso, verifique arquivos como _**/etc/sudoers**_ e _**/etc/groups**_ em busca de privilégios inesperados concedidos a usuários.\
Por fim, procure contas **sem senhas** ou com senhas **fáceis de adivinhar**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Examinar o sistema de arquivos

### <span class="translation-source-anchor" id="analisando-estruturas-do-sistema-de-arquivos-em-uma-investigação-de-malware"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analisar estruturas do sistema de arquivos em investigações de malware

Ao investigar incidentes de malware, a estrutura do sistema de arquivos é uma fonte crucial de informações, revelando tanto a sequência dos eventos quanto o conteúdo do malware. No entanto, os autores de malware estão desenvolvendo técnicas para dificultar essa análise, como modificar os timestamps dos arquivos ou evitar o sistema de arquivos para armazenar dados.<sup>[[1]](#references)</sup>

Para combater esses métodos antiforenses, é essencial:

- **Realizar uma análise completa da linha do tempo** usando ferramentas como o **Autopsy** para visualizar linhas do tempo de eventos ou o `mactime` do **Sleuth Kit** para obter dados detalhados da linha do tempo.
- **Investigar scripts inesperados** no $PATH do sistema, que podem incluir scripts de shell ou PHP usados por invasores.
- **Examinar `/dev` em busca de arquivos atípicos**, pois ele tradicionalmente contém arquivos especiais, mas pode abrigar arquivos relacionados a malware.
- **Procurar arquivos ou diretórios ocultos** com nomes como ".. " (ponto ponto espaço) ou "..^G" (ponto ponto control-G), que poderiam ocultar conteúdo malicioso.
- **Identificar arquivos setuid root** usando o comando: `find / -user root -perm -04000 -print` Isso encontra arquivos com permissões elevadas, que poderiam ser explorados por invasores.
- **Revisar timestamps de exclusão** nas tabelas de inode para detectar exclusões massivas de arquivos, possivelmente indicando a presença de rootkits ou trojans.
- **Inspecionar inodes consecutivos** em busca de arquivos maliciosos próximos após identificar um, pois eles podem ter sido colocados juntos.
- **Verificar diretórios binários comuns** (_/bin_, _/sbin_) em busca de arquivos modificados recentemente, pois eles podem ter sido alterados por malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Observe que um **invasor** pode **modificar** o **horário** para fazer com que **os arquivos pareçam** **legítimos**, mas não pode **modificar** o **inode**. Se você descobrir que um **arquivo** indica que foi criado e modificado ao **mesmo tempo** que os demais arquivos na mesma pasta, mas o **inode** é **inesperadamente maior**, então os **timestamps desse arquivo foram modificados**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triagem rápida focada em inode

Se você suspeitar de antiforense, execute estas verificações focadas em inode logo no início:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Quando um inode suspeito estiver em uma imagem/dispositivo de sistema de arquivos EXT, inspecione os metadados do inode diretamente:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Campos úteis:
- **Links**: se `0`, nenhuma entrada de diretório referencia o inode no momento.
- **dtime**: timestamp de exclusão definido quando o inode foi desvinculado.
- **ctime/mtime**: ajudam a correlacionar alterações de metadados/conteúdo com a linha do tempo do incidente.

### <span class="translation-source-anchor" id="capabilities-xattrs-e-userland-rootkits-baseados-em-preload"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Recursos, xattrs e rootkits de userland baseados em preload

A persistência moderna no Linux muitas vezes evita binários `setuid` óbvios e, em vez disso, abusa de **recursos de arquivo**, **atributos estendidos** e do carregador dinâmico.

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

Preste atenção especial às bibliotecas referenciadas em caminhos **graváveis**, como `/tmp`, `/dev/shm`, `/var/tmp` ou locais incomuns em `/usr/local/lib`. Verifique também se há binários com recursos fora da propriedade normal dos pacotes e correlacione-os com os resultados da verificação dos pacotes (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="comparar-arquivos-de-diferentes-versões-do-filesystem"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Comparar arquivos de diferentes versões do sistema de arquivos

### <span class="translation-source-anchor" id="resumo-da-comparação-de-versões-do-filesystem"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Resumo da comparação de versões do sistema de arquivos

Para comparar versões do sistema de arquivos e identificar alterações, usamos comandos simplificados de `git diff`:<sup>[[3]](#references)</sup>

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

- **Opções de filtro** (`--diff-filter`) ajudam a restringir a alterações específicas, como arquivos adicionados (`A`), excluídos (`D`) ou modificados (`M`).
  - `A`: Arquivos adicionados
  - `C`: Arquivos copiados
  - `D`: Arquivos excluídos
  - `M`: Arquivos modificados
  - `R`: Arquivos renomeados
  - `T`: Alterações de tipo (por exemplo, de arquivo para link simbólico)
  - `U`: Arquivos não mesclados
  - `X`: Arquivos desconhecidos
  - `B`: Arquivos danificados

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia de campo de análise forense de malware para sistemas Linux: Guias de campo de análise forense digital – Capítulo 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Explicação dos logs do Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Documentação do git diff – opção --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Aplicando patches para persistência: como o malware Linux DripDropper se move pela nuvem](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Análise forense de journals do Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Auditando o sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Diga oi ao Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Extensão FTS5 do SQLite](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
