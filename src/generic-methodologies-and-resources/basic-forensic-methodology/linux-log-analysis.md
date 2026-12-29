# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Análise de logs do Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Use este capítulo para logs do sistema Linux e de autenticação, journals copiados do systemd, registros de auditoria, históricos de comandos e histórico de eventos USB. Para aquisição em um host ativo, memória, evidências do sistema de arquivos e busca por rootkits, consulte [Forense em Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Arquivos de log do sistema e de autenticação

Os sistemas Linux monitoram as atividades dos usuários e os eventos do sistema por meio de vários arquivos de log. Esses logs são fundamentais para identificar acessos não autorizados, infecções por malware e outros incidentes de segurança.<sup>[[1]](#references)</sup> Os principais arquivos de log incluem:

- **/var/log/syslog** (Debian) ou **/var/log/messages** (RedHat): registram mensagens e atividades de todo o sistema.
- **/var/log/auth.log** (Debian) ou **/var/log/secure** (RedHat): registram tentativas de autenticação e logins bem-sucedidos ou malsucedidos.
  - Use `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` para filtrar eventos de autenticação relevantes.
- **/var/log/boot.log**: contém mensagens de inicialização do sistema.
- **/var/log/maillog** ou **/var/log/mail.log**: registra atividades do servidor de e-mail, sendo útil para rastrear serviços relacionados a e-mail.
- **/var/log/kern.log**: armazena mensagens do kernel, incluindo erros e avisos.
- **/var/log/dmesg**: contém mensagens de drivers de dispositivos.
- **/var/log/faillog**: registra tentativas malsucedidas de login, auxiliando na investigação de violações de segurança.
- **/var/log/cron**: registra execuções de tarefas cron.
- **/var/log/daemon.log**: monitora atividades de serviços em segundo plano.
- **/var/log/btmp**: documenta tentativas malsucedidas de login.
- **/var/log/httpd/**: contém logs de erro e acesso do Apache HTTPD.
- **/var/log/mysqld.log** ou **/var/log/mysql.log**: registra atividades do banco de dados MySQL.
- **/var/log/xferlog**: registra transferências de arquivos por FTP.
- **/var/log/**: sempre verifique se há logs inesperados aqui.

> [!TIP]
> Os logs do sistema Linux e os subsistemas de auditoria podem estar desativados ou ter sido excluídos durante uma invasão ou um incidente de malware. Como os logs dos sistemas Linux geralmente contêm algumas das informações mais úteis sobre atividades maliciosas, invasores costumam excluí-los. Por isso, ao examinar os arquivos de log disponíveis, é importante procurar lacunas ou entradas fora de ordem, que podem indicar exclusão ou adulteração.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Triagem do journal do systemd (`journalctl`)

Em hosts Linux modernos, o **journal do systemd** costuma ser a fonte mais valiosa para **execução de serviços**, **eventos de autenticação**, **operações de pacotes** e **mensagens do kernel e do espaço do usuário**. Durante a resposta a um incidente em andamento, tente preservar tanto o diário **persistente** (`/var/log/journal/`) quanto o diário **de execução** (`/run/log/journal/`), pois atividades breves do invasor podem existir apenas neste último.<sup>[[2]](#references)</sup>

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

Entre os campos úteis do diário para a triagem estão `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` e `MESSAGE`. Se o journald foi configurado sem armazenamento persistente, espere encontrar apenas dados recentes em `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtragem, exportação JSON e tamanho do diário

O `journalctl` lê entradas estruturadas do `systemd-journald` e permite filtrar por inicialização, prioridade, unidade, UID e tempo relativo. Combine esses filtros com a saída JSON quando precisar preservar ou comparar evidências; a filtragem, por si só, não prova que os registros não foram adulterados.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Adicione `--grep 'Invalid user' --case-sensitive` ou `-k` (somente mensagens do kernel) quando precisar de filtros mais específicos e lembre-se de que os seletores `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` e `_TRANSPORT` podem ser combinados para buscas direcionadas.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triagem com a estrutura de auditoria (`auditd`)

Se o `auditd` estiver habilitado, dê preferência a ele sempre que precisar atribuir **processos** a alterações em arquivos, execução de comandos, atividade de login ou instalação de pacotes.<sup>[[3]](#references)</sup>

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

Quando as regras forem implantadas com chaves, comece por elas em vez de pesquisar nos registros brutos:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Histórico de usuários e aplicativos

**O Linux mantém um histórico de comandos para cada usuário**, armazenado em:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_histórico

Além disso, o comando `last -Faiwx` fornece uma lista dos logins de usuários. Verifique se há logins desconhecidos ou inesperados.

Verifique os arquivos que podem conceder privilégios adicionais:

- Revise `/etc/sudoers` para identificar privilégios de usuário concedidos sem previsão.
- Revise `/etc/sudoers.d/` para identificar privilégios de usuário concedidos sem previsão.
- Examine `/etc/groups` para identificar associações a grupos ou permissões incomuns.
- Examine `/etc/passwd` para identificar associações a grupos ou permissões incomuns.

Alguns aplicativos também geram seus próprios registros:

- **SSH**: Examine _\~/.ssh/authorized_keys_ e _\~/.ssh/known_hosts_ em busca de conexões remotas não autorizadas.
- **Gnome Desktop**: Verifique _\~/.recently-used.xbel_ em busca de arquivos acessados recentemente por meio de aplicativos do Gnome.
- **Firefox/Chrome**: Verifique o histórico de navegação e os downloads em _\~/.mozilla/firefox_ ou _\~/.config/google-chrome_ em busca de atividades suspeitas.
- **VIM**: Examine _\~/.viminfo_ para conferir detalhes de uso, como caminhos de arquivos acessados e histórico de pesquisas.
- **Open Office**: Verifique os acessos recentes a documentos, que podem indicar arquivos comprometidos.
- **FTP/SFTP**: Examine os registros em _\~/.ftp_history_ ou _\~/.sftp_history_ em busca de transferências de arquivos que possam não ter sido autorizadas.
- **MySQL**: Investigue _\~/.mysql_history_ em busca de consultas MySQL executadas, que podem revelar atividades não autorizadas no banco de dados.
- **Less**: Analise _\~/.lesshst_ para consultar o histórico de uso, incluindo arquivos visualizados e comandos executados.
- **Git**: Examine _\~/.gitconfig_ e _.git/logs_ do projeto em busca de alterações nos repositórios.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Histórico de eventos USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) é um pequeno software escrito inteiramente em Python 3 que analisa arquivos de log do Linux (`/var/log/syslog*` ou `/var/log/messages*`, dependendo da distribuição) para criar tabelas do histórico de eventos USB.

É interessante **saber quais dispositivos USB foram usados** , e isso será ainda mais útil se você tiver uma lista de dispositivos USB autorizados para encontrar "eventos de violação" (o uso de dispositivos USB que não estão nessa lista).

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

Mais exemplos e informações no GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Explicação dos logs do Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Análise forense dos journals do Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Auditoria do sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Como usar o comando journalctl para visualizar logs do Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — página do manual do Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
