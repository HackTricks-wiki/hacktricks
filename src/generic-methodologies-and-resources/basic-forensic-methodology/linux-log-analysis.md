# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Análisis de registros de Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Usa este capítulo para consultar registros del sistema y de autenticación de Linux, diarios de systemd copiados, registros de auditoría, historiales de comandos e historial de eventos USB. Para adquirir datos de un host activo, analizar la memoria y las evidencias del sistema de archivos, y buscar rootkits, consulta [Informática forense en Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Archivos de registro del sistema y de autenticación

Los sistemas Linux registran la actividad de los usuarios y los eventos del sistema en varios archivos de registro. Estos registros son fundamentales para identificar accesos no autorizados, infecciones de malware y otros incidentes de seguridad.<sup>[[1]](#references)</sup> Entre los archivos de registro clave se incluyen:

- **/var/log/syslog** (Debian) o **/var/log/messages** (RedHat): Capturan los mensajes y la actividad de todo el sistema.
- **/var/log/auth.log** (Debian) o **/var/log/secure** (RedHat): Registran los intentos de autenticación y los inicios de sesión, tanto correctos como fallidos.
  - Usa `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` para filtrar los eventos de autenticación pertinentes.
- **/var/log/boot.log**: Contiene los mensajes de inicio del sistema.
- **/var/log/maillog** o **/var/log/mail.log**: Registra la actividad del servidor de correo electrónico, útil para rastrear los servicios relacionados con el correo.
- **/var/log/kern.log**: Almacena mensajes del kernel, incluidos errores y advertencias.
- **/var/log/dmesg**: Contiene mensajes de los controladores de dispositivos.
- **/var/log/faillog**: Registra los intentos fallidos de inicio de sesión, lo que ayuda en las investigaciones de brechas de seguridad.
- **/var/log/cron**: Registra la ejecución de tareas cron.
- **/var/log/daemon.log**: Registra la actividad de los servicios en segundo plano.
- **/var/log/btmp**: Registra los intentos fallidos de inicio de sesión.
- **/var/log/httpd/**: Contiene registros de errores y de acceso de Apache HTTPD.
- **/var/log/mysqld.log** o **/var/log/mysql.log**: Registra la actividad de la base de datos MySQL.
- **/var/log/xferlog**: Registra las transferencias de archivos FTP.
- **/var/log/**: Comprueba siempre si hay registros inesperados aquí.

> [!TIP]
> Los registros del sistema Linux y los subsistemas de auditoría pueden estar deshabilitados o haberse eliminado durante una intrusión o un incidente de malware. Como los registros de los sistemas Linux suelen contener parte de la información más útil sobre actividades maliciosas, los intrusos los eliminan habitualmente. Por lo tanto, al examinar los archivos de registro disponibles, es importante buscar lagunas o entradas desordenadas que puedan indicar que se han eliminado o manipulado registros.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Triaje del diario de systemd (`journalctl`)

En los hosts Linux modernos, el **diario de systemd** suele ser la fuente de mayor valor para consultar la **ejecución de servicios**, los **eventos de autenticación**, las **operaciones de paquetes** y los **mensajes del kernel y del espacio de usuario**. Durante la respuesta en vivo, intenta conservar tanto el diario **persistente** (`/var/log/journal/`) como el diario **en tiempo de ejecución** (`/run/log/journal/`), porque la actividad efímera del atacante quizá solo exista en este último.<sup>[[2]](#references)</sup>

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

Entre los campos útiles del diario para la evaluación inicial se incluyen `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` y `MESSAGE`. Si journald se configuró sin almacenamiento persistente, espera encontrar solo datos recientes en `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtrado, exportación JSON y tamaño del diario

`journalctl` lee entradas estructuradas de `systemd-journald` y permite filtrarlas por arranque, prioridad, unidad, UID y tiempo relativo. Combina esos filtros con la salida JSON cuando necesites conservar o comparar pruebas; el filtrado por sí solo no demuestra que los registros no se hayan manipulado.<sup>[[4]](#references)[[5]](#references)</sup>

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

Añade `--grep 'Invalid user' --case-sensitive` o `-k` (solo mensajes del kernel) cuando necesites filtros más precisos, y recuerda que los selectores `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` y `_TRANSPORT` se pueden combinar para realizar búsquedas específicas.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Evaluación inicial del marco de auditoría (`auditd`)

Si `auditd` está habilitado, priorízalo siempre que necesites **atribuir procesos** a cambios en archivos, ejecución de comandos, actividad de inicio de sesión o instalación de paquetes.<sup>[[3]](#references)</sup>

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

Si se implementaron reglas con claves, úsalas como punto de partida en vez de buscar en los registros sin procesar:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Historial de usuarios y aplicaciones

**Linux mantiene un historial de comandos para cada usuario**, almacenado en:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_historial

Además, el comando `last -Faiwx` proporciona una lista de los inicios de sesión de los usuarios. Revísala para detectar inicios de sesión desconocidos o inesperados.

Comprueba los archivos que pueden conceder privilegios adicionales:

- Revisa `/etc/sudoers` para detectar privilegios de usuario concedidos de forma imprevista.
- Revisa `/etc/sudoers.d/` para detectar privilegios de usuario concedidos de forma imprevista.
- Examina `/etc/groups` para identificar pertenencias a grupos o permisos inusuales.
- Examina `/etc/passwd` para identificar pertenencias a grupos o permisos inusuales.

Algunas aplicaciones también generan sus propios registros:

- **SSH**: Examina _\~/.ssh/authorized_keys_ y _\~/.ssh/known_hosts_ en busca de conexiones remotas no autorizadas.
- **Escritorio Gnome**: Revisa _\~/.recently-used.xbel_ para encontrar archivos a los que se haya accedido recientemente mediante aplicaciones de Gnome.
- **Firefox/Chrome**: Revisa el historial de navegación y las descargas en _\~/.mozilla/firefox_ o _\~/.config/google-chrome_ en busca de actividad sospechosa.
- **VIM**: Revisa _\~/.viminfo_ para consultar detalles de uso, como las rutas de los archivos a los que se accedió y el historial de búsqueda.
- **OpenOffice**: Comprueba si se ha accedido recientemente a documentos que puedan indicar que los archivos están comprometidos.
- **FTP/SFTP**: Revisa los registros de _\~/.ftp_history_ o _\~/.sftp_history_ en busca de transferencias de archivos que podrían no estar autorizadas.
- **MySQL**: Investiga _\~/.mysql_history_ para encontrar consultas de MySQL ejecutadas que podrían revelar actividades no autorizadas en la base de datos.
- **Less**: Analiza _\~/.lesshst_ para consultar el historial de uso, incluidos los archivos vistos y los comandos ejecutados.
- **Git**: Examina _\~/.gitconfig_ y _.git/logs_ del proyecto para detectar cambios en los repositorios.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Historial de eventos USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) es un pequeño programa escrito íntegramente en Python 3 que analiza archivos de registro de Linux (`/var/log/syslog*` o `/var/log/messages*`, según la distribución) para crear tablas del historial de eventos USB.

Es interesante **saber qué dispositivos USB se han utilizado** , y resulta aún más útil contar con una lista de dispositivos USB autorizados para detectar «eventos de incumplimiento» (el uso de dispositivos USB que no están en esa lista).

### <span class="translation-source-anchor" id="installation"></span>Instalación

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Ejemplos

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Más ejemplos e información en GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Explicación de los registros de Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Análisis forense de los registros de Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9: auditoría del sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Cómo usar el comando journalctl para ver los registros de Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1): página del manual de Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
