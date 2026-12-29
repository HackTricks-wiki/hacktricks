# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linux 로그 분석(syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Linux 시스템 및 인증 로그, 복사한 systemd 저널, 감사 기록, 명령 기록, USB 이벤트 기록에는 이 장을 사용하세요. 라이브 호스트 수집, 메모리, 파일 시스템 증거 및 루트킷 탐지에는 [Linux 포렌식](linux-forensics.md#initial-information-gathering)을 사용하세요.

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>시스템 및 인증 로그 파일

Linux 시스템은 다양한 로그 파일을 통해 사용자 활동과 시스템 이벤트를 추적합니다. 이러한 로그는 무단 액세스, 맬웨어 감염 및 기타 보안 사고를 식별하는 데 매우 중요합니다.<sup>[[1]](#references)</sup> 주요 로그 파일은 다음과 같습니다.

- **/var/log/syslog** (Debian) 또는 **/var/log/messages** (RedHat): 시스템 전반의 메시지와 활동을 캡처합니다.
- **/var/log/auth.log** (Debian) 또는 **/var/log/secure** (RedHat): 인증 시도와 성공 및 실패한 로그인을 기록합니다.
  - `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`를 사용해 관련 인증 이벤트를 필터링합니다.
- **/var/log/boot.log**: 시스템 시작 메시지가 포함됩니다.
- **/var/log/maillog** 또는 **/var/log/mail.log**: 이메일 서버 활동을 기록하며, 이메일 관련 서비스를 추적하는 데 유용합니다.
- **/var/log/kern.log**: 오류와 경고를 포함한 커널 메시지를 저장합니다.
- **/var/log/dmesg**: 장치 드라이버 메시지를 저장합니다.
- **/var/log/faillog**: 실패한 로그인 시도를 기록하여 보안 침해 조사에 도움이 됩니다.
- **/var/log/cron**: cron 작업 실행을 기록합니다.
- **/var/log/daemon.log**: 백그라운드 서비스 활동을 추적합니다.
- **/var/log/btmp**: 실패한 로그인 시도를 기록합니다.
- **/var/log/httpd/**: Apache HTTPD 오류 및 액세스 로그가 포함됩니다.
- **/var/log/mysqld.log** 또는 **/var/log/mysql.log**: MySQL 데이터베이스 활동을 기록합니다.
- **/var/log/xferlog**: FTP 파일 전송을 기록합니다.
- **/var/log/**: 이 디렉터리에 예상치 못한 로그가 있는지 항상 확인하세요.

> [!TIP]
> 침입 또는 악성코드 사고가 발생하면 Linux 시스템 로그 및 감사 하위 시스템이 비활성화되거나 삭제되었을 수 있습니다. Linux 시스템 로그에는 일반적으로 악의적인 활동에 관한 가장 유용한 정보가 포함되므로, 침입자는 이를 일상적으로 삭제합니다. 따라서 사용 가능한 로그 파일을 살펴볼 때는 삭제 또는 변조의 징후일 수 있는 공백이나 순서가 뒤바뀐 항목이 있는지 확인하는 것이 중요합니다.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>systemd 저널 분류(`journalctl`)

최신 Linux 호스트에서 **systemd 저널**은 일반적으로 **서비스 실행**, **인증 이벤트**, **패키지 작업**, **커널 및 사용자 공간 메시지**를 확인하는 데 가장 가치 있는 정보원입니다. 실시간 대응 중에는 **영구** 저널(`/var/log/journal/`)과 **런타임** 저널(`/run/log/journal/`)을 모두 보존하도록 하세요. 공격자의 활동이 짧게 지속된 경우 후자에만 남아 있을 수 있습니다.<sup>[[2]](#references)</sup>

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

분류에 유용한 저널 필드에는 `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID`, `MESSAGE`가 있습니다. journald가 영구 저장소를 사용하지 않도록 구성되어 있었다면 `/run/log/journal/`에 최근 데이터만 있을 것으로 예상하세요.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>필터링, JSON 내보내기 및 저널 크기

`journalctl`은 `systemd-journald`의 구조화된 항목을 읽으며 부팅, 우선순위, 유닛, UID 및 상대 시간 기준 필터링을 지원합니다. 증거를 보존하거나 비교해야 할 때는 이러한 필터를 JSON 출력과 함께 사용하세요. 필터링만으로는 로그가 변조되지 않았음을 입증할 수 없습니다.<sup>[[4]](#references)[[5]](#references)</sup>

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

더 세밀하게 필터링해야 할 때는 `--grep 'Invalid user' --case-sensitive` 또는 `-k`(커널 메시지만 해당)를 추가하세요. 또한 `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME`, `_TRANSPORT` 선택자를 조합해 표적 검색을 수행할 수 있습니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>감사 프레임워크 분류(`auditd`)

`auditd`가 활성화되어 있다면 파일 변경, 명령 실행, 로그인 활동 또는 패키지 설치에 대한 **프로세스 귀속 정보**가 필요할 때마다 이를 우선 사용하세요.<sup>[[3]](#references)</sup>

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

키를 사용해 규칙을 배포했다면 원시 로그를 grep하는 대신 해당 키를 기준으로 확인하세요:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>사용자 및 애플리케이션 기록

**Linux는 사용자별로 명령 기록을 유지하며**, 다음 위치에 저장됩니다:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_기록

또한 `last -Faiwx` 명령은 사용자 로그인 목록을 제공합니다. 알 수 없거나 예상치 못한 로그인이 있는지 확인하세요.

추가 권한을 부여할 수 있는 파일을 확인하세요:

- 예상치 못한 사용자 권한이 부여되었는지 `/etc/sudoers`를 검토하세요.
- 예상치 못한 사용자 권한이 부여되었는지 `/etc/sudoers.d/`를 검토하세요.
- 이상한 그룹 구성원 자격이나 권한이 있는지 `/etc/groups`를 조사하세요.
- 이상한 그룹 구성원 자격이나 권한이 있는지 `/etc/passwd`를 조사하세요.

또한 일부 앱은 자체 로그를 생성합니다:

- **SSH**: 무단 원격 연결이 있는지 _\~/.ssh/authorized_keys_ 와 _\~/.ssh/known_hosts_ 를 조사하세요.
- **Gnome 데스크톱**: Gnome 애플리케이션에서 최근에 액세스한 파일을 확인하려면 _\~/.recently-used.xbel_ 을 살펴보세요.
- **Firefox/Chrome**: 의심스러운 활동이 있는지 _\~/.mozilla/firefox_ 또는 _\~/.config/google-chrome_ 에서 브라우저 기록과 다운로드를 확인하세요.
- **VIM**: 액세스한 파일 경로와 검색 기록 등의 사용 세부 정보를 확인하려면 _\~/.viminfo_ 를 검토하세요.
- **Open Office**: 파일이 손상되었을 가능성을 나타내는 최근 문서 액세스 기록이 있는지 확인하세요.
- **FTP/SFTP**: 무단 파일 전송이 있는지 _\~/.ftp_history_ 또는 _\~/.sftp_history_ 의 로그를 검토하세요.
- **MySQL**: 실행된 MySQL 쿼리를 확인하려면 _\~/.mysql_history_ 를 조사하세요. 이를 통해 무단 데이터베이스 활동이 드러날 수 있습니다.
- **Less**: 열람한 파일과 실행한 명령을 포함한 사용 기록을 확인하려면 _\~/.lesshst_ 를 분석하세요.
- **Git**: 저장소 변경 사항을 확인하려면 _\~/.gitconfig_ 와 프로젝트의 _.git/logs_ 를 조사하세요.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USB 이벤트 기록(`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip)는 순수 Python 3로 작성된 소형 소프트웨어로, Linux 로그 파일(`/var/log/syslog*` 또는 배포판에 따라 `/var/log/messages*`)을 분석해 USB 이벤트 기록 테이블을 생성합니다.

**사용된 모든 USB를 파악하는 것**도 유용하며, "위반 이벤트"(목록에 없는 USB의 사용)를 찾기 위해 승인된 USB 목록이 있다면 더욱 유용합니다.

### <span class="translation-source-anchor" id="installation"></span>설치

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>예시

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

더 많은 예시와 정보는 GitHub에서 확인하세요: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Linux 로그 설명](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Linux 저널 포렌식 분석](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - 시스템 감사](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [journalctl 명령을 사용해 Linux 로그를 보는 방법](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
