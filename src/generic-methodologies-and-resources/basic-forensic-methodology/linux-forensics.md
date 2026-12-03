# <span class="translation-source-anchor" id="linux-forensics"></span>리눅스 포렌식

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>초기 정보 수집

### <span class="translation-source-anchor" id="basic-information"></span>기본 정보

먼저, **USB** 하나에 **검증된 바이너리와 라이브러리**를 담아 두는 것이 좋습니다(우분투를 받아 _/bin_, _/sbin_, _/lib,_ 및 _/lib64_ 폴더를 복사하면 됩니다). 그런 다음 USB를 마운트하고 환경 변수를 수정해 해당 바이너리를 사용하도록 합니다:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

시스템이 검증된 바이너리를 사용하도록 설정했으면, 이제 **기본 정보를 추출**할 수 있습니다:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>의심스러운 정보

기본 정보를 수집하는 동안 다음과 같은 이상 징후가 있는지 확인해야 합니다:

- **루트 프로세스**는 일반적으로 PID가 낮으므로, PID가 높은 루트 프로세스를 발견하면 의심해 볼 수 있습니다.
- 셸이 없는 사용자의 **등록된 로그인**을 `/etc/passwd`에서 확인합니다.
- 셸이 없는 사용자의 **암호 해시**가 `/etc/shadow`에 있는지 확인합니다.

### <span class="translation-source-anchor" id="memory-dump"></span>메모리 덤프

실행 중인 시스템의 메모리를 얻으려면 [**LiME**](https://github.com/504ensicsLabs/LiME)을 사용하는 것이 좋습니다.\
LiME을 **컴파일**하려면 피해자 시스템에서 사용 중인 **커널과 동일한 커널**을 사용해야 합니다.

> [!TIP]
> 피해자 시스템에 LiME이나 다른 것을 **설치하면 안 됩니다.** 설치하면 시스템이 여러 가지로 변경되기 때문입니다.

따라서 동일한 버전의 우분투가 있다면 `apt-get install lime-forensics-dkms`를 사용할 수 있습니다.\
그 외의 경우에는 github에서 [**LiME**](https://github.com/504ensicsLabs/LiME)을 다운로드한 후 올바른 커널 헤더를 사용해 컴파일해야 합니다. 피해자 시스템의 **정확한 커널 헤더를 얻으려면** , `/lib/modules/<kernel version>` 디렉터리를 **복사해** 자신의 시스템으로 가져온 다음, 해당 헤더를 사용해 LiME을 **컴파일**하면 됩니다:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME은 3가지 **형식**을 지원합니다:

- Raw(모든 세그먼트를 이어 붙임)
- Padded(Raw와 동일하지만, 빈 비트를 0으로 채움)
- Lime(메타데이터가 포함된 권장 형식)

LiME은 `path=tcp:4444`와 같은 설정을 사용해 시스템에 저장하는 대신 **덤프를 네트워크로 전송**할 수도 있습니다.

### <span class="translation-source-anchor" id="disk-imaging"></span>디스크 이미징

#### <span class="translation-source-anchor" id="shutting-down"></span>종료하기

먼저 **시스템을 종료**해야 합니다. 회사에서 종료할 여유가 없는 프로덕션 서버인 경우도 있으므로 항상 가능한 것은 아닙니다.\
시스템을 종료하는 **방법은 2가지**입니다. **정상 종료**와 **“전원 플러그 뽑기” 종료**입니다. 첫 번째 방법은 **프로세스가 평소처럼 종료**되고 **파일 시스템**이 **동기화**되도록 하지만, **악성코드**가 **증거를 파괴**할 수도 있습니다. “전원 플러그 뽑기” 방식은 **일부 정보가 손실될 수 있지만** (메모리 이미지를 이미 확보했으므로 손실되는 정보는 많지 않습니다) **악성코드는** 이에 대응할 기회를 얻지 못합니다. 따라서 **악성코드가** 있을 수 있다고 **의심되면**, 시스템에서 **`sync`** **명령**을 실행한 뒤 전원 플러그를 뽑으세요.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>디스크 이미지 만들기

**컴퓨터를 사건과 관련된 어떤 것에든 연결하기 전에**, 정보가 수정되지 않도록 **읽기 전용으로 마운트되는지** 확인해야 합니다.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>디스크 이미지 사전 분석

추가 데이터가 없는 디스크 이미지 만들기.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>알려진 악성코드 검색

### <span class="translation-source-anchor" id="modified-system-files"></span>수정된 시스템 파일

Linux는 시스템 구성 요소의 무결성을 확인하는 도구를 제공하며, 이는 잠재적으로 문제가 있는 파일을 찾아내는 데 중요합니다.<sup>[[1]](#references)</sup>

- **RedHat 기반 시스템**: 종합적인 검사를 위해 `rpm -Va`를 사용하세요.
- **Debian 기반 시스템**: 먼저 `dpkg --verify`로 확인한 다음, 문제를 식별하기 위해 `debsums`를 `apt-get install debsums`로 설치한 후 `debsums | grep -v "OK$"`를 실행하세요.

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>악성코드/루트킷 탐지 도구

악성코드를 찾는 데 유용한 도구에 대해 알아보려면 다음 페이지를 읽어보세요:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>설치된 프로그램 검색

Debian과 RedHat 시스템에서 설치된 프로그램을 효과적으로 검색하려면 일반적인 디렉터리를 수동으로 확인하는 것과 함께 시스템 로그와 데이터베이스를 활용하세요.<sup>[[1]](#references)</sup>

- Debian에서는 _**`/var/lib/dpkg/status`**_ 및 _**`/var/log/dpkg.log`**_ 를 살펴보고 패키지 설치에 관한 세부 정보를 가져오세요. 특정 정보를 필터링하려면 `grep`을 사용합니다.
- RedHat 사용자는 `rpm -qa --root=/mntpath/var/lib/rpm`으로 RPM 데이터베이스를 조회해 설치된 패키지를 나열할 수 있습니다.

수동으로 설치했거나 이러한 패키지 관리자를 거치지 않고 설치한 소프트웨어를 찾으려면 _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_, _**`/sbin`**_ 디렉터리를 살펴보세요. 디렉터리 목록과 시스템별 명령을 함께 사용해 알려진 패키지에 속하지 않는 실행 파일을 식별하고, 설치된 모든 프로그램을 더 폭넓게 검색하세요.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>삭제된 실행 중인 바이너리 복구

프로세스가 /tmp/exec에서 실행된 다음 해당 파일이 삭제되었다고 가정해 보세요. 파일을 추출할 수 있습니다.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>SQLite와 FTS5를 사용한 시스템 호출 추적 분석

프로세스가 아직 실행 중이거나 실험 환경에서 다시 실행할 수 있다면, **`strace`** 를 사용해 커널 모듈이나 전체 EDR 원격 측정 데이터 없이도 빠르게 동작을 추적할 수 있습니다. 대규모 추적 데이터의 경우 원시 로그를 직접 읽거나 LLM에 붙여 넣지 말고, **SQLite** 데이터베이스에 저장한 다음 필요한 최소한의 데이터만 쿼리하세요.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> 프로세스에 `strace`를 연결하면 타이밍이 달라져 경쟁 조건이나 기타 취약한 버그에 영향을 줄 수 있습니다. 가능하면 복제본이나 실험용 시스템에서 재현하세요.

### <span class="translation-source-anchor" id="capture"></span>수집

새 프로세스의 경우:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

실행 중인 프로세스의 경우:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

유용한 옵션:

- `-ff`: 포크/스레드를 추적하고 프로세스별 출력 파일을 유지합니다
- `-ttt`: 타임라인을 쉽게 대조할 수 있도록 에포크 타임스탬프를 사용합니다
- `-yy`: 가능한 경우 파일 디스크립터를 실제 파일 경로/소켓으로 확인합니다
- `-s 4096`: 긴 경로와 버퍼 인수가 잘리지 않도록 합니다

### <span class="translation-source-anchor" id="normalize"></span>정규화

실용적인 스키마는 시스템 호출마다 한 행, 인수마다 한 행을 두는 것입니다:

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

이렇게 하면 서로 다른 시스템 호출 행을 하나의 넓은 테이블로 평탄화할 필요가 없으며, 분석 중 조인을 예측 가능한 방식으로 수행할 수 있습니다.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>텍스트가 많은 인수에 FTS5 인덱스 적용

대규모 추적 데이터에서는 `LIKE "%...%"`를 사용한 단순한 경로 검색이 매우 느려집니다. 인수 텍스트에 FTS5 인덱스를 만들어 대신 검색하세요:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

예: 모든 행을 스캔하지 않고 `/tmp` 아래의 파일 활동을 복구하기:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>유의미한 분석

- **PATH 하이재킹 / 가짜 sudo**: `~/.local/bin/` 아래의 쓰기 및 `chmod`/`rename` 활동을 검색한 다음, `sudo`처럼 권한 상승과 관련 있어 보이는 이름의 후속 `execve`와 대조하세요.
- **임시 파일 TOCTOU**: 동일한 `/tmp/...` 경로를 기준으로 `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` 및 `execve`를 확인해 검사와 사용 사이의 간극을 파악하세요.
- **크래시 근본 원인**: 파일의 `mmap`과 다른 프로세스가 동일한 inode/경로에 수행한 쓰기 또는 잘라내기를 연관 지은 다음, `SIGBUS`가 발생하는 신호/종료 순서를 살펴보세요.
- **네트워크 대상 복구**: `connect`, `sendto`, `sendmsg`, `recvfrom` 및 소켓 관련 인수를 필터링해 피어의 IP와 포트를 추출하세요.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM을 활용한 추적 분석

LLM의 도움을 받으려면 **읽기 전용** SQLite 핸들을 제공하고 전체 스키마를 알려주세요. 데이터베이스를 제한적인 헬퍼 함수로 감싸는 대신, LLM이 원시 SQL을 실행하도록 하세요. 일반적으로 조인, 시간 상관관계 분석, FTS 조회에 더 효과적입니다.

실용적인 규칙:

- 예를 들어 `sqlite3 'file:trace.db?mode=ro'`처럼 데이터베이스를 읽기 전용으로 유지하세요.
- 유효한 `JOIN` 및 `FTS5 MATCH` 쿼리의 예를 모델에 제공하세요.
- 원시 `strace` 로그를 수 GB씩 프롬프트에 붙여 넣지 **마세요** .
- 다음과 같이 범위를 좁혀 질문하세요:
  - "이 프로그램이 기록한 파일 중 계속 남아 있는 파일을 나열해 줘."
  - "사용자가 제어하는 PATH 디렉터리에 실행 파일을 만들거나 대체했나요?"
  - "이 추적이 SIGBUS로 끝나는 이유를 설명해 줘."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>자동 시작 위치 검사

### <span class="translation-source-anchor" id="scheduled-tasks"></span>예약 작업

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>탐지: 0anacron을 이용한 Cron/Anacron 악용 및 의심스러운 스텁
공격자는 주기적인 실행을 보장하기 위해 각 /etc/cron.*/ 디렉터리에 있는 0anacron 스텁을 수정하는 경우가 많습니다.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>탐지: SSH 보안 설정 롤백 및 백도어 셸
sshd_config와 시스템 계정 셸의 변경은 접근 권한을 유지하기 위한 익스플로잇 후 단계에서 흔히 발생합니다.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>탐지: 클라우드 C2 흔적(Dropbox/Cloudflare Tunnel)
- Dropbox API 비콘은 일반적으로 HTTPS를 통해 api.dropboxapi.com 또는 content.dropboxapi.com을 사용하며, Authorization: Bearer 토큰을 포함합니다.
  - 프록시/Zeek/NetFlow에서 서버로부터 발생하는 예상치 못한 Dropbox 송신 트래픽을 찾아보세요.
- Cloudflare Tunnel(`cloudflared`)은 아웃바운드 443을 통한 백업 C2를 제공합니다.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>서비스

악성코드를 서비스로 설치할 수 있는 경로:

- **/etc/inittab**: rc.sysinit 같은 초기화 스크립트를 호출하고, 이후 시작 스크립트로 이어집니다.
- **/etc/rc.d/** 및 **/etc/rc.boot/**: 서비스 시작 스크립트가 들어 있으며, 후자는 이전 Linux 버전에서 사용됩니다.
- **/etc/init.d/**: Debian과 같은 일부 Linux 버전에서 시작 스크립트를 저장하는 데 사용됩니다.
- Linux 배포판에 따라 **/etc/inetd.conf** 또는 **/etc/xinetd/** 를 통해서도 서비스를 활성화할 수 있습니다.
- **/etc/systemd/system**: 시스템 및 서비스 관리자 스크립트가 들어 있는 디렉터리입니다.
- **/etc/systemd/system/multi-user.target.wants/**: 다중 사용자 실행 수준에서 시작해야 하는 서비스의 링크가 들어 있습니다.
- **/usr/local/etc/rc.d/**: 사용자 지정 서비스 또는 타사 서비스를 위한 디렉터리입니다.
- **\~/.config/autostart/**: 사용자별 자동 시작 애플리케이션을 위한 디렉터리이며, 사용자 표적형 악성코드가 숨을 수 있는 곳이기도 합니다.
- **/lib/systemd/system/**: 설치된 패키지가 제공하는 시스템 전체 기본 유닛 파일이 들어 있습니다.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>조사 대상: systemd 타이머 및 일시적 유닛

systemd를 통한 지속성은 `.service` 파일에만 국한되지 않습니다. `.timer` 유닛, 사용자 수준 유닛, 그리고 런타임에 생성되는 **일시적 유닛**도 조사하세요.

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

`/run/systemd/transient/`는 **영구적으로 유지되지 않으므로** 일시적 유닛을 놓치기 쉽습니다. 라이브 이미지를 수집한다면 시스템을 종료하기 전에 확보하세요.

### <span class="translation-source-anchor" id="kernel-modules"></span>커널 모듈

루트킷 구성 요소로 악성코드가 자주 사용하는 Linux 커널 모듈은 시스템 부팅 시 로드됩니다. 이러한 모듈과 관련된 주요 디렉터리 및 파일은 다음과 같습니다.

- **/lib/modules/$(uname -r)**: 실행 중인 커널 버전의 모듈이 들어 있습니다.
- **/etc/modprobe.d**: 모듈 로드를 제어하는 설정 파일이 들어 있습니다.
- **/etc/modprobe** 및 **/etc/modprobe.conf**: 전역 모듈 설정 파일입니다.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>그 밖의 자동 시작 위치

Linux에서는 사용자가 로그인할 때 프로그램을 자동으로 실행하는 다양한 파일을 사용하며, 이러한 파일에 악성코드가 숨어 있을 수 있습니다.

- **/etc/profile.d/**\*, **/etc/profile** 및 **/etc/bash.bashrc**: 모든 사용자 로그인 시 실행됩니다.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** 및 **\~/.config/autostart**: 해당 사용자가 로그인할 때 실행되는 사용자별 파일입니다.
- **/etc/rc.local**: 모든 시스템 서비스가 시작된 후 실행되며, 다중 사용자 환경으로의 전환이 완료되는 시점입니다.

## <span class="translation-source-anchor" id="examine-logs"></span>로그 조사

Linux 시스템은 다양한 로그 파일을 통해 사용자 활동과 시스템 이벤트를 기록합니다. 이러한 로그는 무단 액세스, 악성코드 감염 및 기타 보안 사고를 식별하는 데 매우 중요합니다.<sup>[[2]](#references)</sup> 주요 로그 파일은 다음과 같습니다.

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

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Journald 분류(`journalctl`)

최신 Linux 호스트에서 **systemd 저널**은 일반적으로 **서비스 실행**, **인증 이벤트**, **패키지 작업**, **커널 및 사용자 공간 메시지**를 확인하는 데 가장 가치 있는 정보원입니다. 실시간 대응 중에는 **영구** 저널(`/var/log/journal/`)과 **런타임** 저널(`/run/log/journal/`)을 모두 보존하도록 합니다. 공격자의 활동이 짧게 지속된 경우 후자에만 기록되어 있을 수 있기 때문입니다.<sup>[[5]](#references)</sup>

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

### <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>감사 프레임워크 분류(`auditd`)

`auditd`가 활성화되어 있다면 파일 변경, 명령 실행, 로그인 활동 또는 패키지 설치에 대한 **프로세스 귀속 정보**가 필요할 때마다 이를 우선적으로 사용하세요.<sup>[[6]](#references)</sup>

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

### <span class="translation-source-anchor" id="usb-logs"></span>USB 로그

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

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>사용자 계정 및 로그인 활동 검토

_**/etc/passwd**_, _**/etc/shadow**_ 및 **보안 로그**를 살펴보고, 알려진 무단 이벤트와 가까운 시점에 생성되거나 사용된 비정상적인 이름이나 계정이 있는지 확인합니다. 또한 sudo 무차별 대입 공격이 있었는지 확인합니다.\
아울러 사용자에게 예상치 못한 권한이 부여되어 있는지 _**/etc/sudoers**_ 및 _**/etc/groups**_ 와 같은 파일을 확인합니다.\
마지막으로 **비밀번호가 없거나** **쉽게 추측할 수 있는** 비밀번호를 사용하는 계정을 찾습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>파일 시스템 조사

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>악성코드 조사에서 파일 시스템 구조 분석하기

악성코드 사고를 조사할 때 파일 시스템 구조는 사건의 진행 순서와 악성코드의 내용 모두를 드러내는 중요한 정보원입니다. 그러나 악성코드 제작자는 파일 타임스탬프를 수정하거나 데이터 저장에 파일 시스템을 사용하지 않는 등 이러한 분석을 방해하는 기법을 개발하고 있습니다.<sup>[[1]](#references)</sup>

이러한 안티 포렌식 기법에 대응하려면 다음을 수행해야 합니다:

- 이벤트 타임라인을 시각화하는 **Autopsy**나 상세한 타임라인 데이터를 제공하는 **Sleuth Kit의** `mactime` 같은 도구를 사용해 **철저한 타임라인 분석을 수행합니다** .
- 공격자가 사용하는 셸 또는 PHP 스크립트가 있을 수 있으므로 시스템의 $PATH에서 **예상치 못한 스크립트를 조사합니다** .
- **`/dev`에서 비정상적인 파일을 조사합니다**. 이 디렉터리에는 일반적으로 특수 파일이 들어 있지만, 악성코드 관련 파일이 있을 수도 있습니다.
- 악성 콘텐츠를 숨길 수 있는 ".. "(점 두 개와 공백) 또는 "..^G"(점 두 개와 Control-G)와 같은 이름의 **숨김 파일이나 디렉터리를 검색합니다** .
- 다음 명령을 사용해 **setuid root 파일을 식별합니다** : `find / -user root -perm -04000 -print` 이 명령은 공격자가 악용할 수 있는 높은 권한을 가진 파일을 찾습니다.
- 대량 파일 삭제를 찾아내기 위해 inode 테이블의 **삭제 타임스탬프를 검토합니다** . 이는 루트킷이나 트로이 목마가 존재한다는 신호일 수 있습니다.
- 악성 파일 하나를 식별했다면 그 주변의 **연속된 inode를 조사합니다** . 해당 파일들이 함께 배치되었을 수 있습니다.
- 악성코드에 의해 변경되었을 수 있으므로 **일반적인 바이너리 디렉터리** (_/bin_, _/sbin_)에서 최근 수정된 파일을 확인합니다.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> **공격자**가 **시간**을 **수정**하여 **파일이 보이게** **정상적으로 보이도록** **시간을 수정할** 수 있지만 **inode는** 수정할 수 없습니다. **파일**이 같은 폴더의 나머지 파일과 **같은 시각**에 생성 및 수정된 것으로 표시되지만 **inode**가 **예상보다 큰 경우**, 해당 파일의 **타임스탬프가 변경된 것**입니다.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>inode 중심의 신속한 초기 분류

안티 포렌식을 의심한다면 다음 inode 중심 검사를 초기에 실행하세요.

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

의심스러운 inode가 EXT 파일 시스템 이미지/장치에 있다면 inode 메타데이터를 직접 살펴보세요.

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

유용한 필드:
- **링크 수**: `0`이면 현재 해당 inode를 참조하는 디렉터리 항목이 없습니다.
- **dtime**: inode 연결이 해제될 때 설정되는 삭제 타임스탬프입니다.
- **ctime/mtime**: 메타데이터/콘텐츠 변경 사항을 사고 타임라인과 연관 짓는 데 도움이 됩니다.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>기능, 확장 속성 및 사전 로드 기반 사용자 영역 루트킷

최신 Linux의 지속성 기법은 눈에 띄는 `setuid` 바이너리를 피하고, 대신 **파일 기능**, **확장 속성** 및 동적 로더를 악용하는 경우가 많습니다.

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

`/tmp`, `/dev/shm`, `/var/tmp` 또는 `/usr/local/lib` 아래의 수상한 위치처럼 **쓰기 가능한** 경로에서 참조되는 라이브러리에 특히 주의하세요. 일반적인 패키지 소유권에 포함되지 않은 기능 보유 바이너리도 확인하고, 패키지 검증 결과(`rpm -Va`, `dpkg --verify`, `debsums`)와 대조하세요.

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>서로 다른 파일 시스템 버전 비교

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>파일 시스템 버전 비교 요약

파일 시스템 버전을 비교하고 변경 사항을 정확히 파악하기 위해 간소화된 `git diff` 명령을 사용합니다.<sup>[[3]](#references)</sup>

- **새 파일을 찾으려면** 두 디렉터리를 비교합니다.

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **수정된 콘텐츠를 찾으려면** 특정 줄을 무시하고 변경 사항을 나열합니다.

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **삭제된 파일을 감지하려면**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **필터 옵션** (`--diff-filter`)을 사용하면 추가된 파일(`A`), 삭제된 파일(`D`) 또는 수정된 파일(`M`)과 같은 특정 변경 사항만 추려낼 수 있습니다.
  - `A`: 추가된 파일
  - `C`: 복사된 파일
  - `D`: 삭제된 파일
  - `M`: 수정된 파일
  - `R`: 이름이 변경된 파일
  - `T`: 유형 변경(예: 파일에서 심볼릭 링크로)
  - `U`: 병합되지 않은 파일
  - `X`: 알 수 없는 파일
  - `B`: 손상된 파일

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Linux 시스템을 위한 맬웨어 포렌식 현장 가이드: 디지털 포렌식 현장 가이드 – 3장](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Linux 로그 이해하기](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – 지속성 확보를 위한 패치: DripDropper Linux 맬웨어가 클라우드 환경을 이동하는 방식](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Linux 저널 포렌식 분석](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - 시스템 감사](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Pike에게 인사하기!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite FTS5 확장](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
