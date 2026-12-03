# <span class="translation-source-anchor" id="process-enumeration-and-service-paths"></span>프로세스 열거 및 서비스 경로

{{#include ../../banners/hacktricks-training.md}}

중요한 질문은 권한이 낮은 사용자가 영향을 줄 수 있는 데이터나 코드를 어떤 권한 높은 프로세스가 사용하는가입니다. 프로세스 트리, 현재 환경, 열린 파일, 그리고 각 후보 프로세스를 실행한 유닛이나 스크립트를 살펴보세요.

## <span class="translation-source-anchor" id="map-processes-and-ownership"></span>프로세스와 소유자 매핑

```bash
ps -eo user,pid,ppid,tty,comm,args --sort=ppid
pstree -alp 2>/dev/null
systemctl list-units --type=service --state=running 2>/dev/null
ss -lntup
```

서로 다른 사용자의 부모-자식 관계는 정상일 수 있지만, 예상치 못한 전환이 있으면 부모 명령, 인수, 실행 파일, 작업 디렉터리, 참조 파일을 검토해야 합니다. 소유자와 로그인 컨텍스트를 파악할 때는 [사용자 및 세션](../user-information/user-and-session-triage.md)을 참고하세요.

### <span class="translation-source-anchor" id="local-virtual-machine-consoles"></span>로컬 가상 머신 콘솔

QEMU 프로세스의 `-spice` 옵션을 수신 대기 주소와 함께 검토하세요. [QEMU 문서](https://www.qemu.org/docs/master/system/qemu-manpage.html)에 따르면 `disable-ticketing`은 SPICE 클라이언트가 인증 없이 연결하도록 허용합니다. 루프백에 바인딩된 수신 대기 소켓도 다른 로컬 호스트 사용자가 접근할 가능성이 있습니다. 명령줄을 노출된 콘솔로 판단하기 전에 실제 수신 대기 상태, 인증 옵션, 로컬 접근 가능성을 확인하세요. 콘솔 제어는 **게스트**에 영향을 줍니다. 게스트 계정을 얻거나 부팅 상태를 변경하려면 게스트 측의 별도 조건이 필요하며, 가상화 호스트의 루트 권한을 얻는 것은 아닙니다. 수동으로 열거하는 동안 게스트에 연결하거나 재부팅하지 말고 프로세스 인수와 소켓 메타데이터를 확인하세요.

로컬에서 접근할 수 있는 웹 인터페이스는 최초 셸에서 서비스 계정의 파일에 접근할 수 없더라도 해당 서비스 계정 권한으로 코드를 실행할 수 있습니다. 예를 들어 CVE-2023-0297은 신뢰할 수 없는 JavaScript가 Python 가져오기가 활성화된 Js2Py에 전달되었을 때 pyLoad의 `/flash/addcrypted2` 처리에 영향을 미쳤습니다. [업스트림 수정](https://github.com/pyload/pyload/commit/7d73ba7919e594d783b3411d7ddb87885aea782d)에서는 `pyimport`을 비활성화했습니다. pyLoad 프로세스를 권한 상승 경로로 판단하기 전에 실행 중인 프로세스의 소유자, 수신 대기 주소, 엔드포인트 노출 여부, 설치된 패치 또는 공급업체의 백포트를 대조하세요. 프로세스 이름, 열린 포트 또는 패키지 버전만으로는 노출을 입증할 수 없습니다. 수동 열거 중에는 실행 페이로드를 보내지 마세요.

### <span class="translation-source-anchor" id="privileged-login-shells-sharing-a-terminal"></span>터미널을 공유하는 권한 높은 로그인 셸

독립된 의사 터미널 없이 `su --login <user>`을 실행하는 권한 높은 대화형 셸은 권한이 낮은 로그인 셸과 터미널을 공유한 채로 남을 수 있습니다. 해당 사용자의 시작 파일을 제어할 수 있고 그 안의 코드가 `TIOCSTI`를 사용해 터미널 입력을 주입할 수 있다면, 권한 높은 셸이 다시 동작할 때 그 입력이 전달될 수 있습니다. [util-linux의 `su` 매뉴얼](https://man7.org/linux/man-pages/man1/su.1.html#SECURITY_NOTES)은 터미널 공유 위험을 설명하고 대화형 사용 시 `su --pty`/`-P` 사용을 권장합니다. `su -c`는 제어 터미널이 없는 별도의 세션을 시작합니다. 이 위험이 실제로 성립하는지는 부모 셸, 터미널 관계, 대상 시작 파일, 커널 정책에 따라 달라집니다. 프로세스 이름이나 `su -l` 인수만으로는 검토를 시작할 단서일 뿐입니다.

관찰된 프로세스 트리와 TTY 열을 확인한 다음, 읽을 수 있는 실행 파일과 시작 파일의 소유권 및 권한을 살펴보세요. Linux에서는 `/proc/sys/dev/tty/legacy_tiocsti`가 존재할 경우 정책을 파악하는 데 도움이 될 수 있지만, 파일이 없다고 해서 안전하다는 뜻은 아닙니다. [Linux `TIOCSTI` 매뉴얼](https://man7.org/linux/man-pages/man2/TIOCSTI.2const.html)에 따르면 Linux 6.2부터 이 sysctl이 false일 때 해당 작업에 `CAP_SYS_ADMIN`이 필요할 수 있습니다. 호스트를 열거한다는 이유만으로 ioctl을 호출하지 마세요.

데이터베이스 계정은 직접 파일 시스템에 쓸 권한이 없어도 대상 사용자의 시작 파일을 변경할 수 있는 경우가 있습니다. PostgreSQL 서버 측 `COPY ... TO 'filename'`은 데이터베이스 서버의 OS 계정으로 파일을 쓰지만, [PostgreSQL은](https://www.postgresql.org/docs/current/sql-copy.html) 이 파일 형식의 사용을 데이터베이스 슈퍼유저 또는 `pg_write_server_files`와 같은 역할로 제한합니다. 데이터베이스 역할과 서버 OS의 파일 권한을 모두 확인하세요. 애플리케이션 연결 문자열만으로는 파일 쓰기 권한이 부여되지 않습니다. 이 공격 경로를 평가할 때 권한이 높은 실행 프로그램과 데이터베이스 계정의 권한을 별도로 살펴보세요.

## <span class="translation-source-anchor" id="inspect-runtime-artifacts"></span>런타임 아티팩트 검사

```bash
readlink /proc/<PID>/exe
tr '\0' ' ' </proc/<PID>/cmdline; echo
ls -l /proc/<PID>/fd 2>/dev/null
lsof -p <PID> 2>/dev/null
lsof +L1 2>/dev/null
```

삭제된 실행 파일과 삭제되었지만 열린 파일은 마지막 파일 디스크립터가 닫힐 때까지 참조된 상태로 남습니다. 이 파일들은 증거나 접근 가능한 비밀 정보를 보존할 수 있습니다. 프로세스 환경과 메모리에 자격 증명이 포함될 수 있지만, 다른 프로세스의 내용을 읽는 작업은 소유권, `/proc` 마운트 옵션, Yama ptrace 정책 및 기타 보안 제어의 제약을 받습니다. 관련 기법은 [파일 디스크립터](../main-system-information/filesystem-links-and-file-descriptors.md) 및 [침해 후 자격 증명 탐색](../post-exploitation/README.md)을 참조하세요.

저장된 시스템 호출 추적 파일도 파일 권한 경계의 또 다른 사례입니다. [`strace`는 시스템 호출 인수를 출력 파일에 기록합니다](https://man7.org/linux/man-pages/man1/strace.1.html), 따라서 읽을 수 있는 [`execve` 인수](https://man7.org/linux/man-pages/man2/execve.2.html) 추적 파일에는 권한이 높은 작업이 명령줄에 전달한 비밀번호가 노출될 수 있습니다. 먼저 현재 사용자가 해당 추적 파일을 읽을 수 있는지, 인수에 실제로 자격 증명이 포함되어 있는지 확인하세요. 이후 Unix 계정으로 전환할 수 있는지는 해당 자격 증명이 그 계정에서 유효하다는 별도의 증명이 필요합니다. 파일 메타데이터는 일상적인 열거 중 모든 추적 파일을 검색하거나 내용을 출력하지 않고도 활용할 수 있는 유용한 단서입니다.

## <span class="translation-source-anchor" id="privileged-office-automation-sockets"></span>권한이 높은 오피스 자동화 소켓

LibreOffice와 OpenOffice는 `--accept=socket,host=<host>,port=<port>;urp;` 인수를 통해 UNO API를 노출할 수 있습니다. 루트 소유의 오피스 프로세스에 연결 가능한 엔드포인트가 있으면 권한이 낮은 로컬 사용자가 해당 프로세스의 보안 컨텍스트에서 API 서비스를 호출할 수 있습니다. `SystemShellExecute` 서비스에는 시스템 명령을 실행하는 작업이 포함되어 있습니다. 루프백에 바인딩하면 원격 접근은 제한되지만, 다른 제어 수단으로 접근을 막지 않는 한 로컬 사용자는 여전히 소켓에 접근할 수 있습니다.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
ps -eo user,args | grep -E '[s]office|[l]ibreoffice|[o]penoffice'
ss -ltn 2>/dev/null
```

프로세스 소유자, 정확한 `--accept` 인수, 현재 수신 대기 중인 주소와 포트를 대조하세요. 바인딩에 실패한 acceptor 설정은 단지 단서일 뿐입니다. 수동 열거 중에는 연결하거나 API를 호출하지 마세요. 이 조건을 테스트하려고 권한이 높은 오피스 인스턴스를 실행하지 마세요.

## <span class="translation-source-anchor" id="system-v-shared-memory-consumed-by-privileged-processes"></span>권한이 높은 프로세스가 사용하는 System V 공유 메모리

루트 소유의 헬퍼 프로그램은 다른 사용자가 쓸 수 있는 System V 공유 메모리 세그먼트를 만들 수 있습니다. 헬퍼 프로그램이 나중에 해당 세그먼트의 데이터를 셸 명령이나 그 밖의 민감한 작업에서 신뢰한다면, 실행 파일과 관련 파일이 보호되어 있더라도 이 세그먼트는 권한 경계를 넘게 됩니다. `shmget()`은 플래그의 하위 9비트에서 접근 권한을 가져옵니다. 모드 `0666`은 다른 사용자의 쓰기를 허용하지만, `IPC_CREAT` 플래그는 해당 권한을 제한하지 않습니다. `ipcs -m`을 사용해 활성 세그먼트를 수동으로 확인하고, 소유자와 모드, 수명을 권한이 높은 프로세스 및 해당 프로세스의 입력 처리 방식과 대조하세요. 누구나 쓸 수 있는 세그먼트만으로는 명령 실행이 입증되지 않습니다.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ipcs -m
```

System V 세그먼트는 `/dev/shm`의 POSIX 공유 메모리 파일과 다릅니다. 잠깐만 생성된 세그먼트는 단일 `ipcs` 스냅샷에 나타나지 않을 수 있으므로, 출력이 비어 있다고 해서 공유 메모리를 사용하는 도우미 프로그램을 배제할 수는 없습니다. 해당 프로그램의 소스나 바이너리 동작, 그리고 이를 실행하는 `sudo` 규칙을 검토하세요. 열거하는 동안 세그먼트를 나타나게 하려고 권한이 높은 도우미 프로그램을 실행하지 마세요. [IPC 네임스페이스 안내서](../containers-namespaces/container-security/protections/namespaces/ipc-namespace.md)에서 네임스페이스가 가시성에 미치는 영향을 설명합니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="consul-agent-script-checks"></span>Consul 에이전트 스크립트 검사

Consul은 에이전트의 운영 체제 사용자 ID로 스크립트 상태 검사를 실행할 수 있습니다. 에이전트가 root로 실행되고 `enable_script_checks`가 활성화되어 있으며, 권한이 낮은 사용자가 로컬 HTTP API를 통해 스크립트 검사가 포함된 서비스를 등록할 수 있다면, 해당 사용자가 root 권한으로 명령을 실행하게 할 수 있습니다. API를 `127.0.0.1`에만 바인딩해도 로컬 사용자는 여기에 접근할 수 있습니다. `enable_local_script_checks` 설정은 범위가 더 좁습니다. HTTP API 등록을 통해 제출된 스크립트 검사는 제외합니다. Consul ACL이 활성화된 경우 서비스를 등록하려면 `service:write`가 필요합니다. `acl.default_policy=allow` 행만으로는 익명 호출자가 서비스를 등록할 수 있음을 입증하지 못합니다. 실제 에이전트 ID, 로드된 설정, API 바인딩, 권한 부여를 함께 검토하세요.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

```bash
ps -eo user,args | grep '[c]onsul agent'
ls -l /etc/consul.d 2>/dev/null
```

실행 중인 에이전트의 `-config-dir` 및 `-config-file` 인수를 따라가 관련 설정을 확인하고, 스크립트 검사 및 ACL의 필드 이름과 설정만 살펴보세요. 설정 파일에는 가십 키나 토큰이 포함될 수도 있으므로, 공유 로그에 붙여 넣지 마세요. 이 조건을 확인하려고 서비스를 등록하거나 상태 검사를 실행하지 마세요.

권한이 낮은 사용자가 root로 실행되는 에이전트의 `-config-dir`이 가리키는 디렉터리에 **쓰기 및 탐색** 권한이 있다면, 별도의 로컬 파일 경로가 존재합니다. 새 `.hcl` 또는 `.json` 서비스 정의가 해당 디렉터리에서 로드될 수 있습니다. 디렉터리 목록을 볼 수 없더라도, 탐색 및 쓰기 권한이 있으면 파일을 추가할 수 있습니다. root 명령 실행 여부를 확인하려면 에이전트가 실제로 해당 디렉터리를 로드하는지, 에이전트의 **실효** 스크립트 검사 설정이 로컬 정의를 허용하는지, 정의가 로드되는지, 에이전트가 root 권한을 유지하는지 확인하세요. [Consul 문서](https://developer.hashicorp.com/consul/docs/fundamentals/agent#reloadable-configurations)에서는 다시 로드할 수 있는 설정과 상태 검사 정의를 설명합니다. 스크립트 검사 활성화 자체에는 재시작이 필요할 수 있으므로 설치된 버전의 동작을 확인하세요. ACL로 에이전트를 보호하는 경우 [`consul reload`에는 `agent:write`가 필요합니다](https://developer.hashicorp.com/consul/api-docs/agent#reload-agent). KV 쓰기 권한만으로는 이 권한을 얻을 수 없습니다. 쓰기 가능한 디렉터리 메타데이터는 검토할 단서로 취급하세요. 승인된 다시 로드, 재시작 또는 명령 실행의 증거는 아닙니다. 설정을 쓰거나 API를 호출하지 말고 경로, 권한, 정책을 확인하세요.

## <span class="translation-source-anchor" id="follow-the-service-execution-chain"></span>서비스 실행 체인을 따라 확인하기

```bash
systemctl cat <unit>.service
systemctl show <unit>.service -p User -p Group -p ExecStart -p EnvironmentFiles -p WorkingDirectory
namei -l /path/from/ExecStart
```

유닛, 드롭인, `EnvironmentFile=`, 도우미 스크립트, 상대 경로 명령, 쓰기 가능한 디렉터리, 소켓 활성화를 확인하세요. root 소유 유닛이라도 사용자가 쓸 수 있는 설정이나 스크립트를 읽는다면 여전히 안전하지 않을 수 있습니다. [임의 파일 쓰기](../interesting-files-permissions/write-to-root.md) 페이지에서는 일반적인 서비스 및 유닛 악용 경로를 다룹니다. 일회성 `ps` 목록 조회로 포착되지 않는 단기 작업은 [pspy](https://github.com/DominicBreuker/pspy) 또는 감사/프로세스 텔레메트리로 모니터링하세요.

사용자 지정 **xinetd** 서비스의 경우, 활성화된 설정 항목의 `server`, `user` 및 접근 제어를 실제 리스너 및 정확한 실행 파일과 대조하세요. [`user` 설정](https://manpages.debian.org/testing/xinetd/xinetd.conf.5.en.html)은 생성된 프로세스의 ID를 지정하고, 실행 파일의 set-user-ID 비트는 [`execve`가 해당 전환을 허용하면](https://man7.org/linux/man-pages/man2/execve.2.html) 별도로 유효 ID를 변경할 수 있습니다. 신뢰할 수 없는 입력을 받는, 접근 가능한 권한 상승 바이너리는 고정 버퍼에 제한 없는 [`scanf` 문자열 변환](https://www.gnu.org/software/libc/manual/html_node/String-Input-Conversions.html)을 수행하는 경우와 같은 메모리 안전성 버그가 있는지 오프라인에서 소스나 디스어셈블리를 검토할 필요가 있습니다. 서비스 매핑과 set-user-ID 메타데이터는 이러한 버그의 증거가 아니라 조사 단서입니다. 수동 열거 중에는 충돌을 유발하는 입력을 보내거나 실행 중인 권한 상승 서비스의 디버깅을 수행하지 마세요.

소스 코드를 읽을 수 있는 사용자 지정 권한 상승 리스너라면, [`memcpy`](https://man7.org/linux/man-pages/man3/memcpy.3.html)와 같은 복사 연산에 사용되는 호출자 제어 길이를 모두 검토하세요. 현재 쓰기 인덱스가 고정 버퍼 범위 안에 있는지만 확인해서는 **복사 길이**가 남은 공간에 들어간다고 단정할 수 없습니다. 인덱스가 범위 안인지 확인한 뒤 `copy_length <= capacity - index`를 검증하고, 부호 처리와 산술 오버플로도 확인하세요. 입력이 해당 연산에 도달하고, 권한이 낮은 사용자가 리스너에 접근할 수 있으며, 프로세스가 더 높은 유효 ID를 유지하는 경우에만 이는 검토 단서가 됩니다. 소스와 프로세스 메타데이터는 오프라인에서 검사하고, 열거 중에는 실행 중인 서비스에 충돌을 유발하는 입력을 보내지 마세요.

**Upstart**를 사용하는 시스템에서는 시스템 작업 정의가 `/etc/init/*.conf` 아래에 있을 수 있습니다. 현재 사용자에게 쓰기 권한이 있는 작업 파일이 문제가 되는 것은 활성 init 데몬이 해당 작업 파일을 불러오고, 그 파일의 `script` 또는 `exec` 설정이 더 높은 권한의 ID로 실행되며, 사용자가 허용된 `initctl` 명령이나 실제 다른 트리거를 통해 작업을 시작할 수 있는 경우입니다. sudo `initctl` 권한만으로는 작업 파일에 쓰기 권한이 있거나 수정한 작업이 실행된다는 사실이 입증되지 않습니다. 열거 중에는 작업을 수정하거나 시작하지 말고, 해당 작업 파일의 권한, 실제 실행 사용자 설정, 활성 데몬 및 트리거를 확인하세요. [Upstart 작업 구성](https://manpages.ubuntu.com/manpages/trusty/man5/init.5.html) 및 [`initctl`](https://manpages.ubuntu.com/manpages/xenial/man8/initctl.8.html) 매뉴얼을 참조하세요.

읽을 수 있는 자동 로그인 암호 파일(예: `/etc/autologin/passwd`)은, 해당 시스템의 [부팅 작업이 해당 경로를 정확히 읽는](https://chromium.googlesource.com/chromiumos/overlays/chromiumos-overlay/+/master/chromeos-base/autologin/files/init/autologin.conf) 시스템은 자격 증명 노출 가능성을 보여주는 단서입니다. 부팅 작업이 설치되어 있고 해당 파일을 사용하는지 확인한 다음, 암호가 다른 로컬 계정이나 서비스에서도 유효한지 별도로 검증하세요. 파일 이름만으로는 암호 재사용을 입증할 수 없습니다. 경로와 접근 메타데이터를 기록하되, 암호를 공유 열거 결과에 포함하지 마세요.

유닛의 `ExecStart=` 또는 예약된 명령에서 목록을 볼 수 없는 디렉터리 내부 스크립트의 정확한 경로를 알아낼 수 있습니다. [디렉터리 검색 권한](https://man7.org/linux/man-pages/man7/path_resolution.7.html)이 있으면 현재 ID로 알려진 해당 경로를 따라갈 수 있습니다. 디렉터리 목록 조회에 실패했다고 해서 파일이 보호된다고 가정하지 말고, 모든 상위 디렉터리에 검색 권한이 있는지와 파일에 읽기 권한이 있는지 확인하세요. 읽을 수 있는 스크립트에 계정 간 전송에 사용하는 자격 증명이 들어 있을 수 있지만, 다른 계정으로 이동하려면 해당 자격 증명이 여전히 유효하고 그 계정에서도 별도로 승인되어야 합니다. 비밀 값을 공유 로그에 출력하지 말고 경로와 권한 증거를 기록하세요.

예약된 CommonJS Node.js 스크립트의 경우, 스크립트 자체가 읽기 전용이더라도 `require('package')` 같은 이름만 지정한 가져오기를 검토하세요. [Node는 가져오는 파일과 같은 디렉터리에서 시작해 상위 디렉터리들을 차례로 검색하여 `node_modules`를 찾습니다](https://nodejs.org/api/modules.html#loading-from-node_modules-folders). 찾지 못하면 설정된 전역 경로를 검색합니다. 이러한 상위 디렉터리 중 하나에 **쓰기 및 탐색** 권한이 있는 낮은 권한의 사용자는 먼저 일치하는 패키지를 만들 수 있습니다. 해당 가져오기가 실제로 실행되는지, 선택된 패키지가 내장 모듈이 아닌지, 관련 경로를 만들거나 변경할 수 있는지, 설치된 런타임에서 모듈이 해당 경로로 확인되는지, 그리고 더 높은 권한으로 실행되는 작업이 이후 호출 때 이를 불러오는지 확인하세요. 부모 디렉터리의 쓰기 가능 메타데이터는 검토 단서일 뿐입니다. 모듈을 심거나 작업을 트리거하지 말고 스크립트와 스케줄러를 수동적으로 검사하세요.

자동화된 작업이 다른 OS 사용자 ID로 패키지를 설치하는 경우, 비공개 Python 패키지 인덱스도 또 하나의 신뢰 경계입니다. 정확한 작업 및 실행 계정을 설정된 인덱스, 선택된 패키지 이름, 그리고 낮은 권한의 사용자가 해당 작업이 실제로 설치할 패키지를 게시하거나 교체할 수 있는지와 대조해 확인하세요. 소스 배포판을 빌드하는 과정에서는 설치 프로그램의 사용자 ID로 빌드 백엔드나 레거시 `setup.py`가 실행될 수 있습니다. 설치된 패키지를 가져오는 것은 별도의 실행 경로입니다. 인덱스의 리스너, 읽을 수 있는 업로드 비밀번호 해시, 또는 패키지 파일명만으로는 이러한 실행 경로가 성립하지 않습니다. 열거 중에는 아무것도 업로드하거나 설치하지 말고 작업, 인덱스 권한 부여 및 패키지 출처를 검토하세요. [pip의 빌드 시스템 인터페이스](https://pip.pypa.io/en/stable/reference/build-system/)와 [보안 설치 지침](https://pip.pypa.io/en/stable/topics/secure-installs/)을 참조하세요.

권한이 높은 에이전트가 별도의 웹 서비스나 컨테이너에서 관리하는 작업 큐를 폴링할 수 있습니다. 신뢰도가 낮은 사용자 ID가 서비스의 작업 데이터베이스에 쓸 수 있다면, 해당 행이 실제로 에이전트에 전달되는지, 명령 작업이 에이전트의 OS 사용자 ID로 실행되는지 확인하세요. 데이터베이스 쓰기 권한, 대상 세션 또는 라우팅 키, 활성 폴링, 작업 권한 부여, 에이전트의 유효 사용자 ID를 각각 확인하세요. 컨테이너 내부의 root 권한만으로 호스트 root 권한이 성립하는 것은 아닙니다. 호스트 권한이 있는 소비자가 공격자가 제어하는 작업 데이터를 실행할 때만 경계를 넘습니다. 열거 중에는 큐를 수정하거나 작업을 전송하지 말고 프로세스, 데이터베이스 파일 및 서비스 메타데이터를 검사하세요.

반복 작업은 애플리케이션 데이터베이스의 설정 행에서 명령을 읽을 수도 있습니다. 권한이 낮은 데이터베이스 역할이 해당 행을 변경할 수 있는지, 변경 후 활성 작업이 그 행을 읽는지, 그리고 값이 더 높은 OS 사용자 ID로 실행되는 셸이나 이에 준하는 명령 실행기에 전달되는지 확인하세요. 데이터베이스 쓰기 권한이나 명령처럼 보이는 값만으로는 실행이 입증되지 않습니다. 수동 열거 중에는 행을 변경하지 말고 작업과 권한을 검사하세요.

대기열 메시지에는 코드 대신 URL이 들어 있을 수도 있습니다. 권한이 높은 소비자가 해당 URL을 가져와 응답을 Lua 또는 다른 실행 가능한 플러그인으로 로드한다면, 게시자가 정확한 교환기와 라우팅 키에 대해 권한이 있는지 확인하세요. 소비되는 큐와의 바인딩, 가져오기 및 플러그인 로드 경로, 워커의 유효 사용자 ID도 확인하세요. [RabbitMQ는 교환기를 통해 게시된 메시지를 라우팅합니다](https://www.rabbitmq.com/docs/exchanges). 브로커 리스너나 유효한 로그인 정보만으로는 이 워커에 메시지가 전달된다고 볼 수 없습니다. 캡처된 평문 브로커 자격 증명은 별도로 조사해야 할 단서입니다. 실제 패킷 캡처 접근 권한과 읽을 수 있는 트래픽이 필요하며, 이 자격 증명만으로는 게시 권한이 입증되지 않습니다. Lua 플러그인은 해당 런타임에서 API를 사용할 수 있는 경우에만 [`os.execute`](https://www.lua.org/manual/5.4/manual.html#pdf-os.execute)를 통해 셸 명령을 호출할 수 있습니다. 트래픽을 캡처하거나, 메시지를 게시하거나, 플러그인을 가져오지 않고 구성과 코드를 검토합니다.

권한이 높은 Python 서비스가 로컬 HTTP 또는 소켓 엔드포인트를 노출하는 경우, 파일 권한 때문에 수정할 수 없더라도 읽을 수 있는 스크립트에서 입력이 코드로 이어지는 경로를 확인할 수 있습니다. 실행 중인 프로세스와 유닛의 ID를 정확한 스크립트, 리스너, 경로 권한 부여, 호출자가 제어하는 필드와 대조합니다. 그런 다음 파싱과 검증을 거쳐 동적 `eval()` 또는 `exec()` 싱크에 이르기까지 해당 필드를 추적합니다. 특히 요청 텍스트로 새 f-string을 구성한 뒤 평가하면 공격자가 제공한 치환 필드가 Python 표현식으로 해석될 수 있습니다([Python `eval` 경고](https://docs.python.org/3/library/functions.html#eval); [f-string의 의미](https://docs.python.org/3/reference/lexical_analysis.html#f-strings)). `eval`이 단순히 발견되거나 루프백에 바인딩되어 있다는 사실만으로 신뢰할 수 없는 호출자가 싱크에 도달한다는 점이 입증되지는 않습니다. 열거 과정에서 테스트 페이로드를 보내지 말고 실제 데이터 흐름과 액세스 제어를 검토하세요.

해당 경로에 서명된 요청을 요구하는 경우 별도로 검토해야 합니다. 읽을 수 있는 소스 코드에서 서명 키가 명백히 작거나 예측 가능한 출력 공간을 통해 생성되고 서비스가 유효한 서명 샘플을 노출한다면, 서명이 더 이상 권한이 높은 `eval()` 싱크를 보호하지 못할 수 있습니다. 정확한 키 파생 방식과 검증기, 실행 중인 서비스의 ID와 로컬 호출자의 액세스 권한, 그리고 서명된 필드가 싱크에 도달하는지 확인하세요. Python의 [`random` 모듈](https://docs.python.org/3/library/random.html)을 가져오거나 서명 샘플이 있다는 사실만으로는 이러한 조건 중 어느 것도 입증되지 않습니다. Python은 `__builtins__`을 제한해도 [신뢰할 수 없는 `eval()` 입력에 대한 보안 경계가 되지 않는다](https://docs.python.org/3/library/functions.html#eval)고 경고합니다. 키 분석은 오프라인으로 진행하고 수동 열거 중에는 위조 요청을 제출하지 마세요.

유닛 파일과 기존 드롭인 파일이 모두 보호되어 있더라도 비어 있지만 쓰기 가능한 `/etc/systemd/system/<unit>.service.d` 디렉터리는 중요합니다. 사용자가 새 `.conf` 재정의 파일을 만들 수 있기 때문입니다. 현재 사용자 ID가 해당 디렉터리에 쓰고 검색할 수 있는지, 유닛이 로드되어 루트로 실행되는지, 데몬 재로드 후 재시작이 이루어지는지 확인하세요. 재로드 또는 재시작 권한, 타이머, 이후 부팅으로 변경 사항이 적용될 수 있습니다. 디렉터리에 쓸 수 있다는 사실만으로 변경 사항이 즉시 실행되지는 않습니다.

실행 중인 서비스의 경우 유닛의 `[Service]` 섹션에 있는 문자 그대로의 `EnvironmentFile=` 경로를 따라가세요. 이름이 `.env`로 시작하지 않는 파일도 포함됩니다. 권한이 낮은 사용자가 파일을 읽을 수 있다면 `API_TOKEN`이나 `APP_SECRET_KEY`처럼 자격 증명으로 보이는 키 이름만 나열하고, 값을 공유 로그에 출력하지 마세요. 유효한 유닛을 평가할 때는 드롭인 재정의와 선택적 `-` 접두사도 확인하세요. 읽을 수 있다는 사실은 자격 증명 노출 가능성을 시사합니다. 권한 상승이 발생하려면 해당 값이 권한이 필요한 작업에 여전히 유효해야 합니다.

### <span class="translation-source-anchor" id="privileged-processing-of-untrusted-uploads"></span>신뢰할 수 없는 업로드 파일의 권한 높은 처리

루트 권한으로 실행되는 파일 감시자는 사용자 쓰기 가능 업로드 디렉터리의 파일을 수명이 짧은 파서나 압축 해제 도구로 전달할 수 있습니다. 실행 중인 감시자의 상위 스크립트나 서비스를 따라가며 정확한 디렉터리, 파일을 배치할 수 있는 사용자, 하위 프로세스 명령과 인수, 그리고 하위 프로세스가 실행되는 사용자 ID를 확인하세요. 프로세스 스냅샷에는 감시자가 표시되더라도 업로드 사이에 실행되는 압축 해제 도구는 포착되지 않을 수 있습니다. 수동 열거 중에는 테스트 페이로드를 배치하거나 감시자를 실행하지 마세요.

구체적인 예로, 공격자가 제어하는 PFS 데이터를 Binwalk의 추출 모드(`-e`)로 처리하는 경우가 있습니다. [CVE-2022-4510](https://github.com/ReFirmLabs/binwalk/pull/617)으로 인해 PFS 추출기가 원래 디렉터리의 범위를 벗어난 곳에 파일을 쓸 수 있었으며, 여기에는 Binwalk가 나중에 불러올 수 있는 플러그인 경로도 포함됩니다. 업스트림에는 [2.3.4](https://github.com/ReFirmLabs/binwalk/releases/tag/v2.3.4)에 수정 사항이 포함되었지만, 배포판에서 백포트한 경우 표시 버전은 이전 버전으로 남아 있을 수 있습니다. 적용 여부를 판단하기 전에 설치된 패키지의 보안 상태를 확인하세요. 예를 들어 [Debian 추적기](https://security-tracker.debian.org/tracker/CVE-2022-4510)를 확인한 후 적용 여부를 판단하세요. 설치된 Binwalk 버전만으로는 권한 상승 경로가 성립한다고 볼 수 없습니다. 권한이 낮은 사용자가 제어할 수 있는 입력을 더 높은 권한의 프로세스가 실제로 추출해야 합니다.

### <span class="translation-source-anchor" id="scheduled-builds-with-local-dependencies"></span>로컬 종속성을 사용하는 예약 빌드

예약된 `cargo run`은 작업의 실행 사용자 권한으로 소스를 다시 컴파일합니다. 매니페스트에 지정된 로컬 `{ path = "..." }` 종속성과 각 종속성의 소스 및 상위 디렉터리 권한을 확인하세요. 주 크레이트만 확인해서는 안 됩니다. 권한이 낮은 사용자가 Cargo가 컴파일하는 종속성을 수정할 수 있고 예약 작업이 그 결과물을 실행한다면, 컴파일된 코드는 해당 실행 사용자 권한으로 실행될 수 있습니다. 실제로 적용되는 스케줄러 명령, 작업 디렉터리, 종속성 해결 방식, 그리고 다시 빌드되는지 여부를 확인하세요. 다른 위치에서 쓰기 가능한 Rust 소스 파일을 찾는 것은 단지 조사 단서일 뿐입니다. 수동 분류에는 매니페스트와 경로 메타데이터를 읽는 것만으로 충분합니다. [Cargo 경로 종속성 문서](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#specifying-path-dependencies)를 참조하세요.

## <span class="translation-source-anchor" id="xvfb-framebuffer-files"></span>Xvfb 프레임버퍼 파일

`Xvfb -fbdir <directory>`는 가상 화면에 `Xvfb_screen<n>`라는 이름의 메모리 매핑 파일을 사용합니다. 다른 사용자의 실행 중인 Xvfb 프로세스가 화면 파일을 현재 사용자가 읽을 수 있는 디렉터리를 지정한다면, 프레임버퍼를 통해 해당 사용자의 데스크톱 콘텐츠가 노출될 수 있습니다. 프로세스, 파일 소유권, 권한을 함께 확인하세요. 파일을 읽을 수 있다는 사실만으로 화면에 유용한 콘텐츠가 있다고 입증되지는 않습니다. 공유 열거 결과에 이미지 데이터를 복사하지 말고, 우선 경로와 메타데이터를 확인하세요. [Xvfb 매뉴얼](https://xorg.freedesktop.org/archive/X11R7.5/doc/man/man1/Xvfb.1.html)에서 `-fbdir` 동작을 설명합니다.

```bash
pgrep -a -x Xvfb
ls -l /path/from/-fbdir/Xvfb_screen*
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

1. [Linux `shmget(2)` 매뉴얼](https://man7.org/linux/man-pages/man2/shmget.2.html)
2. [Linux `ipcs(1)` 매뉴얼](https://man7.org/linux/man-pages/man1/ipcs.1.html)
3. [OpenBSD `ipcs(1)` 매뉴얼](https://man.openbsd.org/ipcs.1)
4. [Consul 에이전트 구성: 스크립트 검사](https://developer.hashicorp.com/consul/docs/reference/agent/configuration-file/general)
5. [Consul 에이전트 서비스 등록 API](https://developer.hashicorp.com/consul/api-docs/agent/service)
6. [Consul ACL 구성](https://developer.hashicorp.com/consul/docs/reference/agent/configuration-file/acl)
7. [LibreOffice 도움말: 외부 API 클라이언트를 위한 소켓 열기](https://help.libreoffice.org/latest/en-US/text/sbasic/shared/03/sf_intro.html)
8. [LibreOffice SDK: `XSystemShellExecute`](https://api.libreoffice.org/docs/idl/ref/interfacecom_1_1sun_1_1star_1_1system_1_1XSystemShellExecute.html)

{{#include ../../banners/hacktricks-training.md}}
