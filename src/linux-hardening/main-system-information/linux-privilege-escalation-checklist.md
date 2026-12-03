# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>리눅스 권한 상승 체크리스트

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>체크리스트 - 리눅스 권한 상승



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linux 로컬 권한 상승 벡터를 찾는 데 가장 좋은 도구:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[시스템 정보](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] **운영체제 정보** 확인
- [ ] [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) 확인: **쓰기 가능한 디렉터리**가 있는가?
- [ ] [**환경 변수**](../linux-basics/linux-privilege-escalation/index.html#env-info) 확인: 민감한 정보가 있는가?
- [ ] [**커널 익스플로잇**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) 검색: **스크립트 사용** (DirtyCow?)
- [ ] 커널 PoC를 실행하기 전에 `uname -r`만 확인하지 말고 **실제 사전 요구 사항**을 검증하세요. 아키텍처, 필요한 `CONFIG_*` 옵션/모듈, 네임스페이스 생성 여부와 활성화된 완화책을 확인합니다. 예를 들어 `unshare -Urn true`로 사용자/네트워크 네임스페이스를 사용할 수 있는지 테스트하세요. 최신 netfilter 익스플로잇에는 `CONFIG_USER_NS`, 권한 없는 사용자 네임스페이스 및 `CONFIG_NF_TABLES`가 필요할 수 있습니다.<sup>[[3]](#references)</sup>
- [ ] [**sudo 버전**이 취약한지](../linux-basics/linux-privilege-escalation/index.html#sudo-version) **확인**
- [ ] [**Dmesg** 서명 확인 실패](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] [**커널 모듈 및 모듈 로딩 설정 오류**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations) 검토: `insmod`, `modinfo`, `lsmod`, `dmesg`, 서명 강제 적용 및 `modules_disabled`.
- [ ] 헬퍼 경로를 수정하거나 트리거할 수 있는 경우 [**kernel.modprobe / modprobe_path 악용 경로**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) 확인
- [ ] [**쓰기 가능한 /lib/modules 경로**](kernel-modules-and-modprobe.md#writable-libmodules-review) 확인. 쓰기 가능한 `.ko*` 파일 및 `modules.*` 메타데이터도 포함합니다.
- [ ] 추가 시스템 정보 수집([날짜, 시스템 통계, CPU 정보, 프린터](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [추가 방어 기능 열거](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[드라이브](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **마운트된 드라이브** 나열
- [ ] **마운트되지 않은 드라이브가 있는가?**
- [ ] **fstab에 인증 정보가 있는가?**

### <span class="translation-source-anchor" id="installed-software"></span>[**설치된 소프트웨어**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **유용한 소프트웨어가**[ **설치되어 있는지**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **확인**
- [ ] **확인** [**취약한 소프트웨어**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **설치 여부**
- [ ] Debian/Ubuntu에서 **needrestart 인터프리터 검사**가 설치/활성화되어 있는지 확인하세요: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. 취약한 빌드는 공격자가 제어하는 `PYTHONPATH`/`RUBYLIB`를 재사용하거나, `/proc/<pid>/exe`와 경쟁하거나, APT 또는 `unattended-upgrades`가 needrestart를 root로 실행할 때 공격자가 제어하는 Perl 경로를 검사하여 권한 경계를 넘었습니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[프로세스](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] **알 수 없는 소프트웨어가 실행 중**인가요?
- [ ] 소프트웨어가 **필요 이상의 권한으로 실행 중**인가요?
- [ ] **실행 중인 프로세스의 익스플로잇**을 검색하세요(특히 현재 실행 중인 버전).
- [ ] 실행 중인 프로세스의 **바이너리를 수정**할 수 있나요?
- [ ] **프로세스를 모니터링**하여 주목할 만한 프로세스가 자주 실행되는지 확인하세요.
- [ ] 비밀번호가 저장되어 있을 수 있는 흥미로운 **프로세스 메모리**를 **읽을** 수 있나요?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[예약/Cron 작업?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] cron에 의해 [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)가 수정되고 있으며, 해당 경로에 **쓸** 수 있나요?
- [ ] cron 작업에 [**와일드카드** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)가 있나요?
- [ ] [**수정 가능한 스크립트** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)가 **실행**되거나 **수정 가능한 폴더** 안에 있나요?
- [ ] 어떤 **스크립트**가 [**매우 자주** **실행**될](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) 수 있거나 실행되고 있나요? (매 1분, 2분 또는 5분마다)

### <span class="translation-source-anchor" id="services"></span>[서비스](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] **쓰기 가능한 .service** 파일이 있나요?
- [ ] **서비스**가 실행하는 **쓰기 가능한 바이너리**가 있나요?
- [ ] root 유닛에서 참조하는 쓰기 가능한 **헬퍼, 설정 또는 환경 파일**이 있나요(`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? `systemctl cat <unit>`을 사용해 병합된 유닛을 검사하고 [서비스/소켓 파일 악용](../interesting-files-permissions/write-to-root.md)을 검토하세요.
- [ ] 필요 시 실행되는 권한 상승 워크플로가 더 낮은 권한의 쓰기 가능한 디렉터리에서 헬퍼를 실행하나요? 헬퍼와 그 상위 디렉터리 모두 [사용자가 수정할 수 있는 경로의 root 실행](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries) 여부를 확인하세요. 짧게 실행되는 헬퍼는 워크플로가 실행되는 동안에만 표시될 수 있습니다.
- [ ] **systemd PATH에 쓰기 가능한 폴더**가 있나요?
- [ ] `/etc/systemd/system/<unit>.d/*.conf`에 `ExecStart`/`User`를 재정의할 수 있는 **쓰기 가능한 systemd 유닛 드롭인 파일**이 있나요?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[타이머](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] **쓰기 가능한 타이머**가 있나요?

### <span class="translation-source-anchor" id="sockets"></span>[소켓](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] **쓰기 가능한 .socket** 파일이 있나요?
- [ ] **어떤 소켓과도 통신**할 수 있나요?
- [ ] 흥미로운 정보가 있는 **HTTP 소켓**이 있나요?
- [ ] [**컨테이너 런타임 또는 노드 에이전트 API**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md)에 액세스할 수 있나요? 예를 들어 `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` 또는 kubelet 엔드포인트가 있나요? 일반적으로 사용하는 CLI가 없어도 원시 HTTP/gRPC API를 테스트하세요.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] **어떤 D-Bus와도 통신**할 수 있나요?

### <span class="translation-source-anchor" id="network"></span>[네트워크](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] 현재 위치를 파악할 수 있도록 네트워크를 열거하세요
- [ ] 시스템 내부에서 셸을 얻은 뒤 **이전에 액세스할 수 없었던 열린 포트**가 있나요?
- [ ] `tcpdump`를 사용해 **트래픽을 스니핑**할 수 있나요?

### <span class="translation-source-anchor" id="users"></span>[사용자](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] 일반 사용자/그룹 **열거**
- [ ] **UID가 매우 큰 값**인가요? **시스템**이 **취약**한가요?
- [ ] 속한 [**그룹을 이용해 권한을 상승**](../user-information/interesting-groups-linux-pe/index.html)할 수 있나요?
- [ ] **클립보드** 데이터가 있나요?
- [ ] 비밀번호 정책은요?
- [ ] 이전에 발견한 **알려진 비밀번호**를 모두 **사용해** 가능한 각 **사용자**로 로그인해 보세요. 비밀번호 없이도 로그인을 시도하세요. **각각**

### <span class="translation-source-anchor" id="writable-path"></span>[쓰기 가능한 PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] PATH에 있는 폴더에 대한 **쓰기 권한**이 있다면 권한을 상승시킬 수 있습니다.

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[sudo 및 SUID 명령](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] **sudo로 임의의 명령을 실행**할 수 있나요? 이를 사용해 root 권한으로 무엇이든 읽거나, 쓰거나, 실행할 수 있나요? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] `sudo -l`에서 `sudoedit`이 허용된다면, 취약한 버전(`sudo -V` < 1.9.12p2)에서 `SUDO_EDITOR`/`VISUAL`/`EDITOR`를 통한 **sudoedit 인수 주입** (CVE-2023-22809)으로 임의의 파일을 편집할 수 있는지 확인하세요. 예: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] **악용 가능한 SUID 바이너리**가 있나요? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] 다음과 같은 질문인가요? [**sudo** 명령은 **경로**로 **제한**되나요? 제한을 **우회**할 수 있나요](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**경로가 지정되지 않은 Sudo/SUID 바이너리**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**경로를 지정하는 SUID 바이너리**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? 우회
- [ ] [**LD_PRELOAD 취약점**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] 쓰기 가능한 폴더에 [**SUID 바이너리의 .so 라이브러리 누락**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection)이 있나요?
- [ ] [**SUID RPATH/RUNPATH 또는 쓰기 가능한 라이브러리 경로**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)가 있나요?
- [ ] [**사용 가능한 SUDO 토큰**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)이 있나요? [**SUDO 토큰을 생성**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)할 수 있나요?
- [ ] [**sudoers 파일을 읽거나 수정**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)할 수 있나요?
- [ ] [**/etc/ld.so.conf.d/를 수정**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)할 수 있나요?
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas) 명령

### <span class="translation-source-anchor" id="capabilities"></span>[기능](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] 예상치 못한 **기능**을 가진 바이너리가 있나요?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] 예상치 못한 **ACL**이 설정된 파일이 있나요?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[열려 있는 셸 세션](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **화면**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**OpenSSL 예측 가능한 PRNG - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**SSH에서 흥미로운 설정 값**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[흥미로운 파일](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **프로필 파일** - 민감한 데이터를 읽을 수 있나요? 권한 상승에 활용하도록 쓸 수 있나요?
- [ ] **passwd/shadow 파일** - 민감한 데이터를 읽을 수 있나요? 권한 상승에 활용하도록 쓸 수 있나요?
- [ ] 민감한 데이터를 찾기 위해 **흔히 주목할 만한 폴더 확인**
- [ ] **이상한 위치에 있거나 소유한 파일** , 실행 파일에 접근하거나 수정할 수 있음
- [ ] 최근 몇 분 안에 **수정됨**
- [ ] **SQLite DB 파일**
- [ ] **숨김 파일**
- [ ] **PATH에 있는 스크립트/바이너리**
- [ ] **웹 파일** (비밀번호?)
- [ ] **백업**?
- [ ] **비밀번호가 포함된 것으로 알려진 파일**: **Linpeas** 및 **LaZagne** 사용
- [ ] **일반 검색**

### <span class="translation-source-anchor" id="writable-files"></span>[**쓰기 가능한 파일**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] 임의의 명령을 실행하도록 **Python 라이브러리를 수정**할 수 있나요?
- [ ] **로그 파일을 수정**할 수 있나요? **Logtotten** 익스플로잇
- [ ] **/etc/sysconfig/network-scripts/를 수정**할 수 있나요? CentOS/Red Hat 익스플로잇
- [ ] [**ini, int.d, systemd 또는 rc.d 파일에 쓸 수**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d) 있나요?

### <span class="translation-source-anchor" id="other-tricks"></span>[**기타 요령**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] [**NFS를 악용해 권한을 상승**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)할 수 있나요?
- [ ] [**제한된 셸에서 벗어나야**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells) 하나요?



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Sudo 권고: sudoedit를 이용한 임의 파일 편집](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle Linux 문서: systemd 드롭인 구성](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: CVE-2024-1086 익스플로잇 요구 사항 및 연구](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys 보안 권고: needrestart의 LPE](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
