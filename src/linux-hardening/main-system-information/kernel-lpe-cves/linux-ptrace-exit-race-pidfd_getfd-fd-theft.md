# <span class="translation-source-anchor" id="linux-ptrace-exit-race-pidfd_getfd-fd-theft"></span>Linux ptrace 종료 경쟁 `pidfd_getfd()` FD 탈취

{{#include ../../../banners/hacktricks-training.md}}

유용한 **Linux 커널 권한 상승 패턴**은 **ptrace 권한 부여 버그**를 악용해 권한이 있는 프로세스에서 **파일 디스크립터를 탈취**하는 것입니다.

Qualys의 `__ptrace_may_access()` 사례 연구(CVE-2026-46333)에서 공격자는 **종료 중이거나 자격 증명을 낮추는 권한 있는 프로세스와 경쟁 조건을 일으키고** , `pidfd_getfd()`를 사용해 FD를 복제하여 공격자 프로세스에 가져옵니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="core-idea"></span>핵심 아이디어

`pidfd_getfd()`는 다른 프로세스의 파일 디스크립터를 복제하지만, 먼저 대상에 대해 ptrace 방식의 권한을 확인합니다.<sup>[[3]](#references)</sup> **정리 중인 구간**에 권한이 잘못 부여되면 권한 없는 공격자도 다음 항목을 복사할 수 있습니다.

- 권한 있는 도우미 프로세스가 이미 연 **민감한 파일**의 FD
- 이미 root 권한으로 인증된 **IPC 채널**의 FD

이렇게 하면 커널 측 권한 부여 버그가 매우 실용적인 사용자 공간 공격 수단으로 바뀝니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-the-primitive-is-dangerous"></span>이 공격 수단이 위험한 이유

이 공격에는 권한 있는 도우미 프로세스 자체의 버그가 **필요하지 않습니다** . 도우미 프로세스가 잠시라도 가치 있는 항목을 보유하기만 하면 됩니다.

- `/etc/shadow`
- `/etc/ssh/*_key`
- 권한 있는 D-Bus / systemd 연결
- 이미 열려 있는 그 밖의 비밀 정보 또는 권한이 부여된 채널

복제본을 공격자 프로세스에 넣으면 원본과 동일한 열린 파일 설명을 참조합니다. 따라서 이후의 읽기나 IPC 요청은 원래 경로명을 다시 열거나 새 인증 절차를 시작하는 대신 이미 열린 FD를 사용합니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-pattern"></span>악용 패턴

1. 민감한 파일을 열거나 유용한 IPC 연결을 유지하는 **setuid / setgid / 파일 capability 바이너리** 또는 **root 데몬**을 찾습니다.<sup>[[2]](#references)</sup>
2. 대상 경로에 적용되는 ptrace 정책 검사를 통과할 관계를 확보합니다(예를 들어, YAMA 설정이 허용적인 환경에서 생성된 권한 있는 자식 프로세스의 **부모**가 되는 방법).<sup>[[2]](#references)[[4]](#references)</sup>
3. 프로세스가 **종료 중이거나**, **자격 증명을 낮추거나**, 또는 ptrace 접근이 더 이상 허용되지 않아야 하는 상태로 진입하는 순간을 노려 경쟁 조건을 일으킵니다.<sup>[[2]](#references)</sup>
4. 좁은 권한 부여 구간에 `pidfd_open()` + `pidfd_getfd()`를 사용해 대상 FD를 복제합니다.<sup>[[2]](#references)[[3]](#references)[[5]](#references)</sup>
5. 권한 없는 컨텍스트에서 탈취한 FD를 재사용합니다.<sup>[[2]](#references)</sup>
   - 권한 있는 파일 디스크립터에서 비밀 정보를 `read()`로 읽기
   - 탈취한 인증된 IPC 채널을 통해 요청을 보내 **root 측 작업**을 수행하게 하기

최소 공격 수단의 형태입니다.<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

```c
int p = pidfd_open(victim_pid, 0);
int stolen = pidfd_getfd(p, victim_fd, 0);
/* use stolen with read()/write()/sendmsg()/ioctl() depending on target */
```

## <span class="translation-source-anchor" id="practical-targets-to-audit"></span>실제 점검 대상

잠깐이라도 다음 중 하나를 수행하는 바이너리와 데몬을 우선적으로 점검하세요.<sup>[[1]](#references)[[2]](#references)</sup>

- 권한 전환이 완료되기 전에 root 전용 파일 열기
- **시스템 버스**에 연결하고 이미 권한이 부여된 채널 유지
- 도우미 경계 너머로 권한이 있는 FD 전달
- `do_exit()`에 인접한 종료 처리 중 보안에 민감한 작업 수행

유력한 조사 후보:<sup>[[1]](#references)</sup>

- 비밀번호 / 계정 관리 도우미
- SSH 도우미
- PolicyKit / D-Bus를 통해 중개되는 도우미
- D-Bus 메서드를 노출하는 root 데스크톱 데몬

## <span class="translation-source-anchor" id="yama-as-an-exploit-gate"></span>익스플로잇 차단 장치로서의 YAMA

`kernel.yama.ptrace_scope`는 ptrace 계열 악용을 실질적으로 막는 주요 장벽입니다:<sup>[[3]](#references)[[4]](#references)</sup>

- `0`: 기존의 동일 UID ptrace 동작
- `1`: 일반적으로 부모 프로세스의 자식 프로세스 추적을 허용하므로, 일부 공개 익스플로잇 경로를 계속 사용할 수 있습니다
- `2`: attach 방식의 접근에는 `CAP_SYS_PTRACE`가 필요하며, 이 경로에서 권한 없는 사용자의 `pidfd_getfd()` 악용을 차단합니다
- `3`: 재부팅할 때까지 ptrace attach를 완전히 비활성화합니다

이 기법에서는 권한 없는 사용자에게 `-EPERM`을 반환해 공개된 `pidfd_getfd()` 익스플로잇 경로를 차단하므로, `ptrace_scope=2`는 강력한 **임시 완화책**입니다.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="detection--review-ideas"></span>탐지 / 검토 아이디어

권한이 있는 Linux 소프트웨어를 감사할 때 다음 조합을 살펴보세요:

- **권한이 있는 자식 프로세스** + **공격자가 제어하는 부모 프로세스**.<sup>[[2]](#references)[[4]](#references)</sup>
- **가치 있는 열린 파일**에 대한 일시적 접근
- **인증된 D-Bus/systemd 채널**에 대한 일시적 접근.<sup>[[2]](#references)</sup>
- 기존 `ptrace(2)` 외부에서 **ptrace 방식의 권한 부여**를 재사용하는 보안 결정
- 기존 권한 보유 FD를 **복제, 상속 또는 다시 내보낼** 수 있는 커널 API

커널을 감사할 때는 **태스크 종료 처리** 중 **ptrace와 동등한 권한 부여**를 수행하는 모든 경로를 고위험으로 간주하세요. 특히 성공 시 `task->files` 또는 이미 권한이 부여된 다른 프로세스 리소스에 직접 접근할 수 있다면 더욱 그렇습니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [CVE-2026-46333: Linux 커널 ptrace 경로의 로컬 루트 권한 상승 및 자격 증명 노출 (Qualys)](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path)
- [2] [Qualys 보안 권고 TXT](https://cdn2.qualys.com/advisory/2026/05/20/cve-2026-46333-ptrace.txt)
- [3] [pidfd_getfd(2) 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [4] [Linux 커널 Yama 문서](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- [5] [pidfd_open(2) 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

{{#include ../../../banners/hacktricks-training.md}}
