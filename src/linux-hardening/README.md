# <span class="translation-source-anchor" id="linux-hardening"></span>Linux 보안 강화

{{#include ../banners/hacktricks-training.md}}

이 섹션에서는 Linux 호스트를 조사하고, 권한 경계를 파악하며, 로컬 액세스를 제한하는 제어 기능을 검토합니다. 일반적인 평가를 위해 [Linux 기본 사항](linux-basics/README.md)과 [권한 상승 체크리스트](main-system-information/linux-privilege-escalation-checklist.md)부터 살펴본 다음, 아래에서 관련 주제를 확인하세요.

- [Linux 기본 사항](linux-basics/README.md): 권한 상승 방법론, 유용한 명령어, 환경 변수 및 제한 우회.
- [주요 시스템 정보](main-system-information/README.md): 커널, 모듈, sudo, 파일 시스템 동작, 격리 환경 및 권한 상승 체크리스트.
- [사용자 정보](user-information/README.md): Linux 사용자 ID, 그룹, SSH 에이전트 전달 및 Active Directory 통합.
- [주요 파일 및 권한](interesting-files-permissions/README.md): 쓰기 가능한 경로, 기능, SUID 동작, NFS, 와일드카드 확장 및 SELinux.
- [네트워크 정보](network-information/README.md): 로컬 서비스, 소켓 및 네트워크 관련 악용 사례.
- [소프트웨어 정보](software-information/README.md): 인증 모듈 및 애플리케이션별 공격 표면.
- [프로세스, crontab, systemd 및 D-Bus](processes-crontab-systemd-dbus/README.md): 예약 실행 및 프로세스 간 통신.
- [컨테이너 및 네임스페이스](containers-namespaces/README.md): 런타임, 격리 경계 및 컨테이너 보안 강화.
- [AppArmor 정책 제어 파일 악용](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): 권한이 높은 헬퍼가 로컬 사용자가 연 AppArmor 제어 파일에 쓸 수 있는지 평가합니다.
- [침해 후 활동](post-exploitation/README.md): 자격 증명 탐색, 지속성 확보 및 호스트 수준의 후속 기법.

영향을 받는 커널에서는 권한이 없는 사용자가 AppArmor securityfs 정책 제어 파일을 열 수 있지만, 직접 쓰기는 거부될 수 있습니다. 권한이 높은 헬퍼가 해당 파일을 표준 출력으로 상속하면, 헬퍼의 쓰기 작업으로 로드된 정책을 변경할 수 있습니다. 이는 취약한 컨테이너 프로필을 찾는 것과는 별개의 로컬 공격 경로입니다. 테스트하기 전에 공급업체의 커널 및 헬퍼 수정 사항을 확인하세요.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>사고 대응

실행 중인 호스트의 데이터 수집, 파일 시스템 증거 및 시스템 호출 추적 분류에는 [Linux 포렌식](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task)을 사용하세요. 해당 문서의 [eBPF 원격 측정 및 루트킷 탐지](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) 섹션에서는 BPF 프로그램과 맵을 다룹니다. syslog, 저널, auditd, 명령 기록 및 USB 이벤트 기록은 [Linux 로그 분석](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files)을 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Qualys CrackArmor 기술 권고](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu CrackArmor 취약점 기술 자료](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
