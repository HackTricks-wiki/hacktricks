# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>파일 무결성 모니터링

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>기준선

기준선은 시스템의 특정 부분을 스냅샷으로 기록하여 **향후 상태와 비교하고 변경 사항을 파악**하는 것입니다.

예를 들어 파일 시스템의 각 파일 해시를 계산해 저장하면 어떤 파일이 수정되었는지 확인할 수 있습니다.\
사용자 계정, 실행 중인 프로세스와 서비스, 그 밖에 자주 또는 전혀 변경되지 않아야 하는 항목에도 같은 방법을 적용할 수 있습니다.

**유용한 기준선**은 일반적으로 다이제스트만 저장하지 않습니다. 권한, 소유자, 그룹, 타임스탬프, inode, 심볼릭 링크 대상, ACL, 선택된 확장 속성도 추적할 가치가 있습니다.<sup>[[4]](#references)</sup> 공격자 추적 관점에서 보면, 이를 통해 콘텐츠 해시가 가장 먼저 바뀌지 않는 경우에도 **권한만 조작하는 행위**, **원자적 파일 교체**, **수정된 서비스/유닛 파일을 통한 지속성 확보**를 탐지할 수 있습니다.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>파일 무결성 모니터링

파일 무결성 모니터링(FIM)은 파일의 변경 사항을 추적하여 IT 환경과 데이터를 보호하는 핵심 보안 기법입니다. 일반적으로 다음을 결합합니다.<sup>[[1]](#references)[[3]](#references)</sup>

1. **기준선 비교:** 향후 비교를 위해 메타데이터와 암호화 체크섬(가능하면 `SHA-256` 이상)을 저장합니다.
2. **실시간 알림:** OS 기본 파일 이벤트를 구독하여 **어떤 파일이 언제 변경되었는지, 가능하면 어떤 프로세스/사용자가 파일을 건드렸는지** 파악합니다.
3. **정기 재검사:** 재부팅, 이벤트 누락, 에이전트 중단 또는 의도적인 포렌식 회피 활동이 발생한 후 신뢰도를 다시 확보합니다.

위협 헌팅에서는 다음과 같은 **가치가 높은 경로**에 초점을 맞출 때 FIM이 대체로 더 유용합니다.

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd` 유닛, cron 경로, SSH 자료, PAM 모듈, 웹 루트
- Windows 지속성 위치, 서비스 바이너리, 예약된 작업 파일, 시작 폴더
- 컨테이너의 쓰기 가능 계층과 바인드 마운트된 비밀 정보/구성

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>실시간 백엔드와 사각지대

### <span class="translation-source-anchor" id="linux"></span>리눅스

수집 백엔드가 중요합니다.<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: 쉽고 널리 사용되지만, 감시 한도를 초과할 수 있고 일부 예외 상황을 놓칩니다.
- **`auditd` / 감사 프레임워크**: **누가 파일을 변경했는지** (로그인 UID, 프로세스 ID, 프로세스 이름)를 알아야 할 때 더 적합합니다.
- **`eBPF` / `kprobes`**: 최신 FIM 스택에서 이벤트 정보를 보강하고 일반적인 `inotify` 배포의 운영상 부담을 줄이는 데 사용하는 새로운 옵션입니다.

몇 가지 실무상 주의 사항입니다.<sup>[[1]](#references)[[5]](#references)</sup>

- 프로그램이 `write temp -> rename`로 파일을 **교체**하면 파일 자체를 감시하는 것이 더는 유용하지 않을 수 있습니다. 파일뿐 아니라 **상위 디렉터리를 감시하세요**.
- `inotify` 기반 수집기는 **대규모 디렉터리 트리**, **하드 링크 작업**에서 또는 **감시 중인 파일이 삭제된** 후 이벤트를 놓치거나 성능이 저하될 수 있습니다.
- 재귀 감시 집합이 매우 크면 `fs.inotify.max_user_watches`, `max_user_instances` 또는 `max_queued_events` 값이 너무 낮을 때 아무런 경고 없이 실패할 수 있습니다.
- `inotify` 기반 모니터링에서는 원격 변경 사항이 보고되지 않으므로 네트워크 파일 시스템이 감시 사각지대가 됩니다.

AIDE를 사용한 기준선 설정 및 검증 예시:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

공격자의 지속성 확보 경로에 초점을 맞춘 `osquery` FIM 구성 예시:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

경로 수준 변경 사항만이 아니라 **프로세스 귀속 정보**가 필요하다면 `osquery` `process_file_events` 또는 Wazuh `whodata` 모드와 같은 감사 기반 원격 측정을 사용하는 것이 좋습니다.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: 시스템 호출 원격 측정은 FIM이 아닙니다

최신 Linux에서 `openat(2)`, `write(2)` 또는 다른 시스템 호출 진입점을 감시하는 것은 **그 결과로 발생하는 파일 시스템 작업을 모니터링하는 것과 같지 않습니다**. 2025년 **Curing** 개념 증명은 `io_uring`을 통해 파일 및 네트워크 요청을 대기열에 넣었습니다. 따라서 해당 작업별 시스템 호출 진입점에만 연결된 제품이나 정책은 프로세스 원격 측정 정보를 놓쳤습니다. 같은 테스트에서 경로 범위가 지정된 FIM 구성 요소는 파일 수정 사항을 계속 감지했습니다. 이는 **후크 배치로 인한 사각지대**이지, 권한 우회나 모든 FIM 백엔드를 무력화하는 방법은 아닙니다.<sup>[[10]](#references)</sup>

센서를 검증할 때는 일반 `write`, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, 원자적 교체, `io_uring` 등 여러 경로를 통해 동일한 카나리 파일을 수정하세요. 최종 해시 변경이 감지되는지만 확인하지 말고, 이벤트에 해당 프로세스, 컨테이너/cgroup, 네임스페이스에서 보이는 경로, inode 및 이름 변경 쌍이 보존되는지도 확인하세요. 실시간 이벤트가 누락된 뒤 주기적 검사에서 불일치가 발견되면, 이를 일상적인 미확인 변경이 아니라 **원격 측정 손실**로 처리해야 합니다.<sup>[[10]](#references)[[11]](#references)</sup>

eBPF 기반 모니터링에서는 시스템 호출 진입점 프로브 목록보다 일반적인 커널 적용 지점을 사용하는 것이 좋습니다. 예를 들어 Tetragon의 파일 접근 정책은 `security_file_permission`을 사용해 일반 I/O, `sendfile`, `copy_file_range`, AIO 및 `io_uring`을 처리하고, 메모리 매핑은 `security_mmap_file`로, 크기 변경은 `security_path_truncate`로 별도 처리합니다. 이는 하나의 후크만으로 완전한 적용 범위를 확보하기 어려운 이유도 보여 줍니다.<sup>[[11]](#references)</sup>

### Windows

Windows에서는 **변경 저널**과 **신호가 뚜렷한 프로세스/파일 원격 측정**을 결합하면 FIM의 효과가 더 좋아집니다:<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN 저널**은 볼륨별 파일 변경 사항을 지속적으로 기록합니다.
- **Sysmon 이벤트 ID 11**은 파일 생성/덮어쓰기를 감지하는 데 유용합니다.
- **Sysmon 이벤트 ID 2**는 **타임스탬프 변조**를 탐지하는 데 도움이 됩니다.
- **Sysmon 이벤트 ID 15**는 `Zone.Identifier` 또는 숨겨진 페이로드 스트림과 같은 **명명된 대체 데이터 스트림(ADS)** 을 감지하는 데 유용합니다.

USN 빠른 1차 분석 예시:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

**타임스탬프 조작**, **ADS 악용** 및 **USN 변조**와 관련한 더 자세한 포렌식 회피 아이디어는 [포렌식 회피 기법](anti-forensic-techniques.md)을 참조하세요.

### <span class="translation-source-anchor" id="containers"></span>컨테이너

컨테이너 FIM은 실제 쓰기 경로를 놓치는 경우가 많습니다. Docker `overlay2`에서는 컨테이너 파일 시스템이 읽기 전용 이미지 `lowerdir` 계층과 쓰기 가능한 **upper layer** (`upperdir`/`diff`)를 결합하며, 이미지 파일에 쓰면 해당 파일이 이 상위 계층으로 복사됩니다.<sup>[[8]](#references)</sup> 따라서:

- 수명이 짧은 컨테이너 **내부**의 경로만 모니터링하면 컨테이너를 다시 만들었을 때 변경 사항을 놓칠 수 있습니다.
- 쓰기 가능한 계층을 뒷받침하는 **호스트 경로**나 관련 바인드 마운트 볼륨을 모니터링하는 편이 더 유용한 경우가 많습니다.
- 이미지 계층의 FIM은 실행 중인 컨테이너 파일 시스템의 FIM과 다릅니다.

조사 중 스냅샷을 비교하는 방법은 [Docker 컨테이너 및 이미지 수정 분석](docker-forensics.md#container-modification)을 참조하세요.

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>공격자 관점의 헌팅 참고 사항

- 바이너리만큼 꼼꼼하게 **서비스 정의**와 **작업 스케줄러**도 추적하세요. 공격자는 `/bin/sshd`에 패치를 적용하기보다 유닛 파일, cron 항목 또는 작업 XML을 수정해 지속성을 확보하는 경우가 많습니다.
- 콘텐츠 해시만으로는 충분하지 않습니다. 많은 침해는 먼저 **소유자/모드/xattr/ACL 변동**으로 나타납니다.
- 지속적인 침입이 의심된다면 두 가지를 모두 수행하세요. 새로운 활동을 포착하기 위한 **실시간 FIM**과 신뢰할 수 있는 미디어를 이용한 **오프라인 기준선 비교**입니다.
- 공격자가 루트 권한을 얻었거나 커널을 실행할 수 있다면 FIM 에이전트와 해당 데이터베이스를 신뢰할 수 없는 것으로 취급하세요. 가능한 경우 로그와 기준선을 원격으로 저장하거나 읽기 전용 미디어에 보관하세요.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>도구

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh 파일 무결성 모니터링 / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Elastic Auditbeat 파일 무결성 모듈](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [osquery를 이용한 파일 무결성 모니터링](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Linux 추적: 파일 무결성 모니터링 활용 사례(Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh 파일 무결성 모니터링(Syscheck 및 whodata 모드)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDE 매뉴얼 버전 0.16.2](https://aide.github.io/doc/)
- [5] [inotify(7) Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFS 스토리지 드라이버](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Wazuh FIM 고급 설정](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring 루트킷이 Linux 보안 도구를 우회하는 방법(ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [파일 이름 액세스: 동기식, 비동기식, 매핑 및 잘림 경로 처리(Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
