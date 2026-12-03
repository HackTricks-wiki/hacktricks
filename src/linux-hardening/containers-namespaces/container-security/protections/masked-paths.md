# <span class="translation-source-anchor" id="masked-paths"></span>마스킹된 경로

{{#include ../../../../banners/hacktricks-training.md}}

마스킹된 경로는 컨테이너에 특히 민감한 커널 관련 파일 시스템 위치를 숨기는 런타임 보호 기능입니다. 해당 위치 위에 바인드 마운트를 하거나 다른 방식으로 접근할 수 없게 만듭니다. OCI 런타임 사양은 `maskedPaths`를 컨테이너 내부에서 읽을 수 없어야 하는 절대 경로로 정의합니다. <sup>[[1]](#references)</sup>

이는 많은 컨테이너 탈출 및 호스트에 영향을 미치는 공격이 `/proc` 또는 `/sys` 아래의 특수 파일을 읽거나 쓰는 것에서 시작되기 때문입니다. 이러한 위치를 마스킹하면 공격자는 컨테이너 내부에서 코드를 실행할 수 있게 된 후에도 커널 제어 인터페이스의 유용한 일부에 직접 접근할 수 없습니다.

## <span class="translation-source-anchor" id="operation"></span>작동 방식

런타임은 일반적으로 다음과 같은 경로를 선택해 마스킹합니다.

- `/proc/kcore`
- `/proc/keys`
- `/proc/latency_stats`
- `/proc/timer_list`
- `/proc/sched_debug`
- `/sys/firmware`

정확한 목록은 런타임과 호스트 구성에 따라 달라집니다. 중요한 점은 호스트에는 해당 경로가 존재하더라도 컨테이너 관점에서는 접근할 수 없게 되거나 다른 대상으로 대체된다는 것입니다.

## <span class="translation-source-anchor" id="lab"></span>실습

Docker에서 제공하는 마스킹 경로 구성을 확인합니다.

```bash
docker inspect <container> | jq '.[0].HostConfig.MaskedPaths'
```

워크로드 내부에서 실제 마운트 동작을 확인합니다.

```bash
mount | grep -E '/proc|/sys'
ls -ld /proc/kcore /proc/keys /sys/firmware 2>/dev/null
```

목록에 있는 경로라고 해서 반드시 읽을 수 있는 것은 아닙니다. runc는 파일을 `/dev/null` 바인드 마운트로, 디렉터리를 읽기 전용 빈 tmpfs로 마스킹할 수 있습니다. `ls` 명령이 성공하는지만 보지 말고 정확한 마운트 지점을 확인하세요. <sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-impact"></span>보안 영향

마스킹이 주요 격리 경계를 형성하는 것은 아니지만, 악용 후 공격자가 노릴 만한 가치가 높은 대상 몇 가지를 제거합니다. 마스킹하지 않으면 침해된 컨테이너가 커널 상태를 조사하거나, 민감한 프로세스 정보 또는 키 정보를 읽거나, 애플리케이션에 노출되어서는 안 되는 procfs/sysfs 객체와 상호작용할 수 있습니다.

## <span class="translation-source-anchor" id="misconfigurations"></span>잘못된 구성

가장 흔한 실수는 편의성이나 디버깅을 위해 광범위한 경로를 마스킹 해제하는 것입니다. Podman에서는 `--security-opt unmask=ALL` 또는 특정 경로의 마스킹 해제로 나타날 수 있습니다. <sup>[[2]](#references)</sup> Kubernetes에서는 과도하게 광범위한 proc 노출이 `procMount: Unmasked` 설정으로 나타날 수 있습니다. 현재 Kubernetes에서는 이 설정에 `spec.hostUsers: false`(사용자 네임스페이스)가 필요하지만, 1.12~1.29 버전에서는 이 요구사항을 강제하지 않았습니다. <sup>[[3]](#references)</sup> 또 다른 심각한 문제는 바인드 마운트를 통해 호스트의 `/proc` 또는 `/sys`를 노출하는 것입니다. 이렇게 하면 컨테이너에서 볼 수 있는 범위를 축소한다는 개념 자체가 완전히 무력화됩니다.

## <span class="translation-source-anchor" id="abuse"></span>악용

마스킹이 부실하거나 적용되지 않은 경우, 먼저 어떤 민감한 procfs/sysfs 경로에 직접 접근할 수 있는지 확인합니다.

```bash
for p in /proc/kcore /proc/keys /proc/timer_list /sys/firmware; do
  printf "%s: " "$p"
  findmnt -M "$p" -n -o TARGET,SOURCE,FSTYPE,OPTIONS
done
mount | grep -E '/proc|/sys'  # Review the wider procfs/sysfs layout
```

마스킹되었다고 여긴 경로에 접근할 수 있다면 주의 깊게 조사합니다.

```bash
head -n 20 /proc/timer_list 2>/dev/null   # Scheduler / timer internals, useful for host fingerprinting and confirming kernel data exposure
head /proc/keys 2>/dev/null             # View-permitted key metadata, not key payloads
ls -la /sys/firmware 2>/dev/null          # Firmware / boot environment metadata; useful for host fingerprinting and low-level platform recon
zcat /proc/config.gz 2>/dev/null | head   # Kernel build configuration; useful to confirm enabled subsystems and exploit preconditions
head -n 50 /proc/sched_debug 2>/dev/null  # Scheduler and process metadata; may reveal host tasks and cgroup relationships
```

다음 명령으로 확인할 수 있는 정보:

- `/proc/timer_list`는 호스트의 타이머 및 스케줄러 데이터를 노출할 수 있습니다. 주로 정찰 수단으로 쓰이지만, 일반적으로 숨겨져 있는 커널 관련 정보를 컨테이너에서 읽을 수 있음을 확인해 줍니다.
- `/proc/keys`에는 LSM 검사에 따라 읽기 권한이 **있는** 키의 메타데이터만 표시됩니다. 키 유형과 설명은 드러날 수 있지만, 키 페이로드를 덤프하지는 않습니다. <sup>[[6]](#references)</sup>
- `/sys/firmware`는 부팅 모드, 펌웨어 인터페이스, 플랫폼 세부 정보를 파악하는 데 도움이 됩니다. 이러한 정보는 호스트 지문 식별과 워크로드가 호스트 수준의 상태를 보고 있는지 이해하는 데 유용합니다.
- `/proc/config.gz`에는 실행 중인 커널 구성이 드러날 수 있습니다. 이는 공개된 커널 익스플로잇의 전제 조건과 대조하거나 특정 기능에 접근할 수 있는 이유를 이해하는 데 유용합니다.
- `/proc/sched_debug`는 스케줄러 상태를 노출하며, PID 네임스페이스가 관련 없는 프로세스 정보를 완전히 숨길 것이라는 직관적인 예상을 무너뜨리는 경우가 많습니다.

흥미로운 결과에는 해당 파일에서 직접 내용을 읽을 수 있는 경우, 데이터가 제한된 컨테이너 뷰가 아닌 호스트에 속한다는 증거, 또는 기본적으로 흔히 마스킹되는 다른 procfs/sysfs 위치에 접근할 수 있는 경우가 포함됩니다.

### <span class="translation-source-anchor" id="mask-source-race-during-container-startup"></span>컨테이너 시작 중 마스크 소스 경쟁 상태

취약한 runc 구현에서는 파일 마스크가 컨테이너의 `/dev/null` inode에 의존합니다. 공유 마운트를 사용하는 컨테이너를 동시에 실행할 수 있는 공격자는 병렬 BuildKit 단계 등을 이용해 시작 시점의 경쟁 상태를 유발하고, runc가 `/dev/null`을 마스킹된 procfs 파일에 바인드하기 전에 이를 제거할 수 있습니다. 그러면 런타임은 누락된 **소스**를 마스크 대상이 없는 경우처럼 처리하고 해당 파일 마스크를 조용히 건너뜁니다. 이 실패는 런타임 설정 중 발생하는 경쟁 상태에 달려 있습니다. 시작 후 `/dev/null`을 제거해도 이미 설치된 마스크는 해제되지 않습니다. <sup>[[4]](#references)</sup>

제어된 테스트 후 새 컨테이너 내부에서 요청한 마스크 목록을 정확한 마운트 지점과 비교합니다. <sup>[[4]](#references)</sup> `findmnt -M`은 상위 마운트로 대체하지 않고 지정된 마운트 지점을 확인합니다. `findmnt`가 없으면 `/proc/self/mountinfo`를 확인합니다. <sup>[[5]](#references)</sup> `ls` 명령이 성공하거나 `cat` 결과가 비어 있다고 해서 마스크가 없다는 뜻은 아닙니다. <sup>[[4]](#references)</sup>

새 컨테이너의 요청된 마스크와 정확한 마운트를 비교하려면 [아래 검사](#checks)를 사용하세요.

파일 마스크가 건너뛰어지면 일반 권한 및 LSM 정책이 허용하는 경우 procfs 데이터가 노출될 수 있습니다. 이것만으로 `/proc/sys`에 쓰기 권한이 생기는 것은 **아닙니다** . 이는 별도의 [읽기 전용 경로](read-only-paths.md) 제어입니다. 바인드 마운트를 쓰기 가능한 procfs 대상으로 리디렉션할 수 있는, 이와는 별개의 `/dev/null` 심볼릭 링크 대체 문제는 [PID 네임스페이스 런타임 경쟁 상태](namespaces/pid-namespace.md#maskedpaths-race-to-host-procfs) 항목에서 다룹니다. <sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="checks"></span>검사

이 검사의 목적은 런타임이 의도적으로 숨긴 경로가 무엇인지, 그리고 현재 워크로드가 커널에 노출되는 파일시스템의 축소된 뷰를 여전히 보는지 확인하는 것입니다.

```bash
docker inspect <container> | jq '.[0].HostConfig.MaskedPaths'   # Runtime-declared masked paths
mount | grep -E '/proc|/sys'                                    # Actual procfs/sysfs mount layout
for p in /proc/kcore /proc/keys /proc/timer_list /sys/firmware; do
  printf "%s: " "$p"
  findmnt -M "$p" -n -o TARGET,SOURCE,FSTYPE,OPTIONS
done
```

마스킹된 파일이 여전히 존재할 수 있고 읽기 결과로 `/dev/null`에서 빈 내용이 반환될 수 있으므로 정확한 마운트 검사를 사용하세요. 마운트 지점이 없으면 조사해야 하지만, 그것만으로 호스트 데이터를 읽을 수 있다는 증거가 되지는 않습니다. <sup>[[4]](#references)[[5]](#references)</sup>

여기서 주목할 점:

- 강화된 런타임에서는 마스킹된 경로 목록이 긴 것이 일반적입니다.
- 민감한 procfs 항목의 마스킹이 누락됐다면 더 자세히 조사해야 합니다.
- 민감한 경로에 접근할 수 있고 컨테이너에 강력한 기능이나 광범위한 마운트 권한까지 있다면 노출의 영향이 더 커집니다.

## <span class="translation-source-anchor" id="runtime-defaults"></span>런타임 기본값

| 런타임 / 플랫폼 | 기본 상태 | 기본 동작 | 흔히 사용되는 수동 완화 방법 |
| --- | --- | --- | --- |
| Docker Engine | 기본적으로 활성화됨 | Docker는 기본 마스킹 경로 목록을 정의합니다. | 호스트의 proc/sys 마운트를 노출하거나 `--privileged`를 사용합니다. |
| Podman | 기본적으로 활성화됨 | 수동으로 마스킹을 해제하지 않는 한 Podman은 기본 마스킹 경로를 적용합니다. | `--security-opt unmask=ALL`, 특정 경로의 마스킹 해제, `--privileged` |
| Kubernetes | 런타임 기본값을 상속함 | Pod 설정으로 proc 노출을 완화하지 않는 한 기본 런타임의 마스킹 동작을 사용합니다. | `procMount: Unmasked`(현재 릴리스에서는 `hostUsers: false` 필요), 권한이 높은 워크로드 구성, 광범위한 호스트 마운트 |
| Kubernetes에서의 containerd / CRI-O | 런타임 기본값 | 일반적으로 재정의되지 않는 한 OCI/런타임 마스킹 경로를 적용합니다. | 런타임 설정을 직접 변경하거나 Kubernetes의 동일한 완화 경로를 사용합니다. |

마스킹 경로는 일반적으로 기본 설정에 포함되어 있습니다. 운영상의 주된 문제는 런타임에서 해당 경로가 누락되는 것이 아니라, 의도적으로 마스킹을 해제하거나 보호 기능을 무력화하는 호스트 바인드 마운트입니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Open Container Initiative - Linux 컨테이너 구성: 마스킹된 경로](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#masked-paths)
- [2] [Podman 문서 - `podman run` 보안 옵션](https://docs.podman.io/en/latest/markdown/podman-run.1.html#security-opt-option)
- [3] [Kubernetes 문서 - ProcMount](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-proc-mount-type-for-a-container)
- [4] [runc 자문: 마스킹된 경로 마운트 소스 경쟁 상태](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2)
- [5] [findmnt(8) 매뉴얼](https://man7.org/linux/man-pages/man8/findmnt.8.html)
- [6] [keyrings(7) 매뉴얼](https://man7.org/linux/man-pages/man7/keyrings.7.html)

{{#include ../../../../banners/hacktricks-training.md}}
