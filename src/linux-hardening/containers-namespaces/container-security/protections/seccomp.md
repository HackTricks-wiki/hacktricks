# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요

**seccomp**는 커널이 프로세스가 호출할 수 있는 시스템 호출에 필터를 적용하도록 하는 메커니즘입니다. 컨테이너 환경에서 seccomp는 일반적으로 필터 모드로 사용됩니다. 따라서 프로세스가 막연하게 "제한됨"으로 표시되는 데 그치지 않고, 구체적인 시스템 호출 정책의 적용을 받습니다. 이는 많은 컨테이너 탈출 공격이 매우 구체적인 커널 인터페이스에 접근해야 하기 때문에 중요합니다. 프로세스가 관련 시스템 호출을 성공적으로 실행할 수 없다면, 네임스페이스나 기능(capability)의 세부 사항이 중요해지기도 전에 다양한 공격을 차단할 수 있습니다.

핵심 개념은 간단합니다. 네임스페이스는 **프로세스가 무엇을 볼 수 있는지** 결정하고, 기능은 **프로세스가 명목상 어떤 권한 있는 작업을 시도할 수 있는지** 결정하며, seccomp는 **커널이 시도된 작업의 시스템 호출 진입점 자체를 허용할지 여부**를 결정합니다. 따라서 seccomp는 기능만 놓고 보면 가능해 보이는 공격을 막는 경우가 많습니다.

## <span class="translation-source-anchor" id="security-impact"></span>보안 영향

커널의 위험한 공격 표면 중 상당 부분은 비교적 적은 수의 시스템 호출을 통해서만 접근할 수 있습니다. 컨테이너 보안 강화에서 반복적으로 중요하게 다뤄지는 예로는 `mount`, `unshare`, 특정 플래그와 함께 사용하는 `clone` 또는 `clone3`, `bpf`, `ptrace`, `keyctl`, `perf_event_open`이 있습니다. 공격자가 이러한 시스템 호출에 접근할 수 있으면 새 네임스페이스를 만들거나, 커널 하위 시스템을 조작하거나, 일반 애플리케이션 컨테이너에는 전혀 필요하지 않은 공격 표면과 상호작용할 수 있습니다.

이 때문에 런타임의 기본 seccomp 프로필은 매우 중요합니다. 그저 "추가 방어"에 불과한 것이 아닙니다. 많은 환경에서 기본 seccomp 프로필은 커널 기능의 광범위한 부분을 사용할 수 있는 컨테이너와 애플리케이션에 실제로 필요한 범위에 가까운 시스템 호출 표면으로 제한된 컨테이너를 가르는 요소입니다.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>모드와 필터 구성

seccomp에는 역사적으로 아주 적은 시스템 호출만 사용할 수 있게 하는 엄격 모드가 있었지만, 최신 컨테이너 런타임과 관련된 모드는 seccomp 필터 모드이며 흔히 **seccomp-bpf**라고 불립니다. 이 모델에서는 커널이 필터 프로그램을 평가해 시스템 호출의 허용 여부, errno를 반환하는 거부 여부, 트랩 여부, 로깅 여부를 결정하거나, 프로세스를 종료합니다.<sup>[[1]](#references)</sup> 컨테이너 런타임은 일반적인 애플리케이션 동작을 허용하면서도 위험한 시스템 호출의 광범위한 유형을 차단할 수 있을 만큼 표현력이 뛰어나므로 이 메커니즘을 사용합니다.

메커니즘을 막연한 개념이 아니라 구체적으로 이해하는 데 도움이 되는 저수준 예시 두 가지가 있습니다. 엄격 모드는 "최소한의 시스템 호출 집합만 남는다"는 이전 모델을 보여 줍니다.

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

마지막 `open`은 엄격 모드의 최소 집합에 포함되지 않으므로 프로세스를 종료시킵니다.

libseccomp 필터 예시는 최신 정책 모델을 더 명확하게 보여 줍니다.

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

런타임 seccomp 프로필을 떠올릴 때 대부분의 독자가 생각해야 하는 정책이 바로 이런 방식입니다.

## <span class="translation-source-anchor" id="lab"></span>실습

컨테이너에서 seccomp가 활성화되어 있는지 간단히 확인하는 방법은 다음과 같습니다.

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

기본 프로필에서 흔히 제한하는 작업을 시도해 볼 수도 있습니다:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

컨테이너가 일반적인 기본 seccomp 프로필로 실행 중이라면 `unshare` 방식의 작업은 흔히 차단됩니다. 이미지 안에 사용자 공간 도구가 있더라도 필요한 커널 경로를 사용할 수 없을 수 있다는 점을 보여 주므로 유용한 시연입니다.
컨테이너가 일반적인 기본 seccomp 프로필로 실행 중이라면 이미지 안에 사용자 공간 도구가 있더라도 `unshare` 방식의 작업은 흔히 차단됩니다.

프로세스 상태를 좀 더 일반적으로 확인하려면 다음을 실행하세요:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>런타임 사용

Docker는 기본 seccomp 프로필과 사용자 지정 seccomp 프로필을 모두 지원하며, 관리자는 `--security-opt seccomp=unconfined`를 사용해 이를 비활성화할 수 있습니다.<sup>[[2]](#references)</sup> Podman도 비슷한 기능을 지원하며, seccomp를 루트리스 실행과 함께 적용하는 경우가 많아 기본 보안 설정이 매우 합리적입니다. 루트리스 실행과 함께 적용하는 경우가 많아 기본 보안 설정이 매우 합리적입니다. Kubernetes에서는 워크로드 설정을 통해 seccomp를 지정할 수 있습니다. 일반적으로 `RuntimeDefault`가 합리적인 기본 설정이며, `Unconfined`는 편의상 선택하는 옵션이 아니라 정당한 사유가 필요한 예외로 취급해야 합니다.<sup>[[3]](#references)</sup>

containerd 및 CRI-O 기반 환경에서는 구체적인 경로가 더 여러 단계를 거치지만 원칙은 같습니다. 상위 엔진이나 오케스트레이터가 적용할 정책을 결정하고, 런타임이 최종적으로 컨테이너 프로세스에 해당 seccomp 정책을 설정합니다. 결과는 커널에 전달되는 최종 런타임 구성에 따라 달라집니다.

### <span class="translation-source-anchor" id="custom-policy-example"></span>사용자 지정 정책 예시

Docker 및 유사한 엔진에서는 JSON 형식의 사용자 지정 seccomp 프로필을 불러올 수 있습니다. 다른 모든 항목은 허용하면서 `chmod`를 차단하는 최소한의 예시는 다음과 같습니다:

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

다음 명령을 적용하면:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

명령이 `Operation not permitted` 오류와 함께 실패합니다. 이는 제한이 일반적인 파일 권한만이 아니라 시스템 호출 정책에서 비롯된다는 것을 보여 줍니다. 실제 보안 강화에서는 대체로 소수의 항목만 차단하는 느슨한 기본 정책보다 허용 목록이 더 강력합니다.

## <span class="translation-source-anchor" id="misconfigurations"></span>잘못된 구성

가장 심각한 실수는 기본 정책에서 애플리케이션이 실패했다는 이유로 seccomp를 **unconfined**로 설정하는 것입니다. 문제 해결 과정에서 흔히 저지르는 일이지만, 영구적인 해결책으로 삼으면 매우 위험합니다. 필터가 사라지면 시스템 호출을 이용한 탈출 수단을 다시 사용할 수 있게 됩니다. 특히 강력한 기능(capability)이 있거나 호스트 네임스페이스를 공유하는 경우 더욱 그렇습니다.

또 다른 흔한 문제는 블로그나 내부 임시 해결책에서 가져와 충분히 검토하지 않은 **느슨한 사용자 지정 프로필**을 사용하는 것입니다. 팀에서 프로필을 "애플리케이션이 중단되지 않게 하자"는 관점으로 만들고 "애플리케이션에 실제로 필요한 항목만 허용하자"는 관점으로 만들지 않았다는 이유만으로 위험한 시스템 호출을 거의 모두 계속 허용하는 경우도 있습니다. 세 번째 오해는 루트가 아닌 컨테이너에서는 seccomp가 덜 중요하다고 여기는 것입니다. 실제로 프로세스의 UID가 0이 아니더라도 커널 공격 표면의 상당 부분은 여전히 중요합니다.

## <span class="translation-source-anchor" id="abuse"></span>악용

seccomp이 없거나 크게 약화되어 있으면 공격자는 네임스페이스 생성 시스템 호출을 실행하고, `bpf` 또는 `perf_event_open`을 통해 접근 가능한 커널 공격 표면을 넓히며, `keyctl`을 악용하거나, 이러한 시스템 호출 경로를 `CAP_SYS_ADMIN`과 같은 위험한 capability와 결합할 수 있습니다. 실제 공격에서는 seccomp만 빠진 경우는 드물지만, seccomp이 없으면 위험한 시스템 호출을 권한 모델의 나머지 부분이 개입하기도 전에 차단할 수 있는 몇 안 되는 방어 수단이 사라지므로 익스플로잇 경로가 크게 짧아집니다.

가장 유용한 실전 테스트는 기본 프로필에서 보통 차단하는 시스템 호출 계열을 직접 시도해 보는 것입니다. 갑자기 작동한다면 컨테이너의 보안 상태가 크게 달라진 것입니다:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

`CAP_SYS_ADMIN` 또는 다른 강력한 capability가 있다면 마운트 기반 악용을 막는 유일한 장벽이 seccomp인지 테스트해 보세요:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

일부 대상에서는 즉각적인 목표가 완전한 탈출이 아니라 정보 수집과 커널 공격 표면 확장입니다. 다음 명령으로 특히 민감한 시스템 호출 경로에 접근할 수 있는지 확인할 수 있습니다:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

seccomp이 없고 컨테이너가 다른 측면에서도 특권을 가진 경우라면, 기존 컨테이너 탈출 문서에 소개된 더 구체적인 탈출 기법으로 넘어가는 것이 적절합니다.

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>전체 예시: seccomp만 `unshare`를 차단하고 있었던 경우

많은 대상에서 seccomp을 제거하면 네임스페이스 생성 또는 마운트 시스템 호출이 갑자기 작동하기 시작합니다. 컨테이너에 `CAP_SYS_ADMIN`도 있다면 다음 절차가 가능해질 수 있습니다:

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

이것만으로 호스트 탈출이 되는 것은 아니지만, seccomp이 마운트 관련 악용을 막는 장벽이었다는 점을 보여 줍니다.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>전체 예시: seccomp 비활성화 + cgroup v1 `release_agent`

seccomp이 비활성화되어 있고 컨테이너에서 cgroup v1 계층을 마운트할 수 있다면, cgroups 섹션의 `release_agent` 기법을 사용할 수 있게 됩니다:

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

이는 seccomp만으로 가능한 익스플로잇은 아닙니다. 핵심은 seccomp이 제한 없이 설정되면 이전에 차단되었던 시스템 호출 중심의 탈출 체인이 설명된 그대로 작동하기 시작할 수 있다는 것입니다.

## <span class="translation-source-anchor" id="checks"></span>점검

이러한 점검의 목적은 seccomp이 활성화되어 있는지, `no_new_privs`가 함께 적용되는지, 런타임 설정에서 seccomp이 명시적으로 비활성화되어 있는지 확인하는 것입니다.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

여기서 주목할 점:

- `Seccomp` 값이 0이 아니면 필터링이 활성화된 것이며, 일반적으로 `0`은 seccomp 보호가 없음을 뜻합니다.
- 런타임 보안 옵션에 `seccomp=unconfined`이 포함되어 있다면, 워크로드는 가장 유용한 시스템 호출 수준 방어 수단 중 하나를 잃은 것입니다.
- `NoNewPrivs` 자체가 seccomp은 아니지만, 둘 다 설정된 경우가 둘 다 설정되지 않은 경우보다 더 신중하게 강화된 보안 상태를 나타내는 경우가 많습니다.

컨테이너에 이미 의심스러운 마운트, 광범위한 capability 또는 공유 호스트 네임스페이스가 있고 seccomp까지 제한 없이 설정되어 있다면, 이 조합을 중대한 권한 상승 징후로 간주해야 합니다. 컨테이너를 여전히 손쉽게 탈출할 수 있는 것은 아닐 수 있지만, 공격자가 이용할 수 있는 커널 진입점의 수는 급격히 늘어났습니다.

## <span class="translation-source-anchor" id="runtime-defaults"></span>런타임 기본값

| 런타임 / 플랫폼 | 기본 상태 | 기본 동작 | 흔히 수동으로 약화하는 방법 |
| --- | --- | --- | --- |
| Docker Engine | 일반적으로 기본적으로 활성화됨 | 재정의하지 않으면 Docker에 내장된 기본 seccomp 프로필을 사용함 | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | 일반적으로 기본적으로 활성화됨 | 재정의하지 않으면 런타임 기본 seccomp 프로필을 적용함 | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **기본적으로 보장되지 않음** | `securityContext.seccompProfile`이 설정되지 않은 경우, kubelet에서 `--seccomp-default`를 활성화하지 않으면 기본값은 `Unconfined`입니다. 그렇지 않으면 `RuntimeDefault` 또는 `Localhost`를 명시적으로 설정해야 합니다. | `securityContext.seccompProfile.type: Unconfined`, `seccompDefault`가 없는 클러스터에서 seccomp를 설정하지 않거나 `privileged: true`를 설정 |
| Kubernetes에서의 containerd / CRI-O | Kubernetes 노드 및 Pod 설정을 따름 | Kubernetes에서 `RuntimeDefault`를 요청하거나 kubelet의 seccomp 기본값 설정이 활성화된 경우 런타임 프로필이 사용됨 | Kubernetes 항목과 동일하며, 직접 CRI/OCI를 구성하는 경우 seccomp 설정을 완전히 생략할 수도 있음 |

Kubernetes의 동작은 운영자가 가장 자주 예상하지 못하는 부분입니다. 많은 클러스터에서 Pod가 seccomp를 요청하거나 kubelet이 기본값을 `RuntimeDefault`로 설정하도록 구성하지 않으면 seccomp가 여전히 적용되지 않습니다.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Linux 커널 문서: Seccomp BPF(필터를 사용한 보안 컴퓨팅)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetes 문서: seccomp로 컨테이너 시스템 호출 제한](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
