# <span class="translation-source-anchor" id="container-보호-기능-개요"></span><span class="translation-source-anchor" id="container-protections-overview"></span>컨테이너 보호 개요

{{#include ../../../../banners/hacktricks-training.md}}

컨테이너 보안 강화에서 가장 중요한 점은 "컨테이너 보안"이라는 단일 제어 기능은 없다는 것입니다. 사람들이 컨테이너 격리라고 부르는 것은 실제로 여러 Linux 보안 및 리소스 관리 메커니즘이 함께 작동한 결과입니다. 문서에서 이 메커니즘 중 하나만 설명하면 독자는 그 효과를 과대평가하기 쉽습니다. 모든 메커니즘을 나열하면서 서로 어떻게 상호작용하는지 설명하지 않으면, 독자는 이름 목록만 얻을 뿐 실제 모델은 파악하지 못합니다. 이 섹션에서는 두 가지 실수를 모두 피하고자 합니다.

이 모델의 중심에는 워크로드가 볼 수 있는 것을 격리하는 **namespaces**가 있습니다. 네임스페이스는 프로세스에 파일시스템 마운트, PID, 네트워킹, IPC 객체, 호스트 이름, 사용자/그룹 매핑, cgroup 경로, 일부 시계에 대한 비공개 또는 부분적으로 비공개인 뷰를 제공합니다. 하지만 네임스페이스만으로는 프로세스가 무엇을 할 수 있는지 결정되지 않습니다. 다음 계층이 필요한 이유가 여기에 있습니다. <sup>[[1]](#references)</sup>

**cgroups**는 리소스 사용량을 제어합니다. cgroups는 마운트 또는 PID 네임스페이스와 같은 의미의 격리 경계가 주된 목적은 아니지만, 메모리, CPU, PID, I/O, 장치 액세스를 제한하므로 운영 측면에서 매우 중요합니다. 또한 과거의 탈출 기법이 쓰기 가능한 cgroup 기능, 특히 cgroup v1 환경을 악용했기 때문에 보안 측면에서도 관련이 있습니다. <sup>[[2]](#references)</sup>

**Capabilities**는 과거의 모든 권한을 가진 root 모델을 더 작은 권한 단위로 분리합니다. 이는 컨테이너에서 매우 중요합니다. 많은 워크로드가 컨테이너 내부에서 여전히 UID 0으로 실행되기 때문입니다. 따라서 질문은 단순히 "프로세스가 root인가?"가 아니라 "어떤 capability가 어떤 네임스페이스 안에서, 어떤 seccomp 및 MAC 제한하에 유지되었는가?"입니다. 그래서 한 컨테이너의 root 프로세스는 비교적 제한적일 수 있는 반면, 다른 컨테이너의 root 프로세스는 실제로 호스트 root와 거의 구별할 수 없을 수도 있습니다. <sup>[[3]](#references)</sup>

**seccomp**는 syscall을 필터링하고 워크로드에 노출되는 커널 공격 표면을 줄입니다. 활성 프로필이 `unshare`, `mount`, `keyctl` 및 탈출 공격 체인에 사용되는 기타 syscall을 거부할 때, 이러한 위험한 호출을 차단하는 메커니즘으로 자주 사용됩니다. 프로세스에 작업을 수행할 수 있는 capability가 있더라도, seccomp는 커널이 해당 작업을 완전히 처리하기 전에 syscall 경로를 차단할 수 있습니다. <sup>[[4]](#references)</sup>

**AppArmor**와 **SELinux**는 일반적인 파일시스템 및 권한 검사에 Mandatory Access Control을 추가합니다. 컨테이너에 필요 이상으로 많은 capability가 있는 경우에도 계속 적용되므로 특히 중요합니다. 워크로드에 어떤 동작을 시도할 이론적 권한이 있더라도, 레이블이나 프로필이 관련 경로, 객체 또는 작업에 대한 액세스를 금지하면 실제로 해당 동작을 수행하지 못할 수 있습니다.

마지막으로, 관심을 덜 받지만 실제 공격에서 자주 중요한 추가적인 보안 강화 계층이 있습니다. `no_new_privs`, 마스킹된 procfs 경로, 읽기 전용 시스템 경로, 읽기 전용 루트 파일시스템, 신중한 런타임 기본 설정이 이에 해당합니다. 특히 공격자가 코드 실행을 더 광범위한 권한 획득으로 이어지게 하려 할 때, 이러한 메커니즘은 흔히 침해의 "마지막 단계"를 차단합니다.

이 폴더의 나머지 부분에서는 각 메커니즘을 더 자세히 설명합니다. 커널 프리미티브가 실제로 무엇을 하는지, 로컬에서 어떻게 관찰하는지, 일반적인 런타임에서 어떻게 사용하는지, 운영자가 이를 실수로 어떻게 약화시키는지를 다룹니다.

## <span class="translation-source-anchor" id="다음-읽을-내용"></span><span class="translation-source-anchor" id="read-next"></span>다음 내용 읽기

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

실제 탈출 공격은 워크로드에 마운트된 호스트 콘텐츠에 따라 달라지는 경우도 많으므로, 핵심 보호 기능을 읽은 다음에는 아래 내용을 이어서 살펴보면 좋습니다.

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [namespaces(7) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - Linux 커널 문서](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - Linux 커널 문서](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
