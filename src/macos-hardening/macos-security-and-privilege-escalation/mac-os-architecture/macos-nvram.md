# macOS NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

**NVRAM** (비휘발성 랜덤 액세스 메모리)은 일반 macOS 파일 시스템 외부에 펌웨어 및 초기 부팅 상태를 저장합니다. 보안에 미치는 영향은 변수와 부팅 아키텍처 모두에 따라 달라집니다.

| 변수 | 용도 / 보안 관련성 |
|---|---|
| `boot-args` | 커널에 전달되는 인수입니다. 디버그 또는 보안을 약화시키는 인수는 부팅 정책이 허용하지 않는 한 필터링됩니다. |
| `csr-active-config` | Intel Mac에서 사용하는 SIP 비트마스크입니다. Apple 실리콘에서는 이에 상응하는 정책이 볼륨별 `LocalPolicy`에 저장되며, 이 변수만으로는 신뢰되지 않습니다. |
| `efi-boot-device` / `efi-boot-device-data` | Intel EFI 부팅 대상입니다. |
| `boot-volume` | Apple 실리콘 부팅 볼륨 선택 상태입니다. |
| `SystemAudioVolume`, `prev-lang:kbd` | 일반적인 영구 설정의 예입니다. |

중요한 구분은 **NVRAM에 저장된 데이터**와 **부팅 체인이 승인한 보안 정책** 사이에 있습니다. Apple 실리콘에서는 Secure Enclave가 부팅 볼륨 그룹별 `LocalPolicy`에 서명하고, Secure Storage Component에 보관된 논스가 재생 공격을 방지합니다. 따라서 이름이 비슷한 NVRAM 속성을 변경해도 승인된 부팅 정책 자체가 바뀌지는 않습니다.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>사용자 공간에서 NVRAM에 접근하기

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>읽기 및 기준 데이터 수집

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

익숙하지 않은 키를 모두 악성으로 분류하지 마세요. 하드웨어, recoveryOS, 업데이트, 나의 찾기 및 부팅 실패로 인해 모델과 버전에 따라 달라지는 변수가 생길 수 있습니다. 캡처 내용을 **동일한 Mac**에서 이전에 수집한 기준 데이터와 비교하고, 예상치 못한 바이너리 블롭, 변경된 부팅 선택 또는 보안을 약화시키는 인수는 침해의 증거가 아니라 조사 단서로 취급하세요.

### <span class="translation-source-anchor" id="writing-nvram"></span>NVRAM 쓰기

루트 권한으로 많은 일반 변수를 만들거나 변경할 수 있지만, 보호된 변수에는 변수 네임스페이스, SIP, 변수별 커널 규칙 및 제한된 Apple 권한도 적용됩니다. 따라서 `sudo`를 사용해 문제가 없는 사용자 지정 키를 성공적으로 설정했다고 해서 해당 프로세스가 `boot-args`, SIP 또는 시스템 영역 변수를 수정할 수 있다는 **뜻은 아닙니다** .

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> 테스트 중에는 `nvram -c`를 사용하지 마세요. 삭제 가능한 모든 변수를 삭제하도록 요청하며 부팅 또는 복구 동작을 바꿀 수 있습니다. 일부 변수는 커널만 변경할 수 있거나, 권한으로 보호되거나, 읽기 시 숨겨지거나, NVRAM 재설정 중에만 삭제할 수 있습니다.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM 권한 및 `CS_NVRAM_UNRESTRICTED`

exec 시 XNU는 `com.apple.rootless.restricted-nvram-variables.heritable`을 프로세스 플래그 **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`)에 매핑합니다. 이는 일반적인 유효 UID 0 확인과 동일하지 않습니다. 특정 변수나 작업에 적용되는 더 제한적인 비공개 권한도 있습니다.

`codesign`이 출력하는 일반 플래그 행에 의존하지 말고 권한을 확인하세요.

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

권한이 높은 헬퍼를 감사할 때는 **실제 클라이언트의 신원과 요청 경로**를 추적하세요. 권한이 부여된 서비스의 혼동된 대리인 버그는 `nvram`을 직접 호출하는 것보다 더 유용할 수 있지만, XNU가 접근 가능한 변수/작업을 여전히 제한할 수 있습니다.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Intel SIP 상태와 Apple Silicon `LocalPolicy`

### Intel: `csr-active-config`

Intel에서 `csr-active-config`는 `CSR_ALLOW_*` 예외를 인코딩합니다. 일반적으로 관련 있는 비트 위치는 다음과 같습니다.

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

`csrutil status`로 적용 중인 설정을 확인하세요. 원시 `nvram` 출력은 퍼센트 인코딩된 리틀엔디안 바이트를 사용할 수 있습니다. 보호 기능과 우회 시사점은 [macOS SIP](../macos-security-protections/macos-sip.md)를 참조하세요.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: 승인된 부팅 정책 검사

Apple silicon에서 Secure Enclave 서명 `LocalPolicy`의 `sip0`에는 이전에 NVRAM에 저장되던 SIP 정책 비트가 들어 있습니다. 그 밖의 관련 정책 필드는 `sip1`(SSV 루트 해시 검증 실패 허용), `sip2`(CTRR로 커널 메모리를 잠그지 않음), `sip3`(iBoot의 `boot-args` 허용 목록 비활성화)입니다. 이 필드는 페어링된 One True recoveryOS(1TR)에서만 변경할 수 있습니다. `sip3`을 활성화하려면 보안 수준을 Permissive Security로 낮춰야 합니다.<sup>[[4]](#references)</sup>

열거 중에는 표시용 작업만 사용하세요.

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> 감사 중에는 정책을 변경하는 `bputil` 옵션을 사용하지 마세요. 일반적인 macOS 침해만으로는 위 필드를 몰래 활성화할 수 없어야 합니다. 다운그레이드 경로에는 페어링된 1TR에 물리적으로 진입하고 소유자 인증을 거치는 절차가 명시적으로 필요합니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>보안상 시사점

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>침해 후 증폭 수단으로서의 `boot-args`

커널 디버깅 옵션, `kcsuffix=development`, `amfi_get_out_of_my_way=1` 같은 인수는 이후 부팅 단계를 약화할 수 있지만, 플랫폼이 해당 인수를 받아들일 때만 가능합니다. Apple silicon에서 Full 또는 Reduced Security를 사용하는 경우 iBoot는 보안을 약화하는 인수를 필터링합니다. 제한 없는 인수를 사용하려면 앞서 설명한 `sip3` 정책 다운그레이드가 필요합니다. Intel에서는 SIP의 NVRAM 제한 때문에 루트 셸을 `boot-args` 제어 권한과 동일시할 수 없습니다.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

과거의 인수가 모든 macOS 릴리스에서 동일하게 동작한다고 가정하지 말고 [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md)와 [커널 디버깅](macos-kernel-extensions.md)을 참조하세요.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>NVRAM 기반 `rc.trampoline` 실행

최근 연구에서는 NVRAM 데이터를 사용하는 구체적인 사례인 Apple 플랫폼 바이너리 `/System/Library/CoreServices/rc.trampoline`을 문서화했습니다. launchd가 `rc.trampoline=1` 부팅 인수를 확인하면, 이 부팅 작업은 `IODeviceTree:/options`에서 `apple-trusted-trampoline` 속성을 읽어 임시 실행 파일에 기록하고, 해당 파일을 중지된 상태로 시작한 뒤 코드 서명 상태를 확인하고, 링크를 해제한 다음 다시 실행합니다. 이 부팅 작업은 자식 프로세스가 종료될 때까지 launchd를 차단합니다.<sup>[[5]](#references)</sup>

이는 **SIP 우회가 아니라 다운그레이드 후 지속성 확보 수단**입니다. 입증된 경로에서는 부팅 작업을 실행하고 `boot-args`를 설정할 수 있도록 SIP를 비활성화해야 했습니다. 연구에서는 값 크기가 약 390KB로 제한되는 현상도 관찰했습니다. 그 가치는 실행 파일 바이트가 일반 파일 시스템 외부에 존재할 수 있으며, 공격자가 필요한 보안 다운그레이드를 이미 획득한 뒤 부팅 중에 구체화될 수 있다는 데 있습니다.<sup>[[5]](#references)</sup>

필요한 아티팩트 두 가지와 launchd 이벤트를 모두 찾아보세요:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

임의의 사용자 지정 NVRAM 변수는 그 외에는 단지 **저장소**일 뿐입니다. 펌웨어, Apple 부팅 구성 요소 또는 별도의 지속성 메커니즘이 이를 사용하지 않는 한 아무것도 실행하지 않습니다. 이러한 구분은 `nvram attacker-config=...` 같은 표시를 펌웨어 코드 실행으로 과장하지 않도록 해줍니다.

## <span class="translation-source-anchor" id="enumeration-script"></span>열거 스크립트

<details>
<summary>NVRAM 및 Apple 실리콘 부팅 정책 감사</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple 플랫폼 보안 가이드 — 부팅 프로세스](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple 보안 업데이트 — NVRAM 관련 CVE](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2 보안](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple 플랫폼 보안 — Apple 실리콘 Mac의 LocalPolicy 파일 내용](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [기존 LaunchAgent를 넘어서 — apple-trusted-trampoline으로 NVRAM을 통한 지속성 확보](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
