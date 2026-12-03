# <span class="translation-source-anchor" id="macos-kernel-vulnerabilities"></span>macOS 커널 취약점

{{#include ../../../banners/hacktricks-training.md}}

최근 macOS 커널 익스플로잇은 “간단한 서명되지 않은 kext를 로드해 링 0 권한을 얻는” 방식보다는 **Mach/MIG 파서**, **IOKit 사용자 클라이언트**, **XNU 내부의 데이터 전용 경쟁 상태**, 그리고 커널 공격 표면을 다시 열 수 있는 **특정 권한을 부여받은 데몬**을 악용하는 쪽에 가깝습니다. 구체적인 인터페이스를 리버스 엔지니어링하려면 [**IOKit**](macos-iokit.md) 및 [**커널 확장 / kernelcache 추출**](macos-kernel-extensions.md) 페이지도 확인하세요.

## <span class="translation-source-anchor" id="attack-surfaces-that-still-matter"></span>여전히 중요한 공격 표면

- 시스템 데몬과 커널 연계 서비스의 **Mach/MIG 핸들러** : 잘못 구성된 디스크립터, OOL(out-of-line) 데이터, 상태를 유지하는 다중 메시지 흐름.
- **IOKit 사용자 클라이언트**: 셀렉터별 파싱, 권한 부여 여부에 따라 제한되는 메서드, 실제 호출 그래프를 숨기는 래퍼 라이브러리/데몬.
- **XNU 데이터 전용 프리미티브**: 자격 증명, SMR로 보호되는 포인터, 읽기 전용 영역 등을 둘러싼 경쟁 상태와, RIP/PC 제어권을 먼저 장악하지 않아도 손상으로 정책이 바뀔 수 있는 기타 지점.
- **타사 / 보조 커널 코드**: 레거시 kext는 드물어졌지만, 엔터프라이즈 기기군, 보안 수준을 낮춘 Apple Silicon 시스템, 공급업체의 `.fs` / 헬퍼 번들은 여전히 가치가 높은 커널 인접 경로를 만듭니다.

## <span class="translation-source-anchor" id="pwning-ota"></span>[OTA 장악하기](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)

[**이 보고서**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)에서는 소프트웨어 업데이트 파이프라인과 rootless 관련 기능을 악용해 여러 OTA/업데이트 체인 버그를 결합하고 커널 침해에 이릅니다.<sup>[[3]](#references)</sup>

[**개념 증명(PoC)**](https://github.com/jhftss/POC/tree/main/CVE-2022-46722).

---

## <span class="translation-source-anchor" id="2024-in-the-wild-kernel-protection-bypass-chain-cve-2024-23225--cve-2024-23296"></span>2024년: 실제 공격에서 사용된 커널 보호 우회 체인(CVE-2024-23225 및 CVE-2024-23296)

Apple의 [**2024년 3월 macOS 보안 릴리스**](https://support.apple.com/en-us/120895)에서는 **실제 공격에 악용 중이던** 두 가지 문제를 수정했습니다.<sup>[[6]](#references)</sup>

- **CVE-2024-23225 – Kernel**: 공격자가 임의의 커널 읽기/쓰기 권한을 가진 상태에서 커널 메모리 보호를 우회할 수 있는 메모리 손상 버그.
- **CVE-2024-23296 – RTKit**: 공개된 영향 설명이 동일한 두 번째 메모리 손상 버그.

공개된 근본 원인 세부 정보는 여전히 많지 않지만, 두 사례는 최신 Apple 익스플로잇 체인에서 흔히 **“단순한” 커널 R/W만으로는 부족하다는 점**을 잘 보여줍니다. 실제로는 메모리 보호, 코프로세서 인접 코드 또는 2차 신뢰 경계에 대한 익스플로잇 이후 작업이 체인을 안정화하는 핵심 단계인 경우가 많습니다.

빠른 패치 우선순위 분류:

```bash
sw_vers
uname -v
softwareupdate --history | tail -n 20
```

---

## <span class="translation-source-anchor" id="2025-smr--read-only-credential-race-cve-2025-24118"></span>2025년: SMR + 읽기 전용 자격 증명 경쟁 상태(CVE-2025-24118)

Joseph Ravichandran의 [**TRAVERTINE 분석 글**](https://jprx.io/cve-2025-24118/)은 고전적인 버퍼 오버플로가 **아니라는** 점에서 최신 XNU 사례를 잘 보여주는 연구 자료입니다.<sup>[[1]](#references)</sup>

- `proc_ro.p_ucred`는 **SMR로 보호되는 포인터**이며 **읽기 전용** `proc_ro` 객체에 저장됩니다.
- 이 포인터를 갱신하는 작업은 **원자적**으로 이루어져야 합니다.
- `kauth_cred_proc_update()`는 `p_ucred`를 변경할 때 `zalloc_ro_mut(...)`을 사용했습니다. x86_64에서 이 경로는 결국 `memcpy` / `rep movsb`에 도달하므로, 동시에 실행되는 독자는 **찢어진 포인터**를 볼 수 있습니다.
- 이 버그는 **데이터 전용 권한 상승**으로 이어집니다. 손상된 자격 증명 포인터가 다른 유효한 자격 증명 객체를 가리키게 되면, 현재 스레드는 명백한 제어 흐름 탈취에 먼저 성공하지 않아도 더 높은 권한 상태를 상속할 수 있습니다.

최소 트리거 패턴:

```c
// writer thread: force frequent credential swaps
while (1) {
    setgid(real_gid);
    setgid(saved_or_effective_gid);
}

// reader thread: repeatedly dereference current credentials
while (1) {
    (void)getgid();
}
```

유용한 감사 휴리스틱: 커널 경로에서 **SMR 리더**, **읽기 전용 영역 변경**, **자격 증명 또는 작업 메타데이터**가 함께 사용될 때마다, 업데이트에 복사 기반 헬퍼 대신 원자적 `zalloc_ro_mut_*` 변형이 사용되는지 확인하세요.

---

## <span class="translation-source-anchor" id="2024-2025-sip-bypass-that-re-opens-kernel-loading-paths-cve-2024-44243"></span>2024~2025년: 커널 로딩 경로를 다시 여는 SIP 우회(CVE-2024-44243)

Microsoft는 `storagekitd`를 악용해 **SIP를 우회**한 다음, 그렇지 않으면 "kext 이후" 상태로 보일 시스템에서 서드파티 커널 코드를 다시 관련 있게 만들 수 있음을 보여주었습니다. 핵심 아이디어는 다음과 같습니다.<sup>[[2]](#references)</sup>

1. `/Library/Filesystems` 아래에 악성 `.fs` 번들을 배치하거나 덮어씁니다.
2. Disk Utility 또는 `diskutil`을 통해 `storagekitd`를 실행합니다.
3. 특별 권한을 부여받은 데몬이 **권한을 제대로 낮추거나 경로를 검증하지 않은 채** 번들의 실행 파일을 실행하도록 합니다.
4. 그 결과 발생하는 SIP 우회를 이용해 보호된 파일 시스템 상태를 변경하고, Microsoft의 시연에서는 커널 확장 제외 목록을 덮어씁니다.

커널 연구자에게 중요한 교훈은 직접적인 서드파티 kext 로딩이 엄격히 제한되어 있더라도 **사용자 공간 관리 데몬을 통해 커널 공격 표면이 다시 생길 수 있다**는 점입니다.

유용한 초기 분류 방법:

```bash
ls -la /Library/Filesystems
find /Library/Filesystems -maxdepth 3 -type f \( -name 'mount_*' -o -name 'fsck_*' -o -name 'newfs_*' \) 2>/dev/null
log stream --style syslog --predicate 'process == "storagekitd" || process == "diskarbitrationd"'
kmutil showloaded --collection aux
```

---

## <span class="translation-source-anchor" id="fuzzing--research-workflow"></span>퍼징 및 연구 워크플로

이런 유형의 버그를 적극적으로 찾고 있다면, 최근 공개된 연구는 같은 방향을 가리킵니다.

- [**KextFuzz**](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)는 Apple Silicon 시대의 커널 연구를 위한 여전히 최고의 참고 자료 중 하나입니다. **정적 바이너리 재작성**으로 커버리지를 복원하고, 테스트 중 **자격 부여 여부에 따라 제한되는** 경로를 비활성화하며, 사용자 공간 래퍼에서 인터페이스 구조를 추론합니다.<sup>[[4]](#references)</sup>
- Project Zero의 [**IDA와 TinyInst를 이용한 사용자 공간에서의 간단한 macOS 커널 확장 퍼징**](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)은 파서 비중이 큰 코드를 온디바이스에서 재현하기 전에 훨씬 빠르게 퍼징할 수 있도록 **kext / fileset을 사용자 공간으로 리베이스하는** 매우 실용적인 워크플로를 보여줍니다.<sup>[[5]](#references)</sup>
- Mach 비중이 큰 대상을 위해서는 단일 셀렉터 데이터만이 아니라 **실제 메시지 레이아웃과 다중 호출 상태 머신**을 중심으로 하네스를 구축하세요. Project Zero의 최근 CoreAudio/Mach 연구와 **Fuzzing at Mach Speed** 같은 콘퍼런스 발표는 상태를 유지하는 메시지 시퀀스가 왜 계속 성과를 내는지 보여줍니다.

실제로 자주 사용하게 될 간단한 로컬 명령어:

```bash
# Loaded auxiliary / 3rd party kernel code
kmutil showloaded --collection aux

# Fileset entries in the boot kernel collection
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Diffable version info before matching a KDK / symbols pack
sw_vers
uname -a
```

## <span class="translation-source-anchor" id="quick-enumeration-cheatsheet"></span>빠른 열거 치트시트

```bash
uname -a                          # Kernel build
sw_vers                           # ProductVersion / BuildVersion
kmutil showloaded                 # List loaded kernel extensions
kmutil showloaded --collection aux  # Auxiliary / 3rd party collections
kextstat 2>/dev/null | grep -v com.apple
csrutil status                    # Check SIP state
spctl --status                    # Confirm Gatekeeper state
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [조셉 라비찬드란 - 트래버틴: CVE-2025-24118](https://jprx.io/cve-2025-24118/)
- [2] [Microsoft Security Blog - CVE-2024-44243 분석: 커널 확장을 통한 macOS 시스템 무결성 보호 우회](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Mickey Jin - Apple OTA 업데이트의 악몽: 서명 검증 우회와 커널 장악](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [4] [Tingting Yin 외 - KextFuzz: 완화 기법 악용을 통한 Apple Silicon의 macOS 커널 확장 퍼징(USENIX Security '23)](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)
- [5] [Ivan Fratric(Project Zero) - IDA와 TinyInst를 이용한 사용자 공간에서의 간단한 macOS 커널 확장 퍼징](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)
- [6] [macOS Sonoma 14.4의 보안 콘텐츠 정보 - Apple 지원](https://support.apple.com/en-us/120895)

{{#include ../../../banners/hacktricks-training.md}}
