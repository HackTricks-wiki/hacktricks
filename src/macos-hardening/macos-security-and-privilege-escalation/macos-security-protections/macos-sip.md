# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**기본 정보**

macOS의 **시스템 무결성 보호(SIP)** 는 가장 높은 권한을 가진 사용자조차 주요 시스템 폴더를 무단으로 변경하지 못하도록 설계된 메커니즘입니다. 이 기능은 보호된 영역에서 파일을 추가, 수정 또는 삭제하는 등의 작업을 제한하여 시스템의 무결성을 유지하는 데 중요한 역할을 합니다. SIP가 보호하는 주요 폴더는 다음과 같습니다:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

SIP의 동작을 제어하는 규칙은 **`/System/Library/Sandbox/rootless.conf`** 에 있는 구성 파일에 정의되어 있습니다. 이 파일에서 별표(\*)가 앞에 붙은 경로는 엄격한 SIP 제한의 예외로 지정됩니다.

아래 예를 살펴보세요:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

이 코드 조각은 SIP가 일반적으로 **`/usr`** 디렉터리를 보호하지만, 경로 앞에 별표(\*)가 붙은 특정 하위 디렉터리(`/usr/libexec/cups`, `/usr/local`, `/usr/share/man`)는 수정할 수 있음을 보여줍니다.

디렉터리나 파일이 SIP로 보호되는지 확인하려면 **`ls -lOd`** 명령을 사용해 **`restricted`** 또는 **`sunlnk`** 플래그가 있는지 확인할 수 있습니다. 예를 들면 다음과 같습니다:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

이 경우 **`sunlnk`** 플래그는 `/usr/libexec/cups` 디렉터리 자체를 **삭제할 수 없음**을 나타내지만, 그 안의 파일은 생성, 수정 또는 삭제할 수 있습니다.

반면 다음의 경우:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

여기서 **`restricted`** 플래그는 `/usr/libexec` 디렉터리가 SIP로 보호된다는 뜻입니다. SIP로 보호되는 디렉터리에서는 파일을 생성, 수정 또는 삭제할 수 없습니다.

또한 파일에 확장 **속성** **`com.apple.rootless`** 가 포함되어 있으면 해당 파일도 **SIP로 보호됩니다**.

> [!TIP]
> 참고: **Sandbox** 후크 **`hook_vnode_check_setextattr`** 는 확장 속성 **`com.apple.rootless`.** 을 수정하려는 모든 시도를 차단합니다.

**SIP는 다음과 같은 다른 루트 작업도 제한합니다** :

- 신뢰할 수 없는 커널 확장 프로그램 로드
- Apple 서명 프로세스의 태스크 포트 가져오기
- NVRAM 변수 수정
- 커널 디버깅 허용

옵션은 nvram 변수에 비트 플래그로 저장됩니다(Intel에서는 `csr-active-config`, ARM에서는 부팅된 Device Tree에서 `lp-sip0`을 읽음). 플래그는 XNU 소스 코드의 `csr.sh`에서 확인할 수 있습니다:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>SIP 상태

다음 명령어를 사용해 시스템에서 SIP가 활성화되어 있는지 확인할 수 있습니다:

```bash
csrutil status
```

SIP를 비활성화해야 하는 경우, 컴퓨터를 복구 모드로 재시동한 다음(시동 중 Command+R을 누름) 다음 명령어를 실행해야 합니다:

```bash
csrutil disable
```

SIP는 활성화된 상태로 유지하면서 디버깅 보호 기능만 제거하려면 다음 명령어를 사용하면 됩니다:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>기타 제한 사항

- **서명되지 않은 커널 확장 프로그램** (kexts)의 로드를 차단하여 검증된 확장 프로그램만 시스템 커널과 상호 작용하도록 합니다.
- macOS 시스템 프로세스의 **디버깅을 방지하여** 핵심 시스템 구성 요소를 무단 접근 및 수정으로부터 보호합니다.
- dtrace 같은 도구가 시스템 프로세스를 검사하지 못하도록 **차단하여** 시스템 작동의 무결성을 한층 더 보호합니다.

[**이 강연에서 SIP 정보에 대해 자세히 알아보기**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP 관련 권한**

- `com.apple.rootless.xpc.bootstrap`: launchd 제어
- `com.apple.rootless.install[.heritable]`: 파일 시스템 접근
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: UF_DATAVAULT 관리
- `com.apple.rootless.xpc.bootstrap`: XPC 설정 기능
- `com.apple.rootless.xpc.effective-root`: launchd XPC를 통한 루트 권한
- `com.apple.rootless.restricted-block-devices`: 원시 블록 장치에 접근
- `com.apple.rootless.internal.installer-equivalent`: 제한 없는 파일 시스템 접근
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: NVRAM에 대한 전체 접근 권한
- `com.apple.rootless.storage.label`: 해당 레이블이 지정된 com.apple.rootless xattr로 제한된 파일 수정
- `com.apple.rootless.volume.VM.label`: 볼륨에서 VM 스왑 유지

## <span class="translation-source-anchor" id="sip-bypasses"></span>SIP 우회

SIP를 우회하면 공격자는 다음과 같은 작업을 할 수 있습니다:

- **사용자 데이터 접근**: 모든 사용자 계정의 메일, 메시지, Safari 방문 기록과 같은 민감한 사용자 데이터를 읽습니다.
- **TCC 우회**: TCC(투명성, 동의 및 제어) 데이터베이스를 직접 조작하여 웹캠, 마이크 및 기타 리소스에 대한 무단 접근을 허용합니다.
- **지속성 확보**: SIP로 보호되는 위치에 악성 코드를 배치해 루트 권한으로도 제거하기 어렵게 합니다. 여기에는 악성 코드 제거 도구(MRT)를 변조할 가능성도 포함됩니다.
- **커널 확장 프로그램 로드**: 추가적인 보호 조치가 있기는 하지만, SIP를 우회하면 서명되지 않은 커널 확장 프로그램을 더 쉽게 로드할 수 있습니다.

### <span class="translation-source-anchor" id="installer-packages"></span>설치 프로그램 패키지

**Apple 인증서로 서명된 설치 프로그램 패키지**는 SIP의 보호를 우회할 수 있습니다. 즉, 일반 개발자가 서명한 패키지라도 SIP로 보호되는 디렉터리를 수정하려고 하면 차단됩니다.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>존재하지 않는 SIP 파일

잠재적인 허점 중 하나는 **`rootless.conf`에 지정된 파일이 현재 존재하지 않는 경우**에도 파일을 만들 수 있다는 것입니다. 악성코드는 이를 악용해 시스템에서 **지속성을 확보**할 수 있습니다. 예를 들어, `rootless.conf`에 나열되어 있지만 실제로는 없는 경우, 악성 프로그램이 `/System/Library/LaunchDaemons`에 .plist 파일을 만들 수 있습니다.

### com.apple.rootless.install.heritable

> [!CAUTION]
> 권한 **`com.apple.rootless.install.heritable`** 을 사용하면 SIP를 우회할 수 있습니다.

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

시스템이 코드 서명을 확인한 뒤 설치 프로그램 패키지를 **교체할 수 있으며** , 그러면 시스템이 원본 대신 악성 패키지를 설치한다는 사실이 밝혀졌습니다. 이 작업은 **`system_installd`** 가 수행하므로 SIP를 우회할 수 있습니다.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

탑재된 이미지나 외장 드라이브에서 패키지를 설치하면 **설치 프로그램**이 SIP로 보호되는 위치가 아니라 **해당 파일 시스템**의 바이너리를 **실행**하여, **`system_installd`** 가 임의의 바이너리를 실행하게 됩니다.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**이 블로그 게시물의 연구자들**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)은 macOS의 시스템 무결성 보호(SIP) 메커니즘에서 'Shrootless' 취약점으로 불리는 취약점을 발견했습니다. 이 취약점은 **`system_installd`** 데몬과 관련이 있습니다. 이 데몬에는 **`com.apple.rootless.install.heritable`** 권한이 있어 자식 프로세스가 SIP의 파일 시스템 제한을 우회할 수 있습니다.<sup>[[4]](#references)</sup>

**`system_installd`** 데몬은 **Apple**이 서명한 패키지를 설치합니다.

연구자들은 Apple 서명 패키지(.pkg 파일)를 설치하는 동안 **`system_installd`** 가 패키지에 포함된 모든 **설치 후** 스크립트를 **실행**한다는 사실을 발견했습니다. 이 스크립트는 기본 셸인 **`zsh`** 에서 실행되며, **`/etc/zshenv`** 파일이 있으면 비대화형 모드에서도 해당 파일의 명령을 자동으로 **실행합니다** . 공격자는 악성 `/etc/zshenv` 파일을 만든 다음 **`system_installd`가 `zsh`를 호출할 때까지 기다려** 이 동작을 악용하고 기기에서 임의의 작업을 수행할 수 있습니다.<sup>[[4]](#references)</sup>

또한 **`/etc/zshenv`는 SIP 우회뿐만 아니라 일반적인 공격 기법으로도 사용될 수 있다**는 사실이 밝혀졌습니다. 각 사용자 프로필에는 `~/.zshenv` 파일이 있으며, 이 파일은 `/etc/zshenv`와 같은 방식으로 작동하지만 루트 권한이 필요하지 않습니다. 이 파일은 `zsh`가 시작될 때마다 실행되는 지속성 메커니즘이나 권한 상승 수단으로 사용될 수 있습니다. 관리자 사용자가 `sudo -s` 또는 `sudo <command>`을 사용해 루트 권한으로 전환하면 `~/.zshenv` 파일이 실행되어 사실상 루트 권한을 얻습니다.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

[**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)에서 동일한 **`system_installd`** 프로세스가 여전히 악용될 수 있다는 사실이 밝혀졌습니다. 이 프로세스가 다음을 넣고 있었기 때문입니다: **SIP로 보호되는 임의의 이름을 가진 폴더를 `/tmp` 안에 만들고 그 안에 설치 후 스크립트를 넣는 것**. 문제는 **`/tmp` 자체는 SIP로 보호되지 않는다**는 점입니다. 따라서 여기에 **가상 이미지를** **마운트**할 수 있었고, 그러면 **설치 프로그램**은 그 안에 **설치 후 스크립트**를 넣은 다음 가상 이미지를 **마운트 해제**하고, 모든 **폴더를** **다시 만들고** 실행할 **페이로드가** 포함된 **설치 후 스크립트를 추가**했습니다. **실행할 수 있도록** .<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_cs 유틸리티](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

**`fsck_cs`** 가 **심볼릭 링크**를 따라가는 기능 때문에 중요한 파일을 손상하도록 유도되는 취약점이 확인되었습니다. 특히 공격자는 _`/dev/diskX`_ 에서 파일을 가리키는 링크를 만들었습니다`/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. _`/dev/diskX`_ 에서 **`fsck_cs`** 를 실행하면 `Info.plist`가 손상되었습니다. 이 파일의 무결성은 커널 확장 프로그램의 로드를 제어하는 운영 체제의 SIP(System Integrity Protection, 시스템 무결성 보호)에 매우 중요합니다. 파일이 손상되면 커널 제외 항목을 관리하는 SIP의 기능이 저하됩니다.<sup>[[6]](#references)</sup>

이 취약점을 악용하는 명령은 다음과 같습니다:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

이 취약점이 악용되면 심각한 결과가 초래됩니다. 일반적으로 커널 확장 프로그램의 권한을 관리하는 `Info.plist` 파일이 제 기능을 하지 못하게 됩니다. 여기에는 `AppleHWAccess.kext`와 같은 특정 확장 프로그램을 차단 목록에 추가할 수 없게 되는 문제도 포함됩니다. 결과적으로 SIP의 제어 메커니즘이 고장 나면 이 확장 프로그램이 로드되어 시스템 RAM에 대한 무단 읽기 및 쓰기 권한을 얻게 됩니다.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[SIP로 보호되는 폴더에 마운트](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

SIP로 보호되는 **폴더 위에 새 파일 시스템을 마운트해 보호를 우회**할 수 있었습니다.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[업그레이드 우회(2016)](https://objective-see.org/blog/blog_0x14.html)

OS를 업그레이드하기 위해 시스템은 `Install macOS Sierra.app`에 내장된 설치 프로그램 디스크 이미지로 부팅하도록 설정되며, `bless` 유틸리티를 사용합니다. 사용되는 명령은 다음과 같습니다:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

부팅 전에 공격자가 업그레이드 이미지(`InstallESD.dmg`)를 변경하면 이 과정의 보안이 손상될 수 있습니다. 이 공격 방식은 동적 로더(dyld)를 악성 버전(`libBaseIA.dylib`)으로 바꾸는 것입니다. 이렇게 교체하면 설치 프로그램이 시작될 때 공격자의 코드가 실행됩니다.<sup>[[7]](#references)</sup>

공격자의 코드는 업그레이드 과정에서 제어권을 획득하며, 설치 프로그램에 대한 시스템의 신뢰를 악용합니다. 공격은 메서드 스위즐링을 통해 `InstallESD.dmg` 이미지를 변조하는 방식으로 진행되며, 특히 `extractBootBits` 메서드를 노립니다. 이렇게 하면 디스크 이미지가 사용되기 전에 악성 코드를 삽입할 수 있습니다.<sup>[[7]](#references)</sup>

또한 `InstallESD.dmg` 안에는 업그레이드 코드의 루트 파일 시스템 역할을 하는 `BaseSystem.dmg`가 있습니다. 여기에 동적 라이브러리를 삽입하면 OS 수준의 파일을 변경할 수 있는 프로세스 내에서 악성 코드를 실행할 수 있어 시스템이 침해될 가능성이 크게 높아집니다.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="systemmigrationd-2023"></span>[systemmigrationd(2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

[**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) 강연에서는 SIP를 우회할 수 있는 **`systemmigrationd`** 가 **bash** 스크립트와 **perl** 스크립트를 실행하는 방식을 보여줍니다. 이 스크립트는 **`BASH_ENV`** 및 **`PERL5OPT`** 환경 변수를 통해 악용될 수 있습니다.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

[**이 블로그 게시물에 자세히 설명된 대로**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), `InstallAssistant.pkg`의 `postinstall` 스크립트는 다음을 실행하도록 허용되었습니다:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

또한 `${SHARED_SUPPORT_PATH}/SharedSupport.dmg`에 심볼릭 링크를 생성해 사용자가 **SIP 보호를 우회하여 모든 파일의 제한을 해제할** 수 있었습니다.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> **`com.apple.rootless.install`** 권한은 SIP를 우회할 수 있게 합니다.

`com.apple.rootless.install` 권한은 macOS의 시스템 무결성 보호(SIP)를 우회할 수 있는 것으로 알려져 있습니다. 특히 [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)와 관련해 언급된 바 있습니다.<sup>[[10]](#references)</sup>

이 사례에서 `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc`에 위치한 시스템 XPC 서비스에는 이 권한이 부여되어 있습니다. 이를 통해 관련 프로세스가 SIP 제약을 우회할 수 있습니다. 또한 이 서비스는 보안 조치를 적용하지 않고 파일을 이동할 수 있는 메서드를 제공하는 것으로 알려져 있습니다.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>봉인된 시스템 스냅샷

봉인된 시스템 스냅샷은 Apple이 **macOS Big Sur(macOS 11)** 에서 **시스템 무결성 보호(SIP)** 메커니즘의 일부로 도입한 기능으로, 보안과 시스템 안정성을 한층 강화합니다. 기본적으로 시스템 볼륨의 읽기 전용 버전입니다.

자세히 살펴보겠습니다.

1. **변경 불가 시스템**: 봉인된 시스템 스냅샷은 macOS 시스템 볼륨을 "변경 불가" 상태로 만들어 수정할 수 없게 합니다. 이로써 보안이나 시스템 안정성을 해칠 수 있는 무단 변경 또는 실수로 인한 변경을 방지합니다.
2. **시스템 소프트웨어 업데이트**: macOS 업데이트 또는 업그레이드를 설치하면 macOS가 새 시스템 스냅샷을 생성합니다. 그런 다음 macOS 시동 볼륨은 **APFS(Apple 파일 시스템)** 를 사용해 새 스냅샷으로 전환합니다. 업데이트 중 문제가 발생하더라도 시스템이 언제든 이전 스냅샷으로 되돌릴 수 있으므로, 업데이트 적용 과정 전체가 더 안전하고 안정적으로 이루어집니다.
3. **데이터 분리**: macOS Catalina에서 도입된 데이터 볼륨과 시스템 볼륨 분리 개념과 더불어, 봉인된 시스템 스냅샷 기능은 모든 데이터와 설정이 별도의 "**Data**" 볼륨에 저장되도록 합니다. 이렇게 분리하면 데이터가 시스템과 독립적으로 유지되어 시스템 업데이트 절차가 간소화되고 시스템 보안이 강화됩니다.

이 스냅샷은 macOS에서 자동으로 관리되며 APFS의 공간 공유 기능 덕분에 디스크 공간을 추가로 차지하지 않는다는 점을 기억하세요. 또한 이 스냅샷은 시스템 전체를 백업한 사용자 접근 가능 백업인 **Time Machine 스냅샷**과는 다르다는 점도 중요합니다.

### <span class="translation-source-anchor" id="check-snapshots"></span>스냅샷 확인

**`diskutil apfs list`** 명령은 **APFS 볼륨의 세부 정보**와 그 레이아웃을 나열합니다:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

앞선 출력에서 **사용자가 접근할 수 있는 위치**가 `/System/Volumes/Data` 아래에 마운트되어 있는 것을 확인할 수 있습니다.

또한 **macOS 시스템 볼륨 스냅샷**은 `/`에 마운트되어 있고 **봉인되어** 있습니다(OS에서 암호화 서명함). 따라서 SIP를 우회해 이를 수정하면 **OS가 더 이상 부팅되지 않습니다**.

다음 명령을 실행하면 **봉인이 활성화되어 있는지 확인**할 수도 있습니다:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

또한 스냅샷 디스크는 **읽기 전용**으로도 마운트되어 있습니다:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [SyScan360 - Stefan Esser - OS X El Capitan이 S\H/IP를 침몰시키다](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See 블로그](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: "인증되지 않은" (세 가지) 로직 버그 만세! - Objective-See 블로그](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft가 시스템 무결성 보호를 우회할 수 있는 새로운 macOS 취약점 Shrootless를 발견](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [기술 분석: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [트윗 한 개 분량의 코드로 무너진 Apple의 fruitless rootless 보안 - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Apple의 시스템 무결성 보호 우회하기 - Objective-See 블로그](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - 편두통을 일으키는 문제 - MacOS의 독특한 SIP 우회 기법 - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple, 설치 프로그램 스크립트의 취약점 완화 - Kandji 블로그](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: SIP 우회 개념 증명은 트윗으로도 충분히 공유할 수 있다](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
