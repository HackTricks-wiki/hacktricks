# <span class="translation-source-anchor" id="macos-files-folders-binaries--memory"></span>macOS 파일, 폴더, 바이너리 및 메모리

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="file-hierarchy-layout"></span>파일 계층 구조

Apple은 macOS 파일 시스템을 시스템, 로컬, 네트워크 및 사용자 도메인의 계층 구조로 설명합니다. 정확한 내용은 OS 릴리스에 따라 다르며, 시스템 위치는 점점 더 보호되거나 가상으로 구성됩니다. <sup>[[1]](#references)</sup>

- **/Applications**: 설치된 앱이 여기에 있습니다. 모든 사용자가 앱에 접근할 수 있습니다.
- **/bin**: 명령줄 바이너리
- **/cores**: 존재하는 경우 코어 덤프를 저장하는 데 사용됩니다.
- **/dev**: 모든 것이 파일로 취급되므로 하드웨어 장치가 여기에 저장된 것을 볼 수 있습니다.
- **/etc**: 구성 파일
- **/Library**: 환경설정, 캐시 및 로그와 관련된 여러 하위 디렉터리와 파일을 여기에서 찾을 수 있습니다. 루트 디렉터리와 각 사용자의 디렉터리에도 Library 폴더가 있습니다.
- **/private**: 문서화되어 있지 않지만, 앞서 언급한 폴더 중 상당수는 private 디렉터리를 가리키는 심볼릭 링크입니다.
- **/sbin**: 필수 시스템 바이너리(관리 관련)
- **/System**: macOS에 필요한 파일이 있으며, 이 트리에는 주로 Apple이 제공하는 구성 요소가 포함됩니다.
- **/tmp**: 임시 파일(`/private/tmp`를 가리키는 심볼릭 링크). 과거에는 설치된 시스템에서 주기적으로 오래된 임시 파일을 정리했으며, 간혹 그 주기가 3일이라고 설명되기도 했습니다. 하지만 현재 정리 시점은 시스템과 정책에 따라 다르므로 여기에 데이터가 계속 남아 있다고 기대하지 마세요.
- **/Users**: 사용자의 홈 디렉터리입니다.
- **/usr**: 구성 파일 및 시스템 바이너리
- **/var**: 로그 파일
- **/Volumes**: 마운트된 볼륨이 여기에 표시됩니다.
- **/.vol**: `stat a.txt`를 실행하면 `16777223 7545753 -rw-r--r-- 1 username wheel ...`와 비슷한 결과를 얻습니다. 첫 번째 숫자는 파일이 있는 볼륨의 ID이고, 두 번째 숫자는 아이노드 번호입니다. 이 정보를 사용해 `cat /.vol/16777223/7545753`을 실행하면 /.vol/을 통해 이 파일의 내용에 접근할 수 있습니다.

### <span class="translation-source-anchor" id="applications-folders"></span>응용 프로그램 폴더

- **시스템 응용 프로그램**은 `/System/Applications` 아래에 있습니다.
- **설치된** 응용 프로그램은 일반적으로 `/Applications` 또는 `~/Applications`에 설치됩니다.
- **응용 프로그램 데이터**는 루트 권한으로 실행되는 응용 프로그램의 경우 `/Library/Application Support`에서, 사용자 권한으로 실행되는 응용 프로그램의 경우 `~/Library/Application Support`에서 찾을 수 있습니다.
- 타사 응용 프로그램 **데몬** 중 **루트 권한으로 실행해야 하는** 항목은 일반적으로 `/Library/PrivilegedHelperTools/`에 있습니다.
- **샌드박스 처리된** 앱은 `~/Library/Containers` 폴더에 매핑됩니다. 각 앱에는 애플리케이션 번들 ID(`com.apple.Safari`)에 따라 이름이 지정된 폴더가 있습니다.
- **커널**은 `/System/Library/Kernels/kernel`에 있습니다.
- **Apple의 커널 확장**은 `/System/Library/Extensions`에 있습니다.
- **타사 커널 확장**은 `/Library/Extensions`에 저장됩니다.

### <span class="translation-source-anchor" id="files-with-sensitive-information"></span>민감한 정보가 포함된 파일

macOS는 자격 증명을 비롯한 민감한 정보를 여러 위치에 저장합니다.


{{#ref}}
macos-sensitive-locations.md
{{#endref}}

### <span class="translation-source-anchor" id="vulnerable-pkg-installers"></span>취약한 pkg 설치 프로그램


{{#ref}}
macos-installers-abuse.md
{{#endref}}

이 계층 구조에서 쓰기 가능한 Data 볼륨과 봉인된 System 볼륨의 차이에 관해서는 [macOS 봉인된 시스템 볼륨 및 DataVault](../macos-security-protections/macos-sealed-system-volume-and-datavault.md)를 참조하세요.

## <span class="translation-source-anchor" id="os-x-specific-extensions"></span>OS X 전용 확장자

- **`.dmg`**: Apple 디스크 이미지 파일은 설치 프로그램에 매우 자주 사용됩니다.
- **`.kext`**: 특정 구조를 따라야 하며, OS X 버전의 드라이버입니다. (번들입니다.)
- **`.plist`**: 속성 목록은 XML 또는 바이너리 형식으로 구조화된 정보를 저장합니다.
  - XML 또는 바이너리 형식일 수 있습니다. 바이너리 파일은 다음을 사용해 읽을 수 있습니다.
    - `defaults read config.plist`
    - `/usr/libexec/PlistBuddy -c print config.plist`
    - `plutil -p ~/Library/Preferences/com.apple.screensaver.plist`
    - `plutil -convert xml1 ~/Library/Preferences/com.apple.screensaver.plist -o -`
    - `plutil -convert json ~/Library/Preferences/com.apple.screensaver.plist -o -`
- **`.app`**: 표준 macOS 디렉터리 구조를 따르는 애플리케이션 번들입니다.
- **`.dylib`**: 동적 라이브러리(Windows DLL 파일과 유사)
- **`.pkg`**: 최신 플랫 설치 프로그램 패키지는 XAR 아카이브이지만, `.pkg`는 설치 프로그램 형식이지 XAR의 동의어가 아닙니다. 이전의 번들 형식 설치 프로그램 패키지는 디렉터리입니다. 패키지 구조와 검사 방법은 [macOS 설치 프로그램](macos-installers-abuse.md)을 참조하세요. <sup>[[9]](#references)[[12]](#references)</sup>
- **`.DS_Store`**: 이 파일은 각 디렉터리에 있으며 디렉터리의 속성과 사용자 지정 설정을 저장합니다.
- **`.Spotlight-V100`**: 이 폴더는 시스템의 모든 볼륨 루트 디렉터리에 나타납니다.
- **`.metadata_never_index`**: 이 파일이 볼륨의 루트에 있으면 Spotlight는 해당 볼륨을 색인화하지 않습니다.
- **`.noindex`**: 이 확장자가 붙은 파일과 폴더는 Spotlight에서 색인화되지 않습니다.
- **`.sdef`**: AppleScript가 애플리케이션과 상호 작용하는 방식을 설명하는 스크립팅 정의 파일입니다.

### <span class="translation-source-anchor" id="macos-bundles"></span>macOS 번들

번들은 Finder에서 단일 객체로 표시할 수 있도록 표준화된 계층 구조를 갖춘 디렉터리입니다. 애플리케이션 번들은 `.app` 확장자를 사용합니다. <sup>[[2]](#references)</sup>


{{#ref}}
macos-bundles.md
{{#endref}}

## <span class="translation-source-anchor" id="dyld-shared-library-cache-slc"></span>Dyld 공유 라이브러리 캐시(SLC)

macOS와 iOS에서는 일반적으로 사용되는 시스템 라이브러리와 프레임워크가 **dyld 공유 캐시**에 미리 링크되어 애플리케이션 시작 성능을 향상합니다. 논리적으로는 하나의 캐시로 취급되지만, 최신 릴리스에서는 실제 단일 파일이 아니라 기본 캐시와 여러 하위 캐시 파일로 저장될 수 있습니다. 형식과 위치는 OS 릴리스마다 달라지는 구현 세부 사항입니다. <sup>[[3]](#references)</sup>

macOS에서는 `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/`에 있으며, 이전 버전에서는 **`/System/Library/dyld/`** 에서 **공유 캐시**를 찾을 수 있습니다.\
iOS에서는 **`/System/Library/Caches/com.apple.dyld/`** 에서 찾을 수 있습니다.

dyld 공유 캐시와 마찬가지로 커널과 커널 확장도 커널 캐시로 컴파일되며, 이 캐시는 부팅 시 로드됩니다.

이전 릴리스는 [dyld_shared_cache_util](https://www.mbsplugins.de/files/dyld_shared_cache_util-dyld-733.8.zip)로 추출할 수 있었습니다. 해당 빌드는 현재 캐시 형식을 지원하지 않을 수 있습니다. 또 다른 선택지는 [**dyldextractor**](https://github.com/arandomdev/dyldextractor)입니다:

```bash
# dyld_shared_cache_util
dyld_shared_cache_util -extract ~/shared_cache/ /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# dyldextractor
dyldex -l [dyld_shared_cache_path] # List libraries
dyldex_all [dyld_shared_cache_path] # Extract all
# More options inside the readme
```

> [!TIP]
> `dyld_shared_cache_util` 도구가 작동하지 않더라도 **공유 dyld 바이너리를 Hopper에 전달**하면 Hopper가 모든 라이브러리를 식별해 조사할 **라이브러리를 선택**할 수 있다는 점에 유의하세요:

<figure><img src="../../../images/image (1152).png" alt="" width="563"><figcaption></figcaption></figure>

일부 추출기는 작동하지 않을 수 있습니다. dylib가 하드코딩된 주소로 미리 링크되어 있어 알 수 없는 주소로 이동할 수 있기 때문입니다.

> [!TIP]
> Xcode에서 에뮬레이터를 사용하면 macOS에서 다른 \*OS 기기의 공유 라이브러리 캐시를 다운로드할 수도 있습니다. 다음 위치에 다운로드됩니다: ls `$HOME/Library/Developer/Xcode/<*>OS\ DeviceSupport/<version>/Symbols/System/Library/Caches/com.apple.dyld/`, 예:`$HOME/Library/Developer/Xcode/iOS\ DeviceSupport/14.1\ (18A8395)/Symbols/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64`

### <span class="translation-source-anchor" id="mapping-slc"></span>SLC 매핑

**`dyld`** 는 SLC가 매핑되었는지 확인하기 위해 시스템 호출 **`shared_region_check_np`** (주소를 반환함)을 사용하고, SLC를 매핑하기 위해 **`shared_region_map_and_slide_np`** 를 사용합니다.

SLC는 처음 사용할 때 슬라이드되더라도 모든 **프로세스**가 **동일한 복사본**을 사용한다는 점에 유의하세요. 공격자가 시스템에서 프로세스를 실행할 수 있었다면 이로 인해 **ASLR 보호가 무력화됩니다** . 실제로 과거에 이 점이 악용되었으며 공유 영역 페이저로 해결되었습니다.

브랜치 풀은 이미지 매핑 사이에 작은 공간을 만들어 함수 인터포지션을 불가능하게 하는 작은 Mach-O dylib입니다.

### <span class="translation-source-anchor" id="shared-cache-environment-restrictions"></span>공유 캐시 환경 제한

`DYLD_SHARED_CACHE_DIR`는 캐시 디렉터리를 지정하고, `DYLD_SHARED_REGION`은 공유 영역 모드를 선택합니다. 이전의 `DYLD_DHARED_REGION` 표기는 잘못된 것이며, `avoid`는 `DYLD_SHARED_CACHE_DIR`의 값이 아닙니다. 현재 dyld에서 `private` 모드를 사용하려면 사용자 지정 공유 캐시 사용에 대한 AMFI 권한이 필요하므로, 환경 변수 설정만으로는 프로세스가 대체 캐시를 로드할 수 있음을 보장하지 않습니다. <sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="special-file-permissions"></span>특수 파일 권한

### <span class="translation-source-anchor" id="folder-permissions"></span>폴더 권한

디렉터리에서 **읽기** 권한은 항목 목록을 볼 수 있게 하고, **쓰기** 권한은 항목을 만들거나 제거할 수 있게 하며, **실행** 권한은 디렉터리를 탐색할 수 있게 합니다. 따라서 파일을 읽을 수 있어도 상위 디렉터리를 탐색할 수 없는 사용자는 경로를 통해 해당 파일에 접근할 수 없습니다. <sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="flag-modifiers"></span>플래그 수정자

파일에는 동작을 변경하는 플래그가 설정될 수 있습니다. 디렉터리의 플래그를 확인하려면 `ls -lO /path/directory`를 실행하세요.

- **`uchg`**: **uchange** 플래그라고도 하며, **파일**을 변경하거나 삭제하는 **모든 작업을 방지**합니다. 설정하려면 다음을 실행하세요: `chflags uchg file.txt`
  - 파일 소유자나 root는 `chflags nouchg file.txt`로 이 **사용자** 플래그를 해제할 수 있으므로, 이 플래그는 둘 중 어느 쪽에 대해서도 보호 기능을 제공하지 않습니다. 별도의 **시스템** 불변 플래그(`schg`)는 root만 설정할 수 있습니다. <sup>[[11]](#references)</sup>
- **`restricted`**: 이 플래그가 설정된 파일은 **SIP로 보호**됩니다(파일에 이 플래그를 추가할 수 없습니다).
- **`Sticky bit`**: sticky bit가 설정된 디렉터리에서는 파일 소유자, 디렉터리 소유자 또는 root만 항목의 이름을 바꾸거나 삭제할 수 있습니다. 다른 사용자가 파일을 삭제하거나 이동하지 못하도록 일반적으로 `/tmp`에 설정합니다.

모든 플래그는 `sys/stat.h` 파일에서 확인할 수 있으며(`mdfind stat.h | grep stat.h`를 사용해 찾으세요), 다음과 같습니다:

- `UF_SETTABLE` 0x0000ffff: 소유자가 변경할 수 있는 플래그의 마스크.
- `UF_NODUMP` 0x00000001: 파일을 덤프하지 않습니다.
- `UF_IMMUTABLE` 0x00000002: 파일을 변경할 수 없습니다.
- `UF_APPEND` 0x00000004: 파일에는 내용만 추가할 수 있습니다.
- `UF_OPAQUE` 0x00000008: 디렉터리는 union에 대해 불투명합니다.
- `UF_COMPRESSED` 0x00000020: 파일이 압축되어 있습니다(일부 파일 시스템).
- `UF_TRACKED` 0x00000040: 이 플래그가 설정된 파일은 삭제/이름 변경 알림을 보내지 않습니다.
- `UF_DATAVAULT` 0x00000080: 읽기 및 쓰기에 권한 부여가 필요합니다.
- `UF_HIDDEN` 0x00008000: 이 항목을 GUI에 표시하지 않아야 한다는 힌트입니다.
- `SF_SUPPORTED` 0x009f0000: 슈퍼유저가 지원하는 플래그의 마스크.
- `SF_SETTABLE` 0x3fff0000: 슈퍼유저가 변경할 수 있는 플래그의 마스크.
- `SF_SYNTHETIC` 0xc0000000: 시스템에서 읽기 전용으로 설정하는 합성 플래그의 마스크.
- `SF_ARCHIVED` 0x00010000: 파일이 보관 처리되었습니다.
- `SF_IMMUTABLE` 0x00020000: 파일을 변경할 수 없습니다.
- `SF_APPEND` 0x00040000: 파일에는 내용만 추가할 수 있습니다.
- `SF_RESTRICTED` 0x00080000: 쓰기에 권한 부여가 필요합니다.
- `SF_NOUNLINK` 0x00100000: 항목을 제거하거나 이름을 바꾸거나 그 위에 마운트할 수 없습니다.
- `SF_FIRMLINK` 0x00800000: 파일이 firmlink입니다.
- `SF_DATALESS` 0x40000000: 파일은 데이터가 없는 객체입니다.

### <span class="translation-source-anchor" id="file-acls"></span>**파일 ACL**

파일 **ACL**에는 **ACE** (액세스 제어 항목)가 포함되며, 사용자마다 더 **세분화된 권한**을 할당할 수 있습니다.

**디렉터리**에 다음 권한을 부여할 수 있습니다: `list`, `search`, `add_file`, `add_subdirectory`, `delete_child`, `delete_child`.\
**파일**의 경우: `read`, `write`, `append`, `execute`.

파일에 ACL이 포함되어 있으면 권한을 나열할 때 **다음과 같이 "+"가 표시됩니다**:

```bash
ls -ld Movies
drwx------+   7 username  staff     224 15 Apr 19:42 Movies
```

다음 명령으로 파일의 **ACL을 읽을** 수 있습니다:

```bash
ls -lde Movies
drwx------+ 7 username  staff  224 15 Apr 19:42 Movies
 0: group:everyone deny delete
```

다음 명령으로 **ACL이 있는 모든 파일을** 찾을 수 있습니다(매우 느립니다):

```bash
ls -RAle / 2>/dev/null | grep -E -B1 "\d: "
```

### <span class="translation-source-anchor" id="extended-attributes"></span>확장 속성

확장 속성은 파일의 일반 속성과 별도로 저장되는 이름이 지정된 메타데이터 값입니다. `ls -l@`로 목록을 확인하고, `xattr`로 살펴보거나 수정할 수 있습니다. <sup>[[5]](#references)</sup> 일반적인 확장 속성은 다음과 같습니다:

- `com.apple.resourceFork`: 리소스 포크 호환성. `filename/..namedfork/rsrc`로도 확인할 수 있습니다.
- `com.apple.quarantine`: macOS Gatekeeper 격리 메타데이터
- `metadata:*`: macOS 메타데이터(예: `_backup_excludeItem` 또는 `kMD*`)
- `com.apple.lastuseddate` (#PS): 파일을 마지막으로 사용한 날짜
- `com.apple.FinderInfo`: 색상 태그와 같은 macOS Finder 정보
- `com.apple.TextEncoding`: ASCII 텍스트 파일의 텍스트 인코딩 지정
- `com.apple.logd.metadata`: `/var/db/diagnostics`의 파일에서 logd가 사용
- `com.apple.genstore.*`: 세대별 저장소(파일 시스템 루트의 `/.DocumentRevisions-V100`)
- `com.apple.rootless`: 시스템 무결성 보호와 관련된 macOS 메타데이터
- `com.apple.uuidb.boot-uuid`: 고유 UUID를 사용한 부팅 에포크의 logd 표시
- `com.apple.decmpfs`: macOS 투명 파일 압축 메타데이터
- `com.apple.cprotect`: \*OS: 파일별 암호화 데이터(III/11)
- `com.apple.installd.*`: \*OS: installd에서 사용하는 메타데이터(예: `installType`, `uniqueInstallID`)

### <span class="translation-source-anchor" id="resource-forks--macos-ads"></span>리소스 포크 | macOS ADS

리소스 포크는 macOS에서 대체 데이터 스트림을 제공합니다. 콘텐츠는 `com.apple.ResourceFork` 확장 속성에 저장하고 `file/..namedfork/rsrc`를 통해 액세스할 수 있습니다.

```bash
echo "Hello" > a.txt
echo "Hello Mac ADS" > a.txt/..namedfork/rsrc

xattr -l a.txt #Read extended attributes
com.apple.ResourceFork: Hello Mac ADS

ls -l a.txt # The data-fork length is still 6 bytes
-rw-r--r--@ 1 username  wheel  6 17 Jul 01:15 a.txt
```

이 확장 속성이 포함된 모든 **파일을 찾으려면** 다음 명령을 사용하세요:

```bash
find / -type f -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.ResourceFork"
```

### decmpfs

`com.apple.decmpfs` 확장 속성에는 투명 압축을 위한 메타데이터가 저장되며, 암호화를 나타내지는 않습니다. 압축 형식에 따라 압축된 데이터는 속성 또는 리소스 포크에 저장될 수 있으며, 읽을 때 투명하게 압축이 해제됩니다.

`UF_COMPRESSED` 플래그는 `ls -lO`에서 `compressed`로 표시됩니다. 이 플래그를 수동으로 해제하지 마세요. 압축된 표현을 시스템이 잘못 해석할 수 있습니다.

플래그를 해제하는 명령은 포렌식 검토에 유용하므로 여기에 표시하지만, 압축된 파일에 실행하면 메타데이터가 복구될 때까지 파일이 비어 있거나 액세스할 수 없는 것처럼 보일 수 있습니다:

```bash
chflags nocompressed /path/to/file
```

내장된 `/usr/bin/afscexpand` 유틸리티는 투명하게 압축된 파일을 강제로 압축 해제할 수 있습니다. 별도의 타사 `afsctool` 유틸리티도 Apple 파일 시스템 압축을 검사하거나 해제할 수 있지만, 내장 명령과 혼동해서는 안 됩니다. <sup>[[8]](#references)</sup>


### <span class="translation-source-anchor" id="interesting-configuration-locations-macos"></span>흥미로운 구성 위치(macOS)

| 경로 / 위치 | 용도 / 구성 항목 | 보안 / 공격 가능성 |
|---|---|---|
| `/System/Library/FeatureFlags/Domain/` | 시스템 데몬 및 프레임워크의 선택적 또는 실험적 동작을 제어하는 Apple 기능 플래그 plist 파일을 저장합니다. | 공격자가 SIP를 우회하거나 권한을 획득할 수 있다면, 이를 변조해 숨겨진 코드 경로를 활성화하거나 보호 장치를 비활성화할 수 있습니다. |
| `/System/Library/CoreServices/systemVersion.plist` | 앱 및 설치 프로그램이 동작 여부를 결정할 때 사용하는 macOS 버전 메타데이터(ProductVersion, BuildVersion)를 보유합니다. | 수정하면 앱이나 설치 프로그램이 지원되지 않는 OS 버전을 받아들이거나 기능을 잠금 해제하도록 속일 수 있습니다. |
| `/Library/Preferences/com.apple.*.plist` & `~/Library/Preferences/*.plist` | 앱 / 시스템 전체 환경설정 | 쓰기가 가능하면 공격자가 설정을 주입해 앱 동작을 유도하거나 보호 기능을 비활성화하거나 잘못된 구성을 초래할 수 있습니다. |
| `/Library/LaunchDaemons/` / `/Library/LaunchAgents/` | 백그라운드 데몬 및 에이전트의 plist 정의 | 악성 plist를 삽입하거나 조작하면(권한이 허용되는 경우) 지속성을 확보하거나 권한을 상승시킬 수 있습니다. |
| `/etc/hosts` | 시스템 DNS 확인자가 사용하는 호스트 이름 ↔ IP 매핑 | 도메인 이름 리디렉션, 트래픽 가로채기, 로컬에서 제어하는 서비스 스푸핑 |
| `/etc/sudoers` | 누가 어떤 조건에서 `sudo`로 명령을 실행할 수 있는지 정의합니다. | 손상된 sudoers 파일은 공격자 계정에 루트 권한이나 부적절한 권한을 부여할 수 있습니다. |
| `/private/var/db/dslocal/nodes/Default/users/` | 로컬 사용자 계정 정의 plist | 변조하면 사용자 계정, 암호 해시 또는 사용자 메타데이터를 생성하거나 수정할 수 있습니다. |
| `/System/Library/Extensions/` / `/Library/Extensions/` | 커널 확장 프로그램 / 드라이버 | kext를 설치하거나 수정하면 커널 수준의 제어 권한을 얻을 수 있으며, SIP 및 서명 정책으로 강력하게 보호됩니다. |
| `/private/var/db/SystemPolicyConfiguration/` | 시스템 정책 적용을 위한 설정을 저장합니다(예: Gatekeeper, 공증). | 이를 변조하면 정책 검사 또는 신뢰 규칙을 우회할 수 있습니다. |
| `/usr/libexec/ssh-keysign`, `/etc/ssh/ssh_config`, `/etc/ssh/sshd_config` | SSH 헬퍼 바이너리 및 구성 파일 | 잘못 구성하면 SSH 보안이 취약해지거나 무단 액세스 또는 안전하지 않은 알고리즘 사용으로 이어질 수 있습니다. |
| `/System/Library/Sandbox/Profiles` | 프로세스 작업을 제한하는 데 사용되는 시스템 샌드박스 프로필(SBPL) | 프로필을 교체하거나 변경하면 샌드박스 탈출 경로가 열리거나 격리 기능이 약화될 수 있습니다. |

> **참고**: 이러한 경로 중 상당수는 SIP로 보호되는 디렉터리(예: `/System`)에 있으며, SIP를 비활성화하거나 우회하지 않는 한 쓰기가 차단됩니다.  


## <span class="translation-source-anchor" id="universal-binaries-and-mach-o-format"></span>유니버설 바이너리와 Mach-O 형식

Mach-O는 macOS의 기본 실행 파일 형식입니다. 유니버설 바이너리, 즉 팻 바이너리는 여러 아키텍처별 Mach-O 슬라이스를 하나의 파일에 담습니다. 전용 페이지에서 두 형식에 대해 설명합니다:

{{#ref}}
universal-binaries-and-mach-o-format.md
{{#endref}}


## <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS 메모리 덤프

{{#ref}}
macos-memory-dumping.md
{{#endref}}

## <span class="translation-source-anchor" id="file-risk-and-handler-metadata"></span>파일 위험도 및 처리기 메타데이터

LaunchServices, 파일 격리 및 Gatekeeper는 함께 작동하여 macOS가 다운로드한 파일을 처리하고 확장자 및 URL 스킴에 사용할 앱을 선택하는 방식에 영향을 줍니다. 데이터베이스와 내부 리소스 파일은 릴리스마다 달라집니다. 비공개 CoreTypes 경로를 안정적인 정책 인터페이스로 간주하지 말고 전용 페이지를 참고하세요:

레거시 CoreTypes 위험도 메타데이터가 `/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/System`에 표시되는 릴리스에서 흔히 접하는 범주는 다음과 같습니다:<sup>[[7]](#references)</sup>

- **`LSRiskCategorySafe`**: 해당 앱 정책에 따라 자동으로 열어도 안전하다고 간주되는 콘텐츠입니다.
- **`LSRiskCategoryNeutral`**: 일반적으로 경고를 표시하지 않으며 자동으로 열리지 않는 콘텐츠입니다.
- **`LSRiskCategoryUnsafeExecutable`**: 사용자에게 앱 경고를 표시해야 하는 실행 가능한 콘텐츠입니다.
- **`LSRiskCategoryMayContainUnsafeExecutable`**: 실행 가능한 콘텐츠를 포함할 수 있어 추가 검사가 필요한 아카이브 등의 컨테이너입니다.

이는 구현 세부 사항이지 안정적인 공개 정책 API가 아닙니다. 테스트 중인 macOS 버전에서 실제 메타데이터와 Safari/Gatekeeper의 동작을 확인하세요.

{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

{{#ref}}
../macos-security-protections/macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="log-files"></span>로그 파일

- **`$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`**: 다운로드한 파일에 관한 정보(예: 파일을 다운로드한 URL)를 포함합니다.
- **통합 로그**: 최신 macOS 버전에서는 `log show` 및 `log stream`으로 시스템 및 애플리케이션 이벤트를 조회합니다. <sup>[[6]](#references)</sup>
- **`/var/log/system.log`** 및 **`/private/var/log/asl/*.asl`**: 오래된 시스템에서 여전히 관련성이 있을 수 있는 레거시 로그 아티팩트입니다. 해당 버전에서는 `/System/Library/LaunchDaemons/com.apple.syslogd.plist`가 `syslogd`를 구성합니다. `launchctl list | grep com.apple.syslogd`를 사용하면 해당 서비스가 로드되었는지 확인하는 데 도움이 됩니다.
- **`$HOME/Library/Preferences/com.apple.recentitems.plist`**: "Finder"를 통해 최근에 접근한 파일과 애플리케이션을 저장합니다.
- **`$HOME/Library/Preferences/com.apple.loginitems.plist`**: 로그인 항목과 관련된 레거시 환경설정 경로입니다. 최신 macOS 버전에서는 추가 메커니즘을 사용합니다.
- **`$HOME/Library/Logs/DiskUtility.log`**: 드라이브(USB 기기 포함)에 관한 정보가 들어 있을 수 있는 레거시 디스크 유틸리티 로그입니다.
- **`/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`**: 무선 액세스 포인트에 관한 데이터입니다.
- **`/private/var/db/launchd.db/com.apple.launchd/overrides.plist`**: 레거시 launchd 재정의 데이터입니다.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple - 파일 시스템 프로그래밍 가이드](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/)
- [2] [Apple - 번들 프로그래밍 가이드](https://developer.apple.com/library/archive/documentation/CoreFoundation/Conceptual/CFBundles/AboutBundles/AboutBundles.html)
- [3] [Apple 개발자 포럼 - dyld 공유 캐시 개요](https://developer.apple.com/forums/thread/692383)
- [4] [Apple - 파일 시스템 프로그래밍 가이드: macOS 파일 시스템 보안](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)
- [5] [`xattr(1)` - macOS 매뉴얼 페이지](https://manp.gs/mac/1/xattr)
- [6] [`log(1)` - macOS 매뉴얼 페이지](https://manp.gs/mac/1/log)
- [7] [Apple 개발자 - Launch Services](https://developer.apple.com/documentation/coreservices/launch_services)
- [8] [`afscexpand(1)` - macOS 매뉴얼 페이지](https://manp.gs/mac/1/afscexpand)
- [9] [Apple 개발자 포럼 - Apple 아카이브 압축 해제](https://developer.apple.com/forums/thread/133985)
- [10] [애플 dyld - DyldProcessConfig.cpp](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [11] [Apple - 셸 스크립트 보안: 특수 파일 권한 플래그](https://developer.apple.com/library/archive/documentation/OpenSource/Conceptual/ShellScripting/ShellScriptSecurity/ShellScriptSecurity.html)
- [12] [Apple - 코드 서명 작업: 설치 프로그램 패키지](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html)
{{#include ../../../banners/hacktricks-training.md}}
