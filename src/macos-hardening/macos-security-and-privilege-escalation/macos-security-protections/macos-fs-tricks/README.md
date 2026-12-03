# <span class="translation-source-anchor" id="macos-fs-tricks"></span>macOS 파일 시스템 트릭

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>POSIX 권한 조합

**디렉터리**에서는 세 가지 권한 비트의 의미가 일반 파일에서와 다릅니다. `chmod(1)`에서는 디렉터리에 적용된 실행 비트를 "**검색**"이라고 합니다:<sup>[[2]](#references)</sup>

> `0100` 파일에서는 소유자의 실행을 허용합니다. 디렉터리에서는 소유자가 디렉터리를 **검색**하도록 허용합니다.

- **읽기** - 디렉터리 항목을 **열거**할 수 있습니다(이름 목록 보기).
- **쓰기** - 디렉터리에서 항목을 **생성, 이름 변경 및 삭제**할 수 있습니다. 이는 파일이 아니라 해당 파일을 *포함하는* 디렉터리에 적용되는 권한이라는 점에 유의하세요. 상위 디렉터리에 쓸 수 있다면 읽거나 쓸 수 없는 파일도 삭제할 수 있습니다.
  - **하위 디렉터리**를 삭제하려면 해당 디렉터리가 비어 있어야 합니다. 따라서 그 안의 모든 항목을 삭제할 수 있을 만큼 충분한 권한이 필요합니다.
  - 디렉터리에 **스티키 비트** (`S_ISVTX`, 예: `/tmp`)가 설정되어 있으면 이 작업은 제한됩니다. POSIX에 따르면 이 경우 프로세스는 파일의 소유자이거나 디렉터리의 소유자이거나 적절한 권한을 가진 경우에만 해당 디렉터리의 파일을 삭제하거나 이름을 변경할 수 있습니다.<sup>[[1]](#references)</sup>
- **실행 / 검색** - 디렉터리를 **통과할 수 있습니다** . 경로명 해석은 각 구성 요소를 "바로 앞 구성 요소가 지정한 디렉터리에서" 찾으므로, **경로 접두부의 구성 요소 하나라도 검색 권한을 잃으면 그 아래의 모든 항목에 경로로 접근할 수 없습니다**, 리프 파일 자체를 모든 사용자가 읽을 수 있더라도 마찬가지입니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>위험한 조합

**루트 소유의 파일/폴더를 덮어쓰는 방법**. 단, 다음과 같은 경우:

- 경로상의 상위 **디렉터리 소유자** 중 한 명이 해당 사용자임
- 경로상의 상위 **디렉터리 소유자** 중 한 명이 **사용자 그룹**이며 **쓰기 권한**이 있음
- 사용자 **그룹**에 **파일**에 대한 **쓰기** 권한이 있음

앞선 조합 중 하나라도 해당하면 공격자는 예상 경로에 **심볼릭 링크/하드 링크**를 **삽입**해 권한이 필요한 임의 쓰기를 수행할 수 있습니다.

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>폴더 루트 R+X 특수 사례

이는 앞서 설명한 경로명 해석 규칙에서 바로 도출됩니다. **디렉터리에서 루트에만 R+X 권한을 부여하면**, 그 안의 파일은 다른 모든 사용자가 *경로를 통해* 접근할 수 없습니다. 하지만 **파일 자체의 권한 비트는 여전히 허용적일 수 있습니다**. 가로막는 것은 디렉터리뿐입니다.

따라서 파일을 **해당 디렉터리 밖으로** 꺼낼 수 있는 수단이 있다면, 예를 들어 권한이 높은 프로세스가 공격자가 지정한 경로를 사용자가 *통과할 수 있는* 위치로 **이동/이름 변경/복사**한다면, 파일 자체의 권한 모드를 우회하지 않고도 임의 읽기가 가능해집니다:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

권한이 높은 파일 이동 도구(설치 프로그램, 로그 순환 도구, 충돌/진단 정보 수집기, 백업 및 "내보내기" 기능) 중 낮은 권한의 사용자가 원본 경로를 지정할 수 있는 것을 찾아보세요.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>심볼릭 링크 / 하드 링크

### <span class="translation-source-anchor" id="permissive-filefolder"></span>권한이 느슨한 파일/폴더

권한이 높은 프로세스가 **파일**에 데이터를 쓸 때, 그 파일이 **권한이 낮은 사용자**에 의해 **제어될 수 있거나** 해당 사용자가 **미리 만들었을** 수 있는 경우. 사용자는 심볼릭 링크나 하드 링크를 통해 **다른 파일을 가리키도록 할 수 있으며** , 권한이 높은 프로세스는 그 파일에 씁니다.

공격자가 **임의 쓰기를 악용해 권한을 상승시킬** 수 있는 다른 섹션도 확인하세요.

### <span class="translation-source-anchor" id="open-o_nofollow"></span>`O_NOFOLLOW` 열기

[`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html)에 따르면: *"마스크에 `O_NOFOLLOW`를 사용하고 `open()`에 전달된 대상 파일이 심볼릭 링크이면 `open()`은 실패합니다."* **마지막** 구성 요소만 검사합니다. — 모든 **중간** 구성 요소는 여전히 확인되고 따라갑니다. 따라서 `O_NOFOLLOW`로 쓰기를 "보호"한 개발자도 대상 경로의 **상위 디렉터리** 어디에든 심볼릭 링크를 심으면 공격받을 수 있습니다.<sup>[[3]](#references)</sup>

같은 매뉴얼 페이지에는 이 허점을 실제로 막는 플래그가 설명되어 있습니다:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *"경로의 ... 어떤 구성 요소라도 `open()`에 전달되었을 때 심볼릭 링크이면 `open()`은 실패합니다."*
- **`O_RESOLVE_BENEATH`** — *"지정한 경로 확인이 fd와 연결된 디렉터리의 범위를 벗어나면 `openat()` 호출은 실패합니다."*

그렇지 않으면 이미 검증한 디렉터리 FD를 기준으로 `openat()`을 사용하거나, `realpath()`를 사용한 뒤 다시 검증하는 것이 경로 중간의 심볼릭 링크 교체를 막는 방법입니다.

## .fileloc

**`.fileloc`** 확장자를 가진 파일은 다른 애플리케이션이나 바이너리를 가리킬 수 있으므로, 해당 파일을 열면 그 애플리케이션/바이너리가 실행됩니다.\
예:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>파일 디스크립터

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>FD 누출(`O_CLOEXEC` 없음)

`open` 호출에 `O_CLOEXEC` 플래그가 없으면 파일 디스크립터가 자식 프로세스에 상속됩니다. 따라서 권한이 높은 프로세스가 권한이 필요한 파일을 열고 공격자가 제어하는 프로세스를 실행하면, 공격자는 **권한이 필요한 파일의 FD를 상속받게 됩니다**.

대표적인 사례는 OS X 10.10의 **`DYLD_PRINT_TO_FILE` LPE**입니다([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld`는 **제한된(suid root) 바이너리**에서도 `DYLD_PRINT_TO_FILE=/path`을 따랐습니다. 이 변수는 `processDyldEnvironmentVariable()` 바깥에서 파싱되었기 때문입니다.
- 이 코드는 `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)`를 실행했고, 따라서 **임의의 경로에 root 소유 파일을 만들었습니다**.
- FD는 **닫히지 않았고 exec 시 닫기 플래그도 없었으므로**, suid 바이너리의 모든 자식 프로세스는 **root 소유 파일에 쓸 수 있는 FD**를 상속받았습니다.
- 예를 들어 `DYLD_PRINT_TO_FILE=/etc/target suid_binary`를 실행한 다음 자식 프로세스에서 상속된 FD 번호를 읽으면 임의의 root 소유 파일에 쓸 수 있었습니다. `fcntl(fd, F_SETFL, 0)`로 `O_APPEND`까지 해제해 덧붙이는 대신 덮어쓸 수도 있었습니다.

권한이 높은 프로세스가 사용자가 제어하는 무언가를 `exec`하기 **전에** 파일을 여는 경우(도우미 도구, `$EDITOR`를 통해 호출되는 `crontab` 방식의 편집기, 환경 변수 경로를 사용해 여는 로그/디버그 파일 등)에도 같은 형태의 문제가 발생합니다. 상속된 FD를 다음과 같이 열거하세요:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

`2`보다 큰 번호 중 직접 열 수 없는 파일을 가리키는 FD는 무엇이든 임의 쓰기(또는 임의 읽기) 원시 기능입니다.

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>격리 속성(quarantine xattrs) 우회 기법은 피하세요

### <span class="translation-source-anchor" id="remove-it"></span>제거

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>uchg / uchange / uimmutable 플래그

파일/폴더에 이 불변 속성이 있으면 xattr를 설정할 수 없습니다.

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>xattr를 지원하지 않는 파일 시스템

macOS에서 마운트할 수 있는 모든 파일 시스템이 **확장 속성**을 기본적으로 저장하는 것은 아닙니다. HFS+와 APFS는 지원하지만, **FAT32, exFAT 및 (대부분의) NFS 마운트는 지원하지 않습니다** — macOS는 **AppleDouble** 보조 파일을 `._<filename>`라는 이름으로 기록해 이를 에뮬레이션합니다([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

검역의 경우 xattr를 실제로 같은 볼륨에 기록하고 **다시 읽을 수 있어야** 유지되므로 이 점이 중요합니다:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

나중에 볼륨을 읽을 때 `._` 보조 파일을 무시하는 경로를 사용하거나(또는 보조 파일이 제거/삭제되면), 해당 파일은 **검역 플래그 없이** 도착합니다 — 검역되지 않은 `.app`만으로도 App Sandbox를 벗어날 수 있습니다. 이는 [macOS Sandbox Debug & Bypass](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute)에서 설명한 내용입니다.

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>writeextattr ACL 및 AppleDouble 검역 동작

`writeextattr` ACL 예시, `com.apple.acl.text` AppleDouble 메커니즘, 사이드카 구성 및 검증 단계는 [AppleDouble/ACL 검역 우회 재현](macos-appledouble-acl-quarantine-bypass.md)을 참조하세요.

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>서명 검사 우회

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>플랫폼 바이너리 검사 우회

일부 보안 검사에서는 바이너리가 **플랫폼 바이너리**인지 확인합니다. 예를 들어 XPC 서비스에 연결을 허용하기 위해서입니다. 하지만 https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/ 우회 사례에서 드러났듯이, 플랫폼 바이너리(예: /bin/ls)를 가져와 환경 변수를 사용해 dyld를 통해 익스플로잇을 주입하여 변수 `DYLD_INSERT_LIBRARIES`를 사용합니다.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>`CS_REQUIRE_LV` 및 `CS_FORCED_LV` 플래그 우회

실행 중인 바이너리가 다음과 같은 코드를 사용해 자체 플래그를 수정하여 검사를 우회할 수 있습니다:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>코드 서명 우회

번들에는 **`_CodeSignature/CodeResources`** 파일이 있으며, 여기에는 **번들**에 포함된 모든 **파일**의 **해시**가 들어 있습니다. CodeResources의 해시도 **실행 파일에 임베드되어** 있으므로 이 역시 건드릴 수 없습니다.

하지만 서명을 검사하지 않는 파일도 있습니다. plist에서 omit 키로 지정된 파일이며, 예를 들면 다음과 같습니다:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

CLI에서 리소스의 서명을 계산할 수 있습니다:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>DMG 마운트

사용자는 기존 폴더 위에 사용자 지정 DMG를 마운트할 수 있습니다. 사용자 지정 콘텐츠가 포함된 DMG 패키지를 만드는 방법은 다음과 같습니다:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

일반적으로 macOS는 `com.apple.DiskArbitrarion.diskarbitrariond` Mach 서비스를 통해 디스크를 마운트합니다(`/usr/libexec/diskarbitrationd`에서 제공). LaunchDaemons plist 파일에 `-d` 매개변수를 추가하고 재시작하면, 로그가 `/var/log/diskarbitrationd.log`에 저장됩니다.\
하지만 `hdik` 및 `hdiutil` 같은 도구를 사용해 `com.apple.driver.DiskImages` kext와 직접 통신할 수도 있습니다.

## <span class="translation-source-anchor" id="arbitrary-writes"></span>임의 쓰기

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>주기적으로 실행되는 셸 스크립트

스크립트가 **셸 스크립트**로 해석될 수 있다면, 매일 실행되는 **`/etc/periodic/daily/999.local`** 셸 스크립트를 덮어쓸 수 있습니다.

다음 명령으로 이 스크립트의 실행을 **흉내 낼** 수 있습니다: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>데몬

임의의 스크립트를 실행하는 plist를 사용해 **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** 같은 임의의 **LaunchDaemon**을 작성합니다. 예를 들면 다음과 같습니다:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

루트 권한으로 실행할 **명령**을 넣어 `/Applications/Scripts/privesc.sh` 스크립트를 생성하면 됩니다.

### <span class="translation-source-anchor" id="sudoers-file"></span>Sudoers 파일

**임의 쓰기** 권한이 있다면 **`/etc/sudoers.d/`** 폴더에 파일을 만들어 자신에게 **sudo** 권한을 부여할 수 있습니다.

### <span class="translation-source-anchor" id="path-files"></span>PATH 파일

**`/etc/paths`** 파일은 PATH 환경 변수를 구성하는 주요 위치 중 하나입니다. 이 파일을 덮어쓰려면 루트 권한이 필요하지만, **권한이 있는 프로세스**의 스크립트가 **전체 경로를 지정하지 않고 명령을 실행**한다면 이 파일을 수정해 해당 명령을 **가로챌** 수 있습니다.

또한 **`/etc/paths.d`** 에 파일을 작성해 `PATH` 환경 변수에 새 폴더를 추가할 수도 있습니다.

### cups-files.conf

이 기법은 [이 글](https://www.kandji.io/blog/macos-audit-story-part1)에서 사용되었습니다.<sup>[[8]](#references)</sup>

다음 내용을 포함하는 `/etc/cups/cups-files.conf` 파일을 만듭니다:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

그러면 권한이 777인 `/etc/sudoers.d/lpe` 파일이 생성됩니다. 끝부분에 덧붙인 불필요한 내용은 오류 로그 생성을 유도하기 위한 것입니다.

그런 다음 `/etc/sudoers.d/lpe`에 `%staff ALL=(ALL) NOPASSWD:ALL` 같은 권한 상승에 필요한 설정을 작성합니다.

그런 다음 `/etc/cups/cups-files.conf` 파일을 다시 수정해 `LogFilePerm 700`을 지정하고, `cupsctl`을 실행해 새 sudoers 파일을 유효하게 만듭니다.

### <span class="translation-source-anchor" id="sandbox-escape"></span>샌드박스 탈출

파일 시스템(FS)에 대한 임의 쓰기 권한으로 macOS 샌드박스를 탈출할 수 있습니다. 몇 가지 예시는 [macOS 자동 시작](../../../../macos-auto-start-locations.md) 페이지를 참조하세요. 일반적인 방법 중 하나는 시작 시 명령을 실행하는 Terminal 환경설정 파일을 `~/Library/Preferences/com.apple.Terminal.plist`에 작성한 다음 `open`으로 여는 것입니다.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>다른 사용자로 쓰기 가능한 파일 생성

아주 흔한 권한 상승 기법은 **권한이 높은 프로세스가 사용자가 제어하는 디렉터리에 파일을 만들게 한 다음** , 해당 파일에 대한 **쓰기 권한**을 유지하는 것입니다. 필요한 요소는 두 가지입니다.

1. 소유한 디렉터리(또는 **상속 가능한 ACL**을 설정할 수 있는 디렉터리). 그 안에 생성되는 모든 항목이 사용자의 권한을 상속합니다.
2. 파일을 만들 **위치**를 지정할 수 있는 권한이 높은/`suid` 프로세스입니다. 일반적으로 디버깅/로깅 환경 변수, 구성 파일 또는 헬퍼의 XPC API를 통해 지정합니다.

생성된 파일이 다른 사용자의 소유이더라도 사용자가 파일을 쓸 수 있게 해주는 것은 **상속 가능한 ACL**입니다. 상속 플래그 `file_inherit` / `directory_inherit`는 [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html)에 문서화되어 있습니다.<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

이제 권한이 높은 프로세스가 `$DIRNAME` 안에 만드는 모든 파일을 **사용자가 쓸 수 있습니다**. 해당 디렉터리가 나중에 **root 권한으로 실행되는** 위치이기도 하다면(`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, LaunchDaemon 디렉터리 등), 이는 곧바로 root 권한 상승으로 이어집니다. 파일을 확보한 뒤 무엇을 작성할지는 위의 [Sudoers File](#sudoers-file) 및 [cups-files.conf](#cups-filesconf) 섹션을 참조하세요.

“환경 변수로 root 프로세스가 파일을 만들게 하고, FD가 사용자에게 유출되는” 과정을 자세히 다룬 예제는 위의 [FD 유출(`O_CLOEXEC` 없음)](#leak-fd-no-o_cloexec)을 참조하세요.

## <span class="translation-source-anchor" id="posix-shared-memory"></span>POSIX 공유 메모리

**POSIX 공유 메모리**를 사용하면 POSIX 호환 운영체제의 프로세스가 공통 메모리 영역에 접근할 수 있으므로, 다른 프로세스 간 통신 방식보다 빠르게 통신할 수 있습니다. 공유 메모리 객체를 `shm_open()`으로 만들거나 열고, `ftruncate()`로 크기를 설정한 다음, `mmap()`을 사용해 프로세스의 주소 공간에 매핑합니다. 그러면 프로세스가 이 메모리 영역을 직접 읽고 쓸 수 있습니다. 동시 접근을 관리하고 데이터 손상을 방지하기 위해 뮤텍스나 세마포어 같은 동기화 메커니즘을 자주 사용합니다. 마지막으로 프로세스는 `munmap()`과 `close()`로 공유 메모리의 매핑을 해제하고 닫으며, 필요하다면 `shm_unlink()`로 메모리 객체를 제거합니다. 이 시스템은 여러 프로세스가 공유 데이터에 빠르게 접근해야 하는 환경에서 효율적이고 빠른 IPC를 구현하는 데 특히 효과적입니다.

<details>

<summary>생산자 코드 예제</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>소비자 코드 예제</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>macOS 가드 디스크립터

**macOS 가드 디스크립터**는 사용자 애플리케이션의 **파일 디스크립터 작업**을 더 안전하고 신뢰할 수 있게 하기 위해 macOS에 도입된 보안 기능입니다. 가드 디스크립터를 사용하면 파일 디스크립터에 특정 제한, 즉 “가드”를 설정할 수 있으며, 커널이 이를 적용합니다.

이 기능은 **무단 파일 접근**이나 **경쟁 조건**과 같은 유형의 보안 취약점을 방지하는 데 특히 유용합니다. 예를 들어 스레드가 파일 디스크립터에 접근해 **취약한 다른 스레드에도 해당 디스크립터에 접근할 수 있게 하거나** , 파일 디스크립터가 취약한 자식 프로세스에 **상속될** 때 이러한 취약점이 발생합니다. 이 기능과 관련된 함수는 다음과 같습니다.

- `guarded_open_np`: 가드가 설정된 파일 디스크립터를 엽니다.
- `guarded_close_np`: 해당 디스크립터를 닫습니다.
- `change_fdguard_np`: 파일 디스크립터의 가드 플래그 변경(가드 보호 제거 포함)

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [POSIX.1-2024 — 기본 정의, 4장(파일 접근 권한, 디렉터리 보호, 경로명 해석)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [`chmod(1)` 매뉴얼 페이지](https://keith.github.io/xcode-man-pages/chmod.1.html) (디렉터리 검색/실행 비트, ACL 상속 플래그)
- [3] [`open(2)` 매뉴얼 페이지](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - OS X 10.10 DYLD_PRINT_TO_FILE 로컬 권한 상승](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (exec 시 닫히지 않은 유출된 FD)
- [5] [The Eclectic Light Company - 확장 속성을 보존하는 파일 시스템 및 클라우드 서비스는 무엇인가?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - macOS 샌드박스 탈출의 새로운 시대](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Apple 취약점 파헤치기: diskarbitrationd 및 storagekitd 감사 이야기 1부](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
