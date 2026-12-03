# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>키오스크 탈출

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>물리적 장치 확인

| 구성 요소    | 조치                                                             |
| ------------ | ------------------------------------------------------------------ |
| 전원 버튼 | 장치를 껐다가 다시 켜면 시작 화면이 표시될 수 있습니다    |
| 전원 케이블  | 전원을 잠시 차단했을 때 장치가 재부팅되는지 확인합니다 |
| USB 포트    | 단축키가 더 많은 물리 키보드 연결                      |
| 이더넷     | 네트워크 스캔 또는 스니핑으로 추가 악용이 가능할 수 있습니다           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>GUI 애플리케이션 내에서 가능한 조치를 확인합니다

**일반 대화 상자**란 **파일 저장**, **파일 열기**, 글꼴이나 색상 선택 등의 옵션을 말합니다. 대부분 **전체 탐색기 기능을 제공합니다**. 즉, 이러한 옵션에 접근할 수 있다면 탐색기 기능을 사용할 수 있습니다:

- 닫기/다른 이름으로 닫기
- 열기/연결 프로그램
- 인쇄
- Export/Import
- 검색
- 검사

다음 작업이 가능한지 확인해야 합니다:

- 파일 수정 또는 새 파일 만들기
- 심볼릭 링크 만들기
- 제한된 영역에 접근하기
- 다른 앱 실행하기

### <span class="translation-source-anchor" id="command-execution"></span>명령 실행

**`Open with` 옵션을 사용하면** 어떤 종류의 셸을 열거나 실행할 수 있을지도 모릅니다.

#### Windows

예를 들어 _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ 명령을 실행하는 데 사용할 수 있는 바이너리(및 예상치 못한 작업을 수행하는 바이너리)를 더 찾아보세요: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ 자세한 내용: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>경로 제한 우회

- **환경 변수**: 특정 경로를 가리키는 환경 변수가 많이 있습니다.
- **기타 프로토콜**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **심볼릭 링크**
- **바로 가기 키**: CTRL+N (새 세션 열기), CTRL+R (명령 실행), CTRL+SHIFT+ESC (작업 관리자), Windows+E (탐색기 열기), CTRL-B, CTRL-I (즐겨찾기), CTRL-H (기록), CTRL-L, CTRL-O (파일/열기 대화 상자), CTRL-P (인쇄 대화 상자), CTRL-S (다른 이름으로 저장)
  - 숨겨진 관리 메뉴: CTRL-ALT-F8, CTRL-ESC-F9
- **셸 URI**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC 경로**: 공유 폴더에 연결하는 경로입니다. 로컬 컴퓨터의 C$에 연결해 보세요("\\\127.0.0.1\c$\Windows\System32")
  - **기타 UNC 경로:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>제한된 데스크톱 환경에서의 탈출 경로(Citrix/RDS/VDI)

- **대화 상자를 이용한 피벗**: *열기/저장/파일로 인쇄* 대화 상자를 간이 탐색기처럼 사용합니다. 파일 이름 입력란에 `*.*` / `*.exe`를 입력하고, 폴더를 마우스 오른쪽 버튼으로 클릭해 **새 창에서 열기**를 선택한 다음, **속성 → 파일 위치 열기**를 사용해 탐색 범위를 넓힙니다.<sup>[[1]](#references)</sup>
- **대화상자에서 실행 경로 만들기**: 새 파일을 만들고 이름을 `.CMD` 또는 `.BAT`로 변경하거나, `%WINDIR%\System32`(또는 `%WINDIR%\System32\cmd.exe`와 같은 특정 바이너리)를 가리키는 바로가기를 만드세요.
- **셸 실행 우회 방법**: `cmd.exe`를 찾아갈 수 있다면 파일을 **끌어다 놓아** 명령 프롬프트를 실행해 보세요. 작업 관리자에 접근할 수 있다면(`CTRL+SHIFT+ESC`) **새 작업 실행**을 사용하세요.
- **작업 스케줄러 우회**: 대화형 셸은 차단되어 있지만 예약 작업이 허용된다면 `cmd.exe`를 실행하는 작업을 만드세요(GUI의 `taskschd.msc` 또는 `schtasks.exe` 사용).
- **허술한 허용 목록**: **파일 이름/확장자**를 기준으로 실행이 허용된다면 페이로드의 이름을 허용된 이름으로 바꾸세요. **디렉터리**를 기준으로 허용된다면 페이로드를 허용된 프로그램 폴더에 복사한 다음 그곳에서 실행하세요.
- **쓰기 가능한 스테이징 경로 찾기**: `%TEMP%`부터 확인하고 Sysinternals AccessChk로 쓰기 가능한 폴더를 열거하세요.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **다음 단계**: 셸을 확보하면 Windows LPE 체크리스트로 넘어가세요:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>바이너리 다운로드

콘솔: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
탐색기: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
레지스트리 편집기: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>브라우저에서 파일 시스템에 액세스하기

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | 파일:/C:/windows\\ | 파일:/C:\windows    |
| 파일:/C:\windows\\  | 파일:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| 파일://C:/windows\\ | 파일://C:\windows | 파일://C:\windows/ | 파일://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>바로 가기

- 고정 키 – SHIFT 키를 5회 누르기
- 마우스 키 – SHIFT+ALT+NUMLOCK
- 고대비 – SHIFT+ALT+PRINTSCN
- 토글 키 – NUMLOCK을 5초간 누르기
- 필터 키 – 오른쪽 SHIFT 키를 12초간 누르기
- WINDOWS+F1 – Windows 검색
- WINDOWS+D – 바탕 화면 표시
- WINDOWS+E – Windows 탐색기 실행
- WINDOWS+R – 실행
- WINDOWS+U – 접근성 센터
- WINDOWS+F – 검색
- SHIFT+F10 – 상황에 맞는 메뉴
- CTRL+SHIFT+ESC – 작업 관리자
- CTRL+ALT+DEL – 최신 Windows 버전의 시작 화면
- F1 – 도움말 F3 – 검색
- F6 – 주소 표시줄
- F11 – Internet Explorer에서 전체 화면 전환
- CTRL+H – Internet Explorer 방문 기록
- CTRL+T – Internet Explorer – 새 탭
- CTRL+N – Internet Explorer – 새 페이지
- CTRL+O – 파일 열기
- CTRL+S – 저장 CTRL+N – 새 RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>스와이프 동작

- 왼쪽에서 오른쪽으로 스와이프하면 열려 있는 모든 Windows 창을 볼 수 있습니다. 이때 KIOSK 앱이 최소화되어 전체 OS에 직접 접근할 수 있습니다;
- 오른쪽에서 왼쪽으로 스와이프하면 알림 센터가 열립니다. 이때 KIOSK 앱이 최소화되어 전체 OS에 직접 접근할 수 있습니다;
- 전체 화면 모드로 열린 앱의 제목 표시줄을 보려면 위쪽 가장자리에서 안쪽으로 스와이프합니다;
- 전체 화면 앱에서 작업 표시줄을 표시하려면 아래쪽에서 위로 스와이프합니다.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Internet Explorer 팁

#### <span class="translation-source-anchor" id="image-toolbar"></span>'이미지 도구 모음'

이미지를 클릭하면 왼쪽 위에 표시되는 도구 모음입니다. 여기에서 저장, 인쇄, 메일 보내기, Explorer에서 "내 그림" 열기를 할 수 있습니다. Kiosk는 Internet Explorer를 사용해야 합니다.

#### <span class="translation-source-anchor" id="shell-protocol"></span>셸 프로토콜

Explorer 보기를 열려면 다음 URL을 입력하세요.

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> 제어판
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> 내 컴퓨터
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> 내 네트워크 환경
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>파일 확장명 표시

자세한 내용은 이 페이지를 확인하세요: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>브라우저 팁

iKat 버전 백업:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

JavaScript를 사용해 공통 대화상자를 만들고 파일 탐색기에 액세스하기: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
출처: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>제스처와 하단 버튼

- 네 손가락(또는 다섯 손가락)으로 쓸어 올리기 / 홈 버튼 두 번 누르기: 멀티태스킹 화면을 보고 앱 전환하기
- 네 손가락 또는 다섯 손가락으로 좌우로 쓸기: 다음/이전 앱으로 전환하기
- 다섯 손가락으로 화면 오므리기 / 홈 버튼 누르기 / 화면 아래쪽에서 손가락 하나로 빠르게 위로 쓸어 올리기: 홈 화면으로 이동하기
- 화면 아래쪽에서 손가락 하나로 2.5~5cm 정도 천천히 쓸어 올리기: Dock이 표시됩니다
- 화면 상단에서 손가락 하나로 아래로 쓸기: 알림 보기
- 화면 오른쪽 위 모서리에서 손가락 하나로 아래로 쓸기: iPad Pro의 제어 센터 보기
- 화면 왼쪽에서 손가락 하나로 2.5~5cm 쓸기: 오늘 보기 표시
- 화면 중앙에서 손가락 하나로 빠르게 왼쪽 또는 오른쪽으로 쓸기: 다음/이전 앱으로 전환하기
- **전원**/잠자기 버튼을 **iPad 오른쪽 위 모서리**에서 길게 누르기 + 밀어서 **전원 끄기** 슬라이더를 오른쪽 끝까지 밀기: 전원 끄기
- **전원**/잠자기 버튼을 **iPad 오른쪽 위 모서리에서 홈 버튼과 함께 몇 초간** 누르기: 강제로 전원 끄기
- **전원**/잠자기 버튼을 **iPad 오른쪽 위 모서리에서 홈 버튼과 함께 빠르게** 누르기: 화면 왼쪽 하단에 표시되는 스크린샷 찍기 두 버튼을 동시에 아주 짧게 누르세요. 몇 초간 누르고 있으면 강제로 전원이 꺼집니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>키보드 단축키

iPad 키보드 또는 USB 키보드 어댑터가 있어야 합니다. 여기에는 앱에서 빠져나오는 데 도움이 되는 단축키만 표시됩니다.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| 키 | 이름         |
| --- | ------------ |
| ⌘   | 명령      |
| ⌥   | 옵션(Alt) |
| ⇧   | 시프트        |
| ↩   | 리턴       |
| ⇥   | 탭          |
| ^   | 제어      |
| ←   | 왼쪽 화살표   |
| →   | 오른쪽 화살표  |
| ↑   | 위쪽 화살표     |
| ↓   | 아래쪽 화살표   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>시스템 단축키

이 단축키는 iPad 사용 방식에 따라 화면 설정과 사운드 설정에 사용됩니다.

| 단축키 | 동작                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | 화면 어둡게 하기                                                                    |
| F2       | 화면 밝게 하기                                                                |
| F7       | 이전 곡 재생                                                                  |
| F8       | Play/pause                                                                     |
| F9       | 곡 건너뛰기                                                                      |
| F10      | 음소거                                                                           |
| F11      | 음량 낮추기                                                                |
| F12      | 볼륨 높이기                                                                |
| ⌘ 스페이스  | 사용 가능한 언어 목록 표시; 언어를 선택하려면 스페이스 바를 다시 누르세요. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>iPad 탐색

| 단축키                                           | 동작                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | 홈으로 이동                                              |
| ⌘⇧H (Command-Shift-H)                              | 홈으로 이동                                              |
| ⌘ (스페이스)                                          | Spotlight 열기                                          |
| ⌘⇥ (Command-Tab)                                   | 최근 사용한 앱 10개 목록                                 |
| ⌘\~                                                | 마지막으로 사용한 앱으로 이동                                       |
| ⌘⇧3 (Command-Shift-3)                              | 스크린샷 찍기 (저장하거나 작업할 수 있도록 왼쪽 하단에 표시됨) |
| ⌘⇧4                                                | 스크린샷을 찍어 편집기에서 열기                    |
| ⌘ 길게 누르기                                   | 앱에서 사용할 수 있는 단축키 목록                 |
| ⌘⌥D (커맨드-옵션/알트-D)                         | Dock 표시                                      |
| ^⌥H (Control-Option-H)                             | 홈 버튼                                             |
| ^⌥H H (Control-Option-H-H)                         | 멀티태스킹 막대 표시                                      |
| ^⌥I (Control-Option-i)                             | 항목 선택기                                            |
| Escape                                             | 뒤로 버튼                                             |
| → (오른쪽 화살표)                                    | 다음 항목                                               |
| ← (왼쪽 화살표)                                     | 이전 항목                                           |
| ↑↓ (위쪽 화살표, 아래쪽 화살표)                          | 선택한 항목을 동시에 탭하기                        |
| ⌥ ↓ (Option-아래쪽 화살표)                            | 아래로 스크롤                                             |
| ⌥↑ (Option-위쪽 화살표)                               | 위로 스크롤                                               |
| ⌥← 또는 ⌥→ (Option-왼쪽 화살표 또는 Option-오른쪽 화살표) | 왼쪽 또는 오른쪽으로 스크롤                                    |
| ^⌥S (Control-Option-S)                             | VoiceOver 음성 켜기 또는 끄기                         |
| ⌘⇧⇥ (커맨드-시프트-탭)                            | 이전 앱으로 전환                              |
| ⌘⇥ (Command-Tab)                                   | 원래 앱으로 다시 전환                         |
| ←+→, ثم Option + ← أو Option+→                   | Dock 탐색                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari 단축키

| 단축키                | 동작                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (커맨드-L)          | 위치 열기                                    |
| ⌘T                      | 새 탭 열기                                   |
| ⌘W                      | 현재 탭 닫기                            |
| ⌘R                      | 현재 탭 새로 고침                          |
| ⌘.                      | 현재 탭 로딩 중단                     |
| ^⇥                      | 다음 탭으로 전환                           |
| ^⇧⇥ (컨트롤-시프트-탭) | 이전 탭으로 이동                         |
| ⌘L                      | 수정할 텍스트 입력란/URL 필드 선택     |
| ⌘⇧T (커맨드-Shift-T)   | 마지막으로 닫은 탭 열기(여러 번 사용 가능) |
| ⌘\[                     | 탐색 기록에서 한 페이지 뒤로 이동      |
| ⌘]                      | 탐색 기록에서 한 페이지 앞으로 이동   |
| ⌘⇧R                     | 리더 모드 활성화                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>메일 단축키

| 단축키                   | 동작                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | 위치 열기                |
| ⌘T                         | 새 탭 열기               |
| ⌘W                         | 현재 탭 닫기        |
| ⌘R                         | 현재 탭 새로고침      |
| ⌘.                         | 현재 탭 로딩 중지 |
| ⌘⌥F (커맨드-옵션/알트-F) | 메일함에서 검색       |

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Citrix 및 기타 제한된 데스크톱 환경에서 벗어나기](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [브라우저만 있으면 셸도 만들 수 있다](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [꼭 알아야 할 iPad 전용 제스처 6가지](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [iPad 단축키 가이드](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [최고의 iPad 키보드 단축키](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad 키보드 단축키](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Windows 탐색기에서 파일 확장명 표시하기](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
