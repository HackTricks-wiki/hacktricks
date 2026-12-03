# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>macOS Office 샌드박스 우회

{{#include ../../../../../banners/hacktricks-training.md}}

다음은 **과거에 발견된 Microsoft Office for Mac 샌드박스 탈출 사례**입니다. 재사용 가능한 신뢰 경계 오류를 보여 주지만, 정확한 버전과 정책으로 재현하지 않는 한 패치된 Office/macOS 조합도 취약하다고 단정해서는 안 됩니다.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>LaunchAgents를 통한 Word 샌드박스 우회

영향을 받은 애플리케이션은 `com.apple.security.temporary-exception.sbpl`을 통해 사용자 지정 샌드박스 규칙을 사용했습니다. 기본 이름이 `~$`로 시작하는 일반 파일을 허용했습니다: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

따라서 `~/Library/LaunchAgents/~$escape.plist`에 LaunchAgent **`plist` 파일을 작성하기만 하면** 쉽게 탈출할 수 있었습니다.

원본 보고서를 [**여기에서 확인하세요**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>로그인 항목과 zip을 통한 Word 샌드박스 우회

첫 번째 탈출 사례에서 알 수 있듯이 Word는 이름이 `~$`로 시작하는 임의의 파일을 쓸 수 있지만, 이전 취약점에 대한 패치 이후에는 `/Library/Application Scripts`나 `/Library/LaunchAgents`에 쓸 수 없었습니다.

영향을 받은 샌드박스에서는 사용자가 로그인할 때 실행되는 **로그인 항목**을 만들 수 있었습니다. 시연된 경로에는 적절한 서명 및 공증을 받은 애플리케이션이 필요했고 임의 인수를 허용하지 않았으므로, 역방향 셸 인수를 붙여 `bash`를 추가하는 것만으로는 충분하지 않았습니다.<sup>[[2]](#references)</sup>

이전 샌드박스 우회 이후 Microsoft는 `~/Library/LaunchAgents`에 파일을 쓰는 기능을 비활성화했습니다. 그러나 **zip 파일을 로그인 항목으로 지정하면** `Archive Utility`가 해당 파일을 현재 위치에서 그대로 **압축 해제**한다는 사실이 발견되었습니다. 따라서 기본적으로 `~/Library` 아래에 `LaunchAgents` 폴더가 생성되어 있지 않으므로, **`LaunchAgents/~$escape.plist`에 plist 파일을 압축한 뒤** zip 파일을 **`~/Library`** 에 **두면** 압축 해제 시 지속성 확보 대상 위치에 도달하게 할 수 있었습니다.

확인하세요: [**여기에서 원본 보고서**](https://objective-see.org/blog/blog_0x4B.html).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>로그인 항목과 .zshenv를 통한 Word 샌드박스 우회

(첫 번째 탈출 사례에서 알 수 있듯이 Word는 이름이 `~$`로 시작하는 임의의 파일을 쓸 수 있습니다.)

하지만 이전 기법에는 한계가 있었습니다. 다른 소프트웨어가 **`~/Library/LaunchAgents`** 폴더를 만들었다면 이 방법은 실패합니다. 이를 위해 다른 로그인 항목 연쇄 기법이 발견되었습니다.

공격자는 페이로드를 포함하는 **`.bash_profile`** 과 **`.zshenv`** 를 만든 다음 이를 압축하고, ZIP 파일을 **피해자**의 홈 디렉터리에 **`~/~$escape.zip`** 이라는 이름으로 기록할 수 있었습니다.

그런 다음 ZIP 파일과 **Terminal**을 로그인 항목으로 추가합니다. 다음 로그인 때 Archive Utility가 홈 디렉터리에 숨김 파일을 압축 해제하고, Terminal 셸이 해당하는 시작 파일을 실행합니다(시연된 Bash 경로에서는 `.bash_profile`, Zsh에서는 `.zshenv`).<sup>[[3]](#references)</sup>

확인하세요 [**여기에서 원본 보고서**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>open 및 환경 변수를 이용한 Word 샌드박스 우회

샌드박스 프로세스도 **`open`** 을 통해 애플리케이션 실행을 요청할 수 있었습니다. 실행된 애플리케이션은 Word의 정확한 샌드박스 프로필을 상속하는 대신 자체 보안 컨텍스트에서 실행되었습니다.<sup>[[4]](#references)</sup>

영향을 받은 `open` 유틸리티에는 환경 변수를 지정하는 **`--env`** 옵션이 있었습니다. 이 익스플로잇은 샌드박스 내부에 `.zshenv`를 만들고, `HOME`을 해당 디렉터리로 설정한 뒤 Terminal을 실행하여 Zsh가 이 파일을 평가하게 했습니다. 보고된 공격 체인은 철자가 잘못된 비공개 변수 `__OSINSTALL_ENVIROMENT`도 설정했습니다. 과거 PoC를 재현할 때는 이 철자를 그대로 유지하세요.<sup>[[4]](#references)</sup>

[**여기에서 원본 보고서**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)를 확인하세요.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Word 샌드박스 우회: Open 및 stdin 사용

**`open`** 유틸리티는 **`--stdin`** 매개변수도 지원했습니다(앞선 우회 이후에는 `--env`를 더 이상 사용할 수 없었습니다).

Apple의 Python 앱은 격리된 스크립트 파일을 거부했지만, 취약한 워크플로에서는 같은 스크립트를 표준 입력으로 전달하여 파일 기반 격리 검사를 피할 수 있었습니다.<sup>[[5]](#references)</sup>

1. 임의의 Python 명령이 포함된 **`~$exploit.py`** 파일을 만듭니다.
2. `open --stdin='~$exploit.py' -a Python`을 실행합니다. 실행된 Python 앱은 입력된 코드를 표준 입력으로 받으며, 취약한 버전에서는 LaunchServices가 앱을 `launchd` 아래에서 생성하므로 Word의 샌드박스 외부에서 실행됩니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [샌드박스 탈출 – macOS용 Microsoft Office](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [macOS의 Office 드라마](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Office365 macOS 샌드박스 탈출](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [CVE-2021-30864 기술 분석](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [macOS 앱 샌드박스 탈출 취약점 발견: CVE-2022-26706 심층 분석 - Microsoft 보안 블로그](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
