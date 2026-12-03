# <span class="translation-source-anchor" id="sudo-command-abuse"></span>Sudo 명령 악용

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sudo-allowed-interpreters"></span>sudo 실행이 허용된 인터프리터

`sudo -l`에서 사용자가 인터프리터를 root 권한으로 실행할 수 있는 것으로 나타나면, 이를 직접 코드 실행으로 간주하세요. 인터프리터는 임의의 코드를 실행하도록 설계되었으므로, `python3`, `perl`, `ruby`, `lua`, `node`, 또는 이와 유사한 바이너리의 실행을 허용하는 규칙은 일반적으로 root 명령 실행과 다름없습니다. 단, 인수가 엄격하게 제한되고 검증되는 경우는 예외입니다.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)[[5]](#references)[[7]](#references)[[9]](#references)[[11]](#references)</sup>

일반적인 검토 흐름은 먼저 사용자의 권한을 나열한 다음, 인터프리터의 `-c` 옵션을 사용해 Python 문을 실행하는 것입니다.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```bash
sudo -l
sudo /usr/bin/python3 -c 'import os; os.system("id")'
sudo /usr/bin/python3 -c 'import os; os.system("/bin/sh")'
```

다른 인터프리터 예시는 아래에 나와 있습니다. 나열된 인터프리터는 인라인 코드 실행 또는 자식 프로세스 API를 문서화합니다.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[9]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
sudo /usr/bin/perl -e 'exec "/bin/sh";'
sudo /usr/bin/ruby -e 'exec "/bin/sh"'
sudo /usr/bin/node -e 'require("child_process").spawn("/bin/sh", {stdio: [0,1,2]})'
```

정확한 경로가 중요합니다. sudo 규칙에서 `/usr/bin/python3`을 허용한다면 검증할 때도 해당 경로를 그대로 사용하세요.<sup>[[2]](#references)</sup>

`/usr/bin/python*` 같은 sudo 실행 파일 글롭은 Python 3용으로 작성된 스크립트에 Python 2를 허용할 수도 있습니다. 스크립트가 호출자가 제어하는 텍스트와 함께 `input()`에 도달하면 [Python 2는 해당 텍스트를 식으로 평가합니다](https://docs.python.org/2/library/functions.html#input). 명시적으로 인터프리터를 호출하면 스크립트의 셔뱅은 무시됩니다. 이를 실행 경로로 간주하기 전에 설치된 일치 바이너리, 유효한 RunAs 및 인수 정책, 거부 규칙, 그리고 입력에 도달할 수 있는지를 확인하세요.

root 권한으로 실행할 수 있는 sudo 규칙에 고정된 스크립트 경로가 있다고 해서 스크립트가 실행하는 내용까지 제한되는 것은 아닙니다. 읽을 수 있는 Bash 래퍼의 경우, sudo에서 호출자가 선택한 인수를 허용할 때 첫 번째 실행 명령이 `$1` 같은 따옴표 없는 위치 매개변수를 **명령어 위치**에 사용하는지 확인하세요. 먼저 유효한 RunAs 사용자, 암호 및 인수 정책, 이후의 거부 규칙, 실제 스크립트 분기를 확인하세요. `NOEXEC`, 안전한 인수 목록으로의 고정, 또는 명령을 검증하는 래퍼에 따라 결과가 달라질 수 있습니다. 시험 명령으로 스크립트를 실행하는 대신, 열거 단계에서 짧은 스크립트를 정적으로 검사하세요.

root 권한으로 실행할 수 있는 `dotnet`의 제한 없는 sudo 규칙도 인터프리터 관점에서 검토해야 합니다. .NET SDK가 설치되어 있으면 [`dotnet fsi`로 F# 코드를 대화형으로 또는 스크립트에서 실행할 수 있고](https://learn.microsoft.com/en-us/dotnet/fsharp/tools/fsharp-interactive/), [`dotnet run`으로 소스에서 프로젝트를 실행할 수 있습니다](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-run). 먼저 유효한 RunAs 사용자와 정확한 인수 정책을 확인하세요. 특정한 안전한 하위 명령이나 신뢰할 수 있는 애플리케이션으로 고정된 규칙은 다른 권한 부여이며, 런타임만 설치된 경우 SDK 명령을 사용할 수 없을 수 있습니다. 실행 파일 이름은 검토가 필요하다는 신호일 뿐, 코드 실행의 증거는 아닙니다.

```bash
sudo /usr/bin/python3 -c 'import os; os.setuid(0); os.setgid(0); os.system("/bin/sh")'
```

## <span class="translation-source-anchor" id="sudo-allowed-tee-arbitrary-privileged-file-write"></span>sudo 실행이 허용된 `tee`: 임의의 권한 파일 쓰기

GNU `tee`는 표준 입력을 파일 피연산자로 지정된 모든 경로에 복사합니다. 따라서 호출자가 제어하는 인수와 함께 `/usr/bin/tee`를 root 권한으로 실행하도록 허용하는 sudo 규칙은 임의의 root 파일을 만들거나 덮어쓸 수 있는 수단을 제공합니다. `-a`를 추가하면 해당 수단은 파일에 내용을 덧붙이는 방식으로 바뀝니다. `PASSWD:` 태그는 sudo 인증과 관련이 있으며, 그 자체로는 대상 경로나 표준 입력에서 읽는 바이트를 제한하지 않습니다.<sup>[[2]](#references)[[27]](#references)[[28]](#references)</sup>

먼저 정확한 규칙을 확인하세요. 승인된 테스트 시스템에서 안전하게 생성할 수 있는 일회용 대상에 한해서만 해당 원시 기능을 검증하세요. 마지막의 `>/dev/null`는 `tee`가 표준 출력으로 복사하는 동작만 억제합니다.<sup>[[28]](#references)</sup>

```bash
sudo -l
printf '%s\n' 'controlled-write' | sudo /usr/bin/tee /root/tee-proof >/dev/null
printf '%s\n' 'appended-line' | sudo /usr/bin/tee -a /root/tee-proof >/dev/null
```

생성 명령 앞에 `sudo`를 붙여도 뒤에 오는 셸 리디렉션의 권한이 상승하지 않습니다. 호출한 사용자의 셸이 대상을 열기 때문입니다. 위 파이프라인처럼 권한이 상승한 프로세스가 기록을 수행해야 합니다.<sup>[[1]](#references)[[15]](#references)</sup>

기록이 이뤄지는 것을 확인한 후 [임의 파일 쓰기에서 루트 권한 획득으로](../interesting-files-permissions/write-to-root.md)에서 적절한 루트 코드 실행 수단을 선택하세요. 관찰된 한 공격 체인에서는 루트 권한으로 실행한 `tee`를 이용해 `/etc/cron.d/` 아래에 수명이 짧은 파일을 만들고, 사용자 제어 스크립트를 통해 백도어를 실행한 뒤 실행 후 크론 파일을 삭제했습니다. 크론 파일을 삭제해 장기간 지속성 항목으로 남지 않게 했지만, 시스템 로그에는 여전히 활동 흔적이 보존되었습니다.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="sudo-allowed-editors"></span>sudo에서 허용된 편집기

`sudo -l`에서 사용자가 대화형 편집기를 루트 권한으로 실행할 수 있다고 나오면, 이를 단순한 파일 편집 권한이 아니라 명령 실행이 가능한 표면으로 취급하세요. 편집기에서는 셸 명령 실행, 임의 파일 읽기 및 쓰기, 외부 도우미 호출이 가능한 경우가 많습니다.<sup>[[1]](#references)[[12]](#references)[[13]](#references)[[14]](#references)</sup>

일반적인 점검 절차는 사용자의 권한을 나열한 다음, 허용된 편집기나 페이지 표시기를 각각 sudo로 실행하는 것입니다.<sup>[[1]](#references)[[12]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
sudo -l
sudo /usr/bin/nano /etc/hosts
sudo /usr/bin/vim /etc/hosts
sudo /usr/bin/less /etc/hosts
```

### <span class="translation-source-anchor" id="nano-command-execution"></span>Nano 명령 실행

`nano`가 sudo를 통한 실행을 허용하는 경우, 편집기 인터페이스에서 명령을 실행할 수 있습니다.<sup>[[12]](#references)</sup>

```text
Ctrl+R
Ctrl+X
```

그런 다음 nano 명령 프롬프트에 `id` 또는 `/bin/sh` 같은 명령을 입력합니다.<sup>[[12]](#references)</sup>

```bash
id
/bin/sh
```

대화형 셸에서 사용할 수 있는 터미널 스트림이 없다면, 이 리디렉션 형식은 표준 출력과 오류를 파일 디스크립터 0으로 연결합니다.<sup>[[15]](#references)</sup>

```bash
reset; /bin/sh 1>&0 2>&0
```

정확한 키 입력 순서는 nano 버전과 빌드 옵션에 따라 다를 수 있지만, 보안상 문제는 같습니다. 편집기가 루트 권한으로 실행되며 외부 명령을 호출할 수 있다는 점입니다.<sup>[[1]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="other-common-editor-escapes"></span>그 밖의 일반적인 편집기 탈출 방법

Vim 계열 편집기는 일반적으로 `:!`을 통해 명령을 실행할 수 있습니다.<sup>[[13]](#references)</sup>

```text
:!/bin/sh
```

`less` 같은 페이지 표시기에서도 셸 실행이 가능할 수 있습니다.<sup>[[14]](#references)</sup>

`apport-cli`를 루트 권한으로 실행하도록 허용하는 sudo 규칙도 같은 방식으로 페이지 표시기 동작을 점검해야 합니다. 영향을 받는 Apport 버전은 공격자가 조정할 수 있는 터미널 크기에서 충돌 보고서를 `less`로 열 수 있었습니다. 특수한 sudo 및 페이지 표시기 조건이 충족되면 페이지 표시기를 통해 루트 셸을 얻을 수 있었습니다. 버전만으로 취약하다고 판단하기 전에 실제 적용되는 sudo 규칙, 페이지 표시기 설정, 배포판 패키지의 수정 여부를 확인하세요. 수동 열거 중에는 충돌을 일으키거나 권한이 상승된 보고서를 열지 말고 패키지 및 정책 메타데이터를 확인하세요. [Ubuntu의 CVE 기록](https://ubuntu.com/security/CVE-2023-1326)에는 백포트된 수정 사항을 포함해 릴리스별 수정 패키지 버전이 나와 있습니다.

```text
!/bin/sh
```

## <span class="translation-source-anchor" id="other-sudo-and-doas-rule-hazards"></span>그 밖의 sudo 및 doas 규칙 관련 위험

`sudo -l`, `sudo -V`, 그리고 해당되는 `doas` 정책부터 확인하세요. 허용된 명령, 실행 대상 사용자, 인수, 환경 및 기본 설정을 함께 살펴보세요. 루트가 아닌 서비스 계정으로 실행할 권한도 해당 계정의 파일에 접근하거나 루트 권한을 얻는 경로를 노출할 수 있습니다.

고정된 sudo 허용 Python 스크립트라도 대화형 사용자 입력 또는 호출자가 제어하는 입력을 [`os.system()`](https://docs.python.org/3/library/os.html#os.system)에 연결하면 RunAs ID의 권한으로 셸 명령을 실행할 수 있습니다. 셸 구두점 차단 목록만으로는 안전성이 보장되지 않습니다. [셸은 `$(...)` 명령 치환도 인식합니다](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html). 허용된 인수가 입력 분기로 전달되는지, 입력이 안전성 검증 없이 셸 명령에 전달되는지, 유효한 sudo 정책에서 의도한 RunAs 사용자를 허용하는지 확인하세요. 스크립트 경로나 `os.system()` 호출만으로는 검토 단서일 뿐입니다. 권한이 부여된 스크립트를 실행하지 말고 소스를 살펴보세요.

`chattr`에 대한 유효한 root sudo 권한으로 불변(`i`) 파일 속성을 제거할 수 있지만, 이것만으로 쓰기 권한이나 새로운 사용자 신원이 부여되지는 않습니다. [`chattr` 설명서](https://man7.org/linux/man-pages/man1/chattr.1.html)에 따르면 해당 속성은 수정을 차단하며 root 또는 `CAP_LINUX_IMMUTABLE` 권한이 있는 프로세스만 변경할 수 있습니다. 정확한 sudo 인수 정책과 파일 시스템 지원 여부를 확인한 다음, 속성을 지운 뒤 호출자가 해당 파일에 쓸 수 있는지, 더 높은 권한의 사용자가 그 파일을 사용하는지를 각각 검증하세요. 예를 들어 로그인 셸을 바꾸려면 대상 계정의 유효한 자격 증명과 해당 셸을 통한 실제 로그인이 필요합니다. 열거 과정에서 변경을 가하지 말고 정책, 파일 속성, 권한을 검토하세요.

sudo에서 비밀번호와 일회용 코드를 모두 요구하는 경우, 이러한 선행 조건을 명령 권한과 별도로 취급하세요. 읽을 수 있는 `.google_authenticator` 파일에는 민감한 시드 자료가 들어 있습니다. 오래된 애플리케이션 또는 데이터베이스 비밀번호 해시는 현재 계정 비밀번호의 후보일 뿐이며, 어느 쪽도 유효한 PAM 설정에서 다른 인증 요소를 허용한다는 것을 증명하지 않습니다. 권한을 부여받은 후 정확한 RunAs 사용자와 인수를 검토하세요. RubyGems `gem`에 대한 제한 없는 root 권한은 편집기 명령을 노출할 수 있지만([GTFOBins](https://gtfobins.github.io/gtfobins/gem/)), 제한된 권한이나 인증 실패로는 그렇지 않습니다. 수동 열거에서는 시드를 출력하거나, 비밀번호를 알아내거나, 코드를 생성하거나, 권한이 부여된 명령을 실행하지 말고 경로와 정책을 보고해야 합니다.

Chef의 `knife`에 대한 제한 없는 root 권한 sudo 허용은 인터프리터 수준의 검토가 필요합니다. [Chef 설명서에 따르면 `knife exec -E`는 Ruby 문자열을 로컬에서 평가합니다](https://docs.chef.io/workstation/26/tools/knife/knife_exec/). 유효한 sudo 규칙이 `exec` 하위 명령과 호출자가 제공하는 `-E` 인수, 의도한 RunAs 사용자 및 일치하는 명령 거부 규칙이나 고정 인수를 허용하는지 확인하세요. 설치된 바이너리나 다른 하위 명령으로 제한된 규칙은 검토 단서일 뿐입니다. 수동 열거에서는 `knife`를 실행하지 말고 해당 규칙을 보고해야 합니다.

대화형 `msfconsole`에 대한 정확한 root 권한 sudo 허용도 마찬가지로 민감합니다. [GTFOBins에는 sudo 사용자 신원을 이어받을 수 있는 `irb` 콘솔이 설명되어 있습니다](https://gtfobins.org/gtfobins/msfconsole/). 유효한 RunAs 사용자, 허용된 인수 목록, 명령 거부 규칙, `NOEXEC` 또는 기타 제한 사항, 설치된 콘솔의 동작, 호출자가 대화형 입력을 제공할 수 있는지 확인하세요. 경로가 강조 표시된 것만으로는 검토 단서일 뿐입니다. 수동 열거 중에는 콘솔을 실행하지 마세요.

FreeBSD에서는 root의 `pkg update` 및 `pkg install *`로 제한된 sudo 규칙도 저장소 신뢰성 검토가 필요합니다. 호출자가 `/etc/hosts`에 쓸 수 있는지, 그리고 *유효하게* 활성화된 저장소 설정에서 `signature_type: none`을 사용하는 HTTP 호스트 이름을 쓰는지 확인하세요. [FreeBSD `pkg.conf` 설명서](https://man.freebsd.org/cgi/man.cgi?query=pkg.conf&sektion=5)에 따르면 `none`은 서명 검사를 비활성화하며, `pkg+http`만으로는 이를 단정할 수 없습니다. 패키지에는 설치 스크립트가 포함될 수 있으므로([FreeBSD 포터 핸드북](https://docs.freebsd.org/en/books/porters-handbook/pkg-files/)), 저장소 엔드포인트를 실제로 제어하고 패키지를 선택할 수 있는 호출자는 root 권한 경계를 넘을 수 있습니다. 결론을 내리기 전에 저장소 재정의, SRV/미러 확인, 유효한 sudo 인수, 패키지 선택 및 스크립트 실행을 검증하세요. 열거 중 이름을 리디렉션하거나 `pkg`를 실행하지 말고 정책과 소규모 로컬 설정 파일을 살펴보세요.

`apt-get update` 및 `apt-get upgrade`를 실행할 수 있는 sudo 권한이 root로 부여되어 있고 sudo가 호출자가 제어하는 `http_proxy`를 보존한다면, 저장소 신뢰성도 검토해야 합니다. 실제 적용되는 APT 프록시 설정이 해당 변수를 사용하는지, 활성화된 저장소 중 어떤 요청에 영향을 줄 수 있는지 확인하세요. 프록시만으로는 신뢰할 수 있는 서명 키로 인증된 아카이브의 패키지를 바꿀 수 없습니다. [APT의 HTTP 전송 매뉴얼](https://manpages.debian.org/experimental/apt/apt-transport-http.1.en.html)에는 프록시 우선순위가 설명되어 있으며, [apt-secure](https://manpages.debian.org/experimental/apt/apt-secure.8.en.html)에는 서명 확인, 안전하지 않은 저장소 재정의, 인증되지 않은 패키지에 대한 확인 절차가 설명되어 있습니다. 정확한 sudo RunAs 및 인수, 저장소 인증 정책, 필요한 대화형 승인 여부, 선택한 업그레이드가 패키지 스크립트를 root 권한으로 실행하는지 확인하세요. 정책과 로컬 설정을 수동적으로 살펴보세요. 열거 중 패키지 트래픽을 리디렉션하거나 업그레이드를 실행하지 마세요.

`snap install`에 대한 root 권한 sudo 규칙은 호출자가 로컬 snap과 제한이 느슨한 설치 모드를 선택할 수 있도록 인수를 허용한다면 패키지에서 코드로 이어지는 경계가 될 수 있습니다. [Snap 문서](https://snapcraft.io/docs/explanation/snap-development/install-modes/)에 따르면 `--dangerous`는 로컬 snap의 어설션 검사를 건너뛰고 `--devmode`는 제한을 완화합니다. [설치 훅은 최초 설치 시 실행될 수 있습니다](https://snapcraft.io/docs/reference/development/supported-snap-hooks/). 정확한 sudo 인수 및 RunAs 정책, snap 파일을 제어하는 주체, 설치된 snapd가 해당 모드를 허용하는지, 그리고 보호된 호스트 파일에 접근할 수 있다고 주장하기 전에 훅의 유효 사용자 및 격리 수준을 확인하세요. `snap` 바이너리나 와일드카드처럼 보이는 규칙만으로는 이러한 연쇄가 입증되지 않습니다. 수동 열거 중에는 패키지를 설치하거나 해당 훅을 실행하지 마세요.

**root가 아닌** 계정의 사용자 지정 자격 증명 판독 바이너리에 대한 정확한 sudo 권한이 있다면, 먼저 실행하지 말고 허용된 바이너리와 파일 권한을 살펴보세요. 내장된 암호 확인 부분은 와이드 문자로만 보일 수 있습니다. [GNU `strings` 문서에는 16비트 리틀엔디언 추출 방법이 설명되어 있습니다](https://sourceware.org/binutils/docs/binutils/strings.html). 문자열이 보인다고 해서 그것이 허용되는 암호이거나 성공 분기에서 현재 자격 증명이 노출된다는 증거는 아닙니다. 바이너리의 동작, 보호된 데이터에 대한 대상 계정의 접근 권한, 자격 증명의 유효성, 그리고 이후의 계정 또는 그룹 전환 여부를 각각 확인하세요. 해당 계정이 `docker` 그룹에 속한다면, 호스트 root 권한을 추정하기 전에 소켓 접근 권한과 데몬의 rootful 또는 rootless 실행 여부를 확인하세요. [Docker 문서에는 이 그룹의 root 수준 권한 관련 영향이 설명되어 있습니다](https://docs.docker.com/engine/install/linux-postinstall/). 일상적인 열거에서는 바이너리를 실행하거나 문자열을 덤프하지 말고 sudo 규칙과 그룹 소속 여부를 보고해야 합니다.

애플리케이션 유지보수 스크립트에 대한 와일드카드 sudo 규칙은 스크립트 경로 외의 부분도 검토해야 합니다. 허용된 스크립트가 제한 없는 인수를 받는지, 낮은 권한의 애플리케이션 계정이 쓸 수 있는 설정을 읽는지 확인한 다음, 해당 값이 셸 명령이나 하위 프로세스 환경으로 전달되는 경로를 추적하세요. 예를 들어 ZoneMinder의 [`zmupdate.pl`은 `mysqldump` 명령을 구성하고 이를 `qx`를 통해 실행합니다](https://github.com/ZoneMinder/ZoneMinder/blob/master/scripts/zmupdate.pl.in). 반면 [`zmdc.pl`은 데몬을 시작하기 전에 `ZM_LD_PRELOAD` 설정을 `LD_PRELOAD`로 복사합니다](https://github.com/ZoneMinder/ZoneMinder/blob/master/scripts/zmdc.pl.in). 해당 입력을 제어할 수 있고 설치된 버전에서 그 입력이 코드에 전달된다면, 두 스크립트 중 하나를 root로 실행하도록 허용하는 sudo 규칙은 신뢰 경계를 넘을 수 있습니다. 유효한 sudo 규칙, 애플리케이션 설정 권한, 스크립트 소스를 확인하세요. 와일드카드나 설정만으로는 실행의 증거가 아니라 검토할 단서일 뿐입니다.

- `SETENV`, `env_keep`, `secure_path`, `LD_PRELOAD`는 범위가 좁은 명령도 가져오기, 라이브러리 또는 PATH 하이재킹에 취약하게 만들 수 있습니다. [환경 변수 안내서](../linux-basics/linux-environment-variables.md)와 [SUID/링커 악용](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md)을 참조하세요.

셸 래퍼에 정확히 지정된 root 권한 `SETENV` 허용 규칙이 있다면, 래퍼가 리터럴 import가 포함된 고정 Python 스크립트를 실행하는 경우에도 한 단계 검토가 필요합니다. `secure_path`는 셸 명령 검색 경로를 제한하지만, Python의 [`PYTHONPATH` 모듈 검색](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONPATH) 경로는 제한하지 않습니다. [`-E`와 `-I`](https://docs.python.org/3/using/cmdline.html#cmdoption-E) 옵션은 Python이 해당 환경 변수를 무시하게 합니다. 이를 코드 실행으로 판단하기 전에 유효한 sudo 태그와 거부 규칙, 래퍼 분기, 인터프리터 옵션, import 해석 방식, 호출자가 쓸 수 있는 검색 디렉터리가 있는지 확인하세요. 짧은 스크립트는 정적으로 살펴보세요. 권한이 부여된 래퍼를 실행하지 마세요.

root 권한을 부여하는 정확한 `neofetch ""` sudo 규칙도 적용되는 sudo 기본 설정이 호출자가 제어하는 `XDG_CONFIG_HOME`을 보존하면 셸 설정을 불러올 수 있습니다. [Neofetch의 설정 로더](https://github.com/dylanaraps/neofetch/blob/master/neofetch)는 해당 디렉터리 아래의 `neofetch/config.conf` 또는 `neofetch/config`를 소싱합니다. 인수가 비어 있어도 이 조회는 방지되지 않습니다. 설치된 로더, 유효한 RunAs 및 인수 정책, 명령 거부 규칙의 유무, sudo가 해당 명령에서 실제로 선택한 변수를 유지하는지, 호출자가 읽을 수 있는 설정 경로를 제어하는지 확인하세요. 변수가 보존되거나 Neofetch가 설치되어 있다는 사실만으로는 검토할 단서일 뿐입니다. 권한이 부여된 명령을 실행하거나 설정 내용을 출력하지 말고 정책과 파일 메타데이터를 확인하세요. [sudoers의 환경 변수 처리](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)를 참조하세요.

root 권한을 부여하는 제한 없는 sudo 규칙에서 `facter`를 허용한다면 사용자 지정 팩트도 별도로 검토해야 합니다. [Puppet 문서](https://help.puppet.com/core/current/Content/PuppetCore/loading_custom_facts.htm)에 따르면 `--custom-dir`은 지정된 디렉터리에서 Ruby 팩트 파일을 불러옵니다. 정확한 sudo 규칙이 해당 옵션을 허용하는지, 설치된 Facter가 이를 지원하는지, 호출자가 해당 디렉터리를 제어하는지 확인하세요. 고정 인수 허용 규칙, 명시적인 명령 거부 또는 사용자 지정 팩트 비활성화 여부에 따라 결과가 달라질 수 있습니다. 수동 열거에서는 정책상 검토 대상만 보고하고 Facter를 실행하거나 팩트 내용을 읽지 않아야 합니다.

`SETENV`가 적용되는 root 권한 부여 sudo 스크립트 규칙에서는 `find` 같은 단순 명령 이름과 sudo 정책 및 스크립트 초기화 이후의 유효한 `PATH`를 확인하세요. 소싱된 Bash 파일은 `enable -n [`도 실행할 수 있습니다. [Bash는 `PATH`를 검색하여](https://www.gnu.org/software/bash/manual/html_node/Bash-Builtins.html) 스크립트에서 나중에 해당 명령을 사용하는 위치에서 외부 `[`를 찾습니다. 적용되는 [sudoers 환경 변수 및 `secure_path` 규칙](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf), `NOSETENV`/`NOEXEC` 또는 거부 항목, 스크립트와 소싱된 파일의 실행 흐름, 호출자가 제어하는 실행 가능 검색 디렉터리가 있는지 확인하세요. 읽을 수 있는 스크립트에 단순 명령이 들어 있다는 사실은 검토할 단서이지, 권한으로 실행된다는 증거가 아닙니다. sudo 규칙을 실행하지 말고 살펴보세요.
- 권한이 부여된 스크립트가 고정 URL을 `curl`로 가져오더라도, 적용되는 sudo 규칙이 `http_proxy`를 보존하고 요청이 해당 프록시를 통하면 호출자가 응답을 선택할 수 있습니다. 그 뒤 스크립트가 외부 엔터티를 해석하는 XML 파서에 응답을 전달하면, 악의적인 응답이 권한이 부여된 프로세스에서 읽을 수 있는 파일을 노출할 수 있습니다. 정확한 sudo 환경 정책, `no_proxy` 제외 항목, 요청 URL, 파서 설정, 출력 대상을 확인하세요. 프록시 변수나 XML 파서만으로는 취약점이 아닙니다. [curl 프록시 환경 변수 문서](https://everything.curl.dev/usingcurl/proxies/env.html)에서 변수 동작을 설명합니다. 수동 열거 중에는 네트워크 요청을 보내거나 악성 XML을 파싱하지 마세요.
- 호출자가 제어할 수 있는 데이터로 PostScript 파일을 만든 뒤 `ps2pdf -dNOSAFER`를 실행하는, 루트 권한으로 실행 가능한 sudo 스크립트는 별도의 입력 흐름 검토가 필요합니다. Ghostscript 문서에 따르면 이 플래그는 `.setsafe`가 호출될 때까지 SAFER를 비활성화하여, 프로세스의 OS 권한 범위 내에서 PostScript 파일 작업을 허용합니다. 호출자 인수로 조합한 SQL 쿼리는 공격자가 제어하는 행을 PostScript 템플릿에 전달할 수 있지만, 쿼리 문자열이나 `ps2pdf` 호출만으로 데이터가 실행 가능한 PostScript 구문에 도달한다고 단정할 수는 없습니다. 실효 sudo 규칙, 입력에서 템플릿까지의 정확한 경로, 이스케이프 처리 여부, 설치된 Ghostscript의 동작, 문서를 해석하기 전에 SAFER가 다시 활성화되는지 확인하세요. 수동 열거 중에는 권한이 필요한 변환을 실행하지 마세요. [Ghostscript의 `-dNOSAFER` 문서](https://ghostscript.readthedocs.io/en/master/Use.html)를 참조하세요.
- 셸 스크립트를 실행하는 sudo 규칙에서는 보존된 변수와 스크립트 자체를 함께 살펴보세요. `if $CHECK_CONTENT; then`와 같은 구문은 확장된 값을 명령으로 실행하므로, 스크립트 경로와 인수가 고정되어 있어도 `CHECK_CONTENT`를 보존하면 명령 실행이 가능할 수 있습니다. 해당 분기에 도달할 수 있는지, 환경 변수가 실제로 보존되는지는 구체적인 규칙을 확인해야 합니다.<sup>[[2]](#references)[[22]](#references)</sup>
- sudo 실행이 허용된 Python 스크립트는 쓰기 가능한 디렉터리나 캐시된 `.pyc` 파일에서 코드를 가져올 수 있습니다. 캐시의 경우는 [권한 상승 가이드](../linux-basics/linux-privilege-escalation/README.md)에 자세히 설명되어 있습니다.
- 루트로 실행하도록 허용된 고정 Python 스크립트에도 대화형 디버거가 노출되어 있을 수 있습니다. `pdb.set_trace()` 또는 `pdb.post_mortem()`과 같은 호출은 호출자가 중단점이나 예외 처리기에 도달할 수 있고 **디버거의 입력 스트림도 제어할 수 있을 때**, 디버깅 중인 프로세스의 컨텍스트에서 Python 문을 실행할 수 있게 합니다. 정확한 sudo RunAs 규칙, 인증 및 분기 조건, 예외 발생 가능성, 터미널과 입력 스트림의 소유권, 디버거가 동일한 권한 프로세스에서 실행되는지 확인하세요. 예외를 유발하는 소켓 요청만으로는 다른 터미널에 연결된 디버거에 접근할 수 없습니다. [Python 문서에서 디버거의 문 평가와 사후 분석 모드를 설명합니다](https://docs.python.org/3/library/pdb.html); 열거 중 권한이 필요한 핸들러를 실행하지 말고 스크립트를 정적으로 검사하세요.
- sudo 실행이 허용된 고정 Python 스크립트가 데이터베이스나 Unix 소켓에서 프로필 필드를 읽어 문자열에 덧붙이고, 그 문자열을 나중에 **서식 문자열**로 사용해 `str.format()`을 호출할 수도 있습니다. [대체 필드에는 속성과 매핑 키를 이어 붙일 수 있으며](https://docs.python.org/3/library/string.html#format-string-syntax), 따라서 공격자가 제어하는 필드는 `format()`에 전달된 객체를 검사하고, 결과가 출력되거나 호출자가 읽을 수 있는 위치에 저장될 경우 해당 객체에서 접근 가능한 데이터를 노출할 수 있습니다. 실효 sudo RunAs 사용자, 특정 레코드에 대한 쓰기 권한, 서식 문자열로 이어지는 데이터 흐름, 전달되는 객체, 출력의 가시성을 확인하세요. 이는 자동으로 코드 실행을 의미하지 않으며, 신뢰할 수 있는 리터럴 서식 문자열에 공격자가 제어하는 *값*을 전달하는 경우와는 다릅니다. 노출된 비밀 정보가 OS 계정 전환으로 이어지려면 해당 계정이 그 정보를 인증에 받아들여야 합니다. 권한이 필요한 작업을 실행하지 말고 스크립트와 소켓 권한을 검토하세요.
- 루트 권한으로 실행 가능한 Python 래퍼가 호출자가 선택한 URL을 GitPython의 `Repo.clone_from`에 전달할 수 있습니다. 래퍼가 Git의 `protocol.ext.allow=always`도 활성화하면 `ext::` 원격 저장소가 외부 헬퍼를 실행할 수 있습니다. sudo의 정확한 인수, URL의 출처, GitPython 패키지 버전과 공급업체 패치 적용 여부, 그리고 래퍼가 안전하지 않은 프로토콜을 명시적으로 허용하는지 확인하세요. GitPython은 3.1.30에서 [안전하지 않은 프로토콜에 대한 기본 보호 기능](https://github.com/gitpython-developers/GitPython/commit/2625ed9)을 추가했습니다. `git` 실행 파일의 버전은 별개의 정보입니다. 수동 검토에서는 복제를 실행하지 말고 규칙과 범위가 제한된 소스만 확인해야 합니다.
- 저장소 복제 CLI에 대한 사용자 간 sudo 권한 부여는 별도의 셸 문자열 삽입 경로를 노출할 수 있습니다. 호출자가 선택한 저장소 인수가 안전한 인수 분리 없이 Node.js [`child_process.exec`](https://nodejs.org/api/child_process.html#child_processexeccommand-options-callback) 또는 다른 셸 명령 빌더에 전달되는지 추적하세요. Node의 `exec`는 명령 문자열을 셸에 전달합니다. 정확한 RunAs 사용자, 허용된 하위 명령과 인수, 설치된 래퍼 코드, 입력 검증을 확인하세요. 저장소 도구의 이름이나 제한 없는 sudo 규칙만으로는 명령 삽입이 입증되지 않습니다. 열거 과정에서는 권한이 필요한 복제를 실행하지 말고 래퍼를 검사하세요.
- 사용자 지정 루트 소유 래퍼는 바이너리와 스크립트가 수정 불가능해 안전해 보일 수 있지만, 권한이 필요한 작업을 실행할지 결정하는 과정은 비특권 사용자가 바꿀 수 있는 플래그, 로컬 API 값 또는 서비스 상태에 좌우될 수 있습니다. 각 조건을 입력과 권한 확인 절차까지 역추적하세요. 열거 중에는 운영 상태를 변경하지 말고 구성과 권한을 검사하세요. 래퍼 내의 `systemd-run` 호출은 해당 조건에 영향을 줄 수 있을 때만 관련이 있습니다.
- sudo를 통해 루트로 실행할 수 있는 백업 클라이언트는 호출자가 선택한 구성 파일(예: `npbackup-cli -c`)을 허용할 수 있습니다. 정확한 실행 사용자와 허용된 인수를 확인한 다음, 호출자가 구성 경로, 백업 소스 경로, 저장소 또는 읽기/복원 옵션을 제어할 수 있는지 확인하세요. 읽을 수 있는 구성 파일에 암호화된 저장소 비밀 정보가 있더라도 클라이언트에서 사용할 수는 있지만, 규칙만으로 저장소 접근이나 루트 파일 노출이 입증되지는 않습니다. 백업을 실행하거나 내용을 덤프하지 말고 권한을 검증하세요.
- [Restic](https://github.com/restic/restic/blob/master/doc/030_preparing_a_new_repo.rst)은 저장소 비밀번호를 가져오기 위해 프로그램을 호출하는 `--password-command`를 지원합니다. sudo 규칙으로 권한이 낮은 사용자가 호출자가 선택한 비밀번호 명령과 비밀번호가 필요한 하위 명령을 사용해 restic을 루트로 실행할 수 있다면, 해당 보조 프로그램도 루트 권한으로 실행될 수 있습니다. 정확한 sudo 인수와 제외 항목을 검토하세요. 조건을 열거하기 위해 보조 프로그램이나 백업 명령을 실행하지 마세요.
- 권한이 필요한 `restic backup` 권한 부여도 sudo 인수 패턴으로 호출자가 소스와 나중에 읽고 복호화할 수 있는 저장소를 모두 선택할 수 있다면 파일 읽기 경계를 넘을 수 있습니다. [sudoers 인수 와일드카드는 공백과 슬래시에도 일치할 수 있으므로](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf), 고정된 저장소 접두사가 소스 범위를 제한한다고 가정하지 말고 뒤에 붙은 와일드카드를 살펴보세요. [Restic은 로컬 및 원격 저장소에 백업할 수 있지만](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html), 로컬 저장소에는 새로 작성된 루트 전용 객체가 포함될 수 있습니다. 실효 sudo 정책을 확인하세요. 정보 공개로 간주하기 전에 백엔드 접근 권한, 저장소 비밀번호, 결과 객체의 권한을 확인하세요. 백업된 SSH 키는 대상 계정이 해당 키를 허용하는 경우에만 접근 권한을 부여합니다. 수동 검토 중 테스트 목적으로 백업을 실행하지 마세요.
- 제한 없는 사용자 지정 유지 관리 또는 백업 명령은 출력 경로를 받거나 자체 작업 스케줄러를 제공할 수 있습니다. 파일 쓰기 경로라면 정확한 sudo 규칙과 실행 사용자, 그리고 호출자가 데이터와 대상 경로를 모두 제어하는지 확인하세요. 예약 명령 경로라면 스케줄러의 실행 ID, 명령 입력값, 추가 암호 또는 권한 확인 절차가 있는지 확인하세요. 명령 이름이나 `NOPASSWD`만으로는 어느 경로도 입증되지 않습니다. [root 소유 파일에 쓰기](../interesting-files-permissions/write-to-root.md) 및 [cron과 systemd 타이머](../processes-crontab-systemd-dbus/cron-and-systemd-timers.md)를 참조하세요.
- 고정된 sudo 명령이라도 공유 쓰기 가능 디렉터리에서 예측 가능한 구성 파일을 불러올 수 있습니다. 호출자가 해당 파일을 바꿀 수 있는지, 그리고 파일의 원본 및 대상 필드가 권한이 필요한 가져오기나 복사를 제어하는지 추적하세요. 로컬 파일 URL을 사용하면 sudo RunAs 계정만 읽을 수 있는 데이터가 노출될 수 있습니다. 호출자가 제어하는 원본과 보호된 대상이 짝을 이루면 쓰기 경로가 생길 수 있습니다. 설치된 프로그램의 URL 처리 방식, 대상 경로 검사, 적용되는 sudo 규칙, 출력 접근성을 확인하세요. 쓰기 가능한 `/tmp` 구성 경로만으로는 검토를 시작할 단서일 뿐이므로, 권한이 필요한 전송을 실행하지 말고 바이너리와 파일 메타데이터를 살펴보세요.
- `git apply`에 대한 sudo 규칙은 호출자가 제어하는 패치가 선택한 파일을 RunAs 계정으로 쓰게 할 수 있습니다. [CVE-2023-23946](https://github.com/git/git/security/advisories/GHSA-r87m-v37r-cwfh)을 통해 조작된 패치는 심볼릭 링크를 만든 다음 작업 트리 바깥에 쓸 수 있었습니다. 명령이 `--unsafe-paths`를 허용하지 않는 경우에도. 적용되는 sudo 인수 규칙, 패치 출처, RunAs 계정의 작업 디렉터리 접근 권한, 설치된 Git의 수정 사항 또는 공급업체 백포트를 확인하세요. `--unsafe-paths`를 허용하는 제한 없는 규칙은 별도의 명시적 옵션 위험입니다. Git 버전이나 `git apply` 권한만으로 보호된 파일을 변경할 수 있다는 사실이 입증되는 것은 아닙니다. 수동 조사 중 신뢰할 수 없는 패치를 적용하지 마세요.
- root 권한으로 실행 가능한 `clamscan --debug` 규칙은 낮은 권한의 사용자가 DMG 이미지를 제공할 수 있고 설치된 파서가 [CVE-2023-20052](https://blog.clamav.net/2023/02/clamav-01038-01052-and-101-patch.html)의 영향을 받는 경우 읽기 경계를 넘을 수 있습니다. 이 취약점은 디버그 출력으로 파일 내용을 노출할 수 있습니다. 정확히 허용된 인수와 검사 경로, 입력 제어 여부, 적용되는 RunAs 계정, 엔진 수정 사항 또는 백포트, 그리고 호출자가 출력을 볼 수 있는지 확인하세요. 더 광범위한 규칙이 `--file-list`/`-f`를 허용한다면 파일 목록 동작을 별도로 검토하세요. `--debug <scan-path>`로 고정된 정책은 이를 허용하지 않습니다. 조작된 파일을 검사하거나 조사 중 보호된 출력을 표시하지 말고 정책과 패키지 메타데이터를 확인하세요.
- 호출자가 선택한 암호화 디스크 이미지를 여는 root 권한의 sudo 규칙과, 그 결과 생성된 매퍼를 마운트하는 두 번째 규칙이 있으면 호출자가 제어하는 파일을 호스트의 마운트 네임스페이스로 가져올 수 있습니다. 두 규칙의 실제 적용 여부와 인수, 이미지와 매퍼 이름에 대한 제어 권한, 실제 마운트 대상, 그리고 결과 파일의 소유자와 권한을 확인하세요. set-user-ID 전환에는 접근 가능한 실행 파일, 해당 기능을 허용하는 마운트 옵션(`nosuid`는 이를 차단함), 그리고 적용되는 프로세스 또는 MAC 정책이 추가로 필요합니다. 이미지를 열거나 마운트하는 것만으로는 검토를 시작할 단서일 뿐입니다. 기존 백업을 통한 별도 경로를 이용하려면 실제 키와 그 안에 유용하고 읽을 수 있는 비밀 정보가 있어야 합니다. 수동으로 열거하는 동안 이미지를 열거나 마운트하지 않고 정책과 경로를 살펴봅니다. [cryptsetup 매뉴얼](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc)과 [마운트 옵션](https://man7.org/linux/man-pages/man8/mount.8.html)을 참조하세요.
- 셸 또는 Python 스크립트를 실행할 수 있는 root 권한 sudo 규칙이 있고, 스크립트가 먼저 고정 디렉터리로 이동하지 않은 채 `./helper`를 호출한다면 작업 디렉터리를 검토해야 합니다. `subprocess.run`에 전달되는 `['./helper']` 같은 Python 목록도 호출자가 작업 디렉터리를 선택하는 동일한 동작을 할 수 있습니다. 호출자가 쓰기 가능한 디렉터리를 선택하고 그곳에 해당 상대 경로 이름의 실행 파일을 둘 수 있습니다. 스크립트의 다른 부분에 절대 경로가 있어도 이 호출은 보호되지 않습니다. 이를 코드 실행으로 간주하기 전에 적용되는 규칙, `runchdir` 또는 디렉터리를 변경하는 다른 정책, 스크립트 흐름과 분기 도달 가능성, 쓰기 및 실행 가능한 디렉터리, 마운트/`NOEXEC` 제한을 확인하세요. 읽을 수 없는 스크립트의 동작은 승인된 경로를 통해 소스를 검토하기 전까지 알 수 없습니다. 도우미를 실행하는 대신 스크립트를 정적으로 검토하세요. 작업 디렉터리 정책은 [sudoers 매뉴얼](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)에 설명되어 있습니다.
- root 권한으로 실행할 수 있는 고정된 Python 검증기라도 호출자가 선택한 데이터 파일을 평가할 수 있습니다. [Python의 `eval()` 문서에서는 신뢰할 수 없는 입력을 사용하지 말라고 경고합니다](https://docs.python.org/3/library/functions.html#eval): 입력의 접미사 확인, 산술식 접두사 또는 검증 분기는 나머지 식이 `eval`에 전달된다면 샌드박스가 아닙니다. 이를 실행 경로라고 판단하기 전에 적용되는 sudo 규칙, 호출자가 정확한 파일을 선택하고 제어할 수 있는지, 파서의 분기 조건과 식 구성 방식, 권한이 부여된 프로세스의 ID를 확인하세요. 읽을 수 있는 스크립트에 `eval`이 있다는 사실만으로는 검토가 필요하다는 신호일 뿐입니다. 열거 중에 검증기를 실행하거나 테스트 식을 제출하지 말고 소스와 파일 권한을 살펴보세요.
- root 권한으로 실행할 수 있는 sudo Ruby 래퍼가 `YAML.load(File.read("dependencies.yml"))`와 같이 상대 경로의 YAML 파일을 읽는다면, 래퍼나 sudo 정책이 디렉터리를 고정하지 않는 한 호출자의 작업 디렉터리에서 입력을 가져올 수 있습니다. 허용되는 정확한 인수, 디렉터리 및 파일 권한, 설치된 Psych의 동작을 확인하세요. 이전 버전의 `YAML.load` 구현은 임의의 Ruby 객체를 역직렬화할 수 있었지만, 최신 릴리스는 기본적으로 클래스를 제한합니다. 정적 호출 지점은 검토를 위한 단서일 뿐입니다. 파일이 실제로 호출자가 쓸 수 있는 디렉터리에 있는지, 설치된 로더가 위험한 클래스를 허용하는지 확인하세요. 신뢰할 수 없는 입력에는 명시적인 최소 클래스 허용 목록을 지정한 `safe_load`를 사용하세요. [Ruby 3.0 Psych 문서](https://docs.ruby-lang.org/en/3.0/Psych.html)와 [Ruby 3.1 Psych 문서](https://ruby-doc.org/core-3.1.2/Psych.html)를 참조하세요.

- 정확히 지정된 root 권한 실행 가능 항목인 `sudo go run /absolute/file.go`가 있다면 작업 디렉터리를 검토해야 합니다. Go 소스가 상대 경로의 WASM 파일을 읽고, 그 결과를 살펴본 뒤 상대 경로의 셸 스크립트를 실행할 수 있기 때문입니다. 적용되는 RunAs, 명령 인수와 거부 규칙, 호출자가 쓸 수 있는 현재 디렉터리, WASM에서 분기로 이어지는 데이터 흐름, 해당 분기에서 도우미를 호출하는지 확인하세요. 고정된 sudo `runchdir`, `os.Chdir` 또는 [`exec.Cmd.Dir`](https://pkg.go.dev/os/exec) 설정은 조회 위치를 변경할 수 있습니다. 정적으로 함께 나타난다는 사실은 후보 단서일 뿐입니다. Go, WASM 또는 도우미를 실행하지 말고 소스를 검토하세요.
- `sudoedit`와 인수 와일드카드는 정확한 버전 및 규칙 확인이 필요합니다. [체크리스트](linux-privilege-escalation-checklist.md)에는 sudoedit 파일 편집 문제가 포함되어 있습니다. 와일드카드 경로에 대한 사용자 간 `sudoedit` 권한이 있다면 적용되는 `sudoedit_follow` 또는 `FOLLOW` 설정, `sudoedit_checkdir`, 확인된 대상, 각 상위 경로 항목을 교체할 수 있는 사용자를 살펴보세요. 전자는 심볼릭 링크를 따라가도록 허용할 수 있고, 후자를 비활성화하면 쓰기 가능한 디렉터리 검사가 제거됩니다. 어느 설정도 그 자체만으로 다른 사용자의 파일에 쓸 수 있음을 입증하지는 않습니다. 그러한 결론을 내리기 전에 설치된 sudo 정책과 실제로 일치하는 인수를 확인하세요. [sudoers 옵션 정의](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)를 참조하세요.
- sudoers 명령 규칙에서 인수 와일드카드는 공백뿐 아니라 경로 문자에도 일치할 수 있습니다. 따라서 `/restricted/*` 같은 인수를 사용하는 파일 읽기 가능 명령 규칙은 일치하는 접두사 뒤에 추가 파일 인수가 오는 경우 이를 허용할 수 있습니다. 실행 사용자, 명령 경로, 인수 패턴, 이후의 거부 내역을 정확히 검토하세요. 파일을 읽을 수 있음을 입증했다고 해서 명령 실행까지 가능한 것은 아닙니다. [sudoers 매뉴얼](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)은 인수 글로브와 명령 경로 글로브를 구분합니다.
- 경로처럼 보이는 인수 글로브는 `../`와도 일치할 수 있습니다. 예를 들어, 루트 권한으로 실행할 수 있는 `node /opt/scripts/*.js` 규칙은 호출자가 제어하는 JavaScript 파일이 `/opt/scripts` 밖에 있더라도 제공된 경로명이 여전히 `/opt/scripts/`로 시작하고 상위 디렉터리 경로 요소를 통해 해석되는 경우입니다. 이는 **인수** 글로브입니다. Node 실행 파일의 명령 경로 글로브에는 슬래시 일치 규칙이 다르게 적용됩니다. 코드 실행이 가능하다고 결론 내리기 전에 적용되는 규칙, 이후의 거부 내역, 경로 해석, 대상 파일에 대한 제어 가능성, sudoers의 정규식 또는 다이제스트 제한을 확인하세요. [sudoers 와일드카드 규칙](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)과 [Node 명령줄 문서](https://nodejs.org/api/cli.html)를 참조하세요.
- 아카이버와 기타 유틸리티 프로그램에는 실행 후크가 있을 수 있습니다. 셸이나 인터프리터만 명령을 실행한다고 가정하지 말고, 허용되는 정확한 인수를 [GTFOBins](https://gtfobins.github.io/)에서 확인하세요.
- 제한 없이 루트 권한으로 실행할 수 있는 `qpdf` 규칙은 PDF 첨부 파일을 통해 권한이 필요한 파일을 노출할 수 있습니다. qpdf 10.2 이상에서는 출력 PDF와 함께 `--empty` 및 `--add-attachment file ... --`를 사용할 수 있습니다. 권한이 있는 프로세스가 선택한 원본을 읽고 호출자가 접근할 수 있는 경로에 PDF를 쓸 수 있다면, 그 출력물에 원본 바이트가 포함될 수 있습니다. 파일 공개가 가능하다고 결론 내리기 전에 적용되는 sudo 인수와 제외 항목, qpdf 버전, 원본 접근 권한, 출력 경로를 검토하세요. 루트 SSH 키를 읽어도 해당 키가 유효하고 루트 SSH 인증이 허용된 경우에만 로그인에 유용합니다. [qpdf 첨부 파일 옵션](https://qpdf.readthedocs.io/en/stable/cli.html#embedded-files-attachments)을 참조하세요.
- sudo 타임스탬프 재사용 가능 여부는 캐시 정책, 소유 사용자, 터미널/세션, 권한에 따라 달라집니다. [권한 상승 가이드](../linux-basics/linux-privilege-escalation/README.md#reusing-sudo-tokens)에서 확인 방법을 설명합니다.
- `doas`에는 고유한 규칙과 설정이 있습니다. [doas 섹션](../linux-basics/linux-privilege-escalation/README.md#doas)에 설명된 대로 허용된 명령과 쓰기 가능한 설정 경로를 확인하세요.

### <span class="translation-source-anchor" id="sudo-run-build-and-package-tools"></span>sudo로 실행되는 빌드 및 패키지 도구

Foundry의 `forge`를 제한 없이 sudo로 실행할 수 있도록 허용하면 RunAs 대상이 루트가 아닌 다른 사용자여도 문제가 될 수 있습니다. `--use` 같은 컴파일러 옵션으로 로컬 실행 파일을 지정할 수 있으며, `forge flatten -o`로 출력 파일을 지정할 수 있습니다. 해당 권한 부여를 악용할 수 있다고 판단하기 전에 설치된 Forge 버전, 정확한 sudo 인수, 접근 가능한 프로젝트 및 컴파일러 경로, 출력 권한, 적용되는 환경을 확인하세요. `PATH`를 통해 발견되는 상대 경로의 도우미 실행 파일은 버전과 환경에 따라 가능한 경로이지, 모든 Forge 빌드에 공통된 특성이라고 가정해서는 안 됩니다.<sup>[[23]](#references)[[24]](#references)</sup>

제한 없이 root 권한으로 실행할 수 있는 `pacman` 허용 규칙은 패키지 조회만 가능한 것이 아닙니다. `-U`는 로컬 패키지를 받으며, 패키지에는 설치 스크립트가 포함될 수 있고, `--hookdir`로 다른 훅 디렉터리를 지정할 수 있습니다. 테스트하기 전에 적용되는 sudo 규칙, 인수 제한 및 제외 항목을 검토하세요. 수동 열거를 위해 패키지를 설치하거나 훅을 실행할 필요는 없습니다.<sup>[[25]](#references)[[26]](#references)</sup>

고정된 sudo 셸 래퍼가 이름이 지정된 npm 종속성을 설치한 뒤 Node 애플리케이션을 시작할 수도 있습니다. 정확한 RunAs 규칙, 패키지가 이미 설치되어 있는지 여부, 적용되는 `HOME`과 npm `userconfig`, 프로젝트 설정 또는 명령줄 재정의, 그리고 권한이 낮은 사용자가 레지스트리나 해당 이름으로 반환되는 패키지를 제어할 수 있는지 검토하세요. [npm 문서에는 사용자별 및 프로젝트별 `.npmrc` 조회 방식이 설명되어 있습니다](https://docs.npmjs.com/cli/v6/configuring-npm/npmrc/). sudo의 `HOME` 동작은 설치된 정책과 배포판에 따라 다르므로, 권한이 낮은 사용자가 쓸 수 있는 `.npmrc` 파일을 권한이 있는 npm 프로세스가 읽을 수도, 읽지 않을 수도 있습니다. 새로 설치된 패키지를 권한이 있는 애플리케이션에서 가져오는 경우, 해당 모듈 코드는 애플리케이션의 권한으로 실행될 수 있습니다. 설치 시 스크립트는 별도의 경로이며, 버전과 설정에 따라 동작이 달라집니다. [npm 문서에서 수명 주기와 사용자 처리 방식을 설명합니다](https://docs.npmjs.com/cli/v6/using-npm/scripts/). `.npmrc` 경로나 `npm install` 행만으로는 검토할 단서일 뿐입니다. 수동 열거 중에는 규칙, 간단한 래퍼, 설정 경로, 패키지 출처를 살펴보되 패키지를 설치하거나 애플리케이션을 시작하지 마세요.

root 권한으로 실행할 수 있는 `pip` 또는 `pip3 download` 허용 규칙도, 인수로 신뢰할 수 없는 소스 배포판을 선택할 수 있다면 패키지 빌드 관련 검토 단서가 됩니다. URL 패턴이 로컬 서비스와 `.tar.gz` 접미사로 제한되어 있어도 마찬가지입니다. `pip download`는 아카이브 URL을 받아 패키지 메타데이터를 확인합니다. sdist를 준비하는 과정에서 아카이브를 단순히 저장하기 전에 빌드 백엔드나 기존 `setup.py` 코드가 실행될 수 있습니다. 정확한 sudo RunAs 및 인수 규칙, 호출자가 선택한 아카이브를 게시하거나 교체할 수 있는지, 그리고 해당 pip 버전이 실제로 메타데이터를 준비하는지 확인하세요. 신뢰할 수 있는 아카이브나 휠이 고정되어 있다면 이 경로가 성립한다고 볼 수 없습니다. 수동 열거 중에는 신뢰할 수 없는 패키지를 가져오거나 빌드하지 마세요. pip의 [download 명령](https://pip.pypa.io/en/stable/cli/pip_download/), [빌드 시스템 인터페이스](https://pip.pypa.io/en/stable/reference/build-system/), [안전한 설치 지침](https://pip.pypa.io/en/stable/topics/secure-installs/)을 참조하세요.

호출자가 선택한 로컬 프로젝트 경로를 사용해 `pip install`을 허용하는 sudo 규칙에는 더 직접적인 빌드 경계가 있습니다. [pip는 로컬 프로젝트 디렉터리를 허용](https://pip.pypa.io/en/stable/topics/local-project-installs/)하며 해당 빌드 시스템을 호출합니다. [빌드 백엔드는 프로젝트에서 제어하는 빌드 훅을 실행합니다](https://pip.pypa.io/en/stable/reference/build-system/). 이 규칙을 권한 있는 코드 실행으로 간주하기 전에 적용되는 RunAs ID, 정확한 인수 제한과 거부 규칙, 선택한 프로젝트에 대한 제어 권한, 설치된 pip 및 백엔드의 동작을 확인하세요. 신뢰할 수 있는 프로젝트가 고정되어 있거나 호출자가 경로를 선택하지 못하도록 규칙에서 제외한다면 이 경로가 성립한다고 볼 수 없습니다. 수동 열거 중에는 패키지를 설치하지 말고 규칙과 프로젝트 메타데이터를 검토하세요.

제한 없이 root 권한으로 실행할 수 있는 `easy_install` 허용 규칙도 관련된 레거시 패키지 빌드 단서입니다. [Setuptools 문서에 따르면](https://setuptools.pypa.io/en/stable/deprecated/easy_install.html) Easy Install은 로컬 프로젝트 디렉터리를 받아 소스 배포판을 빌드합니다. 호출자가 제어하는 프로젝트는 해당 빌드 중 sudo 권한으로 `setup.py`를 실행할 수 있습니다. 적용되는 RunAs 계정, 정확한 명령과 인수 제한(이후의 거부 규칙 포함), 선택한 프로젝트에 대한 제어 권한, 설치된 도구의 동작을 확인하세요. 신뢰할 수 있는 프로젝트가 고정되어 있거나 호출자가 소스를 선택할 수 없는 정책이라면 이 경로가 성립한다고 볼 수 없습니다. 열거 과정에서 패키지를 설치하지 않고 규칙과 프로젝트 메타데이터를 검사합니다.

호출자가 선택한 URL을 사용해 `setuptools.package_index.PackageIndex.download`를 실행하는 sudo 허용 Python 래퍼는 `pip download`와는 별개의 검토 사례입니다: [setuptools GHSA-5rjg-fvgr-3xxf](https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf)는 영향받는 78.1.1 이전 릴리스에서 URL에서 파생된 파일명이 의도된 다운로드 디렉터리를 벗어나 프로세스 권한으로 파일을 쓸 수 있는 문제를 설명합니다. 유효한 sudo RunAs 및 인수 규칙, 래퍼가 호출자의 URL을 이 정확한 API에 전달하는지, 설치된 빌드 또는 공급업체 백포트, 그리고 결과 경로가 어디로 해석되는지 확인하세요. 버전 문자열이나 쓰기 가능한 다운로드 디렉터리만으로는 임의 파일 쓰기가 입증되지 않습니다. URL을 가져오거나 열거 과정에서 파일을 쓰지 말고, 짧은 래퍼와 패키지 메타데이터를 검토하세요.

호출자가 선택한 `.spec` 파일을 PyInstaller에 전달하는 sudo 허용 빌드 래퍼도 동일한 신뢰 경계 검토가 필요합니다. PyInstaller spec은 **빌드** 중에 실행되는 Python 코드이며, `datas` 항목은 빌드 계정으로 읽을 수 있는 파일을 아티팩트에 포함할 수 있습니다. 정확한 RunAs 사용자, sudo 인수 및 거부 규칙, 래퍼의 경로 및 분기 처리, 선택된 spec 파일에 대한 제어권, 그리고 결과 아티팩트에 대한 접근 권한을 확인하세요. `.py` 입력을 허용하거나 PyInstaller가 설치되어 있음을 발견하는 것만으로는 spec 파일 제어권이나 권한 상승 실행이 입증되지 않습니다. 수동 검토에서는 크기가 제한된 래퍼 파일과 메타데이터만 읽어야 하며, 빌드를 실행해서는 안 됩니다. [PyInstaller spec 파일 문서](https://pyinstaller.org/en/stable/spec-files.html)를 참조하세요.

### <span class="translation-source-anchor" id="sudo-run-preset-and-plugin-loaders"></span>sudo로 실행되는 프리셋 및 플러그인 로더

호출자가 선택한 프리셋 또는 플러그인 디렉터리를 받는 Python 도구는 sudo로 부여된 권한으로 코드를 가져올 수 있습니다. 예를 들어 BBOT은 `-p`로 프리셋을 받고, [사용자 지정 모듈 문서](https://www.blacklanternsecurity.com/bbot/Stable/dev/module_howto/#load-modules-from-custom-locations)에서는 추가 Python 모듈 디렉터리를 선택하는 `module_dirs` 항목을 설명합니다. 유효한 sudo 규칙이 호출자 선택 프리셋을 허용하고 호출자가 선택된 디렉터리의 모듈을 제어한다면, 도구가 잘못된 모듈을 거부하기 전에라도 가져오기 과정에서 권한이 있는 사용자로 코드가 실행될 수 있습니다. 열거 과정에서 모듈을 로드하지 말고 설치된 버전, 정확한 sudo 실행 사용자 및 인수 정책, 프리셋과 모듈 경로의 소유권을 확인하세요.

### <span class="translation-source-anchor" id="sudo-run-backdrop-command-line-tool"></span>sudo로 실행되는 Backdrop 명령줄 도구

[Bee](https://github.com/backdrop-contrib/bee)는 Backdrop CMS용 PHP 명령줄 도구입니다. 이 도구의 `eval`(`php-eval`) 및 `php-script` 명령은 호출자가 제공한 PHP를 실행할 수 있습니다. 따라서 인수 제한 없이 Bee 실행 파일을 root로 실행하도록 허용하는 sudo 규칙은 Bee가 Backdrop 설치를 초기화할 수 있을 때 root 권한 코드 실행으로 이어질 수 있습니다. 사이트 디렉터리에서 실행하거나 전역 `--root=<directory>` 옵션으로 사이트를 선택하세요. Bee가 있거나 Backdrop `settings.php` 파일이 있다는 사실만으로는 sudo 권한, 사용 가능한 사이트 또는 성공적인 초기화가 입증되지 않습니다. 테스트하기 전에 유효한 sudo 규칙, 명령 제외 항목, 실행 파일의 신원, 사이트 접근 권한을 검토하세요. 수동 열거 중에는 Bee를 실행하지 말고 규칙과 파일 경로를 검사하세요. PHP 명령 추가 사항은 [Bee 명령 변경 로그](https://github.com/backdrop-contrib/bee/blob/1.x-1.x/CHANGELOG.md)를 참조하세요.

### <span class="translation-source-anchor" id="sudo-run-terminal-servers"></span>sudo로 실행되는 터미널 서버

`mosh-server`는 호출한 사용자 권한으로 대화형 터미널 서버를 시작합니다. 높은 UDP 포트와 세션 키를 선택해 호출자에게 둘 다 알린 뒤, 클라이언트가 연결되면 일반적으로 해당 사용자의 로그인 셸을 실행합니다. 따라서 `mosh-server`를 제한 없이 루트 권한으로 실행할 수 있도록 허용하는 sudo 규칙은, 서버 명령 자체가 분리되어 실행되더라도 셸 실행 가능성 검토 대상입니다. 유효한 RunAs 사용자, 허용된 인수와 제외 사항, 설치된 바이너리, 셸, 클라이언트 사용 가능 여부, UDP 접근을 확인하세요. 수동 열거 시 서버를 시작하거나 실제 세션 키를 출력하지 말고 sudo 규칙을 살펴봐야 합니다. [Mosh 서버 매뉴얼](https://manpages.debian.org/unstable/mosh/mosh-server.1.en.html)과 [업스트림 설계 노트](https://github.com/mobile-shell/mosh#how-it-works)를 참조하세요.

### <span class="translation-source-anchor" id="privileged-backup-wrappers-that-rewrite-a-callers-task-file"></span>호출자의 작업 파일을 다시 쓰는 권한 있는 백업 래퍼

루트 권한으로 실행되는 셸 래퍼는 호출자가 지정한 작업 파일을 받아 소스 경로에서 `../`를 제거하고, 각 결과가 허용된 디렉터리로 시작하는지 확인한 다음 작업 파일을 다시 쓰고 해당 파일의 *경로명*을 백업 프로그램에 전달할 수 있습니다. 전체 정규화가 끝난 뒤 변환된 경로를 검토하세요. 문자열을 한 번만 치환하면 새 경로 탐색 시퀀스가 노출되어 어휘적 접두사 검사를 통과할 수 있습니다. 또한 백업 프로그램이 변환된 메모리 내 데이터를 읽는지, 아니면 파일을 다시 여는지 확인하세요. 파일을 다시 연다면, 변환에 실패해도 원래 입력 파일이 그대로 남을 수 있습니다.

Linux에서는 `fs.protected_regular` 설정으로 인해, 다른 사용자의 일반 파일에 대해 쓰기 가능한 스티키 디렉터리에서 `O_CREAT` 쓰기가 거부될 수 있습니다. 이는 보호 조치이지만, 쓰기 오류를 무시하는 셸 래퍼는 원래 작업 파일을 사용해 계속 실행될 수 있습니다. 설정값과 파일 소유자 및 디렉터리, 래퍼가 실패 시 중단하는지 확인하세요. 이 경로가 파일 공개 가능성 검토 대상이 되려면 유효한 sudo 규칙으로 래퍼를 권한 있는 사용자로 실행할 수 있어야 하고, 호출자가 작업 입력과 읽기 가능한 백업 대상을 제어할 수 있어야 하며, 백업 유틸리티가 실제로 보호된 소스를 포함해야 합니다. 열거 중에는 백업을 실행하지 말고 이러한 조건을 확인하세요.

### <span class="translation-source-anchor" id="argument-wildcards-on-privileged-packet-tools"></span>권한 있는 패킷 도구의 인수 와일드카드

`tcpdump`의 sudo 규칙에서 **인수 패턴**에 있는 `*`는 공백과 슬래시에도 일치할 수 있으므로, 경로명처럼 보이는 제한이 있어도 추가 옵션 문자열이 허용될 수 있습니다. 이는 명령 실행 파일 경로의 와일드카드와 다릅니다. 전체 RunAs 규칙과 이후에 적용되는 거부 규칙을 확인하세요. 옵션 삽입이 가능하다면, 허용된 호출 방식과 설치된 [`tcpdump` 옵션 의미](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in)에 따라 `-F`, `-V`, `-r`, `-w`, 또는 `-Z`가 유용한 읽기/쓰기 원시 기능을 제공하는지 결정됩니다. `-V`는 임의의 범용 파일 덤프가 아니라 캡처 파일명 목록을 읽습니다. sudo가 명령 실행을 허용하더라도 AppArmor 또는 다른 MAC 정책이 파일 접근을 차단할 수 있습니다. 디스크에 프로필 파일이 있다는 사실만으로 해당 프로필이 로드되어 적용 중임을 입증할 수는 없습니다. 결론을 내리기 전에 권한 부여와 정책을 수동적으로 검토하세요. [sudoers 매뉴얼](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)에서는 와일드카드의 차이를 설명합니다.

인자 제한 없이 `tcpdump` 실행 파일만 나열한, root 권한으로 실행 가능한 sudo 규칙도 검토해야 합니다. [tcpdump 매뉴얼](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in)에서는 `-z` 또는 `-C`로 저장된 캡처를 순환 저장할 때 `-G`가 순환 저장 후 실행할 명령임을 설명합니다. `-Z` 또는 컴파일 시 기본 설정에 따라 해당 명령이 실행되기 전에 권한이 낮아질 수 있습니다. 이 규칙을 권한 상승 경로로 간주하기 전에 실제 적용되는 sudo 규칙, 설치된 빌드, 권한 강등 동작, 그리고 순환 저장이 발생할 수 있는지 확인하세요. 강조 표시된 규칙은 검토 대상일 뿐, root 명령 실행의 증거는 아닙니다.

### <span class="translation-source-anchor" id="sudo-run-nmap-wrappers"></span>sudo로 실행되는 Nmap 래퍼

sudo 허용 대상인 `nmap` 경로가 셸 래퍼라면, 정확히 허용된 경로와 래퍼가 전달하는 모든 옵션을 살펴보세요. 익숙한 `--script` 표기를 차단해도 NSE 코드 로딩까지 반드시 차단되는 것은 아닙니다. Nmap의 [`--datadir`](https://nmap.org/book/man-misc-options.html)은 데이터 파일을 선택하며, 그리고 스크립팅이 활성화되면 NSE는 선택한 데이터 디렉터리에서 [`nse_main.lua`를 불러옵니다](https://nmap.org/book/nse-implementation.html). 설치된 일부 빌드에서는 다른 긴 옵션 표기도 허용되므로, 제한 사항을 해당 바이너리의 실제 파서와 대조하세요. [`--excludefile`](https://nmap.org/book/man-target-specification.html)은 별도의 파일 읽기 공격 표면이며, 파서 오류로 텍스트가 노출될 수 있습니다. 열거 과정에서 스캔을 실행하지 말고, 실제 적용되는 sudo 규칙, 래퍼 로직, Nmap 버전, 디렉터리 제어, MAC 정책을 확인하세요.

### <span class="translation-source-anchor" id="sudo-run-mercurial-pull-hooks"></span>sudo로 실행되는 Mercurial pull 후크

`sudo hg pull /fixed/source`에서 소스가 고정되어 있어도 `-R`로 대상을 지정하지 않으면 현재 작업 디렉터리에 따라 **수신** 저장소가 결정됩니다. 호출자가 제어하는 수신 저장소에는 `.hg/hgrc`에 후크를 정의할 수 있으며, 후크는 sudo의 RunAs 사용자로 실행될 수 있습니다. [Mercurial은 신뢰할 수 없는 사용자 또는 그룹이 소유한 저장소 설정을 무시합니다](https://mercurial-scm.org/help/topics/config). 따라서 이를 코드 실행으로 간주하기 전에 RunAs 계정의 신뢰 사용자/그룹과 정확한 작업 디렉터리를 확인하세요. 정책과 설정을 읽는 것만으로 수동 검토에 충분합니다. 열거를 위해 pull을 실행하거나 후크를 호출하지 마세요.

### <span class="translation-source-anchor" id="sudo-run-git-pull-hooks"></span>sudo로 실행되는 Git pull 후크

root 권한으로 실행 가능한 정확한 `sudo git pull` 권한 부여의 경우, 작업 디렉터리에 따라 선택되는 **수신** 저장소도 확인하세요. 호출자가 소유한 저장소에 실행 가능한 `post-merge` 후크가 있으면, pull이 실제로 성공적인 병합을 수행할 때 Git 프로세스의 ID로 실행됩니다. [Git은 이 후크를 문서화하고](https://git-scm.com/docs/githooks), [pull의 병합 또는 리베이스 동작도 설명합니다](https://git-scm.com/docs/git-pull). 실제 적용되는 sudo 규칙과 CWD, 활성 후크 경로 및 권한, 새 커밋이 포함된 병합이 가능한지 확인하세요. 실패한 pull, 변경 사항이 없는 pull 또는 리베이스만 수행한 pull은 이 후크 경로가 성립함을 입증하지 않습니다. 권한이 부여된 pull을 실행하지 말고 정책과 저장소 메타데이터를 살펴보세요.

### <span class="translation-source-anchor" id="sudo-run-rsync-archive-copies"></span>sudo로 실행하는 rsync 아카이브 복사

`sudo rsync -a ... /writable/source/* /fixed/destination/`의 경우, **sudoers 인수 패턴**의 `*`는 공백과 일치하여 소스와 대상 사이에 추가 옵션이 들어가도록 허용할 수 있습니다. 이는 파일 이름의 셸 확장과는 별개입니다. 호출자가 소스에 파일을 채울 수 있고 권한 상승된 rsync 프로세스가 대상에 쓸 수 있다면, [`--chown`](https://download.samba.org/pub/rsync/rsync.1)으로 권한 상승된 소유권을 요청할 수 있으며, 아카이브 모드가 권한 비트를 보존하므로 소유자가 설정된 SetUID 파일이 만들어질 가능성이 있습니다. 정확한 [sudoers 와일드카드 의미](https://man7.org/linux/man-pages/man5/sudoers.5.html), rsync 버전, 이후 거부 규칙, 파일 시스템의 `nosuid` 및 MAC 정책을 확인하세요. 규칙이 일치한다는 사실은 검토할 만한 단서일 뿐, 권한 상승이 성공한다는 증거는 아닙니다.

### <span class="translation-source-anchor" id="sudo-run-packet-filter-rule-export"></span>sudo로 실행하는 패킷 필터 규칙 내보내기

`iptables`와 `iptables-save`(또는 이에 대응하는 `ip6tables` 쌍)를 제한 없이 루트 권한으로 실행할 수 있도록 허용하는 경우, 파일 쓰기 가능성을 검토해야 합니다. `comment` 매치는 호출자가 선택한 규칙 텍스트를 허용하고, `iptables-save -f`는 직렬화된 규칙 집합을 지정된 경로에 씁니다.<sup>[[20]](#references)[[21]](#references)</sup> 유용한 페이로드가 가능한지는 설치된 백엔드가 주석을 직렬화하는 방식과 대상 파일이 내보내기 결과의 다른 행도 허용하는지에 달려 있습니다. `iptables-save`만으로 임의의 내용을 지정할 수 있는 것은 아닙니다. 정확한 sudo RunAs 사용자, 인수와 제외 항목, 사용 가능한 매치 확장, 백엔드 및 대상 권한을 확인하세요. 열거 과정에서는 방화벽 규칙을 변경하거나 파일을 쓰지 말고 허용 규칙만 확인하세요.

### <span class="translation-source-anchor" id="privileged-below-logging-directory"></span>권한 상승된 Below 로깅 디렉터리

[CVE-2025-27591](https://github.com/facebookincubator/below/security/advisories/GHSA-9mc5-7qhg-fp3w)은 권한이 모든 사용자에게 쓰기 가능하도록 설정된 `/var/log/below` 디렉터리를 만들던 0.9.0 이전 Below 릴리스에 영향을 미쳤습니다. 서비스나 허용된 sudo 명령이 영향을 받는 빌드를 루트로 실행하는 경우, 스티키 비트가 없는 로그 디렉터리에 쓰고 접근할 수 있는 사용자는 권한 상승된 프로세스가 로그 항목을 열기 전에 해당 항목을 심볼릭 링크로 바꿀 수 있습니다. 설치된 패키지의 패치 적용 여부, 정확한 권한 상승 실행 경로, 유효한 디렉터리 접근 권한, 스티키 비트 및 ACL, 그리고 `/var/log/below/error_root.log`의 메타데이터를 검토하세요. 모든 사용자에게 쓰기가 허용된 경로나 sudo 규칙만으로 전체 공격 경로가 성립하는 것은 아닙니다. 스티키 디렉터리나 공급업체의 백포트가 평가 결과를 바꿀 수 있습니다. 수동 열거에서는 메타데이터만 확인하면 됩니다. 링크를 만들거나 권한 상승된 프로그램을 실행할 필요는 없습니다.

### <span class="translation-source-anchor" id="privileged-support-bundle-collection-from-writable-inputs"></span>쓰기가 가능한 입력으로 권한 상승된 지원 번들 수집

`sudo`로 실행이 허용된 지원 프로필 스크립트는 고정된 로그 경로를 루트로 읽고 그 내용을 프로필 아카이브에 복사할 수 있습니다. 실제 스크립트에서 파일 읽기를 검토한 다음, 호출자가 소스 경로나 상위 디렉터리 항목을 심볼릭 링크로 바꿀 수 있는지 확인하세요. 권한 상승된 읽기가 해당 링크를 따라가고 결과 아카이브를 호출자가 읽을 수 있다면, 보호된 파일이 노출될 수 있습니다. sudo 허용 규칙, 쓰기 가능한 소스 경로, 권한 상승된 읽기, 그리고 읽을 수 있는 출력이 모두 있어야 합니다. 쓰기 가능한 로그나 프로필 파일 이름만으로는 충분하지 않습니다. 열거 과정에서 파일을 교체하거나 프로필을 생성하지 않고 유효 권한과 링크 메타데이터를 확인합니다. [Nagios XI 지원 안내](https://support.nagios.com/forum/viewtopic.php?t=62758)에는 루트 권한으로 실행되는 프로필 스크립트와 출력 아카이브가 설명되어 있으며, 이는 이러한 번들에 입력과 출력 접근을 제한해야 하는 이유를 보여 줍니다.

### <span class="translation-source-anchor" id="root-run-python-archive-restore-scripts"></span>루트 권한으로 실행되는 Python 아카이브 복원 스크립트

Python 복원 스크립트에 범위가 엄격히 제한된 sudo 규칙을 적용하더라도 아카이브 입력을 검토해야 합니다. 호출자가 아카이브를 선택하거나 교체할 수 있고 스크립트가 루트 권한으로 `tarfile.extractall(filter="data")`를 사용해 압축을 푼다면, 이 필터를 신뢰하기 전에 인터프리터의 보안 업데이트를 확인하세요. CPython은 심볼릭 링크 및 하드 링크 필터 우회 문제 몇 가지를 수정했으며, 여기에는 CVE-2025-4517이 포함됩니다. 수정 버전은 3.9.23, 3.10.18, 3.11.13, 3.12.11, 3.13.4입니다. 배포판의 백포트로 이전 버전도 수정될 수 있으므로 표시된 인터프리터 버전만으로는 취약 여부를 판단할 수 없습니다.<sup>[[16]](#references)[[17]](#references)</sup>

수동적인 검토에서는 정확한 sudo 명령과 스크립트를 읽고, 어떤 인수가 아카이브를 선택하는지 추적하며, 현재 사용자가 아카이브나 아카이브가 들어 있는 디렉터리에 쓸 수 있는지 확인하세요. 설치된 공급업체 패치와 압축 해제 대상을 각각 확인하세요. `filter="data"`를 사용한다고 해서 신뢰할 수 없는 모든 아카이브가 안전해지는 것은 아닙니다.<sup>[[16]](#references)[[17]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-run-machine-learning-model-loaders"></span>sudo로 실행되는 머신러닝 모델 로더

sudo 규칙이 호출자가 선택한 `.pt`, `.pth` 또는 `.ckpt` 파일을 허용하고, 권한이 높은 스크립트가 해당 파일을 [`torch.load`](https://docs.pytorch.org/docs/stable/generated/torch.load.html), `pickle.load` 또는 다른 pickle 기반 로더에 전달한다면 검토가 필요합니다. 유효한 RunAs 규칙, 호출자가 선택한 모델을 만들거나 교체할 수 있는지, 셸 래퍼를 거쳐 Python 헬퍼로 전달되는 실제 인수 흐름을 확인하세요. `.pth` 확장자는 관련 없는 Python 사이트 설정 파일에도 사용되므로 확장자만으로 모델을 로드한다고 단정할 수 없습니다. 아카이브 검사나 정적 pickle 검사는 이후의 로드가 안전하다는 것을 입증하지 못합니다. 로더의 [버전에 따라 달라지는 `weights_only` 동작](https://docs.pytorch.org/docs/stable/notes/serialization.html)과 허용 목록을 확인하세요. [ML pickle 및 Fickling 참고 자료](../../AI/keras-model-deserialization-rce-and-gadget-hunting.md#ml-pickle-import-allowlisting-for-aiml-models-fickling)를 참조하세요. 수동 열거 중에는 모델을 로드하거나 압축을 풀어서는 안 됩니다.

### <span class="translation-source-anchor" id="sudo-run-expression-parsing-of-stored-input"></span>sudo로 실행되는 저장 입력의 표현식 파싱

sudo를 통해 루트 권한으로 실행되는 고정 Python 스크립트라도 권한이 낮은 사용자가 애플리케이션 데이터베이스에 저장할 수 있는 텍스트를 평가할 수 있습니다. TensorFlow에서 `preprocess_input_exprs_arg_string(value, safe=False)` 호출은 `eval` 경로를 선택합니다. [TensorFlow 보안 권고](https://github.com/tensorflow/tensorflow/security/advisories/GHSA-75c9-jrh4-79mc)에서는 안전하지 않은 파서와 명령줄 호출자에 대한 수정 사항을 설명합니다. 애플리케이션에서 명시적으로 `safe=False`를 호출하는 경우, 해당 명령줄 호출자가 패치되었더라도 별도로 검토해야 합니다. 유효한 sudo 규칙, 정확한 입력 행을 수정할 수 있는 사용자, 필터링이나 점수 산정 과정을 거쳐 해당 행이 호출에 도달할 수 있는지, 설치된 함수의 동작을 확인하세요. TensorFlow 버전, sudo 권한 부여 또는 하드코딩된 모델 파일만으로는 이 실행 경로가 성립한다고 입증할 수 없습니다. 스크립트와 데이터 흐름을 수동으로 검사하세요. 열거 중에는 권한이 높은 헬퍼를 실행하거나 테스트 표현식을 제출하지 마세요.

### <span class="translation-source-anchor" id="sudo-allowed-needrestart-configuration"></span>sudo 실행이 허용된 needrestart 구성

`needrestart -c`는 호출자가 선택한 Perl 구성 파일을 불러와 내용을 평가합니다. `sudo -l`에서 인수를 통해 `-c`를 허용하는 경우, 호출자가 root 권한으로 `needrestart`를 실행할 수 있고 쓰기 가능한 위치의 읽기 가능한 구성 파일을 선택할 수 있다면, 이 권한으로 root 권한 코드 실행이 가능할 수 있습니다. 정확한 sudo 실행 사용자와 인수 규칙을 확인하세요. 고정된 인수 목록만 허용하는 규칙이라면 이 경로를 차단할 수 있습니다. 이는 needrestart의 인터프리터 스캔 취약점과는 별개입니다. 패키지를 업데이트하거나 `interpscan`을 비활성화해도 제한 없는 root `-c` 권한 부여가 안전해지는 것은 아닙니다.<sup>[[2]](#references)[[18]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-run-python-imports-under-another-account"></span>다른 계정으로 sudo 실행되는 Python의 가져오기

고정된 Python 진입점도 호출자가 편집하거나 교체할 수 있는 모듈을 가져올 수 있습니다. sudo가 스크립트를 **root가 아닌** 서비스 사용자로 실행하는 경우도 마찬가지입니다. 문자 그대로 `from utils import status`가 있다면, 로컬 `utils/__init__.py`와 `utils/status.py`, 그리고 패키지 디렉터리 권한을 검토하세요. 쓰기 가능한 파일을 실행 경로로 간주하기 전에 스크립트의 가져오기 경로, 허용된 정확한 sudo 인수, 그리고 해당 작업이 그 가져오기에 도달하는지 확인하세요. 열거 중에는 스크립트를 가져오거나 실행하지 말고 파일과 권한만 검사하세요.<sup>[[2]](#references)[[3]](#references)</sup>

`python3 /absolute/script.py`에 대한 정확한 sudo 규칙에는 읽을 수 있는 스크립트만 필요합니다. 파일에 실행 권한이나 셔뱅이 없어도 됩니다. 로컬 **누락** 모듈도 검토하세요. 스크립트가 가져오는 모듈의 파일명을 호출자가 쓸 수 있는 스크립트 디렉터리에 만들 수 있다면, Python이 RunAs 사용자 권한으로 해당 파일을 불러올 수 있습니다. 적용되는 sudo 규칙, 인터프리터의 실제 [모듈 검색 경로](https://docs.python.org/3/library/sys_path_init.html), 해당 모듈이 내장 또는 동결된 모듈인지, 그리고 가져오기 작업에 도달하는지 확인하세요. 스크립트에 대한 직접 sudo 규칙에는 실행 권한 비트와 셔뱅에 관한 요구 사항이 다르게 적용됩니다. 호출자가 제공한 토큰을 `sudo -u account` 뒤에 덧붙이는 별도 래퍼도 인수 흐름을 검토해야 합니다. 해당 토큰에 또 다른 `-u`가 있더라도, 호출된 sudo 정책이 그 결과로 지정된 사용자 권한을 허용하는 경우에만 문제가 됩니다. 정적인 문자열만으로 어느 경로도 입증되지는 않습니다.

### <span class="translation-source-anchor" id="sudo-run-apache-with-a-caller-controlled-configuration"></span>호출자가 제어하는 구성으로 sudo 실행되는 Apache

sudo 규칙이 호출자 제어 구성 파일을 지정하는 `-f`와 함께 권한 있는 `apachectl`, `apache2ctl` 또는 `httpd` 실행을 허용한다면, 해당 파일과 상위 디렉터리의 권한을 검토하세요. Apache의 [`LoadModule`](https://httpd.apache.org/docs/2.4/mod/mod_so.html#loadmodule) 지시어에는 모듈 이름 다음에 **모듈 파일명**이 필요합니다. [`LoadFile`](https://httpd.apache.org/docs/2.4/mod/mod_so.html#loadfile)도 파일을 불러옵니다. [`Include` 및 `IncludeOptional`](https://httpd.apache.org/docs/2.4/mod/core.html#include)은 구성을 확장하거나 오류를 통해 파일 내용을 노출할 수 있습니다. 사용자 지정 래퍼가 이러한 경로를 검증하거나, 권한을 낮추거나, 인수를 제한할 수 있으므로, 구성 파일이 쓰기 가능하다는 사실만으로 코드 실행이 입증되는 것은 아닙니다. 다만 검토할 필요가 있습니다. 결론을 내리기 전에 경로 정규화, 심볼릭 링크, 지시어 파싱을 확인하세요.

### <span class="translation-source-anchor" id="sudo-run-nginx-with-a-caller-controlled-configuration"></span>호출자가 제어하는 구성으로 sudo 실행되는 nginx

제한 없는 root 권한의 `nginx` 규칙은 다른 구성을 선택하는 [`-c` 사용을 허용할 수 있습니다](https://nginx.org/en/docs/switches.html). 정확한 sudo 인수와 제외 항목, 호출자가 구성을 제공할 수 있는지, 그리고 그 결과로 실행되는 마스터 프로세스나 워커 프로세스가 보호된 경로에 계속 접근할 수 있는지 검토하세요. 선택한 `root`와 `autoindex`를 함께 사용하면 새 리스너를 통해 파일이 노출될 수 있습니다. [`dav_methods PUT`](https://nginx.org/en/docs/http/ngx_http_dav_module.html)은 권한이 높은 파일 쓰기 경로를 제공할 수 있지만, DAV 모듈은 기본적으로 빌드되지 않으므로 모듈의 존재 여부, 리스너 접근 가능성, 파일 권한, 임시 파일 동작을 확인해야 합니다. [`error_log` 지시어](https://nginx.org/en/docs/ngx_core_module.html#error_log)는 지정한 파일을 대상으로 할 수도 있습니다. `/etc/ld.so.preload` 같은 민감한 구성 파일에 로그를 기록하는 것이 권한이 있는 유효한 기록 주체와 제어 가능한 로그 레코드가 있어야 권한 상승 경로가 됩니다. `sudo -l`에 표시되는 실행 파일은 검토를 위한 단서일 뿐, 이러한 경로 중 어느 하나라도 작동한다는 증거는 아닙니다. 수동 열거 중에는 nginx를 시작하거나 재구성하지 않아야 합니다.

### <span class="translation-source-anchor" id="pattern-comparison-in-privileged-bash-prompts"></span>권한 있는 Bash 프롬프트에서의 패턴 비교

sudo 실행이 허용된 Bash 스크립트가 호출자로부터 값을 읽고 `[[ "$expected" == $entered ]]`로 검사하면, Bash는 따옴표로 묶이지 않은 오른쪽 피연산자를 패턴으로 해석합니다. 따라서 와일드카드를 사용하면 예상 값을 몰라도 비교를 통과할 수 있습니다. 피연산자를 따옴표로 묶으면(`[[ "$expected" == "$entered" ]]`) 리터럴 문자열 비교가 됩니다. 정확한 sudo 규칙, 프롬프트에 도달할 수 있는지, 비교 후 스크립트가 무엇을 하는지 검토하세요. 구문만으로는 악용 가능한 경로가 성립한다고 볼 수 없습니다. 열거 중에는 예상 값을 출력하지 마세요. [Bash 조건문 구성 참조](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html)를 확인하세요.

### <span class="translation-source-anchor" id="sudo-run-helpers-that-download-and-execute-a-file"></span>파일을 다운로드해 실행하는 sudo 실행 도우미

호출자가 선택한 URL을 받고 응답을 디스크에 기록한 뒤 해당 파일을 인터프리터나 셸로 실행하는 사용자 지정 도우미에 제한 없는 root 권한 sudo 실행 권한이 부여되어 있다면, 데이터 흐름을 검토해야 합니다. [Sudoers에서는 명령 항목에 인수를 지정하지 않으면 임의의 인수를 허용합니다](https://man7.org/linux/man-pages/man5/sudoers.5.html). 실행 파일 경로가 고정되어 있어도 인수로 무엇을 선택할 수 있는지는 제한되지 않습니다. 설치된 도우미에서 실제 URL 검증, 출력 경로, 성공 분기, 이후 실행 과정을 확인하세요. 일치하는 libcurl 임포트나 출력 가능한 문자열만으로는 이 실행 흐름을 입증할 수 없습니다.

고정된 출력 파일명이라도 도우미가 **호출자가 제어하는 작업 디렉터리의 상대 경로**를 사용하면 쓰기와 실행 사이에 파일이 교체될 수 있습니다. root 소유 파일의 이름 변경이나 교체 가능 여부는 파일 모드뿐만 아니라 디렉터리에 대한 쓰기/탐색 권한 및 스티키 비트 제한에 따라 달라집니다. [`rename(2)`](https://man7.org/linux/man-pages/man2/rename.2.html)을 참조하세요. 도우미가 나중에 경로를 다시 여는지, 이미 열린 파일 디스크립터를 사용하는지, 쓰기 전에 신뢰할 수 있는 디렉터리로 이동하는지 확인하세요. sudo 정책, 도우미, 디렉터리 메타데이터를 수동으로 검사하세요. 열거 중에는 권한 있는 다운로드를 실행하거나 경쟁 조건을 유발하지 마세요.

root 권한으로 실행되는 다운로드 도우미는 `curl <caller input> -o <fixed output>` 같은 Bash 명령 문자열을 구성할 때 **인수** 삽입 취약점도 노출할 수 있습니다. 공백을 거부하는 필터를 사용해도 [Bash 중괄호 확장](https://www.gnu.org/software/bash/manual/html_node/Brace-Expansion.html)은 여전히 가능합니다. 따옴표로 묶이지 않은 쉼표 구분 요소가 별개의 curl 인수로 확장될 수 있습니다. 입력이 고정된 `-o` 옵션보다 먼저 curl에 전달되면, 호출자가 지정한 출력 옵션이 도우미의 권한으로 첫 번째 URL의 저장 위치를 선택할 수 있습니다. [curl은 출력 옵션을 URL 순서에 따라 적용합니다](https://curl.se/docs/manpage.html#-o). 정확한 셸, 인용 방식, 입력 검증, 실제 sudo 규칙, curl 인수 순서와 지원 URL 스킴, 그리고 호출자가 가져온 바이트를 제어하거나 결과를 읽을 수 있는지 확인하세요. PyInstaller로 패키징된 실행 파일에 Python 애플리케이션 로직이 들어 있을 수 있지만, 패키징 표식이나 `curl` 문자열만으로는 이 데이터 흐름을 입증할 수 없습니다. 권한이 있는 경우 범위가 제한된 오프라인 사본을 검토하세요. 일반적인 열거 과정에서는 헬퍼를 실행하거나 공격자가 선택한 데이터를 가져오지 않아야 합니다.

[`mktemp -u` / `--dry-run`](https://www.gnu.org/software/coreutils/manual/html_node/mktemp-invocation.html)을 호출하는 루트 권한의 셸 스크립트는 사용되지 않은 이름만 선택할 뿐, 파일을 **생성하지는** 않습니다. 스크립트가 나중에 다른 사용자가 영향을 미칠 수 있는 디렉터리에 해당 이름의 파일을 생성하고, 그 파일을 다시 열어 내용을 루트의 `authorized_keys`와 같은 보호 대상에 추가한다면, 임시 파일 경쟁 조건이 발생할 가능성을 검토하세요. 정확한 sudo 규칙, 디렉터리 및 파일 소유권, 생성 및 재열기 순서, 커널 보호 기능, 그리고 권한 상승 쓰기 작업에 실제로 공격자가 제어하는 바이트가 사용되는지를 확인하세요. `mktemp -u` 문자열이나 쓰기 가능한 `/tmp`만으로는 경쟁 조건이 입증되지 않습니다. 열거 과정에서 스크립트를 실행하거나 임시 파일을 대상으로 경쟁 조건을 유발하지 말고, 스크립트와 경로 메타데이터를 검사하세요.

## <span class="translation-source-anchor" id="defensive-notes"></span>방어를 위한 참고 사항

- sudo를 통해 인터프리터나 대화형 편집기를 사용할 수 있도록 허용하지 마세요.<sup>[[1]](#references)</sup>
- `tee`와 같이 피연산자를 제한 없이 지정할 수 있는 범용 파일 쓰기 도구를 허용하지 마세요. 고정된 대상 경로를 선택하고 호출자가 제어하는 경로를 거부하는, 루트 소유 래퍼를 사용하세요.<sup>[[2]](#references)</sup>
- 하나의 제한된 관리 작업만 수행하는, 고정된 루트 소유 래퍼를 우선 사용하세요.<sup>[[1]](#references)[[2]](#references)</sup>
- 인터프리터 사용이 불가피하다면 정확한 스크립트 경로만 허용하고, 사용자가 제어하는 인수와 쓰기 가능한 가져오기 경로, `PYTHONPATH`, 안전하지 않은 환경 변수 유지를 차단하세요.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- 파일 편집이 필요하다면 정확한 파일 경로만 허용하고, 패치된 sudo 버전과 엄격한 환경 변수 처리를 전제로 `sudoedit` 사용을 고려하세요.<sup>[[1]](#references)[[2]](#references)</sup>
- `SETENV`, `env_keep`, 쓰기 가능한 작업 디렉터리, 쓰기 가능한 모듈/가져오기 경로, `NOEXEC`, `use_pty`, 로깅을 검토하되, 이것들이 완전한 샌드박스를 제공한다고 간주하지 마세요.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [sudo(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/sudo.8.html)
- [2] [sudoers(5) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man5/sudoers.5.html)
- [3] [명령줄과 환경 — Python 문서](https://docs.python.org/3/using/cmdline.html)
- [4] [os — 기타 운영 체제 인터페이스 — Python 문서](https://docs.python.org/3/library/os.html)
- [5] [perlrun — Perl 인터프리터 실행 방법](https://perldoc.perl.org/perlrun)
- [6] [exec — Perl 문서](https://perldoc.perl.org/functions/exec)
- [7] [Ruby 명령줄 옵션](https://ruby-doc.org/3.4/ruby/options_md.html)
- [8] [Kernel — Ruby 문서](https://ruby-doc.org/3.4/Kernel.html)
- [9] [명령줄 API — Node.js 문서](https://nodejs.org/api/cli.html)
- [10] [자식 프로세스 — Node.js 문서](https://nodejs.org/api/child_process.html)
- [11] [Lua 5.4 lua 매뉴얼 페이지](https://www.lua.org/manual/5.4/lua.html)
- [12] [GNU nano 텍스트 편집기](https://nano-editor.org/manual.html)
- [13] [빔: usr_21.txt](https://vimhelp.org/usr_21.txt.html)
- [14] [less(1) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/less.1.html)
- [15] [리디렉션 — Bash 참조 매뉴얼](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [16] [Python 3.9.23–3.13.4 보안 릴리스](https://discuss.python.org/t/python-3-13-4-3-12-11-3-11-13-3-10-18-and-3-9-23-are-now-available/94367)
- [17] [tarfile 추출 필터 — Python 문서](https://docs.python.org/3/library/tarfile.html#extraction-filters)
- [18] [needrestart 구성 옵션 및 평가 — 업스트림 소스](https://github.com/liske/needrestart/blob/master/needrestart)
- [19] [needrestart 명령 동작 — GTFOBins](https://gtfobins.org/gtfobins/needrestart/)
- [20] [iptables-save(8) — netfilter 매뉴얼 페이지](https://www.man7.org/linux/man-pages/man8/iptables-save.8.html)
- [21] [iptables-extensions(8): comment 매치 — netfilter 매뉴얼 페이지](https://www.man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [22] [단순 명령 확장 — Bash 참조 매뉴얼](https://www.gnu.org/s/bash/manual/html_node/Simple-Command-Expansion.html)
- [23] [Forge 컴파일러 옵션 — Foundry 문서](https://getfoundry.sh/forge/reference/forge-inspect/)
- [24] [Forge flatten — Foundry 문서](https://getfoundry.sh/forge/reference/forge-flatten/)
- [25] [pacman(8) — Arch 매뉴얼 페이지](https://man.archlinux.org/man/pacman.8.en)
- [26] [PKGBUILD(5) 설치 스크립트 — Arch 매뉴얼 페이지](https://man.archlinux.org/man/core/pacman/PKGBUILD.5.en)
- [27] [Volexity — VerdantBamboo: 방화벽 속 또 다른 BRICKSTORM](https://www.volexity.com/blog/2026/06/04/verdantbamboo-just-another-brickstorm-in-the-firewall/)
- [28] [GNU Coreutils — `tee`: 출력을 여러 파일 또는 프로세스로 리디렉션](https://www.gnu.org/software/coreutils/manual/html_node/tee-invocation.html)

{{#include ../../banners/hacktricks-training.md}}
