# <span class="translation-source-anchor" id="shell-startup-aliases-and-history"></span>셸 시작, 별칭 및 히스토리

{{#include ../../banners/hacktricks-training.md}}

별칭, 함수, 시작 파일 또는 환경 변수가 실행 방식을 바꾸면 셸 명령은 이름이 같은 실행 파일과 다르게 동작할 수 있습니다. 명령의 출력을 신뢰하거나 스크립트가 대화형 세션과 동일한 PATH를 사용한다고 가정하기 전에 이를 확인하세요.

## <span class="translation-source-anchor" id="inspect-the-current-shell"></span>현재 셸 검사

```bash
printf '%s\n' "$SHELL" "$PATH"
type -a ls sudo curl 2>/dev/null
alias
command -V python3
history | tail -50
```

`type` 및 `command -V`를 사용하면 이름이 별칭, 함수, 셸 내장 명령 또는 파일 중 무엇으로 해석되는지 알 수 있습니다. `command -v`와 `which`는 별칭과 함수에 대해 서로 다른 결과를 보여줄 수 있습니다. 셸 히스토리에는 명령이나 자격 증명이 노출될 수 있지만, 내용이 불완전하거나 기록이 비활성화되어 있거나 세션이 종료될 때까지 메모리에만 남아 있을 수 있습니다.

수정된 `.bashrc` 파일은 암호 프롬프트를 흉내 내고 응답을 기록한 뒤 실제 명령에 전달하는 `sudo` 별칭을 정의할 수 있습니다. 이렇게 하면 `sudo` 실행 파일이나 `PATH`를 변경하지 않고도 자격 증명 가로채기를 숨길 수 있습니다.<sup>[[5]](#references)</sup> 셸이 수정된 시작 파일을 읽고 별칭을 확장해야 합니다.<sup>[[7]](#references)</sup> 기본적으로 대화형이 아닌 Bash는 `expand_aliases`가 활성화되어 있지 않으면 별칭을 확장하지 않습니다.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="review-startup-and-history-files"></span>시작 파일 및 히스토리 파일 검토

```bash
ls -la ~/.bashrc ~/.bash_profile ~/.profile ~/.zshrc ~/.zprofile ~/.bash_history ~/.zsh_history 2>/dev/null
ls -ld /etc/profile /etc/profile.d /etc/bash.bashrc 2>/dev/null
printenv HISTFILE HISTSIZE HISTCONTROL BASH_ENV ENV 2>/dev/null
```

사용자가 쓸 수 있는 시작 파일은 다음 셸 실행 시 명령을 실행할 수 있습니다. 권한이 낮은 계정이 수정할 수 있다면 시스템 전체 시작 파일이나 권한이 높은 사용자의 시작 파일은 더 민감합니다. 대화형이 아닌 Bash는 `BASH_ENV`로 지정된 파일도 읽을 수 있습니다. [환경 변수](linux-environment-variables.md#bash_env--env) 페이지에서 이 동작과 다른 인터프리터 후크에 대해 설명합니다. 지속성 경로라고 단정하기 전에 실제 셸이 로그인, 대화형 및 비대화형 세션에서 어떤 파일을 읽는지 확인하세요.

전역 시작 파일에서 불러오는 파일도 검사하세요. 예를 들어 `/etc/bash.bashrc`에 문자 그대로 `source /opt/app/venv/bin/activate`가 있으면 셸이 해당 시작 파일을 실제로 읽을 때 활성화 파일을 셸 코드로 실행합니다. 활성화 파일과 심볼릭 링크 및 상위 디렉터리의 권한, ACL을 검토하세요. 권한이 낮은 사용자가 쓸 수 있는 파일이 권한이 높은 셸에 영향을 미치려면 해당 셸이나 권한이 높은 작업이 나중에 그 파일을 불러와야 합니다. 쓰기 권한이 `sudoedit`에 달려 있다면 먼저 정확한 sudoers 규칙과 설치된 공급업체 패치 적용 sudo 패키지를 확인하세요. 업스트림 버전 문자열만으로는 [sudoedit 인수 삽입 취약점 노출](../main-system-information/linux-privilege-escalation-checklist.md#sudo-and-suid-commands)을 확인할 수 없습니다.

[사용자 및 세션](../user-information/user-and-session-triage.md)에 설명된 대로 히스토리, 도트 파일 및 백업에서 비밀 정보를 확인하세요. 권한이 높은 스크립트가 이름으로 명령을 찾는다면 이 검토와 [PATH 하이재킹 지침](linux-environment-variables.md#path)을 함께 적용하세요.

## <span class="translation-source-anchor" id="zsh-startup-redirection-and-compiled-files"></span>Zsh 시작 파일 리디렉션 및 컴파일된 파일

기본 `RCS` 설정에서 zsh는 `$ZDOTDIR/.zshenv`를 일반 실행보다 먼저 읽으며, 여기에는 `zsh -c`와 스크립트 실행도 포함됩니다. `ZDOTDIR`이 설정되지 않은 경우에는 `$HOME`을 사용합니다. 명령 실행기가 환경 맵을 허용한다면 두 변수 중 하나를 권한이 높은 zsh 프로세스로 전달하는지 확인하세요. 그러면 쓰기 가능한 `.zshenv`가 실행기가 확인하거나 허용 목록에 추가하는 명령 본문보다 **먼저** 실행될 수 있습니다. 이를 위해서는 권한이 높은 프로세스가 리디렉션된 디렉터리를 상속해야 합니다. `zsh -f`는 사용자 시작 파일을 건너뛰지만 전역 `zshenv`는 건너뛰지 않습니다(대개 `/etc/zshenv`이지만 배포판에 따라 경로가 다릅니다). [macOS zsh 인젝션 페이지](../../macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-bash-applications-injection.md#zsh-zdotdir)에 간단한 `ZDOTDIR` 예제가 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

더 최신의 유효한 `.zshenv.zwc` 또는 `.zshrc.zwc`가 일반 텍스트 시작 파일 대신 실행됩니다. 시작 디렉터리에 쓸 수 있다면, 수정된 파일을 컴파일한 다음 무해해 보이는 일반 텍스트로 되돌려도 컴파일된 사본에는 실행 가능한 코드가 남을 수 있습니다. 이는 암호화가 아니라 난독화입니다. 아래의 일회용 테스트는 텍스트 파일만 살펴보는 것으로는 충분하지 않은 이유를 보여 줍니다. 실제 홈 디렉터리에는 영향을 주지 않습니다.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```bash
lab=$(mktemp -d)
printf '%s\n' 'print -r -- compiled > "$ZDOTDIR/result"' > "$lab/.zshenv"
zsh -f -c 'zcompile -R "$1"' _ "$lab/.zshenv"
printf '%s\n' 'print -r -- plaintext > "$ZDOTDIR/result"' > "$lab/.zshenv"
touch -d '2 minutes ago' "$lab/.zshenv"  # ensure the .zwc is newer
ZDOTDIR="$lab" zsh -c :
cat "$lab/result"  # compiled
zsh -f -c 'zcompile -t "$1"' _ "$lab/.zshenv.zwc"
```

실제 대상을 확인할 때는 유효한 `ZDOTDIR`/`HOME` 경로를 확인하고, 텍스트 파일과 `.zwc` 파일을 모두 살펴보며, 타임스탬프, 소유권, 쓰기 가능한 상위 디렉터리를 확인하세요. `.zwc` 파일이 우선 적용되려면 원본 파일과 일치하고 타임스탬프가 더 최신이어야 합니다.<sup>[[1]](#references)[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Zsh 시작 및 종료 파일](https://zsh.sourceforge.io/Doc/Release/Files.html)
- [2] [셸 시작 환경 주입 보안 권고](https://github.com/openclaw/openclaw/security/advisories/GHSA-xgf2-vxv2-rrmg)
- [3] [Zsh 셸 내장 명령: zcompile](https://zsh.sourceforge.io/Doc/Release/Shell-Builtin-Commands.html)
- [4] [확인하는 것을 잊은 .zshrc.zwc 파일](https://dfir.ch/posts/compiled_zsh/)
- [5] [AI 기반 첩보 활동, 정부 Linux 인프라를 표적으로 삼다](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/)
- [6] [Bash 설명서: 별칭](https://www.gnu.org/software/bash/manual/html_node/Aliases.html)
- [7] [Bash 설명서: Bash 시작 파일](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files)
{{#include ../../banners/hacktricks-training.md}}
