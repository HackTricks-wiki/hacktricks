# <span class="translation-source-anchor" id="macos-vimneovim-applications-injection"></span>macOS Vim/Neovim 애플리케이션 인젝션

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요

Vim 자체 스크립트 언어(Vimscript)는 환경 변수에서 **임의의 Ex 명령과 셸 명령을 시작 시 실행**할 수 있습니다. 더 높은 권한을 가진 프로세스(유지 관리/root 워크플로, `sudo vim …`, 다른 도구가 실행한 편집기, `crontab -e`, `visudo`, 편집기를 호출하는 `git`/`less` 등)가 공격자가 제어하는 환경 변수를 사용해 Vim/Neovim을 실행하면, 공격자는 해당 컨텍스트에서 코드 실행 권한을 얻습니다.

## `VIMINIT`

초기화 중 Vim은 **`VIMINIT`** 에 있는 Ex 명령을 읽고 실행합니다. Ex 명령에는 `:!cmd`(셸 명령 실행)와 `:call system(...)`이 포함되므로, 파일을 편집하기도 전에 단일 변수만으로 임의의 명령을 실행할 수 있습니다.<sup>[[1]](#references)</sup>

```bash
echo "hi" > /tmp/victim.txt

# Shell command via Ex ':!'
printf ':qa!\n' | VIMINIT='silent! !touch /tmp/vim-executed' vim /tmp/victim.txt
ls -la /tmp/vim-executed

# Pure Vimscript: write the marker and exit without reading stdin
VIMINIT='call writefile(["x"], "/tmp/vim-vimscript")|qall!' vim /tmp/victim.txt
```

첫 번째 예시에서 stdin으로 전달한 `:qa!`은 페이로드가 실행된 뒤 편집기를 닫을 뿐입니다. 실제 상황에서 피해자는 Vim을 평소처럼 열 수 있습니다.

`VIMINIT`은 **하나의 Ex 명령줄**로 해석됩니다. 명령을 연결하려면 `|`(또는 실제 줄바꿈 문자)로 구분하세요. 이 변수는 사용자의 vimrc와 `EXINIT`보다 우선하므로, 페이로드에 악성 설정 파일이 필요하지 않으며 일반 사용자 설정 전에 실행됩니다.<sup>[[1]](#references)[[2]](#references)</sup>

## `EXINIT`

`VIMINIT`이 설정되지 않은 경우 Vim(및 `vi`/`ex` 호환 바이너리)은 **`EXINIT`** 으로 대체하며, 이 변수도 같은 방식으로 실행됩니다. 이는 같은 원시 기능의 고전적인 vi 시대 변형입니다.<sup>[[1]](#references)</sup>

```bash
printf ':qa!\n' | EXINIT='silent! !touch /tmp/exinit-executed' vim /tmp/victim.txt
ls -la /tmp/exinit-executed
```

## <span class="translation-source-anchor" id="project-local-rc-with-vim-exrc"></span>Vim `exrc`를 사용한 프로젝트 로컬 rc 파일

이는 `VIMINIT`을 대체하는 파일 기반 방법입니다. 피해자가 사용자 설정에서 `set exrc`를 활성화했다면 Vim은 **작업 디렉터리**에 있는 `.vimrc`(그다음 `_vimrc` 또는 `.exrc`)도 읽어들입니다. 편집 중인 파일의 디렉터리만 확인하는 것은 아닙니다. 프로젝트에 로컬 `.vimrc`를 심어 두고 피해자가 해당 프로젝트에서 Vim을 시작하도록 합니다. Unix에서 Vim은 다른 사람이 소유한 로컬 rc 파일에 `secure` 제한을 적용하지만, 피해자가 압축 파일을 풀면 일반적으로 심어 둔 파일의 소유권이 피해자에게 설정되어 이 검사를 피할 수 있습니다.<sup>[[1]](#references)</sup>

이 격리된 표식은 실제 사용자 설정을 변경하지 않고 시작 트리거를 보여 줍니다:<sup>[[1]](#references)</sup>

```bash
lab=$(mktemp -d)
mkdir -p "$lab/home" "$lab/project"
printf 'set exrc\n' > "$lab/home/.vimrc"
printf 'call writefile(["loaded"], "%s/hit")\n' "$lab" > "$lab/project/.vimrc"
(cd "$lab/project" && env -u VIMINIT -u EXINIT HOME="$lab/home" vim -c 'qa!' >/dev/null 2>&1)
test -e "$lab/hit" && echo 'project rc loaded'
rm -r "$lab"
```

Neovim은 다릅니다. 현재 빌드에서는 프로젝트 로컬 `.nvim.lua`, `.nvimrc` 또는 `.exrc`를 실행하기 전에 신뢰하도록 요구합니다. 신뢰 여부는 파일의 콘텐츠 해시를 기준으로 하므로, 이미 신뢰한 파일을 변경하면 다시 신뢰 여부를 결정해야 합니다. 저장소에 파일을 추가할 수 있을 뿐인 공격자는 `exrc`를 통한 자동 실행을 가정할 수 없습니다. 아래의 현재 디렉터리 Lua `require()` 경로와 이 명시적 동의 및 신뢰 검증이 필요한 경로를 구분하세요.<sup>[[4]](#references)[[5]](#references)</sup>

프로젝트 로컬 설정이 아닌 쓰기 가능한 **사용자** vimrc에 대해서는 [macOS Vim 시작 설정](../../macos-auto-start-locations.md#vim-startup-configuration)을 참조하세요.

## <span class="translation-source-anchor" id="startup-suppression-and-exploitability"></span>시작 억제 및 악용 가능성

이 원시 기능은 **일반적인 시작**에 의존합니다. `vim -u NONE` / `nvim -u NONE`은 환경/사용자 초기화(및 플러그인)를 건너뛰며, `-u <file>`는 대신 해당 파일을 사용합니다. Vim의 `-es`/`-Es` 및 Neovim의 `-es`, `-Es` 또는 `-l`도 이러한 초기화 단계를 건너뜁니다. `--headless`를 안전 모드로 착각하지 마세요. 일반적인 Neovim 헤드리스 시작은 여전히 `VIMINIT`을 처리합니다.<sup>[[1]](#references)[[2]](#references)</sup>

따라서 전체 실행 경로를 확인해야 합니다. 변수가 래퍼, `sudo` 정책, 작업 실행기 및 편집기 선택 과정에서 유지되어야 하며, 최종 명령이 `-u NONE`/`NORC` 또는 일괄 처리 모드를 강제해서는 안 됩니다. 신뢰할 수 있는 페이로드는 `|qall!`로 스스로 종료할 수 있으며, 이를 통해 TTY를 제공하지 않는 래퍼를 더 쉽게 테스트할 수도 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="neovim-current-directory-lua-module-hijacking"></span>Neovim 현재 디렉터리 Lua 모듈 하이재킹

별도의 Neovim 인젝션 원시 기능은 Lua `package.path`/`package.cpath`에 `./?.lua` 또는 `./?.so` 같은 현재 디렉터리 템플릿이 여전히 포함된 빌드에 영향을 줍니다. Neovim을 단독으로 실행하는 것만으로는 충분하지 않습니다. 설정이나 플러그인에서 `require("name")`을 호출해야 하며, 그보다 먼저 해당 이름을 찾아내는 로더가 없어야 합니다. 흔한 트리거는 `pcall(require, "optional_dep")` 같은 **선택적 종속성 확인**입니다. 공격자가 제어하는 작업 디렉터리에 `optional_dep.lua`를 두면 별도의 `'exrc'` 로컬 구성 기능을 활성화하지 않아도 해당 파일이 실행됩니다. 코어 `vim.*` 모듈과 `'runtimepath'`에서 이미 찾은 모듈은 일반적으로 가로채기 어렵습니다. 따라서 이름을 추측하기보다 실제로 누락되었거나 선택적인 `require()` 호출을 열거하세요.<sup>[[3]](#references)</sup>

다음은 무해한 마커를 사용해 로더 원시 기능을 재현합니다.<sup>[[3]](#references)</sup>

```bash
mkdir -p /tmp/nvim-cwd-hijack
cat > /tmp/nvim-cwd-hijack/optional_dep.lua <<'LUA'
vim.fn.writefile({"loaded"}, "/tmp/nvim-cwd-hit")
return {}
LUA

cd /tmp/nvim-cwd-hijack
nvim --clean --headless '+lua require("optional_dep")' +qa
cat /tmp/nvim-cwd-hit
```

버전 문자열만 믿지 말고 실행 중인 빌드를 확인하세요.<sup>[[3]](#references)</sup>

```bash
nvim --clean --headless '+lua io.write(package.path)' +qa 2>&1 | tr ';' '\n'
```

업스트림에서는 일반 편집기 시작 시 현재 디렉터리 대체 경로를 제거하되 Lua 스크립트(`nvim -l`) 동작은 유지하는 방안을 추적하고 있습니다. 설치된 빌드에서 이 기능이 제거되기 전까지는 `init.lua`의 **맨 앞**에 다음 코드를 넣으세요(상대 경로로 된 현재 디렉터리 Lua/C 모듈 템플릿을 의도적으로 제거하므로, 이를 필요로 하는 작업 흐름에는 적용하지 마세요).<sup>[[3]](#references)</sup>

```lua
local function drop_cwd(path)
  local keep = {}
  for entry in path:gmatch("[^;]+") do
    if not entry:match("^%./") then keep[#keep + 1] = entry end
  end
  return table.concat(keep, ";")
end
package.path = drop_cwd(package.path)
package.cpath = drop_cwd(package.cpath)
```

## <span class="translation-source-anchor" id="notes-and-caveats"></span>참고 사항 및 주의점

- **Neovim**은 `VIMINIT`와 `EXINIT` 대체 경로를 모두 지원하지만, 일반 사용자 구성 파일은 `init.vim` 또는 `init.lua`입니다.<sup>[[2]](#references)</sup>
- 환경 변수 경로에는 쓰기 가능한 파일이 필요하지 않습니다. 로컬 rc 파일과 현재 디렉터리 모듈 하이재킹은 별개의 파일 기반 원시 기능입니다.<sup>[[1]](#references)[[3]](#references)</sup>
- 프로젝트 로컬 rc 파일은 모델라인 및 위에서 설명한 `require()`의 현재 디렉터리 대체 경로와는 별개입니다. Vim과 Neovim은 해당 파일에 대해 서로 다른 확인 절차를 적용합니다. 위의 프로젝트 로컬 `exrc` 작업 흐름을 참조하세요.<sup>[[1]](#references)[[4]](#references)</sup>
- 편집기 선택 변수는 실행할 프로그램만 선택하며, `VIMINIT`이 최종 프로세스에 전달되는 것을 보장하지는 않습니다. Vim/Neovim 실행 경계에서 실제 환경과 인수를 확인하세요.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="hardening"></span>보안 강화

- 권한이 상승된 편집기 실행이나 자동화된 편집기 실행 전에 변수를 명시적으로 제거하세요. `env -u VIMINIT -u EXINIT /usr/bin/vim -u NONE -- "$file"`. 호출 측에서 모든 사용자 시작 소스를 무시해야 하는 경우 `-u NONE`이 중요합니다.<sup>[[1]](#references)[[2]](#references)</sup>
- `EDITOR`/`VISUAL`에는 신뢰할 수 있는 절대 경로를 설정하고, 사용자 환경 변수를 상속한 상태로 대화형 편집기를 root 권한으로 실행하지 마세요. 또한 래퍼가 정리 후 `VIMINIT`/`EXINIT`을 다시 설정하지 못하도록 하세요.<sup>[[1]](#references)[[2]](#references)</sup>
- Neovim은 편집기 모드에서 현재 디렉터리 Lua/C 검색 템플릿을 제거하는 빌드로 업데이트하거나, 플러그인을 불러오기 전에 해당 템플릿을 제거하세요. 신뢰할 수 없는 저장소를 열 때는 플러그인 코드의 선택적 `pcall(require, ...)` 호출을 점검하세요.<sup>[[3]](#references)</sup>
- 대상 시스템의 편집기 환경, 작업 디렉터리 또는 시작 구성을 제어할 수 있다면 편집기의 보안 컨텍스트에서 코드 실행을 유발할 수 있는 원시 기능으로 간주하세요.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Vim 문서 — `starting.txt`(초기화, `VIMINIT`, `EXINIT`)](https://vimhelp.org/starting.txt.html#initialization)
- [2] [Neovim 문서 — 시작 및 초기화](https://neovim.io/doc/user/starting/)
- [3] [Neovim 이슈 #38966 — `require()`의 현재 디렉터리 대체 경로](https://github.com/neovim/neovim/issues/38966)
- [4] [Neovim 옵션 — 프로젝트 로컬 `exrc` 및 신뢰 요구 사항](https://neovim.io/doc/user/options/#%27exrc%27)
- [5] [Neovim 편집 — 신뢰할 수 있는 파일 및 `:trust`](https://neovim.io/doc/user/editing/#trust)
{{#include ../../../banners/hacktricks-training.md}}
