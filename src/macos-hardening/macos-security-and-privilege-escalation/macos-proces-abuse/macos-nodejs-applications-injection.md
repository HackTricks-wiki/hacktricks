# <span class="translation-source-anchor" id="macos-nodejs-applications-injection"></span>macOS Node.js 애플리케이션 인젝션

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요

공격자가 최종적으로 **Node.js**를 실행하는 프로세스의 환경을 제어할 수 있다면(`node` 바이너리를 직접 실행하거나 `npm`, `npx`, `yarn`, `pnpm`, `eslint`, `tsc`, `next` 등 Node 기반 CLI를 실행하는 경우), 여러 환경 변수를 통해 런타임은 대상 프로그램이 실행되기 전에 공격자가 제어하는 JavaScript를 **로드하고 실행**합니다. 이는 다른 런타임의 `PERL5OPT`/`RUBYOPT`/`_JAVA_OPTIONS` 계열 변수와 같은 코드 실행 수단입니다.

미리 로드된 코드는 피해자와 **동일한 프로세스**에서 같은 UID, 환경, 파일 디스크립터 및 권한으로 실행되므로, 권한이 더 높은 프로세스가 상속되었거나 공격자에게 영향을 받은 환경으로 Node를 실행하는 경우 확실한 인젝션/권한 상승 경로가 됩니다.

## <span class="translation-source-anchor" id="node_options----require-file-backed"></span>`NODE_OPTIONS` — `--require`(파일 기반)

`NODE_OPTIONS`는 그 내용이 추가 명령줄 플래그인 것처럼 파싱됩니다. `--require`(`-r`)은 진입점 **이전에** CommonJS 모듈을 미리 로드하므로, 모듈의 최상위 코드가 먼저 실행됩니다.<sup>[[1]](#references)</sup>

```bash
# Target script
echo "console.log('target script ran')" > /tmp/victim.js

# Attacker-controlled preload module
echo "require('fs').writeFileSync('/tmp/node-require-executed','x'); console.log('[require preload]')" > /tmp/preload.js

NODE_OPTIONS="--require /tmp/preload.js" node /tmp/victim.js
# [require preload]
# target script ran
```

## <span class="translation-source-anchor" id="node_options----import-with-a-data-url-fileless"></span>`NODE_OPTIONS` — `--import`와 `data:` URL(파일리스)

**Node 20.6**부터 `--import`는 `data:text/javascript,<code>` URL을 허용하므로, ES 모듈 JavaScript를 **인라인으로 미리 로드할 수 있으며 디스크의 파일이나 모듈 디렉터리가 필요하지 않습니다**. 코드는 **완전히 URL 인코딩**되어야 합니다(공백이나 `#` 문자가 그대로 있으면 데이터 URL이 잘려 `SyntaxError`가 발생합니다).<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Build a fully URL-encoded data: URL payload
node -e 'const js="import(\"fs\").then(f=>f.writeFileSync(\"/tmp/node-import-executed\",\"x\"));console.log(\"[import preload]\")"; console.log("data:text/javascript,"+encodeURIComponent(js))' > /tmp/dataurl.txt

NODE_OPTIONS="--import $(cat /tmp/dataurl.txt)" node /tmp/victim.js
# [import preload]
# target script ran
```

이 기법은 클라우드에서 악용됩니다. 예를 들어 AWS Lambda 함수 구성에 `NODE_OPTIONS`를 주입하면(`lambda:UpdateFunctionConfiguration`, `iam:PassRole` 불필요) 실행 역할의 권한으로 코드를 실행할 수 있습니다.

> [!TIP]
> `NODE_OPTIONS`만으로는 코드를 직접 실행할 수 **없습니다** . `--eval`/`-e`, `-p` 같은 플래그나 스크립트 경로는 명시적으로 거부됩니다(`node: --eval is not allowed in NODE_OPTIONS`). 대신 코드를 지정할 때는 `--require`/`--import`를 사용하세요.

## <span class="translation-source-anchor" id="node_options--custom-loaders--other-startup-flags"></span>`NODE_OPTIONS` — 사용자 지정 로더/기타 시작 플래그

`NODE_OPTIONS`는 공격자 코드를 실행하는 부수 효과가 있는 다른 시작 관련 플래그도 따릅니다. 예를 들면 ESM 로더 훅이 있습니다:

```bash
# Node >= 20.6 (loader hooks run in a separate thread)
NODE_OPTIONS="--import ./hooks.mjs" node app.mjs
# Older Node
NODE_OPTIONS="--experimental-loader ./hooks.mjs" node app.mjs
```

자식 프로세스 `node`를 실행하는 Node 기반 런처는 대개 **`NODE_OPTIONS`를 전달**하므로, 한 번 주입하면 전체 도구 체인(`npm run …`, `npx`, 빌드 도구, 테스트 실행기, 언어 서버)에 영향을 줄 수 있습니다.

## `NODE_REPL_EXTERNAL_MODULE`

Node가 **대화형 REPL**을 시작하면 `NODE_REPL_EXTERNAL_MODULE`로 지정된 모듈을 로드하고 최상위 코드를 실행합니다. 피해자가 대화형 `node`/`node -i` 셸을 실행하는 경우(개발 도구, 유지보수 콘솔)에 유용합니다.<sup>[[3]](#references)</sup>

```bash
echo "require('fs').writeFileSync('/tmp/node-repl-executed','x'); module.exports={};" > /tmp/replmod.js
printf '.exit\n' | NODE_REPL_EXTERNAL_MODULE=/tmp/replmod.js node -i
ls -la /tmp/node-repl-executed
```

> [!WARNING]
> `NODE_REPL_EXTERNAL_MODULE`은 자식 프로세스를 실행할 때 [`kDisableNodeOptionsEnv`](https://nodejs.org/api/cli.html) 보호 기능이 사용되면 의도적으로 **무시**되지만, 직접 실행된 대화형 REPL에서는 적용됩니다.

## <span class="translation-source-anchor" id="electron-electron_run_as_node"></span>Electron(`ELECTRON_RUN_AS_NODE`)

Electron 애플리케이션은 **`ELECTRON_RUN_AS_NODE=1`** 로 시작하면 전체 Node 런타임을 다시 노출하며, 이때 위의 모든 `NODE_OPTIONS` 공격 경로가 (서명 및 권한이 부여된 경우가 많은) Electron 바이너리에 적용됩니다. 자세한 내용:

{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="other-js-runtimes"></span>기타 JS 런타임

- **Bun**은 호환성을 위해 `NODE_OPTIONS`를 읽고 자체 `--preload`를 지원합니다(`bunfig.toml`로 구성 가능).
- **Deno**는 `NODE_OPTIONS`를 따르지 않으며 대신 명시적 플래그(`--import`, `--preload`)가 필요하므로, 상속된 `NODE_OPTIONS`에는 취약하지 않습니다.

허용되는 플래그는 릴리스마다 달라지므로 정확한 런타임과 버전을 항상 확인하세요.

## <span class="translation-source-anchor" id="hardening"></span>보안 강화

- 더 높은 권한의 컨텍스트에서 Node를 실행하기 전에 환경에서 `NODE_OPTIONS`, `NODE_REPL_EXTERNAL_MODULE`, `ELECTRON_RUN_AS_NODE`를 제거하세요. 자식 프로세스는 정리된 환경으로 생성하세요.
- 대상의 환경을 설정할 수 있는 기능(구성 주입, `launchd`/`launchctl setenv`, plist/`EnvironmentVariables`, CI 변수, Lambda/컨테이너 구성)은 해당 대상이 실행하는 모든 Node 프로세스에서 코드를 실행하는 것과 동등한 것으로 간주하세요.
- 프로세스 실행을 모니터링하여 이러한 변수를 감지하세요. [Shield](https://github.com/theevilbit/Shield)가 `ELECTRON_RUN_AS_NODE` 및 dyld 주입 변수를 경고하는 것과 같은 방식으로 모니터링하면 됩니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Node.js CLI 문서 — `NODE_OPTIONS`, `--require`, `--import`](https://nodejs.org/api/cli.html#node_optionsoptions)
- [2] [Node.js ESM — `--import` 및 `data:` URL](https://nodejs.org/api/esm.html#data-imports)
- [3] [Node.js REPL — `NODE_REPL_EXTERNAL_MODULE`](https://nodejs.org/api/repl.html#environment-variable-options)

{{#include ../../../banners/hacktricks-training.md}}
