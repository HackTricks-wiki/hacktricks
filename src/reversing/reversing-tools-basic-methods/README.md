# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>리버스 엔지니어링 도구 및 기본 기법

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>ImGui 기반 리버스 엔지니어링 도구

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg 사용자 모드 자동화

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Office 문서 매크로 분석

의심스러운 Office 문서에서는 [VBA 매크로의 정크 코드와 숨겨진 UserForm 컨트롤](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms)을 검사하세요.

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows 예외 기반 제어 흐름

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Windows 커널 디버깅

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm 디컴파일러 / Wat 컴파일러

Online:

- [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html)를 사용해 wasm(바이너리)을 wat(일반 텍스트)로 **디컴파일**하세요.
- [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/)를 사용해 wat를 wasm으로 **컴파일**하세요.
- 디컴파일에는 [web-wasmdec](https://wwwg.github.io/web-wasmdec/)도 사용해 볼 수 있습니다.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js / V8 캐시 바이트코드

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>가상화된 페이로드와 사용자 지정 VM

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET 디컴파일러

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek은 **라이브러리**(.dll), **Windows 메타데이터 파일** (.winmd), **실행 파일**(.exe) 등 여러 형식을 **디컴파일하고 분석하는** 디컴파일러입니다. 디컴파일한 어셈블리는 Visual Studio 프로젝트(.csproj)로 저장할 수 있습니다.

오래된 어셈블리에서 소스 코드가 유실되어 복구해야 하는 경우 이 도구를 사용하면 시간을 절약할 수 있다는 장점이 있습니다. 또한 dotPeek은 디컴파일된 코드를 편리하게 탐색할 수 있어 **Xamarin 알고리즘 분석**에 적합한 도구 중 하나입니다.

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

포괄적인 추가 기능 모델과 필요에 맞게 도구를 확장하는 API를 갖춘 .NET Reflector는 시간을 절약하고 개발을 간소화합니다. 이 도구가 제공하는 다양한 리버스 엔지니어링 기능을 살펴보겠습니다.

- 라이브러리나 구성 요소에서 데이터가 어떻게 흐르는지 파악할 수 있습니다.
- .NET 언어와 프레임워크의 구현 및 사용 방식에 대한 통찰력을 제공합니다.
- 사용 중인 API와 기술을 더 폭넓게 활용할 수 있도록 문서화되지 않았거나 공개되지 않은 기능을 찾아냅니다.
- 종속성과 여러 어셈블리를 찾아냅니다.
- 코드, 타사 구성 요소 및 라이브러리에서 오류가 발생한 정확한 위치를 찾아냅니다.
- 작업 중인 모든 .NET 코드의 소스까지 디버깅할 수 있습니다.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) 및 [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Visual Studio Code용 ILSpy 플러그인](https://github.com/icsharpcode/ilspy-vscode): 어떤 OS에서든 사용할 수 있습니다(VSCode에서 바로 설치할 수 있으며, Git을 다운로드할 필요가 없습니다. **확장**을 클릭하고 **ILSpy를 검색**하세요).\
다시 **디컴파일**하고 **수정**한 뒤 **재컴파일**해야 한다면 [**dnSpy**](https://github.com/dnSpy/dnSpy/releases)나 활발히 유지 관리되는 포크를 사용할 수 있습니다. [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (함수 내부의 내용을 변경하려면 **마우스 오른쪽 버튼 클릭 -> 메서드 수정**을 선택하세요).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>REA를 이용한 실행 없는 관리 코드 검사

**REA**는 어셈블리를 로드하지 않고도 PE/CLI 메타데이터와 CIL을 검사할 수 있습니다. 아티팩트 식별 정보부터 확인한 다음 멤버와 선언된 네이티브 경계를 살펴보세요. 디컴파일러를 사용하거나 프로그램을 실행하기 전에 의심스러운 호출을 검토할 때 유용합니다.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

버전 간 차이를 비교할 때 `compare_managed_members`는 메타데이터 토큰이 빌드 간에 안정적으로 유지된다고 간주하는 대신, 원시 CIL/시그니처 식별 정보와 디코딩된 명령어 지문을 사용합니다. P/Invoke 선언만으로 네이티브 코드가 실행되었다고 증명할 수는 없습니다. 해당 경계를 확인하려면 `verify_managed_native_boundaries`에서 일치하는 네이티브 내보내기 또는 함수 증거가 필요합니다. 결과와 함께 아티팩트 다이제스트, MVID 및 해결되지 않은 매핑을 보관하세요.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy 로깅

**DNSpy에서 일부 정보를 파일에 기록**하려면 다음 스니펫을 사용할 수 있습니다.

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>DNSpy 디버깅

DNSpy를 사용해 코드를 디버깅하려면 다음을 수행해야 합니다.

먼저 **어셈블리 특성**에서 **디버깅**과 관련된 설정을 변경합니다.

![DNSpy 로깅 - DNSpy 디버깅: 먼저 어셈블리 특성에서 디버깅과 관련된 설정을 변경합니다](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

그런 다음 **컴파일**을 클릭합니다.

![DNSpy 로깅 - DNSpy 디버깅: 그런 다음 컴파일을 클릭합니다](<../../images/image (314) (1).png>)

그런 다음 _**파일 >> 모듈 저장...**_ 을 통해 새 파일을 저장합니다.

![DNSpy 로깅 - DNSpy 디버깅: 그런 다음 파일 메뉴의 모듈 저장을 통해 새 파일을 저장합니다](<../../images/image (602).png>)

이 작업이 필요한 이유는, 이렇게 하지 않으면 **런타임**에 코드에 여러 **최적화**가 적용되어 디버깅 중에 **중단점이 한 번도 적중되지 않거나** 일부 **변수가 존재하지 않을** 수 있기 때문입니다.

그런 다음 .NET 애플리케이션이 **IIS**에서 **실행 중**이라면 다음 명령으로 **다시 시작**할 수 있습니다.

```
iisreset /noforce
```

그런 다음 디버깅을 시작하려면 열려 있는 파일을 모두 닫고 **디버그 탭**에서 **프로세스에 연결...** 을 선택합니다.

![DNSpy 로깅 - DNSpy 디버깅: 그런 다음 디버깅을 시작하려면 열려 있는 모든 파일을 닫고 Debug 탭에서 Attach to Process를 선택합니다](<../../images/image (318).png>)

그런 다음 **w3wp.exe**를 선택해 **IIS 서버**에 연결하고 **attach**를 클릭합니다:

![DNSpy 로깅 - DNSpy 디버깅: 그런 다음 w3wp.exe를 선택해 IIS 서버에 연결하고 attach를 클릭합니다](<../../images/image (113).png>)

이제 프로세스를 디버깅하고 있으니 프로세스를 중지하고 모든 모듈을 로드할 차례입니다. 먼저 _Debug >> Break All_ 을 클릭한 다음 _**Debug >> Windows >> Modules**_ 를 클릭합니다:

![DNSpy 로깅 - DNSpy 디버깅: 이제 프로세스를 디버깅하고 있으니 프로세스를 중지하고 모든 모듈을 로드할 차례입니다. 먼저 Debug Break All을 클릭한 다음 Debug Windows Modules를 클릭합니다](<../../images/image (132).png>)

![DNSpy 로깅 - DNSpy 디버깅: 이제 프로세스를 디버깅하고 있으니 프로세스를 중지하고 모든 모듈을 로드할 차례입니다. 먼저 Debug Break All을 클릭한 다음 Debug Windows Modules를 클릭합니다](<../../images/image (834).png>)

**Modules**에서 모듈을 하나 선택하고 **Open All Modules**를 선택합니다:

![DNSpy 로깅 - DNSpy 디버깅: Modules에서 모듈을 하나 클릭하고 Open All Modules를 선택합니다](<../../images/image (922).png>)

**Assembly Explorer**에서 모듈을 마우스 오른쪽 버튼으로 클릭하고 **Sort Assemblies**를 클릭합니다:

![DNSpy 로깅 - DNSpy 디버깅: Assembly Explorer에서 모듈을 마우스 오른쪽 버튼으로 클릭하고 Sort Assemblies를 클릭합니다](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Java 디컴파일러

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>DLL 디버깅

### <span class="translation-source-anchor" id="using-ida"></span>IDA 사용

- **rundll32 로드** (64비트는 C:\Windows\System32\rundll32.exe, 32비트는 C:\Windows\SysWOW64\rundll32.exe)
- **Windbg** 디버거 선택
- "**라이브러리 로드/언로드 시 일시 중지**" 선택

![DLL 디버깅 - IDA 사용: "라이브러리 로드/언로드 시 일시 중지" 선택](<../../images/image (868).png>)

- 실행의 **매개변수**를 설정하고 **DLL 경로**와 호출하려는 함수를 입력합니다:

![DLL 디버깅 - IDA 사용: 실행 매개변수를 설정하고 DLL 경로와 호출하려는 함수를 입력합니다](<../../images/image (704).png>)

그런 다음 디버깅을 시작하면 **각 DLL이 로드될 때 실행이 중지됩니다**. 즉, rundll32가 DLL을 로드하면 실행이 중지됩니다.

이 방법은 모듈 로드 이벤트에서 중지하지만, 로드된 DLL의 진입점에 도달하는 과정은 아래의 x64dbg 워크플로보다 직접적이지 않습니다.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>x64dbg/x32dbg 사용

- **rundll32 로드** (64비트는 C:\Windows\System32\rundll32.exe, 32비트는 C:\Windows\SysWOW64\rundll32.exe)
- **명령줄 변경** ( _File --> Change Command Line_ )을 선택하고 DLL 경로와 호출하려는 함수를 설정합니다. 예를 들면 "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- _Options --> Settings_ 를 변경하고 "**DLL Entry**"를 선택합니다.
- 그런 다음 **실행을 시작하면** 디버거가 각 DLL의 메인 함수에서 멈춥니다. 그러다 보면 **해당 DLL의 진입점에서 멈추게 됩니다**. 그 지점부터 중단점을 설정하려는 위치를 찾아보면 됩니다.

win64dbg에서 어떤 이유로든 실행이 중지되면 **win64dbg 창 상단**을 확인해 현재 **어떤 코드에 있는지** 알 수 있습니다:

![IDA 사용 - x64dbg/x32dbg 사용: win64dbg에서 어떤 이유로든 실행이 중지되면 win64dbg 창 상단을 확인해 현재 어떤 코드에 있는지 알 수 있습니다](<../../images/image (842).png>)

이 표시를 통해 디버깅하려는 DLL 내부에서 실행이 중지되었는지 확인할 수 있습니다.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI 앱 / 비디오 게임

[**Cheat Engine**](https://www.cheatengine.org/downloads.php)은 실행 중인 게임 메모리에서 중요한 값이 저장된 위치를 찾아 변경하는 데 유용한 프로그램입니다. 자세한 정보:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE)는 게임에 초점을 맞춘 GNU 프로젝트 디버거(GDB)용 프런트엔드/리버스 엔지니어링 도구입니다. 하지만 리버스 엔지니어링과 관련된 모든 작업에 사용할 수 있습니다.

[**Decompiler Explorer**](https://dogbolt.org/)는 여러 디컴파일러를 위한 웹 프런트엔드입니다. 이 웹 서비스에서는 작은 실행 파일을 대상으로 여러 디컴파일러의 출력을 비교할 수 있습니다.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot PCK 복호화 및 프로젝트 복구

배포된 Godot 게임의 PCK는 독립형 `.pck` 파일, 실행 파일에 추가되거나 포함된 팩, 또는 APK의 `assets` 디렉터리에서 찾습니다. [gore](https://github.com/figurophobia/gore)로 팩을 검사하고 추출할 수 있으며, 전체 스크립트와 리소스를 재구성하려면 GDRE Tools가 필요합니다(`gore setup`을 실행하면 설치되며, `--gdre`를 사용해도 됩니다). 이 도구는 이 작업 흐름에서 Godot 4.x PCK 형식 v2–v4를 지원합니다. v1 헤더를 감지할 수 있지만 v1에는 제공된 키가 필요합니다.<sup>[[25]](#references)</sup>

자동 키 복구에는 암호화된 파일 테이블이 필요합니다. 파일 내용만 암호화된 경우에는 알려진 키를 제공하세요. 복구에 실패했다고 해서 팩이 암호화되지 않았다고 단정할 수는 없습니다.<sup>[[28]](#references)</sup>

키 검색은 AES-256 키 공간을 대상으로 한 공격이 **아닙니다** . 암호화된 파일 테이블에는 평문에 대한 MD5 해시, 평문의 길이, IV 및 AES-256-CFB 암호문이 노출됩니다.<sup>[[27]](#references)</sup> `gore`는 게임 실행 파일이나 인접 파일에서 32바이트 구간을 후보 키로 테스트합니다. 복호화된 경로의 길이와 접두사가 타당한지 확인해 후보를 걸러낸 뒤, 전체 테이블을 복호화하고 MD5를 확인해 바이너리 스캔에서 찾은 후보를 검증합니다.<sup>[[26]](#references)[[28]](#references)</sup> 먼저 초기화된 PE/ELF 데이터 섹션을 검색하고, 찾지 못하면 파일 전체를 검색합니다. `--scan`을 사용하면 다른 후보 파일도 검색합니다.<sup>[[28]](#references)</sup>

내장 키를 찾지 못하면 기본 제공되는 짧은 비밀번호 목록을 사용해 검색합니다. `--wordlist`로 다른 후보를 지정할 수 있습니다. 각 비밀번호는 엔진의 비밀번호 파생 키 표현, 0으로 패딩한 리터럴 또는 64자리 16진수 키로 테스트합니다. 이 구현에서는 바이너리 스캔으로 찾은 후보와 달리, 단어 목록에서 찾은 후보는 경로 구조 필터만 통과합니다. 팩을 열어 추출된 에셋을 검증해 후보를 확인하세요.<sup>[[26]](#references)[[28]](#references)</sup>

게임 파일을 로컬에서 사용할 수 있다면 분석에 필요한 단계를 선택하세요. `recover`는 GDRE를 실행해 열 수 있는 프로젝트를 재구성하고, `extract`는 원시 파일만 압축 해제합니다. `key`는 다른 도구에서 사용할 후보 키를 출력합니다.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>REA를 활용한 근거 기반 네이티브 분석

**REA**는 CLI와 MCP를 통해 Hopper, Ghidra, IDA 분석 기능을 제공합니다. Node.js 22.x(최소 22.19), 24.x(최소 24.11) 또는 26 이상과 npm이 필요합니다. 먼저 기존 네이티브 공급자를 구성하세요. `rea providers --json`을 확인하고, 대상에서 지원되는 공급자가 둘 이상이면 공급자를 명시적으로 선택하세요. 아래의 `0x1000` 대신 인벤토리에서 확인한 함수 이름이나 주소를 사용하세요.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

기능 문자열이나 심볼에서 시작해 참조와 호출자를 따라간 다음, `rea decompile`로 선택한 함수의 상세 정보와 의사 코드를 살펴보세요. REA는 실패 후 다른 공급자로 조용히 바꾸는 대신, 세션을 선택된 공급자에 고정합니다. 반복 가능한 쿼리에는 `--snapshot PATH`를 사용하면 아티팩트 바이트, 공급자, 설정, 작업, 매개변수가 일치하는 경우에만 재사용합니다. 스냅샷은 로컬 캐시이지 저장된 공급자 데이터베이스가 아닙니다. 반환된 Evidence와 명시적으로 알 수 없는 항목을 그대로 유지하고, 추론된 경로나 디컴파일러 텍스트를 원본 소스로 간주하지 마세요.<sup>[[16]](#references)[[18]](#references)</sup>

네이티브 애드온으로 이어지는 JavaScript/Electron 진입점을 살펴보려면 [Electron 데스크톱 앱](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea)을 참조하세요.

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>로컬 TCP 브리지로 IDA 및 Ghidra 분석 스크립팅

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)는 **이미 열려 있는** IDA 데이터베이스 또는 Ghidra CodeBrowser 프로그램 내에서 실행되며, 별도의 스크립트가 해당 분석 데이터베이스를 조회하고 수정할 수 있게 합니다. IDA의 Python CLI에서 `ID_Server.py`를 실행하거나(`import ID_Server`), Ghidra의 Script Manager에서 `Ghidra_Server.py`를 실행하세요. IDA는 `127.0.0.1`의 포트 `5073`부터 연결을 시도하고, 더 높은 포트도 검색합니다. 현재 Ghidra 스크립트는 포트 `5093`부터 시작해 `5102`까지 10개 포트를 시도합니다. Java 소켓은 루프백 주소만이 아니라 와일드카드 주소에 바인딩됩니다. 연결하기 전에 해당 인스턴스가 출력한 포트를 확인하세요. 헤드리스 분석기와 달리 이 브리지는 해당 GUI 인스턴스에서 현재 열려 있는 프로그램을 대상으로 작동합니다.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

연결마다 **줄바꿈으로 끝나는 명령 하나**를 전송하고 줄바꿈으로 끝나는 응답을 읽으세요. 결과는 일반적으로 JSON입니다. 예를 들어 입력 경로와 관련된 가져온 API를 찾은 뒤 `IMPORTXREF`로 해당 API의 호출 지점을 찾고, `DECOMP_XREF`로 선택한 주소의 호출자를 일괄 디컴파일할 수 있습니다. `FUNC`는 함수를 검사합니다. 반면 `PCODE`는 디컴파일러의 중간 표현을 반환합니다. 다르게 재배치된 바이너리에서 복사한 주소가 아니라 활성 데이터베이스의 주소를 사용하세요. 아래 예제는 IDA의 기본 포트를 사용합니다. Ghidra에서는 해당 스크립트가 출력한 포트를 사용하세요.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

같은 채널로 **분석 데이터베이스를 변경**할 수도 있습니다. `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC`, `PATCH`는 이름, 형식, 구조체 정의, 함수 경계 또는 저장된 바이트를 변경합니다. `PATCH`는 데이터베이스 수정이며, 실행 중인 프로세스에 패치가 적용되었다는 **증거가 아닙니다** . 두 리스너 모두 인증 기능을 문서화하지 않습니다. IDA는 루프백 전용이지만 Ghidra는 네트워크 인터페이스를 통해 접근될 수 있으므로, Ghidra 리스너를 사용할 때는 접근을 제한하세요. `QUIT`은 두 리스너를 모두 중지합니다. IDA에서는 `ida_bridge_stop()`도 사용할 수 있습니다.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM 및 MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>셸코드

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>BlobRunner로 셸코드 디버깅하기

[**BlobRunner**](https://github.com/OALabs/BlobRunner)는 **셸코드**를 할당하고, 해당 **메모리 주소**를 출력한 다음 실행을 일시 중지합니다.\
IDA나 x64dbg 같은 디버거를 연결하고, 출력된 주소에 중단점을 설정한 다음 실행을 재개해 셸코드를 디버깅하세요.

GitHub 릴리스 페이지에서 컴파일된 릴리스가 포함된 ZIP 파일을 받을 수 있습니다: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
다음 링크에서 약간 수정된 버전의 BlobRunner를 찾을 수 있습니다. 컴파일하려면 **Visual Studio Code에서 C/C++ 프로젝트를 만들고, 코드를 복사해 붙여넣은 다음 빌드하면 됩니다**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>jmp2it로 셸코드 디버깅하기

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4)은 BlobRunner와 비슷합니다. 셸코드를 할당하고 무한 루프에 진입합니다. 디버거를 연결하고 **2~5초** 동안 실행을 재개한 뒤, 해당 루프 안에서 일시 중지하고 할당된 셸코드로 실행을 넘기는 다음 호출까지 단계별로 실행하세요.

![할당된 셸코드 호출 직전, jmp2it의 무한 루프에서 디버거가 일시 중지된 모습](<../../images/image (509).png>)

컴파일된 버전의 [jmp2it은 릴리스 페이지에서 다운로드할 수 있습니다](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Cutter를 사용해 셸코드 디버깅하기

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0)는 radare의 GUI입니다. Cutter를 사용하면 셸코드를 에뮬레이션하고 동적으로 검사할 수 있습니다.

Cutter에서는 "파일 열기"와 "셸코드 열기"를 사용할 수 있습니다. 제 경우 셸코드를 파일로 열었을 때는 올바르게 디컴파일했지만, 셸코드로 열었을 때는 그렇지 않았습니다:

![동일한 바이트를 파일로 열었을 때와 셸코드로 열었을 때 서로 다른 분석 결과를 보여 주는 Cutter](<../../images/image (562).png>)

원하는 위치에서 에뮬레이션을 시작하려면 그곳에 bp를 설정하세요. 그러면 Cutter가 해당 위치부터 자동으로 에뮬레이션을 시작하는 것으로 보입니다:

![Cutter 에뮬레이션을 시작하기 전에 원하는 셸코드 진입 지점에 중단점을 설정하는 모습](<../../images/image (589).png>)

![선택한 셸코드 중단점에서 일시 중지된 Cutter 에뮬레이터](<../../images/image (387).png>)

예를 들어 헥스 덤프에서 스택을 볼 수 있습니다:

![Cutter의 헥스 덤프에서 에뮬레이션된 셸코드 스택을 확인하는 모습](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>셸코드 난독화 해제 및 실행된 함수 확인

[**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152)를 사용해 보세요.\
셸코드가 어떤 **함수를 사용하는지** , 그리고 메모리에서 스스로 **디코딩**하는지 등을 알려줍니다.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg에는 원하는 옵션을 선택해 셸코드를 실행할 수 있는 그래픽 런처도 있습니다.

![셸코드 에뮬레이션 및 추적 옵션을 선택하는 scDbg 그래픽 런처](<../../images/image (258).png>)

**덤프 생성** 옵션은 메모리에서 셸코드가 동적으로 변경된 경우 최종 셸코드를 덤프합니다(디코딩된 셸코드를 추출할 때 유용합니다). **시작 오프셋**을 지정하면 특정 오프셋에서 셸코드를 시작할 수 있습니다. **디버그 셸** 옵션을 사용하면 scDbg 터미널에서 셸코드를 디버깅할 수 있습니다(다만 이 작업에는 앞서 설명한 다른 옵션이 더 낫다고 생각합니다. Ida나 x64dbg를 사용할 수 있기 때문입니다).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>CyberChef를 사용한 디스어셈블

셸코드 파일을 입력으로 업로드하고 다음 레시피를 사용해 디컴파일하세요: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>MBA 난독화 해제

**혼합 불리언-산술(MBA)** 난독화는 `x + y` 같은 단순한 식을 산술 연산(`+`, `-`, `*`)과 비트 연산자(`&`, `|`, `^`, `~`, 시프트)를 섞은 수식으로 감춥니다. 중요한 점은 이러한 항등식이 대개 **고정 너비 모듈러 산술**에서만 성립한다는 것입니다. 따라서 올림과 오버플로를 고려해야 합니다:

```c
(x ^ y) + 2 * (x & y) == x + y
```

비트 너비 의미를 무시하면 일반 대수 도구로 이런 종류의 식을 단순화할 때 잘못된 결과를 얻기 쉽습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>실무 워크플로

1. 리프트된 코드/IR/디컴파일러 출력에서 **원래 비트 너비** (`8/16/32/64`비트)를 유지하세요.
2. 단순화를 시도하기 전에 **식을 분류하세요** :
   - **선형**: 비트 연산 원자의 가중합
   - **준선형**: `x & 0xFF` 같은 상수 마스크를 더한 선형식
   - **다항식**: 곱셈이 포함됨
   - **혼합형**: 곱셈과 비트 논리가 서로 섞여 있으며, 같은 부분식이 반복되는 경우가 많음
3. **변환 후보를 무작위 테스트나 SMT 증명으로 검증하세요** . 동등성을 증명할 수 없다면 추측하는 대신 원래 식을 유지하세요.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>좁은 실행 슬라이스로 평탄화된 제어 흐름 우회하기

완전한 제어 흐름 그래프를 복원할 필요가 없는 경우가 많습니다. 제어 흐름 평탄화, 불투명한 술어, 대규모 디스패처 또는 MBA 중심 코드가 있는 경우 암호화된 블롭과 출력 버퍼에서 참조를 따라 이를 변환하는 가장 작은 루틴을 찾으세요. 그런 다음 해당 데이터 흐름 슬라이스만 재현하거나 독립적으로 실행하세요. 관련 상태를 직접 초기화할 수 있다면 디스패처는 필요한 해결책에 포함되지 않습니다.<sup>[[7]](#references)</sup>

실용적인 작업 흐름은 다음과 같습니다:<sup>[[7]](#references)</sup>

1. 실행 파일 및 데이터 섹션, 재배치, 상호 참조를 목록화합니다. 바이트 순서와 요소 너비를 유지하면서 `.rodata`에서 후보 테이블을 덤프합니다.
2. 평문이나 출력 버퍼를 마지막으로 기록하는 루틴을 식별합니다. 입력값, 참조하는 테이블, 가져온 함수 호출, 필요한 전역 상태를 기록합니다.
3. 해당 연산만 고정 너비 Python 모델로 옮깁니다. 그래도 너무 많은 상태에 의존한다면 전체 프로그램을 에뮬레이션하는 대신 Unicorn, QEMU 또는 디버거에서 루틴을 호출하고 관련 없는 가져온 함수를 후킹합니다.
4. 추출기가 제공된 바이너리에서 실제로 출력을 도출하는지 검증합니다. 조용히 적용되는 폴백을 제거하고, 바이너리에 답이 내장되어 있는지 검색한 뒤, 문자열, 키, 식별자, 레이아웃, 난독화 시드가 달라진 미확인 빌드에서도 실행합니다.

첫 단계에서 유용한 명령은 다음과 같습니다.<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>상수로 위장한 MBA 표현식 감지

입력에 의존하는 것처럼 보이는 바이트 표현식도 입력이 완전히 상쇄될 수 있습니다. 테이블을 추출한 다음 전체 8비트 도메인에서 표현식을 평가해 보세요. 출력 집합이 하나의 값만 포함한다면 주변 상태 머신을 복원하지 않아도 해당 바이트가 상수임을 알 수 있습니다.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

원래 덧셈은 바이트 너비에서 오버플로로 순환하므로 마지막 마스크를 유지합니다. 더 넓은 도메인에서는 같은 너비의 기호 입력 두 개에 대해 `f(x1) != f(x2)`가 충족 가능한지 SMT 솔버에 확인합니다. `unsat`이면 불변성이 증명되고, `sat`이면 반례가 제시되므로 해당 입력을 버릴 수 없습니다.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>환경에 종속된 디코딩 인식

분석 방지 검사는 반드시 분기하거나 충돌을 일으킬 필요가 없습니다. 디코더는 센서 결과를 키 비트, 불투명 술어 상수 또는 평탄화된 디스패처 상태에 섞은 뒤 정상적으로 계속 실행하면서 에뮬레이터에서 그럴듯하지만 잘못된 평문을 출력할 수 있습니다. 따라서 눈에 보이는 실패 분기만 패치하는 것으로는 충분하지 않습니다. 환경 프로브에서 디코더 상태로 이어지는 데이터 종속성을 추적하고, 실제 기기와 에뮬레이터에서 동일한 코드 조각을 비교한 다음, 센서 결과를 각각 강제로 지정했을 때 최종 버퍼가 어떻게 달라지는지 시험합니다.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA)는 악성코드 분석과 보호된 바이너리 리버스 엔지니어링에 실용적인 MBA 간소화 도구입니다. 모든 항목에 하나의 일반 재작성 패스를 적용하는 대신, 표현식을 분류해 특화된 파이프라인으로 전달합니다.<sup>[[2]](#references)</sup>

빠른 사용법:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

유용한 사례:

- **선형 MBA**: CoBRA는 불리언 입력에서 표현식을 평가해 시그니처를 도출하고, 패턴 매칭, ANF 변환, 계수 보간 등 여러 복원 방법을 병렬로 시도합니다.
- **반선형 MBA**: 상수 마스크가 적용된 원자식은 비트 분할 재구성을 통해 다시 구성하여 마스킹된 영역이 올바르게 유지되도록 합니다.
- **다항식/혼합 MBA**: 곱을 핵심 요소로 분해하고, 반복되는 부분 표현식은 바깥 관계를 간소화하기 전에 임시 변수로 끌어올릴 수 있습니다.

복원을 시도해 볼 만한 혼합 항등식의 예:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

이는 다음과 같이 간소화될 수 있습니다:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>리버스 엔지니어링 참고 사항

- 정확한 연산을 분리한 다음, **리프트된 IR 표현식**이나 디컴파일러 출력에 CoBRA를 실행하는 것이 좋습니다.
- 표현식이 마스킹 산술이나 좁은 레지스터에서 나온 경우 `--bitwidth`를 명시적으로 사용하세요.
- 더 강력한 증명 단계가 필요하다면 여기에서 Z3 관련 참고 자료를 확인하세요:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA는 **LLVM 패스 플러그인** (`libCobraPass.so`)으로도 제공됩니다. 이후 분석 패스 전에 MBA가 많은 LLVM IR을 정규화할 때 유용합니다.
- 지원되지 않는 캐리 민감 혼합 도메인 잔여식은 원래 표현식을 유지하고 캐리 경로를 수동으로 추론해야 한다는 신호로 간주해야 합니다.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>XOR 상태 제어 흐름 평탄화 복원

OLLVM 방식의 평탄화기는 현재 기본 블록 상태를 64비트 레지스터 두 개에 저장하고 디스패처에서 XOR로 재구성할 수 있습니다. 각 원본 블록은 다음 상태에 해당하는 쌍을 기록한 뒤 디스패처로 되돌아갑니다. 조건부 블록은 CPU 플래그에 따라 쌍의 한쪽을 바꾸는 데 `CMOVcc`를 사용할 수 있으므로, 눈에 보이는 분기 명령만 따라가면 두 후속 블록을 놓치게 됩니다. 간접 점프 디스패처와 달리, 이 형태는 전체적으로 직접 역방향 간선을 사용할 수 있습니다.<sup>[[19]](#references)[[20]](#references)</sup>

그래프를 복원하려면 디스패처 비교 트리와 상태 레지스터 두 개를 식별하고, 비교되는 각 XOR 상태를 대상 블록에 대응시킨 다음, 각 원본 블록에서 레지스터 쌍에 도달하는 쓰기를 추적하세요. 조건부 쓰기의 경우 플래그 설정 명령과 `CMOVcc`의 두 결과를 모두 포함하세요. 각 블록의 디스패처 탈출을 확인된 직접 후속 블록이나 조건 분기로 다시 작성하면, 바이너리를 패치하지 않아도 디스패처에 도달할 수 없게 됩니다. 이 방법은 전체 CFG를 대상으로 합니다. 디코더 하나만 중요하다면 위의 [좁은 실행 슬라이스 워크플로](#bypass-flattened-control-flow-with-a-narrow-execution-slice)가 더 빠를 수 있습니다.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis)는 Binary Ninja에서 이 형태의 자동화를 지원합니다. `plugins/DispatchThis`를 Binary Ninja 사용자 플러그인 디렉터리에 복사한 뒤 다시 시작하세요. 영향을 받는 함수에서 **함수 설정**을 열고 `OLLVM_XOR_64`를 선택하세요. 분석이 시작되지 않으면 **Analysis → Reanalyze All Functions**를 사용하세요. 이 모드는 파일 바이트가 아닌 MLIL 제어 흐름 간선을 다시 작성하며, Z3나 간접 점프 해결기가 필요하지 않습니다. Binary Ninja 5.3.9757+에서 테스트되었습니다. 블록마다 남아 있는 상태 쓰기는 제거하지 않으므로, 이를 아직 활성 상태인 전이로 착각하지 마세요.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

이 난독화 도구는 프로그램 연산을 `mov` 기반 명령 시퀀스로 대체하고 신호/예외 처리를 사용해 제어 흐름을 바꿉니다. 자세한 내용은 다음을 참조하세요:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

지원되는 바이너리의 경우 [demovfuscator](https://github.com/kirschju/demovfuscator)로 결과를 역난독화할 수 있습니다. 몇 가지 종속 항목이 있습니다.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

그리고 [keystone 설치](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md)(`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

**CTF를 진행 중이라면 플래그를 찾는 이 우회 방법**이 매우 유용할 수 있습니다: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

**진입점**을 찾으려면 다음과 같이 `::main`을 기준으로 함수를 검색합니다.

![함수 이름에서 더블 콜론 main을 검색해 Ghidra에서 Rust 진입점을 찾는 모습](<../../images/image (1080).png>)

이 경우 바이너리 이름이 authenticator였으므로, 이것이 관심을 가질 만한 main 함수라는 점은 꽤 분명합니다.\
호출되는 **함수**의 **이름**을 알았다면, **인터넷**에서 검색해 함수의 **입력**과 **출력**을 알아보세요.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>ELF 펌웨어에서 Rust 문자열 복구하기

**Rust ELF** 바이너리에서는 많은 정적 문자열이 C 스타일의 NUL 종료 포인터로 참조되지 않습니다. 일반적인 `rustc` 메모리 배치는 **`.data.rel.ro`** 에 있는 **포인터/길이 튜플**이 **`.rodata`** 에 저장된 실제 문자열 데이터 영역을 가리키는 형태입니다:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

따라서 `strings` 분석 도구나 Ghidra의 기본 분석은 인접한 문자열을 병합하거나 교차 참조를 완전히 놓칠 수 있습니다.<sup>[[3]](#references)</sup>

간단한 작업 흐름:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. **`.rodata`** 의 가상 주소와 크기를 가져옵니다.
2. **`.data.rel.ro`** 를 한 워드씩 열거합니다.
3. `.rodata` 주소 범위 안에 있는 값을 문자열 포인터 후보로 취급합니다.
4. 다음 워드를 후보 길이로 취급합니다.
5. 유효성 필터를 적용합니다(예: 길이가 **4** ~**100**바이트인 항목만 남김).
6. `0x00`까지 검색하는 대신 `.rodata`에서 `length`만큼의 바이트를 정확히 읽습니다.

최소 추출기 로직:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

복구된 Rust 문자열에는 **HTTP 경로, RPC 이름, 로그 메시지, 어설션, 파일 이름, 설정 키, 명령 처리기 및 인증 관련 로직**이 드러나는 경우가 많으므로, 이 방법은 펌웨어 리버스 엔지니어링에 특히 유용합니다.

Ghidra가 이러한 문자열을 찾지 못한다면, 같은 휴리스틱을 적용해 참조된 `.rodata` 오프셋에 문자열 데이터를 생성하는 사용자 지정 스크립트/플러그인을 실행하세요. Pen Test Partners에서 공개한 `rust-strings` 및 `RustStrings.py` 도구는 이 아이디어를 다른 **워드 크기, 엔디언 및 섹션 배치**에 적용할 때 참고하기 좋습니다.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Delphi 컴파일 바이너리에는 [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)을 사용할 수 있습니다.

Delphi 바이너리를 리버스 엔지니어링해야 한다면 IDA 플러그인 [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)을 사용하는 것을 권합니다.

IDA에서 **Alt+F7**을 눌러 Python 플러그인을 불러온 다음 플러그인 파일을 선택합니다.

이 플러그인은 바이너리를 실행하고 디버깅을 시작할 때 함수 이름을 동적으로 확인합니다. 디버깅을 시작한 뒤 Start 버튼(초록색 버튼 또는 f9)을 다시 누르면 실제 코드 시작 부분에서 중단점이 걸립니다.

그래픽 애플리케이션에서 버튼을 누르면 디버거가 해당 버튼이 호출하는 함수에서 실행을 멈출 수 있습니다.

## <span class="translation-source-anchor" id="golang"></span>Go 언어

일반적인 Go 바이너리의 경우 [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)를 사용하면 런타임 구조를 복구하고 IDA에서 함수 이름을 개선할 수 있습니다. **Alt+F7**을 눌러 Python 플러그인을 불러오세요.

Golang 바이너리를 리버스 엔지니어링해야 한다면 IDA 플러그인 [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)을 사용하는 것을 권합니다.

IDA에서 **Alt+F7**을 눌러 Python 플러그인을 불러온 다음 플러그인 파일을 선택하세요.

그러면 함수 이름이 확인됩니다.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>심볼 테이블 없이 메타데이터 복구하기

심볼이 제거된 Go 실행 파일도 프로그램 카운터를 함수에 연결하려면 런타임 메타데이터가 필요합니다. [GoReSym](https://github.com/mandiant/GoReSym)은 Go 런타임에서 파생된 코드를 사용해 `pclntab` 및 `moduledata`와 같은 구조를 찾아 파싱합니다. 이를 통해 기존 심볼 테이블에 의존하지 않고 함수 경계, 이름, 소스 경로, 타입 및 빌드 정보를 복구할 수 있습니다.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

난독화 도구는 복구된 이름을 바꾸면서도 이러한 구조를 사용 가능한 상태로 남겨둘 수 있습니다. 예를 들어 Garble은 식별자와 패키지 경로를 해시하고 빌드, 모듈 및 디버그 정보를 제거합니다.<sup>[[12]](#references)</sup> 난독화된 패키지 토큰은 해당 패키지의 함수 전체에서 일관되게 유지되어야 합니다. 반복되는 토큰을 기준으로 함수를 그룹화하고, 호출 대상과 문자열 및 API를 바탕으로 패키지 하나를 추론한 다음, 해당 패키지 레이블을 그룹 전체에 적용하세요.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>GoResolver로 Garble 이름 복구하기

[GoResolver](https://github.com/volexity/GoResolver)는 런타임 심볼 추출과 정규 참조 바이너리 생성 및 제어 흐름 그래프(CFG) 매칭을 결합합니다. 다음 순서를 따르세요.<sup>[[10]](#references)[[13]](#references)</sup>

1. **컴파일러 버전을 확인합니다.** 먼저 `BuildInfo`와 포함된 버전 문자열을 확인하세요. 난독화 도구가 이를 제거했다면, 포함된 Go 런타임의 일부를 버전별 참조 런타임과 비교하세요. Volexity의 테스트에서는 런타임의 약 `2%`만으로도 주요 Go 버전을 구별할 수 있었습니다. 이를 보편적인 기준이 아니라 경험적 최적화로 간주하세요.<sup>[[13]](#references)</sup>
2. **매칭용 참조 바이너리를 빌드합니다.** 확인된 Go 버전과 대상 아키텍처, 사용 가능성이 높은 라이브러리를 기준으로 정규 바이너리를 생성하세요. 툴체인을 일치시키면 컴파일러가 생성한 CFG의 차이가 줄어듭니다.<sup>[[10]](#references)[[13]](#references)</sup>
3. **함수를 비교합니다.** GoGrapher는 함수 CFG를 매칭하고 `0.0`부터 `1.0`까지의 정규화 점수를 출력합니다. 기본 블록 매칭은 유사한 명령어를 가중 비교하는 방식으로 이루어집니다. 신뢰도가 높은 매칭은 무작위화된 함수를 정규 구현에 연결합니다. 신뢰도가 낮은 매칭도 패키지나 모듈을 식별하는 데 도움이 될 수 있습니다.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **검증하고 가져옵니다.** 호출 관계, 상수, 문자열 및 부작용을 바탕으로 제안된 이름을 확인한 다음, IDA 또는 Ghidra용 GoResolver 플러그인으로 JSON 보고서를 가져오세요.<sup>[[10]](#references)[[13]](#references)</sup>

도구 체인을 설치하고 통합 추출기와 그래프 매처를 실행합니다:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

기본 유의미한 일치 임계값은 `0.9`입니다. `--extract` 및 `--graph` 스위치를 사용하면 각 단계를 따로 실행할 수 있지만, 기본적으로 두 단계를 모두 실행합니다. 복구된 런타임 메타데이터와 CFG 증거가 서로를 보완하기 때문입니다.<sup>[[10]](#references)</sup> CFG 점수는 휴리스틱입니다: 인라이닝, 빌드 플래그, 아키텍처 및 라이브러리 버전의 차이로 그래프 형태가 달라질 수 있으므로, 신뢰도가 낮은 이름을 억지로 지정하기보다 확인되지 않은 함수를 그대로 두세요.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Go 문자열 테이블 복구하기

Go 바이너리는 링크된 모든 패키지의 문자열 바이트를 하나의 연속된 테이블에 저장합니다. 항목은 NUL로 끝나지 않으며 런타임 구조체에도 테이블의 시작 주소나 크기가 드러나지 않습니다. 그러나 컴파일러는 운영체제와 아키텍처에 관계없이 항목을 먼저 길이순으로, 그다음 알파벳순으로 정렬합니다. 따라서 항목 하나를 찾으면 분석가는 인접한 항목을 차례로 살펴보고 데이터 교차 참조를 사용해 문자열을 코드와 연결할 수 있습니다.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor)는 IDA Pro와 Ghidra에서 이 작업 흐름을 자동화합니다. 플러그인이 데이터 세그먼트의 교차 참조를 사용하므로 먼저 자동 분석이 완료될 때까지 기다리세요. 기본 앵커는 런타임 문자열 `entersyscall`입니다. 이 문자열을 찾은 뒤 양방향으로 스캔하고, 복구한 문자열을 데이터베이스에 정의한 다음, 문자열과 이를 참조하는 함수의 매핑을 JSON으로 내보낼 수 있습니다.<sup>[[14]](#references)</sup>

참조 함수의 패키지를 기준으로 보고서를 필터링하면 애플리케이션 또는 악성코드 코드와 링크된 라이브러리의 불필요한 정보를 분리할 수 있습니다. 이 기법으로는 Garble의 `-literals` 변환처럼 난독화 과정에서 제거된 리터럴을 복구할 수 없습니다. 그래도 난독화되지 않은 런타임 문자열은 정리할 수 있습니다.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Go 런타임 타입 복구하기

Go에는 가비지 컬렉션 같은 기능에 사용되는 런타임 타입 정보가 포함되어 있습니다. 빌드 정보가 제거되었거나 디스어셈블러가 이 메타데이터를 파싱하지 못하면, 명령어가 임의의 데이터 주소를 불러오는 것처럼 보이고 대상 영역은 타입이 지정되지 않은 상태로 남습니다. 메타데이터를 복구하면 해당 주소를 읽기 쉬운 타입 참조로 바꿀 수 있어 패키지의 기능을 더 쉽게 파악할 수 있습니다.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver)는 심볼을 추출하고 런타임 타입을 파싱해 JSON 보고서로 만들 수 있습니다. 현재 CLI에서는 `resolve` 하위 명령을 사용합니다:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

`-y`/`--types` 옵션을 사용하면 타입 파싱이 활성화됩니다. GoResolver의 IDA Pro 또는 Ghidra 플러그인으로 보고서를 가져와 복구한 타입을 정의하고 분석 데이터베이스에 해당 참조를 적용하세요. 이 기능과 함께 도입된 보고서 형식에서는 `-y`를 생략하면 RTTI 주소와 복구된 타입 항목이 null로 남습니다.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver는 x86, AMD64, ARM 및 ARM64용 PE, ELF, Mach-O 샘플을 지원하므로 Windows, Linux, macOS의 Go 바이너리에도 같은 작업 흐름을 적용할 수 있습니다.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>컴파일된 Python

이 페이지에서는 ELF/EXE Python 컴파일 바이너리에서 Python 코드를 추출하는 방법을 확인할 수 있습니다:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - 게임보이 어드밴스

GBA 게임의 **바이너리**를 구하면, 다음과 같은 다양한 도구를 사용해 게임을 **에뮬레이션**하고 **디버깅**할 수 있습니다.

- [**no$gba**](https://problemkaputt.de/gba.htm) (_디버그 버전 다운로드_) - 인터페이스가 있는 디버거 포함
- [**mgba** ](https://mgba.io)- CLI 디버거 포함
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Ghidra 플러그인
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Ghidra 플러그인

[**no$gba**](https://problemkaputt.de/gba.htm)의 _**Options --> Emulation Setup --> Controls**_ 에서 게임보이 어드밴스의 **버튼**을 누르는 방법을 확인할 수 있습니다.

![게임보이 어드밴스 버튼 매핑을 보여 주는 no$gba 컨트롤 설정](<../../images/image (581).png>)

각 **키에는 이를 식별하는 값**이 있습니다.

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

따라서 이러한 유형의 프로그램에서는 **프로그램이 사용자 입력을 처리하는 방식**이 중요합니다. 주소 **0x4000130**에서 흔히 볼 수 있는 함수인 **KEYINPUT**을 찾을 수 있습니다.

![주소 0x4000130의 KEYINPUT을 참조하는 GBA 바이너리의 Ghidra 뷰](<../../images/image (447).png>)

이전 이미지에서 이 함수가 **FUN_080015a8**에서 호출되는 것을 확인할 수 있습니다(주소: _0x080015fa_ 및 _0x080017ac_).

해당 함수에서는 몇 가지 초기화 작업(중요하지 않음)을 수행한 뒤 다음과 같이 진행됩니다.

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

다음 코드가 있습니다.

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

마지막 if문은 **`uVar4`** 가 **이전 키들**에 포함되어 있고 현재 키가 아닌지 확인합니다. 이는 버튼을 놓았는지 확인하는 것으로, 현재 키는 **`uVar1`** 에 저장됩니다.

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

이전 코드에서 **uVar1** (**눌린 버튼의 값**이 저장된 위치)을 몇 가지 값과 비교하는 것을 볼 수 있습니다.

- 먼저 **값 4** (**SELECT** 버튼)와 비교합니다. 이 챌린지에서는 이 버튼을 누르면 화면이 지워집니다.
- 그런 다음 **8** (**START** 버튼)과 비교합니다. 이 챌린지에서는 이 경로에서 입력한 코드가 유효한지 확인합니다.
  - 이 경우 변수 **`DAT_030000d8`** 를 0xf3과 비교하며, 값이 같으면 일부 코드가 실행됩니다.
- 그 밖의 경우에는 카운터(`DAT_030000d4`)를 확인하고 증가시킵니다.\
 카운터가 8보다 작은 동안 눌린 키의 값은 `DAT_030000d8`에 누적됩니다.

따라서 이 챌린지에서는 버튼 값을 알고 있다면, **길이가 8보다 짧고 값을 모두 더했을 때 0xf3이 되는 조합을 눌러야 했습니다.**

**이 튜토리얼의 참고 자료:** [Nostalgia 챌린지 풀이 아카이브](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="game-boy"></span>게임보이


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>강좌

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (바이너리 난독화 해제)

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [CoBRA로 MBA 난독화 간소화하기](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Trail of Bits CoBRA 저장소](https://github.com/trailofbits/CoBRA)
- [3] [Rust 문자열 디코딩 - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - Rust 문자열](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [향수 - GBA 리버싱 튜토리얼(아카이브)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [AI 지원 리버스 엔지니어링을 무력화하기, 또는 적어도 시도하기](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [기본 블록 매칭 기반 제어 흐름 그래프 비교 접근법](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexity GoResolver 저장소](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble 난독화 메커니즘](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: 제어 흐름 그래프 유사도를 이용한 Golang 바이너리 자동 난독화 해제](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexity GoStringExtractor 저장소](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Volexity Golang 도구 업데이트](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: 무엇이든 리버스 엔지니어링](https://github.com/morluto/rea)
- [17] [REA 관리형 코드 분석](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA CLI 및 증거 가이드](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Binary Ninja 제어 흐름 평탄화 해제 워크플로](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: PaperCut MF 제로데이 침입, Java 로더, 웹 셸 및 AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [IDA-Ghidra-bridge 리드미](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [IDA 브리지 서버 구현](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Ghidra 브리지 서버 구현](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int)은 와일드카드 주소에 바인딩됨](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: Godot 리버스 엔지니어링 도구 키트](https://github.com/figurophobia/gore)
- [26] [gore 키 복구 구현](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [gore 암호화 블롭 형식](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [gore 명령 및 복구 구현](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
