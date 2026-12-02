# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>쓰기 가능한 시스템 PATH + DLL 하이재킹을 통한 권한 상승

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>소개

**시스템 전체의 `PATH`에 포함된 디렉터리에 쓸 수 있다면** (사용자 `PATH`에만 쓸 수 있는 경우가 아니라면), 시스템에서 **권한을 상승** 시킬 수 있습니다.

더 높은 권한으로 실행되는 서비스나 프로세스가 앞선 검색 위치에 없는 DLL을 로드하려다가 결국 쓰기 가능한 시스템 `PATH` 디렉터리를 검색할 때, **DLL 하이재킹** 으로 이를 악용할 수 있습니다.

쓰기 가능한 Machine `PATH` 항목은 코드 실행의 증거가 아니라 **공격의 발판** 일 뿐입니다. 표준 검색 순서를 사용하는 패키징되지 않은 애플리케이션에서는 리디렉션, API 집합, SxS, 로드된 모듈 목록, KnownDLLs, 애플리케이션 및 Windows 디렉터리, 현재 디렉터리를 확인한 뒤에야 `PATH`에 도달합니다. 전체 경로를 지정하거나 `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` 정책을 적용하면 `PATH`가 검색 대상에서 완전히 제외될 수 있습니다.<sup>[[4]](#references)</sup>

**DLL 하이재킹** 에 관한 자세한 내용은 다음을 참조하세요.

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>DLL 하이재킹을 통한 권한 상승

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>누락된 DLL 찾기

먼저 **더 높은 권한** 으로 실행되면서 **쓰기 가능한 시스템 `PATH` 디렉터리에서 DLL을 로드하려는** **프로세스를 찾으세요**.

이 기법은 **사용자 PATH** 만이 아니라 **Machine/System PATH** 항목에 의존한다는 점을 기억하세요. 따라서 Procmon을 살펴보는 데 시간을 들이기 전에 **Machine PATH** 항목을 나열하고 쓰기 가능한 항목을 확인하는 것이 좋습니다.<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

ACL에 표시된 내용은 그룹 멤버 자격, 거부 ACE, 상속된 권한이 실제 결과에 영향을 미치므로 오해를 불러일으킬 수 있습니다. 승인된 테스트에서 생성/삭제 프로브는 **현재 토큰의 유효 접근 권한** 을 확인합니다(이 작업은 침습적이며 경고를 발생시킬 수 있습니다).<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span><span class="translation-source-anchor" id="대상의-유효한-path-확인"></span>대상에 실제 적용되는 `PATH` 확인

레지스트리에서 읽은 Machine `PATH`는 구성 데이터일 뿐입니다. 로더는 **대상 프로세스** 의 환경 블록을 사용합니다. 모든 프로세스에는 환경 블록이 있으며, 자식 프로세스는 일반적으로 부모 프로세스의 환경 블록 복사본을 상속합니다. 따라서 장시간 실행 중인 서비스에는 이전 값이 남아 있을 수 있고, 사용자 지정 환경으로 시작된 서비스의 값은 셸에서 확인한 값과 다를 수 있습니다. 대상 PID가 해당 디렉터리를 정확히 탐색한 것을 Procmon에서 관찰했다면 이를 확실한 근거로 삼으세요. 실습 환경에서 `PATH`를 변경한 후에는 해당 탐색이 일어나지 않는다고 결론 내리기 전에 관련 프로세스 트리를 다시 시작하거나 재부팅하세요.<sup>[[5]](#references)</sup>

이런 경우 문제는 해당 프로세스들이 이미 실행 중일 가능성이 높다는 점입니다. 서비스가 로드하려고 시도하지만 실패하는 DLL을 식별하려면 가능한 한 일찍, 즉 해당 프로세스가 시작되기 전에 Procmon을 실행한 다음 다음 단계를 따르세요.

> [!WARNING]
> Machine `PATH`에 사용자가 쓸 수 있는 디렉터리를 추가하면 **취약한 상태가 만들어집니다**. 권한이 높은 프로세스 중 어느 것이 `PATH`에 접근하는지 확인하기 위해 격리된 연구용 VM에서만 이 작업을 수행하세요. 평가 대상 호스트에서는 시스템 구성을 변경하지 말고 기존의 쓰기 가능한 항목을 모니터링하세요.<sup>[[1]](#references)</sup>

- `C:\privesc_hijacking` 폴더를 **만들고** `C:\privesc_hijacking` 경로를 **시스템 Path 환경 변수** 에 추가합니다. 이 작업은 **수동으로** 하거나 **PS** 를 사용해 수행할 수 있습니다.

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- **`procmon`** 을 실행하고 **`Options`** --> **`Enable boot logging`** 로 이동한 다음, 표시되는 창에서 **`OK`** 을 누릅니다.
- 그런 다음 **재부팅** 합니다. 컴퓨터가 다시 시작되면 **`procmon`** 가 가능한 한 빨리 이벤트 **기록** 을 시작합니다.
- **Windows** 가 **시작되면 `procmon`을 다시 실행** 합니다. 이미 실행 중이었다는 메시지와 함께 이벤트를 파일에 **저장할지 묻습니다**. **예** 를 선택하고 **이벤트를 파일에 저장** 합니다.
- **그 후** **파일**이 **생성된 후**, 열려 있는 **`procmon`** 창을 **닫고** **이벤트 파일을 엽니다**.
- 쓰기 가능한 System Path 폴더에서 **프로세스가 로드하려고 시도한** 모든 DLL을 찾으려면 다음 **필터** 를 추가합니다.

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **부팅 로깅은 너무 일찍 시작해서 다른 방법으로는 관찰할 수 없는 서비스에만 필요합니다.** 대상 서비스나 프로그램을 **원하는 시점에 실행할 수 있다면**(예: COM 인터페이스와 상호 작용하거나, 서비스를 다시 시작하거나, 예약된 작업을 다시 실행하는 방법), 일반적으로 **`Path contains .dll`**, **`Result is NAME NOT FOUND`**, **`Path begins with <writable_machine_path>`** 과 같은 필터를 적용해 일반적인 Procmon 캡처를 유지하는 편이 더 빠릅니다.

### <span class="translation-source-anchor" id="missed-dlls"></span><span class="translation-source-anchor" id="누락된-dll"></span>찾지 못한 DLL

무료 **가상(vmware) Windows 11 머신** 에서 이 과정을 실행해 다음 결과를 얻었습니다.

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

이 경우 `.exe` 결과는 무시하세요. 누락된 DLL을 찾으려는 시도는 다음에서 발생했습니다.

| 서비스                          | Dll                | CMD 명령줄                                                          |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| 작업 스케줄러(Schedule)          | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| 진단 정책 서비스(DPS)            | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

다음 예에서는 [**권한 상승을 위한 `WptsExtensions.dll` 악용**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)에 관한 이 글에서 설명하는 기법을 사용합니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span><span class="translation-source-anchor" id="추가로-triage할-가치가-있는-후보"></span>추가로 조사할 만한 후보

`WptsExtensions.dll`은 좋은 예지만, 권한이 높은 서비스에서 반복적으로 나타나는 **phantom DLL** 은 이것뿐만이 아닙니다. 최신 탐지 규칙과 공개 DLL 하이재킹 목록에서는 다음과 같은 이름도 계속 추적합니다.<sup>[[2]](#references)</sup>

| 서비스 / 시나리오 | 누락된 DLL | 참고 |
| --- | --- | --- |
| 작업 스케줄러 (`Schedule`) | `WptsExtensions.dll` | 클라이언트 시스템에서 전형적인 **SYSTEM** 권한 상승 후보입니다. 쓰기 가능한 디렉터리가 **Machine PATH** 에 있고 서비스가 시작 중 해당 DLL을 찾는 경우에 유용합니다. |
| Windows Server의 NetMan | `wlanhlp.dll` / `wlanapi.dll` | **서버 에디션** 에서 주목할 만합니다. 서비스가 **SYSTEM** 으로 실행되고 일부 빌드에서는 **일반 사용자가 필요할 때 실행을 트리거할 수 있기** 때문에, 재부팅해야만 하는 경우보다 유리합니다. |
| 연결된 디바이스 플랫폼 서비스 (`CDPSvc`) | `cdpsgshims.dll` | 보통 먼저 **`NT AUTHORITY\LOCAL SERVICE`** 권한을 얻습니다. 해당 토큰에 **`SeImpersonatePrivilege`** 이 있으므로, 이것만으로도 충분한 경우가 많습니다. 따라서 [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md)와 연계할 수 있습니다. |

이 이름들은 성공이 보장되는 대상이 아니라 **조사 우선순위를 정하기 위한 단서** 로 취급하세요. 결과는 **SKU/빌드에 따라 달라지며**, Microsoft가 릴리스 사이에 동작을 변경할 수도 있습니다. 핵심은 **Machine PATH를 검색하는 높은 권한의 서비스에서 누락된 DLL** 을 찾는 것입니다. 특히 **재부팅 없이 다시 트리거할 수 있는** 서비스에 주목하세요.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span><span class="translation-source-anchor" id="weaponize하기-전에-후보-검증"></span>공격에 활용하기 전에 후보 검증하기

`NAME NOT FOUND` 이벤트 하나만으로는 충분하지 않습니다. 페이로드를 배치하기 전에 전체 과정을 확인하세요:<sup>[[1]](#references)[[4]](#references)</sup>

1. 해당 이벤트의 **PID, 명령줄, 서비스 계정, 무결성 수준** 이 예상한 것과 일치하고, 누락된 경로가 정확히 쓰기 가능한 Machine `PATH` 디렉터리인지 확인합니다.
2. 동일한 DLL 기본 파일명에 대해 앞선 디렉터리 중 `SUCCESS`를 반환하는 곳이 없고, 로드된 모듈 목록, KnownDLLs, 리디렉션 또는 SxS 매니페스트로 해당 모듈이 이미 충족되지 않는지 확인합니다.
3. 권한이 낮은 사용자가 의도한 트리거를 실행했을 때 DLL 탐색이 반복되는지 확인합니다. 부팅할 때만 일어나는 탐색도 이용할 수는 있지만, 필요할 때 실행할 수 있는 경우보다 실제 운용에서는 훨씬 불리합니다.
4. 페이로드의 아키텍처가 프로세스와 일치해야 합니다. 애플리케이션이 나중에 export를 확인한다면 정상 DLL을 프록시하거나 예상되는 심볼을 export하세요. [DLL 생성 및 컴파일](README.md#creating-and-compiling-dlls)을 참고하세요.
5. 먼저 PID, 실행 주체, 타임스탬프를 기록하는 무해한 카나리 DLL을 사용합니다. 앞선 파일 탐색 때문에 코드가 실행되었다고 가정하지 말고, Procmon에서 배치한 경로의 **`Load Image`** 이 성공했는지 확인합니다.

### <span class="translation-source-anchor" id="exploitation"></span>익스플로잇

**권한을 상승** 시키려면 **`WptsExtensions.dll`** 을 하이재킹하세요. **경로** 와 **이름** 을 확인했다면 악성 DLL을 생성합니다.

[**다음 예시 중 하나를 사용해 볼 수 있습니다**](README.md#creating-and-compiling-dlls). 리버스 셸 확보, 사용자 추가, 비컨 실행 등의 페이로드를 실행할 수 있습니다...

> [!WARNING]
> **모든 서비스가 실행되는 것은 아닙니다**. 특히 실행 계정이 **`NT AUTHORITY\SYSTEM`** 인 것은 아닙니다. 일부 서비스는 **`NT AUTHORITY\LOCAL SERVICE`** 로 실행되며, 이 계정은 **권한이 더 적으므로** 이러한 서비스 중 하나를 악용해도 새 사용자를 만들 수 없을 수 있습니다.\
> 하지만 이 계정에는 **`SeImpersonatePrivilege`** 사용자 권한이 있으므로 [**Potato 제품군을 사용해 권한을 상승**](../roguepotato-and-printspoofer.md). 이 경우에는 사용자를 만들려고 시도하는 것보다 리버스 셸이 더 나은 선택입니다.

**Task Scheduler** 서비스는 일반적으로 **`NT AUTHORITY\SYSTEM`** 로 실행되지만, 실제 배포 환경을 확인하고 서비스 이름만으로 실행 주체를 추정하지 마세요:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

**악성 Dll을 생성한** 후(_제 경우에는 x64 rev shell을 사용해 셸을 얻었지만, msfvenom으로 만든 셸이라 Defender가 종료했습니다_), 쓰기 가능한 System Path에 **WptsExtensions.dll** 이라는 이름으로 저장하고 컴퓨터를 **재시작** 하세요(또는 서비스를 재시작하거나, 영향을 받는 서비스/프로그램이 다시 실행되도록 필요한 조치를 취하세요).

서비스가 다시 시작되면 **DLL이 로드되고 실행되어야 합니다**(**Procmon** 을 사용하는 방법을 **다시 활용하여** **라이브러리가 예상대로 로드되었는지** 확인할 수 있습니다).

> [!NOTE]
> 실행을 트리거하기 전에 정리 계획을 세우세요. 서비스가 DLL을 매핑한 상태로 유지하고 중지될 때까지 파일을 잠글 수 있습니다. `WptsExtensions.dll`의 경우 Task Scheduler를 중지하려면 상승된 권한이 필요합니다. 의도한 컨텍스트를 얻은 후에는 대상 서비스를 안전하게 중지하고, 페이로드를 제거하고, 실습용으로만 적용한 `PATH` 변경 사항을 되돌리세요.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>완화 / 탐지

모든 Machine `PATH` 디렉터리에서 취약한 쓰기 권한 부여를 제거하고, 오래되어 더 이상 유효하지 않은 항목을 삭제하세요. 개발자는 신뢰할 수 있는 라이브러리를 전체 경로로 로드하거나 `SetDefaultDllDirectories` / `LoadLibraryEx` 검색 플래그로 검색 범위를 제한해야 합니다. 방어자는 Machine `PATH`의 변경 사항과, 권한 있는 프로세스가 시스템 디렉터리가 아닌 사용자 쓰기 가능 디렉터리에서 DLL을 로드하는 동작을 연관 지어 분석할 수 있습니다.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="참고-자료"></span>References

- [1] [Windows DLL Hijacking (바라건대) 명확히 설명하기](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [지속성 확보 또는 권한 상승을 위해 로드된 의심스러운 DLL](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL Hijacking – Windows 권한 상승](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [동적 연결 라이브러리 검색 순서](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [환경 변수](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
