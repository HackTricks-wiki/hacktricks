# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows 아티팩트

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>일반 Windows 아티팩트

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10 알림

사용자별 알림 데이터베이스는 `%LOCALAPPDATA%\Microsoft\Windows\Notifications`에 있습니다(예: `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). 초기 Windows 10 릴리스에서는 `appdb.dat`을 사용했으며, 애니버서리 업데이트(1607)에서 `wpndatabase.db`가 도입되었습니다. SQLite 데이터베이스에는 알림 페이로드와 타이밍 필드가 포함된 `Notification` 테이블이 있지만, 보존 기간과 사용 가능한 데이터는 릴리스 및 정리 정책에 따라 다릅니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>타임라인

Windows 타임라인은 지원되는 애플리케이션, 문서 및 기타 사용자 활동에 대한 기록을 포함할 수 있는 활동 기록 기능입니다. 기록 범위는 애플리케이션과 Windows 버전에 따라 다릅니다.<sup>[[4]](#references)</sup>

데이터베이스는 `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`에 있습니다. SQLite로 열거나 [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd)로 구문 분석할 수 있으며, 출력은 [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md)에서 검토할 수 있습니다.<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recall 스냅샷(Copilot+ PC)

Recall은 지원되는 Windows 11 Copilot+ PC에서 사용자가 선택적으로 활성화할 수 있습니다. 현재 빌드에서는 스냅샷과 색인이 Windows Hello 및 VBS 엔클레이브에 연결된 키로 암호화됩니다. 오프라인 저장소 복사본을 일반 텍스트 SQLite 데이터베이스로 취급하지 마세요. 2024년 미리 보기 버전과 정식 출시 버전은 접근 특성이 서로 다릅니다.<sup>[[77]](#references)</sup>

**Recall이 활성화된 라이브 세션**에서는 동일한 사용자의 `AIXHost.exe` 렌더링 프로세스가 별도의 접근 경로가 됩니다. TotalRecall Reloaded 개념 증명은 해당 프로세스에 DLL을 삽입하고 Recall COM 인터페이스를 호출합니다. 전체 기록을 추출하려면 여전히 사용자가 Windows Hello로 인증해야 합니다. 이는 오프라인 복호화나 Hello 우회가 아닙니다. 연구자는 Windows 11 ARM64에서 이 도구를 문서화했으므로, 사용하기 전에 대상 빌드와 호환되는지 확인하세요.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth`는 `GetRecentCaptureThumbnail`을 사용하여 Hello 인증 없이 최신 캡처의 대형 렌디션을 요청합니다. 인증 후 `--wait`를 사용하면 스크린샷, OCR 텍스트 및 애플리케이션과 창 컨텍스트를 비롯한 캡처별 메타데이터를 추출할 수 있습니다. 출력은 타임스탬프가 붙은 `extraction_*` 디렉터리에 기록됩니다. 이는 개념 증명에서 확인된 빌드별 결과이며, Recall이 활성화되어 있거나 모든 화면이 캡처되었다는 보장은 아닙니다.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11 메모장 세션 상태(저장되지 않은 텍스트)

탭/세션 복원이 활성화된 Windows 11 빌드에서 패키지 버전 메모장은 사용자별 상태를 `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`에 저장합니다. `TabState\{GUID}.bin`에는 저장되지 않은 탭의 텍스트나 파일에 연결된 탭에서 저장되지 않은 편집 내용이 포함될 수 있으며, 이러한 내용은 저장된 파일에 없을 수도 있습니다. `WindowState`는 열린 탭의 순서와 활성 탭을 식별합니다. 이로 인해 상태 파일은 접근 후 스크래치패드 메모, 스크립트 및 실수로 붙여 넣은 비밀 정보를 확인할 수 있는 유용한 자료가 됩니다. 이는 이전의 [메모장 메모리 덤프 추출](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text)과는 다릅니다.<sup>[[79]](#references)</sup>

메모장을 열거나 닫거나 편집하기 전에 **전체** `TabState` 및 `WindowState` 디렉터리를 복사하세요. 이러한 작업은 저장되지 않은 편집 청크를 디스크에 기록하거나 제거할 수 있습니다.<sup>[[79]](#references)</sup> 그런 다음 오프라인에서 복사본을 [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)로 파싱하세요. 이 도구는 탭/창 상태를 CSV로 출력하고, 최소 구성 빌드가 아닌 경우 편집 청크의 시각화 자료도 생성합니다. 삭제된 텍스트는 현재 탭이 무해해 보여도 편집 청크에 남아 있을 수 있으므로, 복구된 탭 내용과 편집 청크를 모두 확인하세요.<sup>[[80]](#references)</sup><sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

메모장 **앱 버전과 설정**을 확인한 뒤 데이터가 없는 이유를 판단하세요. 세션 상태 저장이 비활성화되어 있을 수 있습니다.<sup>[[79]](#references)</sup> Markdown 형식의 탭에서는 이전의 키 입력별 미저장 청크 없이 현재 내용만 저장되므로, 편집 내용 재생을 사용할 수 없습니다.<sup>[[82]](#references)</sup> 메모장 11.2508.38.0에 관한 조사에 따르면 저장된 파일의 탭에는 이전의 `file_content`, 해시 및 마지막 쓰기 필드가 더 이상 표시되지 않습니다. 모든 빌드에 전체 저장 파일이 남아 있다고 가정하지 마세요.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS(대체 데이터 스트림)

로컬 신뢰 경계 밖에서 다운로드한 파일에는 영역 정보가 기록되고 URL 등의 출처 메타데이터가 포함될 수 있는 **`Zone.Identifier` 대체 데이터 스트림**이 있을 수 있습니다. 이 스트림의 존재 여부와 필드는 생성 프로그램 및 시스템 정책에 따라 달라집니다.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**파일 백업**

### <span class="translation-source-anchor" id="recycle-bin"></span>휴지통

Vista 이상에서는 드라이브 루트의 **`$Recycle.bin`** 폴더에서 **휴지통**을 찾을 수 있습니다(예: `C:\$Recycle.bin`).\
이 폴더에서 파일을 삭제하면 다음 두 파일이 생성됩니다.

- `$I{id}`: 삭제 시간 및 원래 경로 등의 파일 정보
- `$R{id}`: 파일 내용

![파일 백업 - 휴지통: $R{id}: 파일 내용](<../../../images/image (1029).png>)

이 파일이 있으면 [**Rifiuti2**](https://github.com/abelcheung/rifiuti2)를 사용하여 원래 경로와 삭제 시간을 추출할 수 있습니다(대상 Windows 버전에 맞는 버전을 사용하세요).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![파일 백업 - 휴지통: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>볼륨 섀도 복사본

볼륨 섀도 복사본 서비스(VSS)는 파일이 사용 중일 때 볼륨의 특정 시점 섀도 복사본을 만들 수 있습니다. 섀도 복사본은 포렌식 이미지를 대체하지 않습니다.<sup>[[8]](#references)</sup>

복사본 메타데이터는 일반적으로 볼륨 루트의 `\System Volume Information`과 연결되며, 식별자는 시스템마다 다릅니다.

![휴지통 - 볼륨 섀도 복사본: 이러한 백업은 보통 파일 시스템 루트의 System Volume Information에 있으며 이름은 다음에 표시된 UID로 구성됩니다...](<../../../images/image (94).png>)

적절한 포렌식 마운터를 사용해 이미지를 마운트한 후 [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html)로 사용 가능한 VSS 스냅샷을 열거하고 그 안의 파일을 찾아보거나 복사할 수 있습니다.<sup>[[9]](#references)</sup>

![휴지통 - 볼륨 섀도 복사본: ArsenalImageMounter로 포렌식 이미지를 마운트하면 ShadowCopyView 도구를 사용해 섀도 복사본을 살펴보고 파일을 추출할 수도 있습니다...](<../../../images/image (576).png>)

VSS 레지스트리 기록기 구성에는 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`가 포함되어 있으며, 백업에서 제외할 파일과 키를 지정할 수 있습니다:<sup>[[10]](#references)[[11]](#references)</sup>

![휴지통 - 볼륨 섀도 복사본: 레지스트리 항목 HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore에는 백업하지 않을 파일과 키가 포함되어 있습니다](<../../../images/image (254).png>)

`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` 키에도 VSS 서비스 구성이 포함되어 있습니다.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Office 자동 저장 파일

자동 복구 위치는 Office 애플리케이션, 버전 및 구성에 따라 다릅니다. Word의 기본 위치는 Microsoft 문서에 `%APPDATA%\Microsoft\Word`로 안내되어 있습니다. 현재 사용 중인 경로는 애플리케이션 설정에서 확인하세요.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>셸 항목

셸 항목은 다른 파일에 액세스하는 방법에 관한 정보를 포함하는 항목입니다.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>최근 문서(LNK)

Windows는 사용자가 항목을 열거나 다른 방식으로 액세스하면 일반적으로 해당 항목의 바로 가기를 만듭니다:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

폴더에 액세스하면 해당 폴더와 관련된 상위 폴더의 링크도 만들어질 수 있습니다.

이러한 링크 파일에는 대상 유형, 대상의 MAC 시간, 볼륨 정보 및 대상 경로가 포함될 수 있습니다. 이러한 메타데이터는 삭제된 대상을 식별하는 데 도움이 될 수 있지만, 이 아티팩트만으로 특정 사용자가 대상에 액세스했다고 입증할 수는 없습니다.<sup>[[13]](#references)[[14]](#references)</sup>

LNK 자체의 파일 시스템 타임스탬프와 여기에 포함된 대상 타임스탬프는 서로 다릅니다. 다른 아티팩트로 뒷받침되지 않는 한, 링크 생성 시각을 최초 사용 시각으로, 링크 수정 시각을 최종 사용 시각으로 해석하지 마세요. 이 형식은 대상 타임스탬프를 링크 파일의 타임스탬프와 별도로 저장합니다.<sup>[[13]](#references)[[14]](#references)</sup>

기존 [**LinkParser**](http://4discovery.com/our-tools/) 링크는 이전 버전에서 사용하던 옵션으로 유지되어 있지만, 검토 당시에는 해당 문서를 확인할 수 없었습니다. 문서화된 명령줄 파서를 사용하려면 [**LECmd**](https://github.com/EricZimmerman/LECmd)를 사용하세요.<sup>[[15]](#references)</sup>

이러한 도구는 일반적으로 두 종류의 타임스탬프를 표시합니다:

- **대상 타임스탬프:**
  1. 파일 수정 날짜
  2. 파일 액세스 날짜
  3. 파일 생성 날짜
- **링크 파일 타임스탬프:**
  1. 링크 수정 날짜
  2. 링크 액세스 날짜
  3. LinkCreationDate.

첫 번째 집합은 대상에 해당하고, 두 번째 집합은 LNK 파일 자체에 해당합니다. 파서 설명서와 파일 시스템 맥락을 바탕으로 두 집합을 모두 해석하세요.<sup>[[14]](#references)[[15]](#references)</sup>

Windows CLI 도구인 [**LECmd.exe**](https://github.com/EricZimmerman/LECmd)를 실행해도 같은 정보를 얻을 수 있습니다.<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

이 경우 정보는 CSV 파일에 저장됩니다.

### <span class="translation-source-anchor" id="jumplists"></span>점프 목록

점프 목록은 애플리케이션별로 최근 항목 또는 특정 작업과 관련된 항목을 나열하며, 자동 목록이나 사용자 지정 목록으로 제공될 수 있습니다.<sup>[[13]](#references)</sup>

자동 점프 목록은 `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\`에 저장되며, `{id}.automaticDestinations-ms`와 같은 이름을 사용합니다. 여기서 ID는 애플리케이션을 식별합니다.

사용자 지정 점프 목록은 `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`에 저장되며, 어떤 작업 또는 항목을 목록에 추가할지는 애플리케이션이 결정합니다.

파일 시스템의 생성 및 수정 시간은 점프 목록 파일의 시간을 나타내며, 목록에 있는 모든 대상에 대한 최초 및 최종 액세스 시간을 자동으로 나타내는 것은 아닙니다. 파싱한 항목을 파일 타임스탬프 및 다른 아티팩트와 대조하세요.<sup>[[13]](#references)</sup>

[**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md)를 사용해 점프 목록을 검사할 수 있습니다.<sup>[[5]](#references)</sup>

![최근 문서(LNK) - 점프 목록: JumplistExplorer를 사용해 점프 목록을 검사할 수 있습니다](<../../../images/image (168).png>)

(_JumplistExplorer가 제공하는 타임스탬프는 점프 목록 파일 자체와 관련이 있습니다_)

### <span class="translation-source-anchor" id="shellbags"></span>셸백

[**셸백이 무엇인지 알아보려면 이 링크를 따라가세요.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Windows에서의 USB 사용

이동식 미디어에서 파일에 액세스할 때 생성되는 아티팩트로 USB 사용을 뒷받침할 수 있는 경우가 있습니다. 여기에는 다음이 포함됩니다.

- Windows 최근 항목 폴더
- Microsoft Office 최근 항목 폴더
- 점프 목록

[**USBDetective**](https://usbdetective.com)와 같은 도구는 이러한 아티팩트를 USB 장치 기록과 대조하지만, 아티팩트의 제공 여부는 Windows 버전과 애플리케이션에 따라 달라집니다.<sup>[[18]](#references)</sup>

Windows XP 및 Windows 7 MTP 워크플로에 관해 문서화된 테스트에서는 일부 LNK가 원래 경로가 아닌 `WPDNSE` 폴더를 가리켰습니다.<sup>[[16]](#references)</sup>

![셸백 - Windows에서의 USB 사용: 일부 LNK 파일은 원래 경로가 아니라 WPDNSE 폴더를 가리킵니다](<../../../images/image (218).png>)

해당 연구에서는 `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` 아래에 복사본이 있는 것을 확인했습니다. 테스트에서는 재시작 후 임시 콘텐츠가 남아 있지 않았으며, GUID를 셸백 데이터와 대조할 수 있었습니다. 이를 보편적인 규칙이 아니라 OS, 장치 및 애플리케이션에 따라 달라지는 동작으로 간주하세요.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>레지스트리 정보

[이 페이지에서 확인하세요](interesting-windows-registry-keys.md#usb-information) USB 연결 장치에 관한 유용한 정보를 포함하는 레지스트리 키를 알아보세요.

### setupapi

Vista 이상에서는 장치 설치 활동을 확인하기 위해 `C:\Windows\inf\setupapi.dev.log`를 살펴보세요. 섹션 헤더에는 `Section start` 타임스탬프가 포함되어 있습니다. 이 타임스탬프는 설치 처리 과정을 기록하므로, 정확한 물리적 연결 시각으로 간주하기보다는 다른 연결 증거와 함께 분석해야 합니다.<sup>[[17]](#references)</sup>

![레지스트리 정보 - setupapi: C: Windows inf setupapi.dev.log 파일을 확인하여 USB 연결이 발생한 시각을 알아보세요(Section start 검색)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com)를 사용하면 이미지에 연결된 적이 있는 USB 장치에 대한 정보를 얻을 수 있습니다.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective를 사용하면 이미지에 연결된 적이 있는 USB 장치에 대한 정보를 얻을 수 있습니다](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>플러그 앤 플레이 정리

`Plug and Play Cleanup`라는 예약 작업은 오래된 드라이버 버전을 제거합니다. Adam Harrison가 문서화한 Windows 10 작업 정의는 30일 동안 비활성 상태였던 드라이버도 대상으로 하므로, 이동식 장치 드라이버 증거가 정리될 수 있습니다. 이러한 동작을 일반화하기 전에 로컬 작업 정의와 Windows 빌드를 확인하세요.<sup>[[1]](#references)</sup>

이 작업은 다음 경로에 있습니다: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Windows 플러그 앤 플레이 정리 예약 작업의 XML 정의](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**작업의 주요 구성 요소 및 설정:**

- **pnpclean.dll**: 실제 정리 프로세스를 담당하는 DLL입니다.
- **UseUnifiedSchedulingEngine**: `TRUE`로 설정되어 있으며, 일반 작업 스케줄링 엔진을 사용한다는 뜻입니다.
- **MaintenanceSettings**:
  - **Period ('P1M')**: 작업 스케줄러가 정기 자동 유지 관리 중 매월 정리 작업을 시작하도록 합니다.
  - **Deadline ('P2M')**: 작업이 두 달 연속 실패하면 작업 스케줄러가 긴급 자동 유지 관리 중 작업을 실행하도록 지시합니다.

이 구성은 정기 유지 관리를 예약하고 연속 실패 후 재시도합니다. 정확한 XML과 동작은 버전에 따라 다릅니다.<sup>[[1]](#references)</sup>

**자세한 내용은 다음을 참조하세요:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>이메일

이메일에는 **두 가지 흥미로운 부분, 즉 헤더와 이메일 내용**이 있습니다. **헤더**에서는 다음과 같은 정보를 찾을 수 있습니다:

- 이메일을 보낸 **사람** (이메일 주소, IP, 이메일을 전달한 메일 서버)
- **언제** 이메일이 전송되었나요

또한 `References` 및 `In-Reply-To` 헤더에는 답장을 대화에 연결하는 데 사용되는 메시지 ID가 포함될 수 있습니다.<sup>[[76]](#references)</sup>

![플러그 앤 플레이 정리 - 이메일: 이메일이 전송된 시점](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windows 메일 앱

이 애플리케이션은 이메일 콘텐츠를 `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`와 같은 경로의 보조 텍스트 또는 HTML 파일에 저장합니다. 정확한 번호 지정 폴더 및 파일 구성은 아티팩트에 따라 다를 수 있습니다.<sup>[[75]](#references)</sup>

이메일의 **메타데이터**와 **연락처**는 **ESE 데이터베이스** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol` 안에서 찾을 수 있습니다.<sup>[[75]](#references)</sup>

`store.vol`은 확장 저장소 엔진(ESE) 형식을 사용합니다. 복사본을 사용하고 [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)와 같은 ESE 파서를 사용하세요. 도구에서 `.edb` 확장자를 요구하는 경우 복사본의 이름만 변경하고, `Message` 테이블을 신뢰하기 전에 테이블 스키마를 확인하세요.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Outlook MAPI 속성을 살펴볼 때 대표적인 속성은 다음과 같습니다.

- `PidTagClientSubmitTime`: 클라이언트가 메시지를 제출한 UTC 시각입니다.
- `PidTagConversationIndex`: 대화 스레드에서 메시지의 상대적 위치입니다.
- `PidTagEntryId`: 메시지 개체의 식별자입니다.
- `PidTagMessageFlags`: 제출됨, 읽음, 읽지 않음 또는 첨부 파일 포함 여부와 같은 상태 플래그입니다.
- `PidTagLastVerbExecuted`: 열기, 답장 또는 전달 등 메시지에 대해 기록된 마지막 작업입니다.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Outlook 데이터 파일의 위치는 버전과 계정 유형에 따라 다릅니다. Microsoft에서 안내하는 PST/OST 파일의 일반적인 위치는 다음과 같습니다.

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

레지스트리 경로 `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook`에서 Outlook 프로필과 관련 데이터 파일 구성을 확인할 수 있습니다.

PST 파일에는 메시지, 연락처, 일정 데이터 및 기타 Outlook 항목이 포함될 수 있습니다. 복사본을 [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html)로 살펴볼 수 있습니다.<sup>[[25]](#references)[[67]](#references)</sup>

![Windows 메일 앱 - Microsoft Outlook: Kernel PST Viewer 도구를 사용하여 PST 파일을 열 수 있습니다](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST 파일

**OST 파일**은 Exchange 또는 Microsoft 365 계정의 로컬 캐시입니다. 캐시된 Exchange 모드는 POP 또는 IMAP 계정에는 적용되지 않습니다. 오프라인 기간은 설정할 수 있으며 기본값은 흔히 12개월입니다. PST/OST 크기 제한은 별도로 설정할 수 있습니다. OST 파일을 보려면 [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html)를 사용할 수 있습니다.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>첨부 파일 복구

손실된 첨부 파일은 다음 위치에서 복구할 수 있습니다.

- 이전 Outlook/IE 구성: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- 최신 Outlook/IE11 구성: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX 파일

**Thunderbird**는 프로필 데이터를 `%APPDATA%\Thunderbird\Profiles`에 저장합니다. 메일 폴더는 일반적으로 계정별 `Mail` 또는 `ImapMail` 디렉터리 아래에 확장자가 없는 mbox 파일을 사용합니다.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>이미지 미리보기

- **Windows XP**: 미리보기 이미지는 일반적으로 폴더별 `thumbs.db` 파일에 저장되었습니다.
- **네트워크 폴더**: 관련 미리보기 동작이 활성화되어 있으면 UNC 폴더에 `thumbs.db` 파일이 생성될 수 있습니다. 모든 Windows 버전이나 정책에서 해당 파일이 생성된다고 가정하지 마세요.
- **Windows Vista 및 최신 버전**: 시스템 미리보기 이미지 캐시는 `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`에 중앙 집중식으로 저장되며, **thumbcache_xxx.db**와 같은 파일이 있습니다. [**Thumbsviewer**](https://thumbsviewer.github.io)는 기존 `Thumbs.db` 파일을 분석할 수 있고, [**ThumbCache Viewer**](https://thumbcacheviewer.github.io)는 최신 미리보기 이미지 캐시 데이터베이스를 분석할 수 있습니다.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Windows 레지스트리 정보

시스템 및 사용자 구성 데이터를 저장하는 Windows 레지스트리는 다음 위치의 하이브 파일에 들어 있습니다.

- 다양한 `HKEY_LOCAL_MACHINE` 하위 키를 뒷받침하는 컴퓨터 하이브는 `%WINDIR%\System32\Config`에 있습니다.
- 사용자의 `HKEY_CURRENT_USER` 하이브는 `%USERPROFILE%\NTUSER.DAT`에 있습니다.
- 일부 이전 Windows 설치에는 `%WINDIR%\System32\Config\RegBack\`에 복사본이 있습니다. Windows 10 버전 1803 이상에서는 주기적인 백업을 활성화하지 않으면 이 디렉터리에 파일이 자동으로 저장되지 않습니다.<sup>[[34]](#references)[[35]](#references)</sup>
- 최신 Windows에서는 사용자별 셸 및 클래스 등록 데이터도 일반적으로 `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`에 저장됩니다.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>도구

레지스트리 하이브를 분석하는 데 유용한 도구가 있습니다. 도구의 출력을 신뢰하기 전에 각 도구에서 지원하는 하이브 형식과 버전을 확인하세요.

- **레지스트리 편집기**: Windows에 기본 설치되어 있습니다. 현재 세션의 Windows 레지스트리를 탐색할 수 있는 GUI입니다.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): 레지스트리 파일을 불러와 GUI로 탐색할 수 있습니다. 또한 흥미로운 정보가 있는 키를 강조 표시하는 북마크 기능도 포함되어 있습니다.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): 이 도구에도 불러온 레지스트리를 탐색할 수 있는 GUI가 있으며, 불러온 레지스트리에서 흥미로운 정보를 강조 표시하는 플러그인도 포함되어 있습니다.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): 불러온 레지스트리 하이브에서 정보를 추출할 수 있는 또 다른 GUI 애플리케이션입니다.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>삭제된 요소 복구

삭제된 하이브 셀은 해당 공간이 재사용될 때까지 남아 있을 수 있지만, 복구 여부는 하이브 상태와 파서에 따라 달라집니다. 복구된 삭제 키는 확정된 기록이 아니라 검증이 필요한 증거로 취급하세요.

### <span class="translation-source-anchor" id="last-write-time"></span>마지막 쓰기 시간

레지스트리 키에는 마지막 쓰기 타임스탬프가 있습니다. Windows는 키 자체 또는 키의 값 항목에 대해 이를 표시하므로, 값에 독립적인 수정 타임스탬프가 반드시 있는 것은 아닙니다.<sup>[[69]](#references)</sup>

### SAM

**SAM** 하이브에는 로컬 사용자 및 그룹 계정 데이터가 들어 있으며, 여기에는 시스템 부팅 키 자료로 보호되는 암호 해시가 포함됩니다.<sup>[[38]](#references)[[39]](#references)</sup>

`SAM\Domains\Account\Users`에서 계정 식별자와 일부 로그온 및 정책 필드를 확인할 수 있습니다. 오프라인에서 해시를 추출하려면 관련 부팅 키 자료를 복구할 수 있도록 `SYSTEM` 하이브도 필요합니다.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Windows 레지스트리의 주요 항목


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>실행된 프로그램

### <span class="translation-source-anchor" id="basic-windows-processes"></span>기본 Windows 프로세스

일반적인 Windows 프로세스에 관한 기존 [게시물](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)을 추가 자료로 참고하세요. 프로세스 동작에 관한 주장은 최신 Windows 문서 및 로컬 증거를 통해 대조 확인하세요.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Windows 최근 앱

이 항목을 제공하는 Windows 10 버전에서는 `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`에 애플리케이션별 하위 키가 있으며, 여기에는 마지막 사용 시간 및 실행 횟수와 같은 필드가 포함됩니다. 이 아티팩트는 이후 릴리스에서 제거되었으므로 대상 빌드를 확인하세요.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM(백그라운드 활동 관리자)

백그라운드 활동 관리자를 제공하는 시스템에서는 `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` 경로 또는 최신 `...\bam\State\UserSettings\{SID}` 경로를 살펴보세요. 값은 사용자 SID를 기준으로 저장되며, 추적된 실행 파일 경로와 FILETIME 형식의 실행 데이터를 포함할 수 있습니다. 이 아티팩트는 버전에 따라 달라지므로 다른 증거와 대조 확인해야 합니다.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Windows 프리페치

프리페치는 리소스와 실행 메타데이터를 캐시하여 프로그램을 더 빠르게 시작할 수 있도록 합니다.

프리페치 파일은 `.pf` 파일로 `C:\Windows\Prefetch`에 저장됩니다. 형식, 보존 기간 및 파일 수 제한은 Windows 버전에 따라 다릅니다. Microsoft 문서에 따르면 Windows 8 이상에서는 최근 실행 시간 8개와 최대 1024개 파일이 보존되므로, 과거의 고정 제한 요약을 일반화해서는 안 됩니다.<sup>[[13]](#references)</sup>

파일 이름은 일반적으로 `{program_name}-{hash}.pf` 형식을 사용하며, 해시는 경로 및 인수와 같은 실행 컨텍스트에서 파생됩니다. Windows 10 이상에서는 파일이 압축될 수 있습니다. 파일이 존재한다는 사실은 유용한 실행 증거이지만, 그 자체만으로 사용자의 실행을 입증하지는 않으므로 다른 아티팩트와 함께 대조해야 합니다.<sup>[[13]](#references)</sup>

이 파일을 살펴보려면 [**PECmd.exe**](https://github.com/EricZimmerman/PECmd)를 사용할 수 있습니다. 이 도구는 디렉터리 구문 분석, CSV/HTML 출력, 그리고 해당하는 Windows 10 프리페치 파일의 압축 해제 기능을 문서화하고 있습니다.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM(백그라운드 활동 관리자) - Windows 프리페치: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>Superfetch

**Superfetch/SysMain**은 사용 이력 패턴을 활용해 로딩을 개선하여 Prefetch를 보완합니다. 이를 생성하는 시스템에서는 데이터베이스 파일이 일반적으로 `C:\Windows\Prefetch\Ag*.db`에 있으며, 형식과 존재 여부는 버전에 따라 다릅니다.<sup>[[41]](#references)</sup>

이러한 데이터베이스에는 애플리케이션 이름, 사용 횟수, 액세스한 파일 또는 볼륨, 경로 및 시간 범위가 포함될 수 있지만, 정확한 실행 로그로 간주해서는 안 됩니다.<sup>[[41]](#references)</sup>

기존 [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) 링크는 가능한 파서로 유지되어 있습니다. 사용하기 전에 도구 설명서에서 현재 이용 가능 여부와 지원되는 출력 형식을 확인하세요.

### SRUM

**시스템 리소스 사용 모니터** (SRUM)는 애플리케이션과 사용자의 리소스 사용량을 기록합니다. Windows 8에서 도입되었으며 ESE 데이터베이스 `C:\Windows\System32\sru\SRUDB.dat`에 데이터를 저장합니다.<sup>[[13]](#references)</sup>

다음 정보를 제공합니다.

- AppID 및 경로
- 기록과 연결된 사용자/SID
- 전송 바이트
- 수신 바이트
- 네트워크 인터페이스
- 연결 지속 시간
- 프로세스 지속 시간

수집 주기와 보존 기간은 구현 방식에 따라 다릅니다. 모든 기록이 정확히 60분 동안의 실행 구간을 나타낸다고 가정하지 마세요.<sup>[[13]](#references)</sup>

현재 도구 버전에 문서화된 옵션을 사용하여 [**srum_dump**](https://github.com/MarkBaggett/srum-dump)로 데이터를 추출하고 검토할 수 있습니다.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### <span class="translation-source-anchor" id="appcompatcache-shimcache"></span>AppCompatCache(ShimCache)

**AppCompatCache**라고도 하는 **ShimCache**는 Windows 애플리케이션 호환성 인프라의 일부로, 호환성 판단을 위해 파일 메타데이터를 기록합니다. 하이브 경로, 레코드 형식, 보존 용량 및 필드는 Windows 릴리스에 따라 다릅니다. 최신 Windows에서 ShimCache만으로는 사용자가 파일을 실행했다는 사실을 입증할 수 없습니다. 관련 `SYSTEM` 하이브를 [**AppCompatCacheParser** 도구](https://github.com/EricZimmerman/AppCompatCacheParser)로 구문 분석하고, 그 결과를 실행 아티팩트와 대조 확인하세요.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache(ShimCache): 저장된 정보를 구문 분석하려면 AppCompatCacheParser 도구를 사용하는 것이 좋습니다](<../../../images/image (75).png>)

### Amcache

**Amcache.hve** 파일은 Windows에서 확인한 애플리케이션과 파일의 목록을 담은 레지스트리 하이브입니다. 일반적으로 `C:\Windows\AppCompat\Programs\Amcache.hve`에 있습니다.

연결되거나 연결되지 않은 파일 항목, 경로 및 SHA1 값이 포함될 수 있지만, 이 파일이 있다는 사실은 목록화의 증거일 뿐이며 그 자체로 프로세스가 실행되었음을 입증하지는 않습니다.<sup>[[13]](#references)[[44]](#references)</sup>

**Amcache.hve**를 추출하고 분석하려면 [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser) 도구를 사용합니다. 이 명령은 하이브를 파싱하고 CSV 출력을 기록합니다.<sup>[[44]](#references)</sup>

예:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

생성된 CSV 파일 중 `Amcache_Unassociated file entries`는 인식된 프로그램과 연결되지 않은 파일을 조사할 때 유용할 수 있습니다.<sup>[[44]](#references)</sup>

### RecentFileCache

Windows 7 시스템에서 `C:\Windows\AppCompat\Programs\RecentFileCache.bcf`에는 최근에 관찰된 바이너리에 관한 정보가 포함될 수 있습니다. 사용 가능 여부와 의미는 버전에 따라 다릅니다.

[**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser)를 사용해 파일을 파싱할 수 있습니다.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>예약된 작업

현대적인 작업의 증거는 `C:\Windows\System32\Tasks`에서, 레거시 작업의 증거는 `C:\Windows\Tasks`의 `.job` 파일에서 찾을 수 있습니다. OS에 맞는 작업 정의 형식을 확인하세요.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>서비스

서비스 제어 관리자 데이터베이스는 `SYSTEM\CurrentControlSet\Services`에 있습니다(오프라인 SYSTEM 하이브의 경우 해당하는 컨트롤 세트 키를 확인). 여기에는 실행 파일 경로와 시작 유형 같은 서비스 및 드라이버 구성이 포함됩니다.<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Windows 스토어**

설치된 Windows Store 앱은 `\ProgramData\Microsoft\Windows\AppRepository\` 아래에 나타날 수 있으며, 여기에는 데이터베이스 **`StateRepository-Machine.srd`** 도 포함됩니다. 스키마와 경로는 Windows 릴리스에 따라 다릅니다.<sup>[[71]](#references)</sup>

데이터베이스에는 앱 식별자, 패키지 번호, 표시 이름이 포함될 수 있습니다. 식별자의 누락만으로 앱이 제거되었다고 단정할 수는 없습니다. 패키지 및 레지스트리 상태를 함께 확인하세요.

패키지 등록 정보는 `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` 아래에도 나타날 수 있습니다. Microsoft는 제거된 사전 설치 앱에 대해 버전에 따라 `Deprovisioned` 하위 키가 있다고 문서화하고 있습니다. 모든 빌드에 `Deleted` 하위 키가 있다고 가정하지 마세요.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Windows 이벤트

공급자에 따라 Windows 이벤트에는 다음 정보가 포함될 수 있습니다.

- 발생한 일
- 이벤트 스키마와 호스트의 시간 맥락을 고려해 해석해야 하는 `TimeCreated` 타임스탬프
- 관련 사용자
- 관련 호스트(호스트 이름, IP)
- 접근한 자산(파일, 폴더, 프린터 또는 서비스).<sup>[[49]](#references)</sup>

Windows Vista 이전에는 이벤트 로그가 일반적으로 `C:\Windows\System32\config` 아래의 레거시 바이너리 형식을 사용했습니다. Vista 이후 버전은 보통 `C:\Windows\System32\winevt\Logs` 아래에서 Windows 이벤트 로그 형식을 사용하며, `.evtx` 파일에 XML로 렌더링된 이벤트 데이터가 들어 있습니다.<sup>[[46]](#references)[[47]](#references)</sup>

SYSTEM 레지스트리는 채널 구성을 **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** 에 저장하며, 여기에는 구성된 파일 경로와 보존 설정이 포함됩니다.<sup>[[47]](#references)</sup>

Windows 이벤트 뷰어(**`eventvwr.msc`**) 또는 [**Event Log Explorer**](https://eventlogxp.com) 같은 도구를 사용해 볼 수 있으며, [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md)를 사용할 수도 있습니다.<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Windows 보안 이벤트 로깅 이해하기

Vista 이상에서는 보안 채널이 일반적으로 `C:\Windows\System32\winevt\Logs\Security.evtx`에 저장됩니다. 최대 크기와 보존 정책은 구성할 수 있습니다. 순환 로깅을 사용하는 경우 파일이 한도에 도달하면 오래된 레코드를 덮어쓸 수 있습니다. 관련 감사가 활성화된 경우 채널은 인증, 로그오프, 권한, 감사 정책 및 개체 액세스 이벤트를 기록할 수 있습니다.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>사용자 인증 관련 주요 이벤트 ID:

- **이벤트 ID 4624**: 계정 로그온에 성공했습니다.<sup>[[50]](#references)</sup>
- **이벤트 ID 4625**: 계정 로그온에 실패했습니다.<sup>[[51]](#references)</sup>
- **이벤트 ID 4634**: 로그온 세션이 종료되었습니다.<sup>[[52]](#references)</sup>
- **이벤트 ID 4647**: 사용자가 로그오프를 시작했습니다.<sup>[[53]](#references)</sup>
- **이벤트 ID 4672**: 새 로그온에 특수 권한이 할당되었습니다. 시스템 및 관리자 계정에서 흔히 발생하므로, 이것만으로 악의적인 활동의 증거가 되지는 않습니다.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624, 4625, 4634 및 4647에 흔히 기록되는 로그온 유형:

- **대화형(2)**: 로컬에서 대화형으로 로그온합니다.
- **네트워크(3)**: 공유 리소스에 액세스합니다.
- **배치(4)**: 배치 프로세스 로그온입니다.
- **서비스(5)**: 서비스 로그온입니다.
- **잠금 해제(7)**: 워크스테이션 잠금을 해제합니다.
- **NetworkCleartext(8)**: 인증 패키지에 자격 증명을 일반 텍스트로 제공하는 네트워크 로그온입니다.
- **NewCredentials(9)**: 아웃바운드 연결에 제공된 대체 자격 증명을 사용하는 로그온입니다.
- **RemoteInteractive(10)**: 원격 데스크톱 또는 터미널 서비스 로그온입니다.
- **CachedInteractive(11)**: 캐시된 도메인 자격 증명을 사용한 대화형 로그온입니다.
- **CachedRemoteInteractive(12)**: 캐시된 원격 대화형 로그온입니다.
- **CachedUnlock(13)**: 캐시된 자격 증명을 사용한 잠금 해제입니다.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>이벤트 ID 4625의 상태 및 하위 상태 코드:

- **0xC0000064**: 해당 사용자가 없습니다.
- **0xC000006A**: 사용자 이름은 맞지만 암호가 틀립니다.
- **0xC0000234**: 계정이 잠겼습니다.
- **0xC0000072**: 계정이 비활성화되었습니다.
- **0xC000006F**: 허용된 시간 외에 로그온했습니다.
- **0xC0000070**: 워크스테이션 제한을 위반했습니다.
- **0xC0000193**: 계정이 만료되었습니다.
- **0xC0000071**: 암호가 만료되었습니다.
- **0xC0000133**: 클라이언트와 서버의 시간 차이가 너무 큽니다.
- **0xC0000224**: 계정 암호를 변경해야 합니다.
- **0xC0000225**: `STATUS_NOT_FOUND`; 이 코드만으로는 시스템 버그나 공격 여부를 판단할 수 없습니다.
- **0xC000015B**: 요청한 로그온 유형이 해당 계정에 허용되지 않습니다.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>이벤트 ID 4616:

- **시간 변경**: 시스템 시간이 변경되었습니다. 많은 이벤트는 일반적인 시간 서비스 보정을 반영하므로, 이를 조작으로 간주하기 전에 행위자와 시간 원본을 대조하세요.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>이벤트 ID 12, 13, 1074, 6005, 6006, 6008 및 6009:

- **전원 및 서비스 관련 정보**: 이벤트 12는 OS 시작을 기록하고, 13은 OS 종료를 기록하며, 1074는 계획된 종료 또는 다시 시작을 기록하고, 6008은 예기치 않은 종료를 나타내며, 6009는 부팅 시 Windows 버전을 기록합니다. 이벤트 6005와 6006은 각각 이벤트 로그 서비스의 시작과 중지를 나타냅니다. 이 이벤트만으로 OS의 시작과 종료를 입증할 수는 없습니다.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>이벤트 ID 1102:

- **로그 삭제**: 이벤트 1102는 보안 감사 로그가 지워졌음을 기록합니다. 이 이벤트만으로 의도를 단정하지 말고 행위자와 전후 이벤트를 조사하세요.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USB 장치 추적을 위한 이벤트 ID:

- **20001 / 20003**: 최초 사용 또는 설치 활동을 파악하는 데 도움이 될 수 있는 `UserPnp` 장치 설치 이벤트입니다.
- **10000 / 10100**: 장치 활동과 함께 발생할 수 있는 `DriverFrameworks-UserMode` 이벤트입니다.
- **이벤트 ID 112**: 삽입 관련 타임스탬프를 확인하는 데 도움이 될 수 있는 `DeviceSetupManager/Admin` 활동입니다.
- 공급자, 채널 및 이벤트의 의미는 Windows 버전에 따라 다릅니다. 의미를 부여하기 전에 공급자 이름과 이벤트 페이로드를 살펴보세요.<sup>[[59]](#references)</sup>

로그온 유형과 관련 자격 증명 자료에 대한 실용적인 예시는 [Altered Security의 상세 가이드](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)를 참조하세요.<sup>[[60]](#references)</sup>

로그온 유형, 상태, 하위 상태, 원본 주소, 프로세스 필드 등의 이벤트 세부 정보는 이벤트 ID 4625를 파악하는 데 도움이 됩니다. 상태 코드나 반복되는 실패 패턴은 조사 단서이지 결론이 아닙니다.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows 이벤트 복구

이벤트 로그는 대개 순환 방식으로 기록되므로, 로거가 덮어쓴 레코드는 복구할 수 없을 수 있습니다. 실행 중인 시스템과 상호작용하기 전에 포렌식 이미지나 작업용 사본을 보존하세요. **Bulk_extractor**와 같은 검증된 파서 또는 카버는 도구 버전이 대상 `.evtx` 데이터를 지원하는지 확인한 후에만 사용하고, 이벤트를 복구하려는 목적으로만 실행 중인 시스템의 플러그를 뽑지 마세요.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Windows 이벤트를 통한 일반적인 공격 식별

실용적인 이벤트 ID 참조 자료는 기존 [Red Team Recipe](https://redteamrecipe.com/event-codes/) 링크를 확인하고, 예시를 위의 공급자 문서와 대조해 검증하세요.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>무차별 대입 공격

반복되는 이벤트 ID 4625 로그인 실패를 이후의 4624 성공, 로그온 유형, 상태, 출처 및 계정 정보와 연관 지어 분석하세요. 이 시퀀스는 조사 지표이지 공격의 증거가 아닙니다.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>시간 변경

이벤트 ID 4616은 시스템 시간 변경을 기록하며, 이로 인해 타임라인 분석이 복잡해질 수 있습니다. 시간 서비스 및 호스트 증거와 대조하세요.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB 장치 추적

USB 이벤트 ID는 공급자별로 다릅니다. `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100, `DeviceSetupManager/Admin` 112를 SetupAPI 및 레지스트리 아티팩트와 연관 지어 분석하세요.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>시스템 전원 이벤트

운영 체제 시작, 종료, 재시작 및 예기치 않은 전원 상태를 파악하려면 12/13/1074/6008/6009를 사용하세요. 6005/6006은 이벤트 로그 서비스의 시작/중지를 나타냅니다.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>로그 삭제

보안 이벤트 ID 1102는 보안 감사 로그가 지워졌음을 기록합니다. 이를 담당 계정 및 프로세스와 연관 지어 분석해야 합니다.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Windows 플러그 앤 플레이 정리](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - 일반적인 Windows 프로세스 조사](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Windows 10 알림의 디지털 포렌식 관점](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Eric Zimmerman 포렌식 도구](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier 및 대체 데이터 스트림](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [볼륨 섀도 복사본 서비스](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [VSS에서 레지스트리 백업 및 복원 작업](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [백업 및 복원용 레지스트리 키](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [자동 복구 위치에서 발생하는 Word 성능 문제](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [사고 대응 안내서](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: 셸 링크 바이너리 파일 형식](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTP 포렌식: 데이터 유출 아티팩트 식별](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [SetupAPI 장치 설치 로그 항목](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID 및 관련 형식](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Outlook 데이터 파일 찾기 및 전송](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [캐시된 Exchange 모드 켜기](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [일부 항목만 동기화됨](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Outlook 데이터 파일의 크기 제한 구성](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [프로필 - Thunderbird에서 사용자 데이터를 저장하는 위치](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbird 계정 설정 및 mbox 디렉터리](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCache 인터페이스](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [썸네일 뷰어](https://thumbsviewer.github.io)
- [33] [썸네일 캐시 뷰어](https://thumbcacheviewer.github.io)
- [34] [레지스트리 하이브](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [RegBack에 백업되지 않은 시스템 레지스트리](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Windows 레지스트리 복구](https://www.mitec.cz/wrr.html)
- [38] [원격으로 레지스트리 편집하기](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [암호 기술 개요](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetch 증거](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [이벤트 로그 파일 형식](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Eventlog 레지스트리 키](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [TimeCreated 이벤트 속성](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [이벤트 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [이벤트 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [이벤트 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [이벤트 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [이벤트 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: NTSTATUS 값](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [이벤트 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [시스템 이벤트 로그를 사용하여 예기치 않은 재부팅 문제 해결](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [진행 중인 종료 문제 해결](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Windows 10 USB 저장 장치 포렌식](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [놀라운 Windows 로그온 유형](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [이벤트 로그 탐색기](https://eventlogxp.com)
- [62] [이벤트 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [백그라운드 활동 조정자](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [레지스트리 - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [빠른 인쇄로 Outlook 데스크톱의 PDF 첨부 파일 인쇄가 중지됨](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Windows 레지스트리 파일](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Kernel PST 뷰어](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Kernel OST 뷰어](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [업데이트 중 제거한 앱이 다시 설치되지 않도록 하기](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: FTK 및 레지스트리 뷰어 테스트 결과](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [설치된 서비스 데이터베이스](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [작업](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [작업 스케줄러 서비스를 사용할 수 없음 오류로 예약된 작업이 실패함](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Windows 메일 데이터베이스 탐색](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: 인터넷 메시지 형식](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Windows 클라이언트용 Recall 관리](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [Windows 메모장 창이 정말 비어 있을까요?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [메모장 상태 라이브러리 및 WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Windows 아티팩트 탐색: 메모장 파일](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Windows 메모장의 Markdown 지원](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
