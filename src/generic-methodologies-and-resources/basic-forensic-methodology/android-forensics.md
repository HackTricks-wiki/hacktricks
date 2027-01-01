# <span class="translation-source-anchor" id="android-forensics"></span>Android 포렌식

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>잠긴 기기

기기의 상태를 보존하고 모든 조치를 기록하는 획득 방법을 우선적으로 선택합니다. 기기가 잠겨 있다면 사용할 수 있는 옵션은 모델, Android 버전, 패치 수준, 압수 전에 접근이 설정되었는지 여부에 따라 달라집니다. NIST는 기기와 조사 권한에 따라 방법을 선택할 것을 권장합니다.<sup>[[1]](#references)</sup>

- USB 디버깅이 활성화되어 있는지, 획득 워크스테이션이 이미 승인되었는지 확인합니다. ADB에 접근하려면 일반적으로 사용자가 기기의 잠금을 해제하고 워크스테이션의 RSA 키를 승인해야 합니다.<sup>[[3]](#references)</sup>
- 관련 법률 및 절차 규정에 따라 생체 인증을 사용할 수 있는지 고려합니다.
- **얼룩 공격**으로 화면에 남은 자국에서 그래픽 잠금 패턴을 알아낼 수 있지만, 이후의 터치나 화면 청소로 신뢰도가 낮아집니다.<sup>[[2]](#references)</sup>
- 승인된 도구가 해당 기기와 소프트웨어 빌드를 정확히 지원한다면 PIN, 비밀번호 또는 패턴 복구나 무차별 대입을 시도할 수 있습니다. 하드웨어 기반 자격 증명 확인, 재시도 지연 및 초기화 정책은 기기마다 다르므로, Android 기기가 지원된다는 증거 대신 iPhone 기법이나 결과를 적용해서는 안 됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>데이터 획득

구형 기기에서는 레거시 [ADB 백업](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup)으로 `.backup` 파일을 생성할 수 있으며, Android Backup Extractor로 압축을 풀 수 있습니다:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

이 방법으로 모든 앱의 데이터가 수집된다고 가정하지 마세요. ADB는 해당 명령을 더 이상 사용하지 않는 것으로 표시하며, Android 12에서는 앱이 디버그 가능 상태가 아닌 한 API 수준 31 이상을 대상으로 하는 앱의 데이터를 제외합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>루트 또는 물리적 디버그 접근

실행 중인 기기에서 루트 접근 권한이 있으면 먼저 파티션과 마운트를 목록으로 확인합니다. 아래 명령은 물리적 JTAG 획득에 직접 적용되지 않습니다. 올바른 블록 장치는 하드웨어에 따라 다르므로 항상 `mmcblk0`이라고 가정하지 마세요. 확인된 원본만 별도의 저장 장치에 이미징합니다:<sup>[[1]](#references)</sup>

JTAG 획득은 기기의 하드웨어 테스트 접근 인터페이스와 호환되는 획득 장비를 사용해 접근 가능한 메모리를 읽는 방식입니다. 핀 배치, 칩셋 지원, 기기 상태, 휘발성 및 비휘발성 대상의 구분은 기기마다 다릅니다. 하드웨어 경로를 기록하고 해당 모델에 대해 검증된 절차를 사용하세요.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

예를 들어 파티션 목록을 통해 `/dev/block/mmcblk0`이 전체 플래시 장치임을 확인했고 대상에 충분한 공간이 있다면, 원래 획득 명령은 다음과 같습니다:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

여기서 `df /data`는 `/data`를 마운트된 파일 시스템과 연결하는 데 도움이 됩니다. 이것만으로 `mmcblk0`이 올바른 전체 장치 원본이거나 `4096`이 유일하게 유효한 `dd` 블록 크기임을 입증하는 것은 아닙니다.

결과의 해시를 계산하고 정확한 명령, 기기 식별자, 시각 및 획득 중 발생한 변경 사항을 기록합니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>메모리

LiME은 Linux 및 일부 Android 기기에서 물리 메모리를 획득할 수 있지만, 대상 커널에 맞춰 커널 모듈을 빌드하고 충분한 권한으로 로드해야 합니다. 모듈 서명, 커널 잠금 및 최신 Android의 보안 강화로 인해 모듈이 로드되지 않을 수 있습니다.<sup>[[5]](#references)</sup>

프로젝트의 Android 워크플로는 ADB를 사용해 해당 모듈을 전송하고, TCP 포트를 포워딩한 다음, 루트 셸에서 모듈을 로드하고 검사 호스트에서 스트림을 캡처합니다:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

대신 LiME을 사용해 `path=/sdcard/ram.lime`으로 기기 저장소에 기록할 수도 있지만, 이 경우 기기 저장소가 변경되고 충분한 여유 공간이 필요합니다. 이러한 부작용을 기록하고 획득한 이미지를 해시하세요.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

책의 메모리 이미지 분석 및 크래시 덤프 관련 시작 지점은 [메모리 덤프 분석](memory-dump-analysis/README.md#choose-by-evidence-or-task)을 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [NIST SP 800-101 Rev. 1 - 모바일 기기 포렌식 지침](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - 스마트폰 터치스크린에 대한 스머지 공격](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android 개발자 - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android 개발자 - Android 12 ADB 백업 제한](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Linux 메모리 추출기(LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Android 백업 추출기](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
