# <span class="translation-source-anchor" id="delivery-receipt-side-channel-attacks-in-e2ee-messengers"></span>E2EE 메신저의 전송 확인 영수증 사이드 채널 공격

{{#include ../banners/hacktricks-training.md}}

최신 종단 간 암호화(E2EE) 메신저에서는 클라이언트가 암호문이 언제 복호화되었는지 알아야 래칫 상태와 임시 키를 폐기할 수 있으므로 전송 확인 영수증이 필수입니다. 서버는 내용을 알 수 없는 데이터 블롭을 전달하므로, 수신자가 복호화에 성공한 뒤 기기 확인 표시(체크 표시 두 개)를 전송합니다. 공격자가 유발한 동작과 그에 대응하는 전송 확인 영수증 사이의 왕복 시간(RTT)을 측정하면 고해상도 타이밍 채널이 드러나 기기 상태와 온라인 여부가 유출되며, 은밀한 서비스 거부 공격에도 악용될 수 있습니다. 여러 기기에서 ‘클라이언트 팬아웃’ 방식으로 동작하는 환경에서는 등록된 모든 기기가 탐침 메시지를 복호화하고 각자 영수증을 반환하므로 정보 유출이 증폭됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="delivery-receipt-sources-vs-user-visible-signals"></span>전송 확인 영수증의 출처와 사용자에게 보이는 신호

피해자에게 UI 흔적을 남기지 않으면서 항상 전송 확인 영수증을 보내는 메시지 유형을 선택하세요. 아래 표는 실증적으로 확인된 동작을 요약합니다.<sup>[[1]](#references)</sup>

| 메신저 | 동작 | 전송 확인 영수증 | 피해자 알림 | 참고 |
|-----------|--------|------------------|---------------------|-------|
| **왓츠앱** | 문자 메시지 | ● | ● | 항상 알림이 표시됨 → 상태를 초기화할 때만 유용합니다. |
| | 반응 | ● | ◐ (피해자의 메시지에 반응할 때만) | 자신의 메시지에 대한 반응과 반응 취소는 조용히 처리됩니다. |
| | 수정 | ● | 플랫폼에 따라 알림 없는 푸시 전송 | 수정 가능 시간은 약 20분이며, 시간이 지난 뒤에도 확인 응답은 전송됩니다. |
| | 모두에게서 삭제 | ● | ○ | UI에서는 약 60시간 동안 허용되지만, 이후 패킷에도 확인 응답이 전송됩니다. |
| **시그널** | 문자 메시지 | ● | ● | WhatsApp과 동일한 제한 사항. |
| | 반응 | ● | ◐ | 자기 반응은 상대방에게 보이지 않습니다. |
| | Edit/Delete | ● | ○ | 서버는 약 48시간의 기간을 적용하고 최대 10회까지 수정을 허용하지만, 늦게 도착한 패킷에도 여전히 확인 응답을 보냅니다. |
| **Threema** | 문자 메시지 | ● | ● | 여러 기기의 수신 확인이 통합되므로, 프로브당 RTT 하나만 표시됩니다. |

범례: ● = 항상, ◐ = 조건부, ○ = 없음. 플랫폼에 따라 달라지는 UI 동작은 본문에 표시했습니다. 필요한 경우 읽음 확인을 끌 수 있지만 WhatsApp이나 Signal에서는 전송 확인을 끌 수 없습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attacker-goals-and-models"></span>공격자의 목표와 모델

* **G1 – 기기 지문 식별:** 프로브마다 도착하는 수신 확인의 수를 세고, RTT를 군집화해 OS/클라이언트(Android와 iOS 또는 데스크톱)를 추론하며, 온라인/오프라인 전환을 감시합니다.
* **G2 – 행동 모니터링:** 고주파 RTT 시계열(약 1Hz가 안정적)을 분석해 화면 켜짐/꺼짐, 앱의 포그라운드/백그라운드 상태, 출퇴근 시간과 근무 시간 등을 추론합니다.
* **G3 – 리소스 고갈:** 끝없이 무음 프로브를 보내 피해자의 모든 기기에서 무선 통신과 CPU를 계속 활성화해 배터리와 데이터를 소모시키고 영상 통화 품질을 저하시킵니다.<sup>[[1]](#references)</sup>

악용 가능성을 설명하기에 충분한 위협 행위자는 두 종류입니다.<sup>[[1]](#references)</sup>

1. **소름 끼치는 지인:** 피해자와 이미 채팅을 공유하고 있으며, 자기 반응, 반응 제거, 또는 기존 메시지 ID와 연결된 반복적인 수정/삭제를 악용합니다.
2. **수상한 낯선 사람:** 버너 계정을 등록하고 로컬 대화에 존재하지 않았던 메시지 ID를 참조하는 반응을 보냅니다. WhatsApp과 Signal은 UI에서 상태 변경을 버리더라도 이를 복호화하고 확인 응답을 보내므로, 사전에 대화를 나눌 필요가 없습니다.

## <span class="translation-source-anchor" id="tooling-for-raw-protocol-access"></span>원시 프로토콜 접근을 위한 도구

UI 제약을 벗어나 지원되는 패킷을 만들고 정확한 타임스탬프를 기록할 수 있도록, 기반 E2EE 프로토콜을 충분히 노출하는 클라이언트를 사용합니다. 임의의 메시지 ID를 사용할 수 있는지는 구현별로 확인해야 합니다.

* **WhatsApp:** [whatsmeow](https://github.com/tulir/whatsmeow)(Go 기반 WhatsApp Web 멀티디바이스 API)는 전송 확인을 보내고 받는 방법을 문서화합니다. [Cobalt](https://github.com/Auties00/Cobalt)(비공식 Java/Kotlin Web 및 모바일 API)는 반응 추가, 수정, 삭제 등의 메시지 작업을 문서화합니다. 모든 내부 프레임이 노출된다고 가정하지 말고, 문서화된 API를 사용하세요.<sup>[[3]](#references)[[4]](#references)</sup>
* **Signal:** [signal-cli](https://github.com/AsamK/signal-cli)는 CLI, JSON-RPC, D-Bus 인터페이스를 제공합니다. [libsignal-service-java](https://github.com/signalapp/libsignal-service-java)는 Signal과 통신하기 위한 Java 라이브러리입니다.<sup>[[5]](#references)[[7]](#references)</sup> 현재 `signal-cli` 구문에서는 `sendReaction RECIPIENT --target-author --target-timestamp`를 사용합니다. 프로토콜 업데이트가 계속 처리되도록 `receive` 또는 `daemon`을 실행 상태로 유지하세요.<sup>[[6]](#references)</sup> 자기 반응 전환 예시:
  ```bash
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --emoji "👍"
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --remove
  ```
* **Threema:** Careless Whisper 논문의 측정 결과, 배달 확인 응답은 기기 간에 동기화되므로 다중 기기 환경에서도 메시지당 확인 응답은 하나만 노출됩니다.<sup>[[1]](#references)</sup>
* **바로 사용할 수 있는 PoC:** [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)는 WhatsApp/Signal 백엔드를 제공하며, 기본적으로 알림 없이 삭제를 탐지하고 `active`와 `standby`를 롤링 중앙값 임계값(`RTT < 0.9 * median`)으로 구분합니다.<sup>[[8]](#references)</sup> [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python)은 WhatsApp에 초점을 둔 더 가벼운 CLI로, `--delay`, `--concurrent`, CSV/Prometheus 내보내기 기능과 Grafana에 적합한 출력을 제공합니다.<sup>[[9]](#references)</sup> 두 도구 모두 프로토콜 참고 자료가 아니라 정찰 보조 도구로 보세요. 중요한 점은 원시 클라이언트에 접근할 수 있으면 코드가 얼마나 적게 필요한가입니다.

맞춤형 도구를 사용할 수 없을 때는 공식 클라이언트나 브라우저 개발자 도구를 이용해도 알림 없이 작업을 실행하고 암호화된 트래픽의 타이밍을 확인할 수 있습니다. 원시 API를 사용하면 UI 지연을 없애고 유효하지 않은 작업도 전송할 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="creepy-companion-silent-sampling-loop"></span>수상한 동반자: 알림 없는 반복 샘플링

1. 채팅에서 자신이 작성한 과거 메시지 아무거나 선택해 피해자에게 표시되는 ‘반응’ 풍선이 바뀌지 않게 합니다.
2. 표시되는 이모지와 빈 반응 페이로드(WhatsApp protobuf에서는 `""`, signal-cli에서는 `--remove`로 인코딩됨)를 번갈아 전송합니다. 피해자 UI에는 변화가 없지만, 전송할 때마다 기기 확인 응답이 발생합니다.
3. 전송 시각과 각 배달 확인 응답이 도착한 시각을 기록합니다. 다음과 같은 1Hz 반복 작업을 실행하면 기기별 RTT 기록을 무기한 수집할 수 있습니다.
   ```python
   while True:
       send_reaction(msg_id, "👍")
       log_receipts()
       send_reaction(msg_id, "")  # removal
       log_receipts()
       time.sleep(0.5)
   ```
4. WhatsApp/Signal은 반응 업데이트를 무제한으로 허용하므로, 공격자는 새로운 채팅 내용을 게시하거나 수정 가능 시간 제한을 걱정할 필요가 없습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="spooky-stranger-probing-arbitrary-phone-numbers"></span>낯선 이의 괴롭힘: 임의의 전화번호 탐색

1. 새 WhatsApp/Signal 계정을 등록하고 대상 전화번호의 공개 ID 키를 가져옵니다(세션 설정 중 자동으로 수행됨).
2. 어느 쪽에서도 본 적 없는 임의의 `message_id`를 참조하는 반응 패킷을 만듭니다. 논문에 따르면 WhatsApp과 Signal 모두 이러한 반응을 받아들이고 배달 확인 응답도 생성합니다.<sup>[[1]](#references)</sup>
3. 대화 스레드가 없어도 패킷을 보냅니다. 피해자 기기는 이를 복호화하고 기본 메시지와 일치하는 항목을 찾지 못해 상태 변경을 폐기하지만, 수신한 암호문에는 계속 확인 응답을 보내므로 기기 확인 응답이 공격자에게 전송됩니다.
4. 이전 대화나 눈에 보이는 알림 없이 RTT 시계열을 만들기 위해 계속 반복합니다.<sup>[[1]](#references)</sup>

먼저 어떤 번호가 등록되어 있는지 알아내거나 대규모로 기기 목록을 미리 확보해야 한다면, 임의의 E.164 번호 범위를 직접 추측하는 대신 [연락처 검색/등록 오라클](../pentesting-web/registration-vulnerabilities.md)과 연계하세요.

발표된 연락처 검색 연구는 이것이 실제 운영에서 중요한 이유를 보여 줍니다. 정확한 전화번호 접두사 표와 적당한 자원만으로도 연구진은 표적 탐색에 나서기 전에 미국 휴대전화 번호 중 WhatsApp에서는 약 `10%`, Signal에서는 `100%`를 조회할 수 있었습니다.<sup>[[11]](#references)</sup> 실제로는 먼저 활성 계정을 걸러 내면 실제로 패킷을 복호화할 번호에 알림 없는 탐색 예산을 집중할 수 있습니다. 활성 계정을 먼저 걸러 내면 실제로 패킷을 복호화할 번호에 알림 없는 탐색 예산을 집중할 수 있습니다.

최근 WhatsApp 버전에는 `Settings -> Privacy -> Advanced -> Block unknown account messages`도 있습니다.<sup>[[10]](#references)</sup> 이를 처리량 제한 기능으로 보세요. 추적기 문서에 따르면 WhatsApp은 알 수 없는 계정에서 대량으로 보낸 메시지를 차단하지만 임계값은 공개하지 않습니다. 따라서 탐색용 반응을 완전히 막지는 못합니다.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="recycling-edits-and-deletes-as-covert-triggers"></span>은밀한 트리거로 수정 및 삭제 재활용하기

* **반복 삭제:** 모두에게서 메시지를 한 번 삭제한 뒤에는 동일한 `message_id`를 참조하는 후속 삭제 패킷이 UI에 영향을 주지 않지만, 모든 기기는 여전히 이를 복호화하고 확인 응답을 보냅니다.
* **허용 시간 이후의 작업:** WhatsApp은 UI에서 삭제는 약 60시간, 수정은 약 20분의 시간 제한을 적용하고, Signal은 약 48시간을 적용합니다. 이 시간 제한이 지난 뒤 만들어진 프로토콜 메시지는 피해자 기기에서 알림 없이 무시되지만 확인 응답은 전송되므로, 공격자는 대화가 끝난 뒤에도 무기한 탐색할 수 있습니다.
* **유효하지 않은 페이로드:** 이 문서에 따르면 잘못된 메시지도 확인 응답을 받을 수 있습니다. 형식이 잘못된 본문이나 삭제된 ID에 대한 정확한 동작은 구현에 따라 다르므로, 이를 전제로 삼기 전에 테스트하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="multi-device-amplification--fingerprinting"></span>다중 기기 증폭 및 지문 식별

* WhatsApp과 Signal에서는 연결된 각 기기(휴대폰, 데스크톱 앱, 브라우저 연동 기기)가 프로브를 독립적으로 복호화하고 각자 확인 응답을 반환합니다. 프로브별 수신 확인 수를 세면 정확한 기기 수를 알아낼 수 있습니다.<sup>[[1]](#references)</sup>
* 기기가 오프라인이면 수신 확인이 대기열에 저장되었다가 다시 연결될 때 전송됩니다. 따라서 수신 확인이 끊기는 구간을 통해 온라인/오프라인 주기를 알아낼 수 있으며, 출퇴근 일정까지 드러날 수 있습니다(예: 이동 중에는 데스크톱 수신 확인이 중단됨).
* 운영체제, 모델, 클라이언트, 네트워크 상태가 타이밍에 영향을 미치므로 플랫폼과 환경에 따라 RTT 분포가 다릅니다. RTT를 군집화하면(예: 중앙값/분산 특성을 이용한 k-means) “Android 휴대폰”, “iOS 휴대폰”, “Electron 데스크톱” 등으로 분류할 수 있습니다.
* 발신자는 암호화하기 전에 수신자의 키 목록을 가져와야 하므로, 공격자는 새 기기가 페어링되는 시점도 관찰할 수 있습니다. 기기 수가 갑자기 늘거나 새로운 RTT 군집이 나타나면 이는 강력한 징후입니다.<sup>[[1]](#references)</sup>

**대기열에 저장된 수신 확인으로 지문 식별:** 대상 기기가 오프라인일 때 서로 다른 메시지 ID를 사용해 프로브를 여러 개 전송합니다. 기기가 다시 연결되면 반환된 전송 확인의 ID를 대조해 각각 따로 전송되는지 한 확인 응답에 묶이는지, 묶인 ID의 순서가 전송 순서를 유지하는지 아니면 뒤집히는지 확인합니다. 테스트한 클라이언트에서 WhatsApp Android/iOS는 전송 확인을 각각 반환한 반면, Web, Windows, macOS는 여러 확인을 묶었습니다. macOS에서는 묶인 순서가 뒤집혔습니다. Signal Desktop은 확인 응답을 묶었지만 모바일 클라이언트는 그렇지 않았습니다. 이를 이용하면 RTT 분포가 겹치더라도 다시 연결되는 클라이언트를 분류할 수 있습니다. 전송 확인과 읽음 확인을 혼동하지 마세요. 읽음 확인의 묶음 처리 규칙은 다릅니다.<sup>[[1]](#references)</sup>

메시지를 전송하지 않고 **서버 측 프리키 보충**을 확인하는 별도의 WhatsApp 프로브는 [프리키 번들 고갈 및 보충 사이드 채널](whatsapp-prekey-bundle-side-channel.md)을 참조하세요.

## <span class="translation-source-anchor" id="sampling-cadence-queueing-and-stacked-receipts"></span>샘플링 주기, 대기열 처리 및 확인 응답 묶음

* **WhatsApp의 버스트 처리 허용 범위:** 공개된 측정 결과에 따르면 WhatsApp은 서버 측에서 대기열 처리가 눈에 띄게 발생하지 않은 채 1초에 한 번의 프로브보다 빠른 `50 ms` 간격의 무음 반응 버스트를 허용했습니다. 이는 짧은 보정 버스트, 빠른 기기 수 파악 또는 드레인 공격의 신속한 단계적 확대에 유용합니다.
* **Signal의 장시간 대기열 처리:** Signal은 짧은 버스트는 허용했지만 초당 여러 프로브를 지속적으로 보내면 대기열 처리가 시작되었습니다. 장시간 모니터링할 때는 주기를 `1 Hz` 정도(또는 그보다 낮게)로 유지해 각 확인 응답이 밀린 항목을 처리한 결과가 아니라 현재 기기 상태를 반영하도록 하세요.
* **재연결 시 발생하는 현상:** 기기가 다시 온라인 상태가 되면 일부 클라이언트는 지연된 확인 응답을 묶어서 전송하거나 빠르게 한꺼번에 내보냅니다. 이러한 확인 응답 버스트는 독립적인 RTT 샘플이 아니라 상태 전환의 지표로 취급하세요. 그렇지 않으면 군집화 또는 `active`와 `idle` 분류기가 재연결 노이즈에 과적합됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="behaviour-inference-from-rtt-traces"></span>RTT 추적으로 행동 추론하기

1. 운영체제 스케줄링 효과를 포착하려면 초당 1회 이상 샘플링하세요. iOS에서 WhatsApp을 사용할 때 RTT가 1초 미만이면 화면 켜짐/포그라운드 상태와 강한 상관관계가 있으며, 1초를 넘으면 화면 꺼짐/백그라운드 조절과 상관관계가 높습니다.
2. 각 RTT를 "활성" 또는 "유휴"로 분류하는 간단한 분류기(임계값 적용 또는 두 군집 k-means)를 만드세요. 분류 결과를 연속 구간별로 집계하면 취침 시간, 통근 시간, 근무 시간 또는 데스크톱 연동 기기의 활성 시간을 추론할 수 있습니다.
3. 모든 기기를 대상으로 동시에 보낸 프로브를 대조해 사용자가 모바일에서 데스크톱으로 전환하는 시점, 연동 기기가 오프라인이 되는 시점, 앱이 푸시 방식과 지속 소켓 방식 중 어느 쪽에서 속도 제한을 받는지 확인하세요.
4. 실제 네트워크에서는 `1 s`처럼 하나의 고정된 임계값을 사용하지 마세요. 각 기기의 초기 기준선을 짧은 워밍업 구간으로 설정하고 이동 기준선을 유지하세요(예를 들어 device-activity-tracker PoC는 `threshold = 0.9 * median RTT`를 사용함). 그러면 Wi-Fi와 셀룰러 간 변동으로 인해 분류기가 제대로 작동하지 않는 상황을 방지할 수 있습니다.<sup>[[1]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="location-inference-from-delivery-rtt"></span>전달 RTT를 이용한 위치 추론

같은 타이밍 원시 기능을 활용하면 수신자가 활성 상태인지뿐 아니라 어디에 있는지도 추론할 수 있습니다. `Hope of Delivery` 연구에서는 알려진 수신자 위치의 RTT 분포를 학습하면 공격자가 이후 전달 확인만으로 피해자의 위치를 분류할 수 있음을 보였습니다.<sup>[[2]](#references)</sup>

* 대상이 알려진 여러 장소(집, 사무실, 캠퍼스, 국가 A와 국가 B 등)에 있을 때 동일한 대상을 기준으로 삼아 기준 데이터를 만듭니다.
* 각 위치에서 정상적인 메시지 RTT를 충분히 수집하고 중앙값, 분산, 백분위수 구간 등의 간단한 특징을 추출합니다.
* 실제 공격 중에는 새 프로브 시리즈를 학습된 클러스터와 비교합니다. 논문에 따르면 같은 도시 안의 위치도 흔히 구분할 수 있으며, 3개 위치 설정에서 정확도는 `>80%`입니다.
* 공격자가 발신 환경을 제어하고 비슷한 네트워크 조건에서 프로브를 보낼 때 가장 효과적입니다. 측정되는 경로에는 수신자의 접속 네트워크, 깨우기 지연 시간, 메신저 인프라가 포함되기 때문입니다.<sup>[[2]](#references)</sup>

앞서 설명한 은밀한 반응/수정/삭제 공격과 달리, 위치 추론에는 유효하지 않은 메시지 ID나 은밀한 상태 변경 패킷이 필요하지 않습니다. 정상적인 전달 확인이 포함된 일반 메시지만으로 충분하므로, 은밀성은 낮아지는 대신 더 많은 메신저에 적용할 수 있습니다.

## <span class="translation-source-anchor" id="stealthy-resource-exhaustion"></span>은밀한 리소스 고갈

모든 무음 프로브는 복호화되고 확인 응답을 받아야 하므로, 반응 토글, 유효하지 않은 수정 또는 모두에게서 삭제 패킷을 계속 보내면 애플리케이션 계층 DoS가 발생합니다.<sup>[[1]](#references)</sup>

* 매초 무선 장치/모뎀이 송수신하도록 강제하여 특히 유휴 상태인 핸드셋의 배터리를 눈에 띄게 소모합니다.
* 업스트림/다운스트림 트래픽을 발생시켜 모바일 데이터 요금제를 소모하고 화상 통화처럼 지연 시간에 민감한 기능과 경합할 수 있습니다.<sup>[[1]](#references)</sup>
* 큰 유효하지 않은 페이로드는 처리 작업을 늘리지만, 논문에 따르면 암호화 자체가 배터리 소모에서 차지하는 비중은 미미합니다.<sup>[[1]](#references)</sup>
* WhatsApp에서는 유효하지 않은 반응에 일반 이모지로 예상되는 것보다 훨씬 많은 데이터를 넣을 수 있습니다. 공개된 측정 결과에 따르면 서버는 반응당 대략 `1 MB`까지 수용했습니다.
* 본문이 대략 `30 bytes`를 넘으면 지나치게 큰 반응은 신뢰할 수 있는 전달 확인을 생성하지 않지만, 폐기되기 전에 여전히 전달되고 처리됩니다. ACK가 필요한 경우 반응 본문을 작게 유지하고, 순수한 소모나 은밀한 단방향 전송이 목적일 때만 크기를 늘리세요.
* 공개 측정에서는 이 방식으로 피해자 트래픽이 약 `3.7 MB/s`(`~13.3 GB/h`)에 달했습니다.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Careless Whisper: 모바일 인스턴트 메신저의 무음 전달 확인을 악용한 사용자 모니터링](https://arxiv.org/html/2411.11194v4)
- [2] [Hope of Delivery: 모바일 인스턴트 메신저에서 사용자 위치 추출](https://www.ndss-symposium.org/wp-content/uploads/2023-188-paper.pdf)
- [3] [whatsmeow](https://github.com/tulir/whatsmeow)
- [4] [Cobalt](https://github.com/Auties00/Cobalt)
- [5] [signal-cli](https://github.com/AsamK/signal-cli)
- [6] [signal-cli 매뉴얼 페이지](https://github.com/AsamK/signal-cli/blob/master/man/signal-cli.1.adoc)
- [7] [libsignal-service-java](https://github.com/signalapp/libsignal-service-java)
- [8] [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)
- [9] [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python)
- [10] [알 수 없는 메시지가 대량으로 오는 것을 차단하는 방법 | WhatsApp 고객 센터](https://faq.whatsapp.com/3379690015658337)
- [11] [모든 번호는 미국 번호: 모바일 메신저의 대규모 연락처 검색 기능 악용](https://www.ndss-symposium.org/ndss-paper/all-the-numbers-are-us-large-scale-abuse-of-contact-discovery-in-mobile-messengers/)
{{#include ../banners/hacktricks-training.md}}
