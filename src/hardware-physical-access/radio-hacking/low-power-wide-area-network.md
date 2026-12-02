# <span class="translation-source-anchor" id="low-power-wide-area-network"></span>저전력 광역 네트워크

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>소개

**저전력 광역 네트워크**(LPWAN)는 낮은 비트 전송률로 **장거리 통신**을 하도록 설계된 무선 저전력 광역 네트워크 기술의 집합입니다.
무선 매개변수, 안테나, 규제 지역, 지형, 듀티 사이클에 따라 LPWAN 배포는 처리량을 낮추는 대신 수 킬로미터에 이르는 커버리지와 수년에 달하는 배터리 수명을 제공할 수 있습니다. 공급업체가 제시하는 거리와 배터리 수명은 보장 사항이 아니라 설계 목표로 간주하세요.<sup>[[3]](#references)</sup>

Long Range(**LoRa**)는 현재 가장 널리 배포된 LPWAN 물리 계층이며, 개방형 MAC 계층 사양은 **LoRaWAN**입니다.

---

## <span class="translation-source-anchor" id="lpwan-lora-and-lorawan"></span>LPWAN, LoRa, LoRaWAN

* LoRa – Semtech가 개발한 Chirp Spread Spectrum(CSS) 물리 계층(독점 기술이지만 문서화되어 있음).
* LoRaWAN – LoRa-Alliance가 유지 관리하는 개방형 MAC/네트워크 계층. 현장에서 버전 1.0.x 및 1.1이 일반적으로 사용됩니다.
* 일반적인 아키텍처: *종단 장치 → 게이트웨이(패킷 포워더) → 네트워크 서버 → 애플리케이션 서버*.<sup>[[3]](#references)</sup>

> LoRaWAN 1.1에서 **보안 모델**은 별도의 AES-128 애플리케이션 및 네트워크 루트 키를 사용해 OTAA 중 역할별 세션 키를 파생합니다. 이전 1.0.x 배포에서는 일반적으로 하나의 AppKey를 사용해 네트워크 및 애플리케이션 세션 키를 파생하는 반면, ABP는 세션 키를 직접 프로비저닝합니다. 따라서 키 유출로 얻을 수 있는 권한은 LoRaWAN 버전과 노출된 키의 종류에 따라 달라집니다.<sup>[[3]](#references)</sup>

---

## <span class="translation-source-anchor" id="attack-surface-summary"></span>공격 표면 요약

| 계층 | 취약점 | 실제 영향 |
|-------|----------|------------------|
| PHY | 반응형 / 선택적 재밍 | 국지적인 패킷 손실. 효과는 링크 버짓, 타이밍, 대역폭, 규제 제약에 따라 달라짐 |
| MAC | nonce/카운터 상태를 재사용하는 경우 조인 및 데이터 프레임 재전송 | 서버/장치가 재전송 방지 기능을 위반하면 장치 동기화 해제, 스푸핑 또는 인젝션 발생 |
| 네트워크 서버 | 안전하지 않은 패킷 포워더, 취약한 MQTT/UDP 필터, 오래된 게이트웨이 펌웨어 | 게이트웨이에서 RCE 발생 → OT/IT 네트워크로 피벗 |
| 애플리케이션 | 하드코딩되었거나 예측 가능한 AppKey | 트래픽 무차별 대입/복호화, 센서 사칭 |

---

## <span class="translation-source-anchor" id="representative-implementation-vulnerabilities"></span>대표적인 구현 취약점

* **CVE-2024-29862** – 4.0.11 이전의 ChirpStack Gateway Bridge 버전과 4.2.1 이전의 MQTT Forwarder 버전은 TLS 서버 인증서 검증이 비활성화되어 있어 공격자가 제어하는 MQTT 브로커에 연결될 수 있었습니다. 이로 인해 자격 증명과 게이트웨이 트래픽이 노출될 수 있습니다. 수정된 릴리스로 업그레이드하세요.<sup>[[4]](#references)</sup>
* **Dragino LG01 펌웨어 4.3.4** – CVE-2022-45227은 인증 없이 접근할 수 있는 `/lib/` 디렉터리 목록에서 다운로드 가능한 백업 파일이 노출되는 문제를 설명합니다. CVE-2022-45228은 로그아웃 페이지의 심각도가 낮은 CSRF입니다. 이 기록만으로는 주장된 LG308 영향, 구성 덮어쓰기, 영향을 받는 장치 수 또는 2025년 패치 상태가 확인되지 않습니다.<sup>[[6]](#references)[[7]](#references)</sup>
* 이 페이지의 이전 버전에는 Semtech UDP 패킷 포워더의 문제로 주장된 내용이 설명되어 있었습니다. 즉, **255바이트를 초과하는 조작된 업링크가 스택 스매시를 일으켜 SX130x 레퍼런스 게이트웨이에서 RCE를 유발한다**는 내용으로, “LoRa Exploitation Reloaded”라는 Black Hat Europe 2023 발표와 2023년 10월 비공개 패치에 근거한 것으로 제시되었습니다. 이러한 구체적인 세부 사항은 연구 단서로 남겨두었지만, 이를 뒷받침하는 공개 권고문, 발표 자료 또는 패치는 확인되지 않았습니다. 영향을 받는 제품/버전과 검증 가능한 1차 출처를 확보하기 전까지는 이 문제를 알려진 취약점으로 간주하지 마세요.

---

## <span class="translation-source-anchor" id="practical-attack-techniques"></span>실전 공격 기법

### <span class="translation-source-anchor" id="1-sniff--decrypt-traffic"></span>1. 트래픽 스니핑 및 복호화

```bash
# Capture all channels around 868.3 MHz with an SDR (USRP B205)
python3 lorattack/sniffer.py \
    --freq 868.3e6 --bw 125e3 --rate 1e6 --sf 7 --session smartcity

# Bruteforce AppKey from captured OTAA join-request/accept pairs
python3 lorapwn/bruteforce_join.py --pcap smartcity.pcap --wordlist top1m.txt
```

이 명령은 기존 워크플로를 **설명용 구문**으로 보존합니다. 저장소 레이아웃과 플래그는 프로젝트/릴리스마다 다릅니다. 수동 캡처로는 강력한 AppKey를 알아낼 수 없습니다. 오프라인 추측은 루트 키가 찾아낼 수 있을 만큼 취약하고 캡처한 조인 교환에서 후보를 검증할 값을 얻을 수 있는 경우에만 유용합니다.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="2-otaa-replay-protection-및-nonce-상태-테스트"></span><span class="translation-source-anchor" id="2-test-otaa-replay-protection-and-nonce-state"></span>2. OTAA 재전송 방지 및 nonce 상태 테스트

1. 승인된 테스트 네트워크에서 정상적인 **JoinRequest**를 캡처합니다.
2. 동일한 요청을 재전송하고 네트워크 서버가 재사용된 `DevNonce`를 거부하는지 확인합니다.
3. 테스트 장치를 재부팅하거나 초기화한 뒤 검사를 반복하여 nonce 상태가 손실되는지 확인합니다. 규격을 준수하는 서버는 사용된 nonce를 추적해야 합니다. JoinRequest를 재전송하는 것만으로는 새로 파생된 세션 키가 노출되거나 재전송자가 세션을 제어할 수 있게 되지 않습니다.<sup>[[3]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="3-adaptive-data-rate-adr-downgrading"></span>3. 적응형 데이터 전송률(ADR) 다운그레이드

네트워크 계층 MAC 명령을 인증할 수 있는 공격자(예: 해당 네트워크 세션 키 또는 네트워크 서버를 침해한 뒤)는 비효율적인 데이터 전송률 매개변수를 강제하여 전파 점유 시간을 늘리려고 시도할 수 있습니다. 근처에 있는 인증되지 않은 송신자는 단지 장치 주소를 알고 있다는 이유만으로 ADR 명령을 정당하게 보낼 수 없습니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="4-reactive-jamming"></span>4. 반응형 재밍

반응형 재머는 LoRa 프리앰블을 감지한 뒤 송신하여 프레임을 선택적으로 방해할 수 있습니다. 이전 페이지에서는 HackRF/GNU Radio 설정으로 **200 mW 이하의 출력으로 2 km 거리에서 완전한 서비스 중단**을 일으켰다고 주장했지만, 이를 뒷받침하는 측정 출처는 제시되지 않았습니다. 따라서 이 수치는 예상 결과가 아니라 재현 목표로만 취급하세요. 필요한 송신 전력, 타이밍, 대역폭, 영향을 받는 확산 계수 및 범위는 환경에 따라 달라집니다. 승인된 RF 차폐 환경에서만 테스트하고 현지 주파수 스펙트럼 규정을 준수하세요.

---

## <span class="translation-source-anchor" id="공격-도구-2025"></span><span class="translation-source-anchor" id="offensive-tooling-2025"></span>공격 도구(2025)

| 도구 | 목적 | 참고 사항 |
|------|---------|-------|
| **LoRaWAN Auditing Framework (LAF)** | LoRaWAN 프레임 생성/파싱/공격, DB 기반 분석기, 무차별 대입 도구 | Docker 이미지이며 Semtech UDP 입력을 지원합니다<sup>[[1]](#references)</sup> |
| **LoRaPWN** | OTAA 무차별 대입, 다운링크 생성, 페이로드 복호화를 위한 Trend Micro Python 유틸리티 | 공개 연구 유틸리티입니다. 지원 하드웨어와 프로토콜 버전을 확인하세요<sup>[[2]](#references)</sup> |
| **LoRAttack** | 다중 채널 LoRaWAN 캡처, 세션 분석, 키 파생 및 재전송 테스트를 위한 연구 프레임워크 | 2024년 석사 논문에서 설명되었습니다. 예시 플래그에 의존하기 전에 정확한 구현을 구하고 검증하세요<sup>[[8]](#references)</sup> |
| **gr-lora / gr-lora_sdr** | LoRa 기저대역 수신 또는 트랜시버 연구를 위한 GNU Radio 외부 트리 블록 | 프로젝트마다 GNU Radio 호환성 및 기능 구성이 다릅니다<sup>[[9]](#references)</sup> |

---

## <span class="translation-source-anchor" id="방어-권고-사항-pentester-체크리스트"></span><span class="translation-source-anchor" id="defensive-recommendations-pentester-checklist"></span>방어 권고사항(침투 테스터 체크리스트)

1. **OTAA**를 우선 사용하고 장치와 서버가 필요한 nonce 상태를 영구 저장하는지 확인합니다. 거부된 중복 조인을 모니터링합니다.
2. 네트워크 기능별로 서로 다른 세션 키를 사용하고 nonce 처리를 개선할 수 있도록 지원되는 경우 **LoRaWAN 1.1**을 우선 사용합니다.<sup>[[3]](#references)</sup>
3. 프레임 카운터를 비휘발성 메모리에 저장(**ABP**)하거나 OTAA로 이전합니다.
4. 일반 펌웨어 저장소의 루트 키 노출을 줄이기 위해 적절한 **보안 요소**(예: 지원되는 설계에서 ATECC608A)를 배포합니다.
5. 구성된 패킷 포워더 UDP 리스너(일반적으로 1700)를 신뢰할 수 없는 네트워크에 노출하지 않습니다. 게이트웨이 백홀을 인증/암호화하거나 VPN으로 제한합니다.
6. 게이트웨이에 벤더 지원 펌웨어를 사용하고 해당 모델/버전을 적용 가능한 권고 사항과 대조하여 확인합니다.
7. **트래픽 이상 징후 탐지**를 구현합니다(예: LAF 분석기). 카운터 초기화, 중복 조인, 갑작스러운 ADR 변경을 표시합니다.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [LoRaWAN 감사 프레임워크(LAF)](https://github.com/IOActive/laf)
- [2] [Trend Micro LoRaPWN 개요](https://www.hackster.io/news/trend-micro-finds-lorawan-security-lacking-develops-lorapwn-python-utility-bba60c27d57a)
- [3] [LoRa Alliance - LoRaWAN L2 1.1 사양](https://resources.lora-alliance.org/technical-specifications/lorawan-specification-v1-1)
- [4] [NVD - CVE-2024-29862](https://nvd.nist.gov/vuln/detail/CVE-2024-29862)
- [5] [LoRa Alliance - LoRaWAN 1.1 지역 매개변수 및 조인 동기화](https://resources.lora-alliance.org/technical-specifications/lorawan-backend-interfaces-v1-1)
- [6] [NVD - CVE-2022-45227](https://nvd.nist.gov/vuln/detail/CVE-2022-45227)
- [7] [NVD - CVE-2022-45228](https://nvd.nist.gov/vuln/detail/CVE-2022-45228)
- [8] [CTU 논문 카탈로그 - SDR 기술을 활용한 LPWAN 프로토콜 보안 분석](https://fit.cvut.cz/en/faculty/people/5076-ing-jiri-dostal-ph-d/theses)
- [9] [EPFL `gr-lora_sdr` GNU Radio 트랜시버](https://github.com/tapparelj/gr-lora_sdr)

{{#include ../../banners/hacktricks-training.md}}
