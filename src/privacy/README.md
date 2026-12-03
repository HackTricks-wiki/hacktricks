# <span class="translation-source-anchor" id="offensive-privacy-attribution-evasion-and-opsec"></span>공격적 프라이버시, 귀속 회피 및 OPSEC

{{#include ../banners/hacktricks-training.md}}

이 절에서는 레드팀, 침입 수행자, 그리고 해당 수행자를 추적하려는 방어자의 관점에서 프라이버시를 살펴봅니다. **익명성은 단순히 IP 주소를 숨기는 것이 아닙니다.** 성숙한 작전에서는 사람, 엔드포인트, 계정, 인프라, 네트워크 경로, 페이로드, 결제 수단을 분리해 이들이 귀속 그래프로 연결되지 않도록 합니다.

이 자료에는 정부 및 APT 작전에서 보고된 기법이 의도적으로 포함되어 있습니다. 운영 릴레이 박스(ORB) 네트워크, 침해된 에지 장치, 주거용 회선 출구, 리디렉터 계층, 패스트 플럭스, 도메인 프론팅, 데드 드롭 리졸버, 인근 무선 네트워크를 통한 피벗, 은닉 드롭 장치, 위성 링크 악용, 허위 페르소나, 금융 거래 계층화가 포함됩니다. 각 기법은 다음과 같이 설명합니다.

1. 작전 목표 및 ATT&CK 매핑;
2. 작동 방식 및 신뢰 경계;
3. 각 관찰자가 여전히 기록할 수 있는 정보;
4. 기법을 무력화하는 실수와 변하지 않는 흔적;
5. 방어 텔레메트리, 분석 및 완화책; 그리고
6. 소유하거나 명시적으로 범위가 정해진 인프라를 이용한 승인된 에뮬레이션.

따라서 이 자료는 공격적 트레이드크래프트 참고서이자 방어자를 위한 귀속 분석 안내서입니다. 목표는 고급 행위를 이해하고 테스트할 수 있게 하는 것이지, 상용 서비스 하나만으로 수행자를 추적 불가능하게 만들 수 있다고 가장하는 것이 아닙니다.

**조사 기준일:** 2026년 9월 8일. 제공업체의 서비스 제공 여부, 제품 동작, 제재, 현금/선불 한도, SIM 등록 규정 및 암호화폐 규제는 자주 바뀌므로, 이를 바탕으로 판단하기 전에 다시 확인하세요.

{% hint style="danger" %}
기법을 이해했다고 해서 이를 실행할 권한이 생기는 것은 아닙니다. 이 페이지에서는 침해된 라우터, 이웃의 Wi-Fi, 은닉 장치, 도용된 신원 정보, 자금 세탁과 같은 범죄적 악용을 작동 원리와 탐지 관점에서 설명합니다. 재현 절차에서는 소유한 실험실 시스템, 합성 신원 정보 및 테스트 자산만 사용합니다. 제3자 시스템에 무단 접근하거나 KYC 또는 제재를 회피하거나 범죄 수익을 은닉하지 마세요. 미국 CFAA, 영국 컴퓨터 오용법, 그리고 EU 회원국의 지침 2013/40/EU 이행 법률 등 많은 관할권에서 무단 접근은 범죄로 규정됩니다.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>
{% endhint %}

## <span class="translation-source-anchor" id="adversary-objective-map"></span>적대자 목표 맵

| 적대자 목표 | 기법 계열 | 주요 방어 질문 |
|---|---|---|
| 수행자의 출처 숨기기 | VPN/Tor, 외부 및 다중 홉 프록시, 주거용/모바일 회선 출구, ORB, 위성 링크 | 마지막 홉의 주소는 공격자의 자산인가, 무심코 이용당한 피해자의 자산인가, 아니면 수명이 짧은 중계 지점인가? |
| 실제 C2를 발견할 수 없게 유지하기 | 리디렉터, CDN, 도메인 프론팅, 데드 드롭 리졸버, 동적 DNS, 패스트 플럭스 | IP/도메인이 바뀌어도 어떤 지속적인 행동 특성이 남는가? |
| 신뢰와 평판을 빌리기 | 침해된 서버, 라우터, 클라우드 및 웹 서비스 계정, 도메인 섀도잉 | 평판이 좋은 자산이 과거 기준선과 다르게 동작하는가? |
| 물리적 또는 네트워크 경계를 넘기 | 근거리 Wi-Fi 피벗, 현장 드롭, 불량 주변기기, 셀룰러 백홀 | 새로운 무선 장치, 기기, 스위치 포트 또는 외부로 향하는 터널이 나타났는가? |
| 사람과 작전을 분리하기 | 페르소나, 계정/기기 구획화, 위장 통신, 조달 분리 | 어떤 복구 정보, 브라우저, 일정, 언어, 결제 또는 관리자 이벤트가 페르소나들을 연결하는가? |
| 자금 조달 및 현금화 경로를 감추기 | 자금 운반책/명의 대여자, 선불 가치, 믹서, CoinJoin, 필 체인, 체인 호핑, OTC 브로커 | 온체인 및 오프체인 신원 기록은 어디에서 다시 연결되는가? |

가장 가까운 ATT&CK 리소스 개발 및 C2 개념은 **인프라 획득(T1583)**, **인프라 침해(T1584)**, **계정 생성/침해(T1585/T1586)**, **프록시(T1090)**, **동적 해석(T1568)** 및 **웹 서비스(T1102)** 에 해당한다.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="privacy-pseudonymity-anonymity-and-security"></span>프라이버시, 가명성, 익명성 및 보안

| 목표 | 의미 | 일반적인 실패 |
|---|---|---|
| **기밀성** | 외부인은 콘텐츠를 읽을 수 없다 | 메타데이터로 당사자를 여전히 식별할 수 있습니다 |
| **프라이버시** | 정보 공개는 필요한 범위로 제한됩니다 | 서비스 제공자가 예상보다 많은 데이터를 보관합니다 |
| **가명성** | 활동에 안정적인 신원이 사용되지만, 그 신원은 법적 신원과 공개적으로 연결되어 있지 않습니다 | 복구 이메일, 결제 정보, IP 주소, 사진 또는 문체를 통해 연결될 수 있습니다 |
| **익명성** | 관찰자는 행위자를 유의미한 규모의 다른 사람들과 구별할 수 없습니다 | 로그인, 지문, 시간, 위치 또는 거래의 연관성을 통해 집단의 규모가 줄어듭니다 |
| **연결 불가능성** | 두 가지 행동을 동일한 행위자의 소행이라고 신뢰성 있게 판단할 수 없습니다 | 식별자 재사용, 동시 활동 또는 공유 인프라를 통해 두 행동이 연결됩니다 |
| **보안** | 시스템이 침해에 저항합니다 | 보안이 유지되더라도 신원이 확인된 계정은 익명성이 보장되지 않습니다 |

이러한 속성은 관찰자에 따라 달라집니다. 판매자는 카드 번호를 볼 수 없더라도 발급사는 고객과 거래를 알고 있을 수 있습니다. 웹사이트에는 집 IP 주소 대신 Tor 출구 노드가 표시될 수 있지만, 계정에 로그인하면 사용자를 즉시 식별할 수 있습니다.

## <span class="translation-source-anchor" id="start-with-the-observer"></span>관찰자부터 파악하세요

도구를 선택하기 전에 다음을 적어 보세요:

1. **자산:** 신원, 위치, 방문한 사이트, 메시지 내용, 소셜 그래프, 결제 정보, 클라이언트 이름, 레드팀의 출처 인프라 또는 저장된 증거.
2. **관찰자:** 로컬 Wi-Fi 운영자, ISP/모바일 통신사, VPN, Tor 진입/출구 노드, DNS 확인자, 웹사이트, 광고 네트워크, 클라우드 호스트, 결제 카드 발급사, 판매자, 거래소, 거래 상대방, 고용주 또는 정부.
3. **연관 단서:** IP 주소, 계정/복구 정보, 전화번호, 기기 식별자, 쿠키, 브라우저 지문, 시간대, 결제 수단, 배송 주소, 문체, 거래 그래프, 물리적 현장 উপস্থিত 여부 및 카메라.
4. **역량과 시간:** 상업적 목적의 수동 추적과, 서비스 제공자에게 소환장을 보내거나 단말기를 압수하거나 연결의 양쪽 끝을 감시할 수 있는 표적 관찰자는 다릅니다.
5. **실패 비용:** 당혹감, 계정 정지, 클라이언트 피해, 금전적 손실, 신체적 위험 또는 법적 노출.

그런 다음 지속 가능한 최소한의 통제 수단을 선택하세요. 자주 우회되는 복잡한 계획은 꾸준히 따르는 단순한 계획보다 효과가 떨어집니다.

## <span class="translation-source-anchor" id="quick-decision-table"></span>간편 의사결정 표

| 필요 사항 | 합리적인 시작점 | 해결**하지 않는** 것 |
|---|---|---|
| ISP/로컬 네트워크에 브라우징 메타데이터를 숨기기 | 평판이 좋은 VPN 또는 Tor Browser | 계정, 쿠키, 기기 지문, 엔드포인트 침해 |
| 더 강력한 웹 익명성 | Tor Browser, 기억을 남기지 않는 세션에는 Tails | 글로벌 트래픽 상관 분석, 개인정보 공개, 물리적 감시 |
| 지속적이고 구획화된 작업 | Whonix 또는 Qubes-Whonix, 별도의 qube/프로필 | 하이퍼바이저/호스트 침해, 행동을 통해 신원 연결 |
| 승인된 레드팀 작업을 위한 신속한 외부 연결 | 클라이언트 제공 점프 호스트 또는 계약별 VPS/VPN | 제공자/고객 식별 가능성, 범위 및 클라우드 정책상 의무 |
| 가맹점에 노출되는 카드 번호 줄이기 | 카드 발급사의 가상 카드 또는 토큰화된 지갑 | 카드 발급사/네트워크가 파악하는 정보, 배송, 계정 및 기기 데이터 |
| 판매 시점 결제 데이터 최소화 | 허용되는 경우 합법적으로 취득한 현금 | CCTV, 영수증, 현금 인출 기록, 현금 한도 |
| 퍼블릭 체인 암호화폐 프라이버시 강화 | 자체 지갑/노드, 새 주소, 코인 제어, Tor, 지원되는 PayJoin | 거래소/KYC, 거래 상대 기록, 영구적인 블록체인 분석 |
| 온체인 금액/수신자/발신자 정보의 기본적인 기밀성 | 별도의 지갑 컨텍스트와 네트워크 프라이버시를 갖춘 Monero | 취득/현금화 기록, 엔드포인트 침해, 판매자/배송 데이터 |

## <span class="translation-source-anchor" id="core-rules"></span>핵심 원칙

- **활동을 시작하기 전에 컨텍스트를 분리하세요.** 계정, 기기, 결제 내역이 이미 연결된 뒤에 분리를 시도해도 과거 기록을 되돌리는 경우는 거의 없습니다.
- **자신을 지나치게 독특하게 만들지 마세요.** 브라우저 핑거프린팅은 쿠키를 지우거나 IP 주소를 바꾼 뒤에도 활동을 연결할 수 있습니다. 익명성 집단이 더 큰 표준 설정을 사용하는 편이 대체로 낫습니다.<sup>[[5]](#references)</sup>
- **엔드포인트를 보호하세요.** 잠금이 해제되었거나 감염되었거나 압수된 기기는 네트워크 익명성으로 보호할 수 없습니다.
- **콘텐츠를 암호화하고 메타데이터를 최소화하세요.** 종단 간 암호화는 메시지 내용을 보호하지만, 누가 언제 어디서 어떤 기기로 통신했는지까지 반드시 보호하는 것은 아닙니다.
- **서비스 제공업체를 관찰자로 간주하세요.** VPN, 이메일 서비스, 클라우드 호스트, 거래소, 결제 발급사, 별칭 전달 서비스는 각각 활동의 서로 다른 부분을 볼 수 있습니다.
- **검증 가능한 주장을 우선하세요.** “군사급”이라는 마케팅 문구 대신 프로토콜 문서, 재현 가능한 소프트웨어, 공개 감사, 데이터 보존 세부 정보, 투명성 보고서를 확인하세요.
- **주기적으로 재평가하세요.** 서비스, 법률, 위협 행위자, 기본 설정은 바뀝니다.

## <span class="translation-source-anchor" id="offensive-first-section-map"></span>공격자 관점 우선 섹션 안내

- [익명 인터넷 접속 기법 카탈로그](anonymous-internet-access-techniques.md) — 장단점, 배포/에뮬레이션 단계, 탐지, 포착 시 노출, 제어자 측의 발견 모니터링을 포함한 48가지 접속 경로 유형.
- [익명 결제 기법 카탈로그](anonymous-payment-techniques.md) — 장단점, 합법적인 워크플로, 탐지, 포착 시 노출, 침해 모니터링을 포함한 48가지 결제 유형.
- [포착에 강한 승인된 현장 노드](capture-resilient-authorized-field-nodes.md) — 소유자가 승인한 드롭을 위한 안정적인 아웃바운드 랑데부, 이중 업링크 복구, 비밀 정보 최소화, 포착 훈련, 발견/침해 모니터링.
- [공격 인프라 및 귀속 회피](offensive-infrastructure-and-attribution-evasion.md) — ORB, 다중 홉/주거용 릴레이, 리디렉터, 프론팅, 패스트 플럭스, 도메인 섀도잉, 웹 서비스, 페르소나 인프라.
- [은밀한 물리적 및 무선 접근](covert-physical-wireless-access.md) — 최근접 이웃 공격, 공용 접속, 드롭 기기, 셀룰러 백홀, 위성 악용.
- [정부 및 APT 사례 연구](government-and-apt-case-studies.md) — 공개된 사례를 재구성하고 이를 드러낸 텔레메트리를 살펴봅니다.
- [금융 은폐 기법](financial-obfuscation-tradecraft.md) — 결제 자금 세탁 단계가 어떻게 작동하는지, 왜 실패하는지, 수사관이 이를 어떻게 추적하는지.
- [귀속, 탐지 및 대응책](attribution-detection-and-countermeasures.md) — 계층 간 탐지 모델과 실용적인 헌팅 로직.
- [승인된 적대자 에뮬레이션 실습](authorized-adversary-emulation-labs.md) — 자체 네트워크와 합성 데이터를 사용한 재현 가능한 연습.

## <span class="translation-source-anchor" id="operator-fundamentals-and-supporting-guides"></span>운영자 기본 사항 및 관련 가이드

- [위협 모델링 및 신원 분리](threat-modeling-and-identity-separation.md)
- [네트워크 프라이버시 및 익명 연결](network-privacy-and-anonymous-connectivity.md)
- [고급 네트워크 프라이버시 아키텍처](advanced-network-privacy-architectures.md)
- [프라이버시 보호 운영 체제](privacy-operating-systems.md)
- [프라이버시를 보호하는 통신 및 공유](privacy-preserving-communications-and-sharing.md)
- [승인된 레드팀 인프라](authorized-red-team-infrastructure.md)
- [비공개 디지털 결제](private-digital-payments.md)
- [암호화폐 프라이버시](cryptocurrency-privacy.md)
- [프라이버시 보호 결제 프로토콜](privacy-preserving-payment-protocols.md)
- [재현 가능한 프라이버시 테스트](reproducible-privacy-testing.md)
- [운영 프라이버시 플레이북](operational-privacy-playbooks.md)

## <span class="translation-source-anchor" id="guide-and-verification-index"></span>가이드 및 검증 색인

| 기법 | 배포 가이드 | 검증/실패 테스트 |
|---|---|---|
| 모든 인터넷 접속 기법 유형 | [익명 인터넷 접속 기법 카탈로그](anonymous-internet-access-techniques.md) | 기법별 탐지 및 [재현 가능한 실습 환경](authorized-adversary-emulation-labs.md) |
| 모든 결제 기법 유형 | [익명 결제 기법 카탈로그](anonymous-payment-techniques.md) | 기법별 탐지 및 [합성 결제 실습 환경](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph) |
| 소유자가 승인한 물리적 현장 노드 | [포획에 견디는 승인된 현장 노드](capture-resilient-authorized-field-nodes.md) | 포획 훈련, 장치 외부 상태 모니터링 및 발견 의심 시 대응 절차서 |
| ORB, 주거용 릴레이, 프론팅, 패스트 플럭스 및 데드 드롭 | [공격 인프라 및 귀속 회피](offensive-infrastructure-and-attribution-evasion.md) | [자체 운영 에뮬레이션 연구소](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) |
| 근거리 Wi-Fi, 드롭, 셀룰러 및 위성 경로 | [은밀한 물리적·무선 액세스](covert-physical-wireless-access.md) | [자체 운영 무선 피벗 연구소](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot) |
| 계층 간 인프라 및 운영자 귀속 | [귀속, 탐지 및 대응책](attribution-detection-and-countermeasures.md) | [훈련 보고서 템플릿](authorized-adversary-emulation-labs.md#exercise-report-template) |
| 필 체인, 믹서, 체인 호핑, 명의 대여자 및 OTC 환전 | [금융 은폐 기법](financial-obfuscation-tradecraft.md) | [합성 거래 그래프](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph) |
| 신원/브라우저 구획 | [위협 모델링 및 신원 분리](threat-modeling-and-identity-separation.md) | [브라우저 및 OS 테스트](reproducible-privacy-testing.md#browser-compartment-test) |
| VPN, Tor, 게스트 Wi-Fi, 여행용 라우터, 셀룰러 | [네트워크 프라이버시 및 익명 연결](network-privacy-and-anonymous-connectivity.md) | [네트워크 경로 테스트](reproducible-privacy-testing.md#network-path-test) |
| 분할 릴레이, OHTTP, 네임스페이스, 브리지, 어니언, I2P | [고급 네트워크 프라이버시 아키텍처](advanced-network-privacy-architectures.md) | [Tor/어니언 및 경로 테스트](reproducible-privacy-testing.md#tor-and-onion-service-test) |
| Tails, Whonix 및 Qubes | [프라이버시 운영체제](privacy-operating-systems.md) | [OS 격리 테스트](reproducible-privacy-testing.md#operating-system-isolation-test) |
| Signal, SimpleX, Briar, OnionShare 및 암호화된 파일 | [프라이버시 보호 통신 및 공유](privacy-preserving-communications-and-sharing.md) | [통신/파일 테스트](reproducible-privacy-testing.md#communications-metadata-test) |
| 승인된 레드팀 이그레스/드롭 노드 | [승인된 레드팀 인프라](authorized-red-team-infrastructure.md) | [책임성 훈련](reproducible-privacy-testing.md#authorized-red-team-accountability-drill) |
| 현금, 선불 카드 및 가상 카드 | [비공개 디지털 결제](private-digital-payments.md) | [결제 프라이버시 테스트](reproducible-privacy-testing.md#payment-privacy-test) |
| Bitcoin, PayJoin/CoinJoin, Lightning 및 Monero | [암호화폐 프라이버시](cryptocurrency-privacy.md) | [결제 프라이버시 테스트](reproducible-privacy-testing.md#payment-privacy-test) |
| Silent Payments, Zcash, Taler 및 연합형 전자화폐 | [프라이버시 보호 결제 프로토콜](privacy-preserving-payment-protocols.md) | [결제 프라이버시 테스트](reproducible-privacy-testing.md#payment-privacy-test) |

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [EFF 감시 자기 방어 — 보안 계획](https://ssd.eff.org/module/your-security-plan)
- [2] [미국 연방법전 제18편 §1030 — 컴퓨터 관련 사기 및 관련 행위](https://uscode.house.gov/view.xhtml?req=title:18%20section:1030%20edition:prelim)
- [3] [영국 컴퓨터 오용법 1990, 제1조](https://www.legislation.gov.uk/ukpga/1990/18/section/1)
- [4] [EUR-Lex — 정보 시스템 공격에 관한 지침 2013/40/EU](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32013L0040)
- [5] [W3C — 웹 사양에서 브라우저 핑거프린팅 완화](https://www.w3.org/TR/fingerprinting-guidance/)
- [6] [MITRE ATT&CK — 인프라 확보(T1583) 및 인프라 침해(T1584)](https://attack.mitre.org/techniques/T1584/)
- [7] [MITRE ATT&CK — 프록시(T1090)](https://attack.mitre.org/techniques/T1090/)
{{#include ../banners/hacktricks-training.md}}
