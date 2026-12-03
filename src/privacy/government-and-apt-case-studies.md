# <span class="translation-source-anchor" id="government-and-apt-case-studies"></span>정부 및 APT 사례 연구

{{#include ../banners/hacktricks-training.md}}

이러한 공개 사례는 서로 다른 개인정보 보호 기법이 실제 작전에서 어떻게 조합되는지 보여 줍니다. 귀속 표시는 인용된 조사기관이나 정부가 사용한 표현입니다. IP 주소, 도구의 중복 또는 지정학적 정황만으로는 귀속을 확정할 수 없습니다.

## <span class="translation-source-anchor" id="apt28-remote-nearest-neighbor-wi-fi-access"></span>APT28: 원거리 인접 Wi-Fi 접속

**공개 조사 결과.** Volexity는 2022년 침입을 GruesomeLarch/APT28의 소행으로 판단했습니다. 유효한 자격 증명으로 인터넷에 접속하려던 시도가 MFA에 차단된 뒤, 공격자는 표적 인근 조직을 침해하고 근처의 이중 연결 호스트를 통해 표적의 기업 Wi-Fi에 접속했습니다. Wi-Fi 경로에서는 외부 접속 시 요구되던 MFA 없이 자격 증명을 사용할 수 있었습니다.<sup>[[1]](#references)</sup>

**개인정보 보호에 미친 영향.** 최종 접속은 물리적 무선 도달 범위 내에서 이루어졌고, 중간에 이용된 조직들은 피해자였습니다. 이 작전은 이동할 필요를 없앴으며, 일반적인 IP 지리 위치 정보로는 이웃 조직이 표시되게 했습니다.

**드러난 단서.** 표적의 경보, 호스트 및 네트워크 조사, 자격 증명 활동, 인터페이스 토폴로지, 물리적 근접성을 하나의 연쇄 과정으로 분석해야 했습니다. 이상 징후는 단순히 새로운 IP가 아니었습니다. 주변 시스템이 침해된 상황에서, 정상적인 신원이 이례적인 Wi-Fi/기기 맥락을 통해 접속한 것이 핵심이었습니다.

**방어 교훈.** Wi-Fi 접속에 인증서 및 기기 기반 접근 제어를 적용하고, RADIUS를 NAC/MDM 및 물리적 맥락 정보와 연계하며, 마지막 홉이 공격자라고 단정하지 말고 인접 인프라도 조사해야 합니다.

## <span class="translation-source-anchor" id="apt28-criminal-moobot-infrastructure-repurposed-by-the-gru"></span>APT28: GRU가 용도를 바꿔 활용한 범죄 조직의 Moobot 인프라

**공개 조사 결과.** 2024년 2월, 미국 법무부는 Ubiquiti EdgeOS 라우터 수백 대로 구성된 봇넷을 설명했습니다. 범죄 조직은 알려진 기본 관리자 자격 증명이 그대로 남아 있던 라우터에 Moobot을 설치했고, GRU 제26165부대는 여기에 스크립트와 파일을 추가해 기존 범죄 봇넷을 스피어 피싱 및 자격 증명 탈취에 사용되는 첩보 활동 플랫폼으로 전환했습니다.<sup>[[2]](#references)</sup>

**개인정보 보호에 미친 영향.** GRU는 인프라 전체를 직접 구축하지 않았습니다. 이미 침해된 기기 집단을 빌려 사용하면서 공격자와 표적 사이에 무관한 가정 및 소규모 사무실의 주소가 끼어들었고, 국가 활동과 범죄 활동이 뒤섞였으며, 공격자 고유의 등록 정보 흔적도 줄었습니다.

**드러난 단서.** 라우터 파일, 악성코드의 제어 동작, 콘텐츠를 포함하지 않는 라우팅 정보가 조사에 단서를 제공했습니다. 차단 조치로 방화벽 규칙이 일시적으로 변경되고 악성 파일이 제거됐지만, DOJ는 기본 자격 증명을 바꾸지 않으면 재감염될 수 있다고 경고했습니다.

**방어 교훈.** 지원이 종료된 라우터를 교체하고, 인터넷에 노출된 관리 기능을 차단하며, 기본 설정을 변경하고, 패치하고, 엣지 기기의 구성 및 흐름 데이터를 수집하며, 봇넷의 집단적 행동을 찾아야 합니다. “미국 주거용 IP”라고 해서 미국의 공격자가 사용한다는 증거는 아닙니다.

## <span class="translation-source-anchor" id="volt-typhoon-kv-botnet-plus-living-off-the-land"></span>Volt Typhoon: KV 봇넷과 시스템 내장 도구 활용

**공개 조사 결과.** DOJ와 CISA의 공동 권고문은 중국 국가 지원을 받는 Volt Typhoon이 KV 봇넷을 이용해 중요 인프라를 겨냥한 활동의 중국 발원지를 숨겼다고 설명했습니다. 봇넷은 주로 지원이 종료된 Cisco 및 NETGEAR SOHO 라우터를 침해해 구성됐습니다. 피해자 시스템 내부에서 공격자는 유효한 계정과 내장 관리 도구를 선호했습니다. 기관들은 일부 환경에서 최소 5년 동안 접속이 유지됐다고 보고했습니다.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

```text
PRC operator -> encrypted KV path -> compromised SOHO exit -> edge service
                                                             |
                                                valid accounts + native tools
```

**개인정보 보호에 미친 영향.** ORB와 유사한 경로로 발원지를 숨겼고, 접속 후에는 시스템 내장 도구를 활용해 새로운 바이너리와 시그니처 탐지 기회를 줄였습니다. 네트워크와 엔드포인트에서의 은폐가 서로를 강화했습니다.

**드러난 단서.** 단일 IOC보다 라우터/컨트롤러 구조, 법원 허가를 받은 기술적 정보 수집, 반복되는 활동, 피해자 간 교차 분석이 중요했습니다. 설명된 사례에서는 라우터를 재시작해 휘발성 KV 악성코드를 제거했지만, 기기 자체의 지원 종료 상태로 인한 취약성은 해결되지 않았습니다.

**방어 교훈.** 지원이 종료된 엣지 기기를 교체하고, 인증 및 네트워크 기기 로그를 중앙화하고, 관리자 행동의 기준선을 설정하고, 아웃바운드 연결을 제한하며, 신원·엔드포인트·네트워크 계층 전반에서 행동 패턴의 연쇄를 찾아야 합니다.

## <span class="translation-source-anchor" id="china-nexus-orb-networks-infrastructure-as-a-service"></span>중국 연계 ORB 네트워크: 서비스형 인프라

**공개된 조사 결과.** Mandiant는 여러 중국 연계 첩보 행위자가 사용하는 ORB 네트워크 생태계를 설명했습니다. 프로비저닝된 네트워크는 임대 VPS 노드를 사용했고, 비프로비저닝 네트워크는 침해된 IoT 기기와 라우터를 사용했으며, 하이브리드 네트워크는 두 가지를 결합했습니다. ORB3/SPACEHOP은 APT5/APT15와 관련된 활동을 지원했습니다. ORB2/FLORAHOX는 관리 서버, 임대 서버, 맞춤형 Tor 계층, 침해된 Cisco, ASUS 및 DrayTek 기기를 결합했습니다. Mandiant는 일부 네트워크가 독립적으로 관리되며 여러 APT 행위자에게 대여된 것으로 평가했습니다.<sup>[[5]](#references)</sup>

**개인정보 영향.** 인프라가 서비스 경계가 되었습니다. 한 운영자는 피해자 기기군을 직접 관리하지 않고도 지리적·주거용 출구 노드를 이용할 수 있었으며, 여러 고객이 이를 공유하면서 행위자와 IP를 단순 대응시키기가 어려워졌습니다. 기기군의 빠른 교체는 “IOC 소멸”을 가속했습니다.

**노출 단서.** 네트워크 토폴로지, 복제된 서버 이미지, 포트/서비스, 컨트롤러 관계, 라우터 임플란트 및 수명 주기 패턴을 통해 여전히 클러스터를 식별할 수 있었습니다. Mandiant는 일부 노드 IP가 ORB에서 불과 31일 동안만 유지되었다고 보고했습니다.

**방어 교훈.** ORB를 변화하는 개체로 추적하세요. 노드 역할, 서비스 지문, 상위 인프라 관계, 스캔 동작 및 교체 주기를 기록해야 합니다. IP 지표가 만료되면 클러스터를 갱신해야지, 사건 기록을 지워서는 안 됩니다.

## <span class="translation-source-anchor" id="prc-global-espionage-system-routers-trusted-links-and-traffic-mirroring"></span>중국의 글로벌 첩보 체계: 라우터, 신뢰된 링크, 트래픽 미러링

**공개된 조사 결과.** 2025년 다국적 권고문은 Salt Typhoon, OPERATOR PANDA, RedMike, UNC5807 및 GhostEmperor 등의 상업 보고서상 명칭과 활동이 겹친다고 설명했습니다. 각 기관은 통신 및 네트워크 제공업체에 접근하기 위해 임대 VPS와 침해된 중간 라우터를 사용했다고 보고했습니다. 행위자들은 신뢰된 제공업체/고객 링크를 거쳐 이동하고, 경로를 변경하고, GRE/IPsec 터널을 구축하고, 기기 컨테이너를 사용했으며, 인증 정보와 고객 트래픽을 수집하기 위해 SPAN/RSPAN/ERSPAN 또는 기본 패킷 캡처를 활성화했습니다.<sup>[[13]](#references)</sup>

**개인정보 영향.** 침해된 라우터는 중계 지점이자 관찰 지점이며 신뢰된 네트워크 참여자이기도 합니다. 사설 상호 연결은 공용 인터넷을 기준으로 설계된 통제를 우회할 수 있고, 트래픽 미러링을 이용하면 엔드포인트 에이전트를 배포하지 않고도 자격 증명을 수집할 수 있습니다.

**노출 단서.** 구성 변경 사항, 예상치 못한 SNMP/SSH/웹 관리 활동, 새 정적 경로/터널, 미러링 세션, Guest Shell 컨테이너, PCAP 파일, TACACS+/RADIUS 대상 변경, 로깅 비활성화 등이 단서가 됩니다. 권고문은 일부 중간 라우터가 기존에 공개적으로 명명된 봇넷에 속하지 않았다고 강조합니다. 따라서 알려진 ORB 지표가 없다고 해서 무혐의로 볼 수는 없습니다.

**방어 교훈.** 대역 외 관리, 중앙 집중식 구성/인증 로그, 서명된 이미지 및 런타임 무결성 검사, 관리 인터페이스의 외부 송신 제한, 경로/미러링/터널/AAA 변경 경보를 활용하세요. 침해가 의심되면 퇴출 조치 전에 신뢰된 피어 전반으로 범위를 확대해 조사하세요.

## <span class="translation-source-anchor" id="unc3886-redpenguin-passive-backdoors-on-isp-routers"></span>UNC3886 RedPenguin: ISP 라우터의 패시브 백도어

**공개된 조사 결과.** Mandiant는 단종된 Juniper MX 라우터에 설치된 TINYSHELL 파생 맞춤형 백도어를 UNC3886의 소행으로 판단했습니다. 이 백도어에는 액티브 및 패시브 임플란트, 정상 데몬을 흉내 낸 이름, 로그 비활성화 기능, 신뢰된 프로세스에 대한 프로세스 인젝션, SOCKS 프록시 기능, 그리고 ORB 스테이징 노드로 평가된 인프라가 포함되었습니다. 패시브 변종은 `libpcap`을 통해 패킷을 검사하고 매직 패턴이 나타날 때만 활성화되었습니다. 한 변종은 트리거에 포함된 액티브 콜백으로 전환할 수 있었습니다.<sup>[[14]](#references)</sup>

**개인정보 영향.** 패시브 임플란트는 주기적인 비콘을 보내지 않으므로 발견하기 어렵습니다. 실제 네트워크 장비와 포트/트래픽을 공유하고 잠시만 활성화되며, 최종 컨트롤러에 직접 연결하지 않고 ORB를 통해 중계할 수 있습니다.

**노출 단서.** 메모리 분석, 디스크에 저장된 코드와 실행 중인 코드의 차이, 예상치 못한 패킷 캡처 필터/소켓 동작, 정상 데몬과 비슷할 뿐인 프로세스/파일 이름, 터미널 서버를 통한 관리, 로그 누락, 스테이징 노드와 백엔드 컨트롤러 사이의 2단계 관계.

**방어 교훈.** 파일 시스템/구성 증거뿐 아니라 메모리도 확보하고, 프로세스/모듈을 정상 이미지와 비교하며, 패킷 캡처/소켓 필터 사용을 모니터링하고, 관리용 터미널 서버를 보호하며, 단종된 네트워크 하드웨어를 교체하세요. 아웃바운드 비콘을 찾아내지 못했다고 해서 시스템이 안전하다는 뜻은 아닙니다.

## <span class="translation-source-anchor" id="apt29-tor-domain-fronting"></span>APT29: Tor 도메인 프론팅

**공개된 조사 결과.** MITRE에 따르면 APT29는 `meek` Tor 플러그형 전송을 사용해 C2 트래픽을 도메인 프론팅합니다. 외부 TLS 이름은 허용된 CDN 호스팅 도메인으로 보이는 반면, 내부 HTTP 호스트가 실제 경로를 지정했습니다.<sup>[[6]](#references)</sup>

**개인정보 보호 효과.** 필터링을 수행하는 관찰자는 내부 목적지가 아니라 흔히 쓰이는 프론트/CDN을 볼 수 있으며, 이를 차단하면 무관한 서비스까지 피해를 입을 수 있습니다.

**노출되는 지점.** CDN은 라우팅 불일치를 관찰할 수 있고, 엔드포인트나 합법적으로 확보한 TLS 가시성을 가진 방어자는 프로세스, authority, 연결 지속 시간, 바이트 패턴 및 후속 활동을 연관 지을 수 있습니다. 제공업체 정책이 바뀌면 이 기법은 차단될 수 있습니다.

**방어 교훈.** SNI 허용 목록에만 의존하지 마세요. 애플리케이션을 인식하는 아웃바운드 트래픽 제어를 적용하고, 확인 가능한 경우 TLS 신원과 HTTP 신원을 대조하며, 네트워크 이벤트를 연결을 시작한 프로세스와 연계하세요.

## <span class="translation-source-anchor" id="apt41-and-other-dead-drop-resolvers"></span>APT41과 기타 데드드롭 리졸버

**공개된 조사 결과.** MITRE는 APT41이 GitHub, Pastebin, Microsoft TechNet, Cloudflare, 커뮤니티 포럼 등의 합법적인 사이트를 이용해 C2 정보를 게시하거나 가져온 사례를 기록했습니다. 국가와 연계된 다른 도구들도 게시물, 문서, 소셜 미디어를 비슷한 방식으로 이용했습니다.<sup>[[7]](#references)</sup>

**개인정보 보호 효과.** 바이너리에는 안정적인 C2 주소 대신 합법적인 서비스/객체가 포함됩니다. 객체를 수정해 인프라를 교체할 수 있으며, 최초 요청은 흔히 발생하는 TLS 트래픽에 섞입니다.

**노출되는 지점.** 객체 또는 계정 식별자는 고정되어 있고, 드물게 사용하는 프로세스가 이를 반복해서 가져오며, 콘텐츠가 디코딩된 뒤 두 번째 아웃바운드 연결이 이어집니다. 제공업체의 계정 및 API 기록을 통해 게시자와 운영자를 연결할 수도 있습니다.

**방어 교훈.** 프록시 경로와 객체 ID를 전체 그대로 보존하고, 엔드포인트 프로세스 계보를 기록하세요. “GitHub에 연결됨”과 같은 도메인 수준 이벤트만으로는 정보가 지나치게 거칩니다.

## <span class="translation-source-anchor" id="turla-satellite-address-c2"></span>Turla: 위성 주소를 이용한 C2

**공개된 조사 결과.** Kaspersky는 Turla가 구형 단방향 DVB-S 인터넷 서비스의 암호화되지 않은 다운스트림 방송을 악용했다고 보고했습니다. 위성 서비스 범위 안의 운영자는 합법적인 가입자 주소를 선택해 그 주소로 방송되는 응답을 수신할 수 있었습니다. 이에 따라 C2는 다른 지역의 위성 제공업체를 통해 호스팅되는 것처럼 보였습니다.<sup>[[8]](#references)</sup>

**개인정보 보호 효과.** 겉으로 드러난 서버 주소만으로는 수신자를 식별할 수 없었으며, 일반적인 호스팅 서버 압수나 WHOIS 조회 절차도 효과가 제한적이었습니다.

**노출되는 지점.** 공격자는 여전히 아웃바운드 요청 경로가 필요했고, 라우팅은 비대칭이었으며, 합법적인 가입자는 C2 교환을 시작하지 않았습니다. RF/제공업체 조사로 수신 범위를 좁힐 수도 있었습니다.

**방어 교훈.** 지리적 위치는 여러 가설 중 하나로만 취급하세요. 경로의 대칭성, RTT, 라우팅 소유권, 그리고 해당 엔드포인트가 실제로 관찰된 서비스를 제공할 수 있는지를 확인하세요.

## <span class="translation-source-anchor" id="cyclops-blink-and-vpnfilter-edge-devices-as-durable-cover"></span>Cyclops Blink 및 VPNFilter: 지속적인 위장 수단으로 활용된 엣지 장치

**공개된 조사 결과.** 2022년 NCSC/CISA/FBI/NSA 권고문은 WatchGuard 장치에 배포된 Sandworm의 모듈형 Cyclops Blink 악성코드를 설명했습니다. 이 악성코드는 펌웨어 업데이트로 지속성을 확보하고 모듈을 추가할 수 있었습니다. DOJ는 이와 별도로, 라우터와 NAS 장치로 구성된 과거 APT28 VPNFilter 봇넷이 정보 수집, 파괴적 활동 및 오인 유도를 할 수 있다고 설명했습니다.<sup>[[9]](#references)</sup><sup>[[10]](#references)</sup>

**개인정보 보호 효과.** 엣지 장치는 항상 온라인 상태이고 인프라로 신뢰받으며 EDR 적용이 미흡한 경우가 많습니다. 펌웨어 지속성은 일반적인 재시작 후에도 살아남을 수 있고, 피해 장치를 릴레이나 제어 지점으로 만들 수 있습니다.

**노출되는 지점.** 펌웨어 무결성, 공급업체별 임플란트 프로토콜, 예상치 못한 관리 인터페이스 노출, 구성 변경 및 아웃바운드 비콘입니다. 엣지 장치는 투명한 네트워크 장비가 아니라 포렌식 조사 대상이어야 합니다.

## <span class="translation-source-anchor" id="dprk-identity-network-and-financial-layering"></span>북한: 신원·네트워크·금융 계층화

**공개된 조사 결과.** DOJ 사건 기록에 따르면 북한 노동자들은 허위 또는 도용된 신원 자료와 VPN을 이용해 원격 근무 일자리를 얻고, 암호화폐를 받은 뒤 송금을 나누고, 자산이나 체인을 바꾸고, NFT를 사용하며, 수익금을 다른 자금과 섞었습니다. 다른 사건 기록에는 OTC 거래자와 페이퍼컴퍼니가 도난당한 암호화폐를 구매 대금으로 전환한 사례도 나와 있습니다. 미 재무부와 FBI는 라자루스/트레이더트레이터의 수익금이 믹서로 흘러간 정황을 공개적으로 연결하고, 대규모 탈취 사건에 사용된 주소를 식별했습니다.<sup>[[11]](#references)</sup><sup>[[12]](#references)</sup>

**개인정보 보호에 미치는 영향.** 이는 “비공개 코인”이 아닙니다. 여러 영역이 연결된 체인입니다. 페르소나와 원격 접속은 작업자의 위치를 숨기고, 암호화폐는 가치를 이동시키며, 자금 세탁 단계는 단순한 거래 내역으로 설명하기 어렵게 만들고, OTC 거래자와 페이퍼컴퍼니는 상품 및 법정화폐와의 연결고리 역할을 합니다.

**정체가 드러나는 단서.** 고용주 측 이상 징후와 기기 이상 징후, 반복적으로 이용되는 조력자, 블록체인상의 시점·가치 연속성, 거래소·브리지 기록, 제재 대상 주소, 계정 신원, 배송·회사 기록을 통해 체인의 연결고리를 다시 파악할 수 있습니다.

**방어를 위한 교훈.** 채용, IAM, 엔드포인트, 급여, 블록체인, 제재 담당 팀은 공통 사례 모델을 마련해야 합니다. 자세한 내용은 [금융 거래 은폐 기법](financial-obfuscation-tradecraft.md)에서 확인할 수 있습니다.

## <span class="translation-source-anchor" id="cross-case-patterns"></span>사례 간 공통 패턴

| 패턴 | APT 사례 | 방어 측의 대응 |
|---|---|---|
| 출구는 또 다른 피해자 | APT28/Moobot, Volt Typhoon/KV, ORB | 출구를 조사하고 문제를 해결하되, 출구 위치를 공격자 위치와 동일시하지 마세요 |
| 경계마다 필요한 통제가 다릅니다 | 가장 가까운 유사 사례: APT28 | 내부 및 무선 접속에도 인터넷 접속과 동일한 수준의 신원 확인을 적용하세요 |
| 합법적인 서비스는 라우팅 계층 역할을 합니다 | APT29, APT41 | 대상 도메인뿐 아니라 객체·경로·프로세스 맥락도 보존하세요 |
| 엣지 장치에는 원격 측정 데이터가 부족합니다 | KV, Moobot, Cyclops Blink, ORB | 구성·인증·흐름 로그를 중앙화하고 펌웨어 및 인벤토리를 확인하세요 |
| 인프라는 여러 주체가 공유하며 수명이 짧습니다 | 중국 연계 ORB | 행동 양식과 토폴로지를 기준으로 클러스터링하고 시간에 따른 역할 변화를 추적하세요 |
| 여러 약한 분리 요소가 결합됩니다 | 북한 페르소나 + VPN + 암호화폐 + OTC | 신원, 기기, 네트워크, 결제 및 물리적 증거를 결합한다 |

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Volexity — 최근접 이웃 공격](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [2] [미국 법무부 — GRU가 통제하는 Moobot 라우터 봇넷 교란](https://www.justice.gov/archives/opa/pr/justice-department-conducts-court-authorized-disruption-botnet-controlled-russian)
- [3] [미국 법무부 — 중국 인민공화국 KV 봇넷 교란](https://www.justice.gov/archives/opa/pr/us-government-disrupts-botnet-peoples-republic-china-used-conceal-hacking-critical)
- [4] [CISA AA24-038A — 중국 인민공화국 행위자들이 미국 핵심 인프라를 침해하고 지속적인 접근 권한을 유지](https://www.cisa.gov/sites/default/files/2024-03/aa24-038a_csa_prc_state_sponsored_actors_compromise_us_critical_infrastructure_3.pdf)
- [5] [Google Cloud/Mandiant — 중국 연계 첩보 행위자들이 ORB 네트워크를 사용](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [6] [MITRE ATT&CK — 도메인 프론팅(T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [7] [MITRE ATT&CK — 데드 드롭 리졸버(T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [Kaspersky Securelist — 위성 투를라](https://securelist.com/satellite-turla-apt-command-and-control-in-the-sky/72081/)
- [9] [CISA/NCSC/FBI/NSA — Cyclops Blink 권고문 AA22-054A](https://www.cisa.gov/sites/default/files/publications/AA22-054A%20New%20Sandworm%20Malware%20Cyclops%20Blink%20Replaces%20VPN%20Filter.pdf)
- [10] [미국 법무부 — APT28 VPNFilter 교란](https://www.justice.gov/archives/opa/pr/justice-department-announces-actions-disrupt-advanced-persistent-threat-28-botnet-infected)
- [11] [미국 법무부 — 북한 대외무역은행 대표, 암호화폐 자금 세탁 공모 혐의로 기소](https://www.justice.gov/archives/opa/pr/north-korean-foreign-trade-bank-representative-charged-crypto-laundering-conspiracies)
- [12] [미국 재무부 — Blender.io 제재 및 Lazarus 자금](https://home.treasury.gov/news/press-releases/jy0768)
- [13] [CISA AA25-239A — 전 세계 네트워크 침해를 일으키는 중국 국가 지원 행위자 대응](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-239a)
- [14] [Google Cloud/Mandiant — 라우터 속 유령: UNC3886의 Juniper 라우터 표적 공격](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-targets-juniper-routers)
{{#include ../banners/hacktricks-training.md}}
