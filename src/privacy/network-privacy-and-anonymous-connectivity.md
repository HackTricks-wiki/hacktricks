# <span class="translation-source-anchor" id="network-privacy--anonymous-connectivity"></span>네트워크 프라이버시 및 익명 연결

{{#include ../banners/hacktricks-training.md}}

네트워크 프라이버시는 라우팅 결정이지, 완전한 신원 보호가 아닙니다. 누가 **출처**, **목적지**, **콘텐츠**, **타이밍**을 연결할 수 없어야 하는지 고려해 경로를 선택하세요.

정규화된 목록—모든 접근 경로 유형의 `Pros`, `Cons`, 단계별 `Procedure`, `Detection`—을 보려면 [익명 인터넷 액세스 기법 카탈로그](anonymous-internet-access-techniques.md)에서 시작하세요. 이 페이지에서는 일반적으로 배포할 수 있는 옵션을 자세히 설명합니다.

## <span class="translation-source-anchor" id="what-each-observer-can-usually-see"></span>각 관찰자가 일반적으로 볼 수 있는 정보

| 경로 | 로컬 네트워크 / ISP | 중개자 | 목적지 | 주요 한계 | 상대 속도 |
|---|---|---|---|---|---|
| 직접 HTTPS 연결 | 출처, 목적지 메타데이터, 타이밍/데이터량 | 호스팅/CDN에서 연결을 확인할 수 있음 | 출처 IP, 브라우저/앱 데이터 | 출처 IP 프라이버시 없음 | 가장 빠름 |
| 상용 VPN | 출처에서 VPN에 연결된 사실; 일반적인 목적지 메타데이터는 확인할 수 없음 | VPN에서 출처와 목적지 메타데이터를 확인할 수 있음 | VPN 출구 IP | 단일 제공업체가 상관관계 분석 지점이 됨 | 대체로 빠름 |
| 자체 호스팅 VPN/VPS | 출처에서 VPS에 연결된 사실 | 호스트/계정/결제/컨트롤 플레인 로그 | VPS 송신 IP | 대여한 서버/계정으로 쉽게 귀속 가능 | 대개 빠름 |
| Tor Browser | Tor/브리지에 연결된 출처, 타이밍/트래픽 양 | 각 릴레이는 제한된 일부만 봄 | Tor 출구, 브라우저 데이터 | 느림, 계정/엔드포인트/상관관계 위험 | Moderate/slow |
| Tails/Whonix | 비슷한 Tor 경로, 더 강력한 라우팅 경계 | 동일한 Tor의 한계 | Tor 출구/애플리케이션 데이터 | 운영상의 실수와 호스트/하드웨어는 여전히 남음 | Moderate/slow |
| 공용 게스트 Wi-Fi + HTTPS | 장소에서 로컬 기기/타이밍 및 목적지를 확인할 수 있음 | 장소의 ISP는 메타데이터를 확인할 수 있음 | 게스트 공인 IP | 물리적 위치/캡티브 포털/기기 상관관계 | Fast/variable |
| 셀룰러 핫스팟 | 통신사는 가입자/기기/위치 및 목적지를 확인할 수 있음 | 사용하는 경우 VPN/Tor | 통신사, VPN 또는 Tor 출구 IP | 모바일 가입 정보와 위치는 지속적으로 식별자로 남음 | Fast/variable |
| 믹스넷 | 접속 지점에서는 믹스넷 사용 여부와 트래픽의 시간·양을 확인할 수 있음 | 다수의 믹싱 노드 | Gateway/egress | 생태계가 형성 중이며 지연 시간과 대역폭 비용이 발생함 | 가장 느림 |

HTTPS는 전송 중인 콘텐츠를 보호하지만 모든 메타데이터를 보호하지는 않습니다. EFF에 따르면 페이지 경로, 자격 증명, 메시지가 암호화되어 있어도 도메인, 시간, 트래픽 크기는 중개자에게 계속 노출될 수 있습니다.<sup>[[1]](#references)</sup>

암호화된 오버레이가 자동으로 익명성 네트워크가 되는 것은 아닙니다. Yggdrasil의 직접 피어는 서로의 IP 주소를 볼 수 있습니다.<sup>[[20]](#references)</sup> 해당 오버레이의 [사용자 공간 전달 및 SOCKS 전송](../generic-hacking/tunneling-and-port-forwarding.md#yggdrasil-userspace-overlay-with-yggstack)은 터널링 옵션이지, 출처 익명화 계층은 아닙니다.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="vpns-fast-privacy-with-concentrated-trust"></span>VPN: 신뢰가 집중되는 빠른 프라이버시 보호

VPN은 접속 ISP로부터 목적지 메타데이터를 숨기거나, 신뢰할 수 없는 네트워크의 첫 번째 홉을 보호하거나, 안정적인 작업용 송신 주소를 제공하거나, 사설 네트워크에 접속할 때 유용합니다. VPN은 사용자를 **익명으로 만들지** 않습니다. VPN 제공자는 출발지 연결을 확인할 수 있으며 목적지 메타데이터를 관찰할 수 있습니다. 계정, 쿠키, GPS, 지문 정보, 결제 정보는 그대로 남습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="provider-evaluation-checklist"></span>VPN 제공자 평가 체크리스트

1. **소유권 및 관할권:** 법인, 모회사, 운영 국가, 인프라 하청업체, 적용되는 법적 절차를 확인합니다.
2. **수집 데이터:** 계정·청구 정보, 출발지 IP, 연결 시각, 대역폭, 오류 원격 측정 데이터, DNS 쿼리, 목적지 로그를 구분합니다. “브라우징 로그 없음”이 “데이터를 수집하지 않음”을 뜻하지는 않습니다.
3. **보관 및 삭제:** 정확한 보관 기간과 백업, 사기 방지 시스템, 데이터 처리 업체에도 동일한 일정이 적용되는지 확인합니다.
4. **근거:** 범위, 날짜, 조사 결과, 개선 조치가 공개된 감사 보고서, 재현 가능하거나 오픈 소스인 클라이언트, 투명성 보고서, 문서화된 사고를 우선합니다.
5. **프로토콜 및 클라이언트:** 유지 관리되는 WireGuard, OpenVPN 또는 검토를 거친 다른 프로토콜, 자동 업데이트, DNS 및 IPv6 처리, 킬 스위치, 플랫폼별 누출 테스트를 확인합니다.
6. **비즈니스 모델:** 무료 또는 보조금 지원 서비스의 재원을 파악합니다. 앱 스토어에 등록되어 있다는 사실만으로 신뢰할 수 있는 운영이 입증되지는 않습니다.
7. **결제 적합성:** 대체 결제 수단을 사용하면 VPN 제공자에게 노출되는 결제 정보는 줄일 수 있지만, 연결할 때마다 관찰되는 출발지 IP는 지워지지 않습니다.

### <span class="translation-source-anchor" id="configure-and-verify-a-vpn"></span>VPN 구성 및 확인

1. 제공자 또는 조직의 공식 출처에서 서명된 클라이언트를 설치합니다.
2. 문서화된 경로를 우회해야 하는 경우가 아니라면 **전체 터널**을 선택합니다. 분할 터널링은 상관관계 분석 및 데이터 누출 경로를 만듭니다.
3. 연결이 끊기면 트래픽을 차단하는 동작과 상시 연결을 활성화하고, 재연결 중에도 트래픽을 차단합니다.
4. DNS를 터널을 통해 보내고 IPv4와 IPv6를 모두 테스트합니다. 안전하게 터널링할 수 없는 프로토콜만 비활성화하고, 그에 따른 기능 손실을 감수할 수 있는지 확인합니다.
5. 절전 모드 진입 및 해제, 네트워크 전환, 캡티브 포털 로그인, 터널 충돌, 핫스팟 테더링을 테스트합니다. NCSC는 일부 플랫폼에서 테더링된 클라이언트의 트래픽이 휴대전화의 VPN을 우회할 수 있다고 경고합니다.<sup>[[2]](#references)</sup>
6. 조직이 관리하는 테스트 엔드포인트를 사용해 관찰된 IPv4, IPv6, DNS 리졸버 및 연결 시간을 기록하세요. 민감한 업무 정보를 무작위 ‘누출 테스트’ 사이트에 노출하지 마세요.
7. 클라이언트, OS, 네트워크 또는 정책이 변경된 뒤 다시 테스트하세요.

### <span class="translation-source-anchor" id="hostile-lan-routing-bypasses"></span>악의적인 LAN을 통한 라우팅 우회

운영체제가 패킷을 VPN으로 암호화하기 **전에** 경로를 선택하기 때문에, 선택된 패킷이 VPN을 우회하는 동안에도 VPN은 겉으로 ‘연결됨’ 상태를 유지할 수 있습니다. TunnelCrack은 흔히 사용되는 라우팅 예외를 악용하는 두 가지 방법을 보여 주었습니다. **LocalNet**은 인터넷 목적지가 직접 연결된 서브넷에 있는 것처럼 보이게 만들고, **ServerIP**는 VPN 게이트웨이의 주소 확인을 위조해 대상 주소가 VPN 전송에 필요한 일반 네트워크 예외를 상속하도록 합니다. 이는 WireGuard, OpenVPN, IPsec 또는 TLS의 취약점이 아니라 클라이언트/라우팅 오류입니다. HTTPS 페이로드는 종단 간 암호화된 상태로 유지되지만, 로컬 관찰자는 목적지/타이밍 메타데이터와 암호화되지 않은 프로토콜 데이터를 복구할 수 있습니다.<sup>[[18]](#references)</sup>

TunnelVision은 DHCP 옵션 121을 통해 동일한 암호화 전 라우팅 원리를 적용합니다. 악의적이거나 침해된 DHCP 서버는 VPN의 포괄 경로보다 더 구체적인 클래스리스 경로를 설치해 임의의 호스트나 범위에 대해 물리 인터페이스를 선택할 수 있습니다. VPN 제어 채널은 계속 살아 있을 수 있으므로, 터널 연결 해제만을 기준으로 작동하는 킬 스위치는 활성화되지 않을 수 있으며, 단 한 번의 공개 ‘IP 누출’ 검사로는 선택적 우회를 발견하지 못할 수 있습니다.<sup>[[19]](#references)</sup>

물리 인터페이스에서 DHCP와 인증된 VPN 전송만 허용하는 패킷 필터 킬 스위치라면 연결 실패 시 차단하는 동작으로 전환할 수 있지만, 표적 경로 삽입은 여전히 선택적 서비스 거부 사이드 채널을 만들 수 있습니다. 중요도가 높은 Linux 워크로드에는 더 강력한 [경로 강제 네트워크 네임스페이스 패턴](advanced-network-privacy-architectures.md#enforce-the-route-per-workload)을 사용하는 것이 좋습니다. 이 패턴에서는 애플리케이션 네임스페이스에 물리 인터페이스나 암호화되지 않은 네트워크의 기본 경로가 없습니다.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="owned-lab-verification"></span>자체 실험실에서 검증하기

소유한 AP, DHCP 서버, VPN 엔드포인트 및 목적지를 사용해 정확한 클라이언트/OS/버전을 테스트하세요. 라우팅 및 패킷 필터 구현은 플랫폼마다 다르므로 제품 전반에 대한 주장은 빠르게 낡습니다. 테스트 서버뿐 아니라 엔드포인트 자체에서도 패킷을 캡처하세요. 송신 IP 확인 웹사이트만으로는 모든 목적지의 트래픽이 터널을 통과한다는 사실을 입증할 수 없습니다.<sup>[[18]](#references)[[19]](#references)</sup>

1. VPN에 연결하고 VPN 서버 주소를 기록한 뒤 모든 IPv4/IPv6 라우팅 테이블과 정책 라우팅 규칙을 저장하세요. Windows에서는 `route print`를, macOS에서는 `netstat -rn`을 사용하고, Linux에서는 아래 명령을 사용하세요.
2. 소유한 여러 목적지 IP에 대해 선택된 경로를 조회하세요. 문서화된 VPN 전송 엔드포인트를 제외하면 다음 홉/인터페이스는 터널이어야 합니다.
3. TunnelVision을 테스트하려면 제어되는 DHCP 네트워크에서 임대를 갱신하고, 옵션 121 경로를 **소유한 테스트 목적지에만** 설치하세요. 트래픽이 계속 터널을 통과하거나 차단되고, 물리 인터페이스를 통해 목적지 트래픽으로 전송되지 않아야 통과입니다.
4. LocalNet을 테스트하려면 클라이언트에 `203.0.113.0/24`와 같은 실험실 전용 공용 문서용 서브넷을 할당하고, 소유한 테스트 목적지를 그 안에 배치하세요. LAN 액세스를 활성화해도 인터넷용 목적지가 터널을 우회하지 않는지 확인하세요.
5. ServerIP를 테스트하려면 VPN에 연결하기 전에 제어되는 DNS가 소유한 VPN 호스트 이름을 소유한 테스트 목적지로 확인하도록 설정하고, 실험실 게이트웨이는 VPN 전송을 실제로 소유한 VPN 엔드포인트로 전달하도록 설정하세요. 클라이언트는 위조된 주소로 향하는 관련 없는 애플리케이션 트래픽을 예외 처리해서는 안 됩니다.
6. ‘로컬 네트워크 액세스’를 활성화한 경우와 비활성화한 경우 모두 테스트하고, 재연결, 절전/복귀, 네트워크 전환 및 VPN 프로세스 충돌 후에도 반복하세요. IPv4, IPv6 및 DNS를 각각 테스트하세요.
7. 물리 인터페이스 캡처를 살펴보세요. 여기에는 DHCP와 VPN 서버로 향하는 암호화된 패킷이 있어야 하며, 소유한 테스트 목적지로 직접 향하는 패킷이 있어서는 안 됩니다. 또한 사용자 메시지나 연결 복구 후에도 거부된 우회가 아무런 알림 없이 대체 경로로 전환되지 않는지 확인하세요.

```bash
# Run route monitoring and capture in separate terminals.
TEST_IP=203.0.113.10 # replace with the owned test endpoint
ip -4 route show table all
ip -6 route show table all
ip route get "$TEST_IP"
ip monitor route
sudo tcpdump -ni any "host $TEST_IP"
```

## <span class="translation-source-anchor" id="tor-browser-stronger-web-unlinkability"></span>Tor Browser: 더 강력한 웹상 비연결성

Tor는 여러 릴레이를 거치는 회로를 구축하므로, 일반적으로 어느 한 릴레이도 출발지와 목적지를 모두 알 수 없습니다. 목적지는 사용자의 IP가 아니라 Tor 출구를 보며, 로컬 네트워크에는 일반적으로 Tor 연결이 표시됩니다.<sup>[[3]](#references)</sup> Tor는 지연 시간이 짧은 TCP 애플리케이션을 위해 설계되어 속도가 느리고 양쪽 끝을 모두 연관 지어 분석할 수 있는 공격자에 대한 보호를 보장하지 못합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="safe-tor-browser-workflow"></span>안전한 Tor Browser 사용 절차

1. Tor Browser는 Tor Project 또는 공식 미러에서만 다운로드하고, 가능하면 서명을 확인하세요.
2. 일반 브라우저를 Tor SOCKS 포트에 연결하지 말고 **Tor Browser**를 사용하세요. 일반 브라우저는 DNS/WebRTC 정보와 식별 가능한 상태를 유출할 수 있습니다.<sup>[[5]](#references)</sup>
3. 기본 창 크기, 글꼴, 확장 프로그램 및 개인정보 보호 설정을 유지하세요. 추가 기능을 설치하면 브라우저가 더 고유하게 식별될 수 있습니다.<sup>[[6]](#references)</sup>
4. 웹사이트가 더 많이 제대로 작동하지 않을 수 있음을 감수할 수 있다면 보안 수준으로 **더 안전함** 또는 **가장 안전함**을 선택하세요.
5. Tor 직접 연결이 차단되거나 일반 릴레이의 IP가 로컬 네트워크에 노출되는 것이 허용할 수 없는 경우 브리지를 사용하세요. 브리지는 쉽게 알아채는 것을 어렵게 하지만 트래픽 분석을 없애지는 않습니다.<sup>[[7]](#references)</sup>
6. 신원을 드러내는 계정에 로그인하거나, 식별 정보를 제공하거나, 다운로드한 활성 문서를 외부 네트워크에 연결된 애플리케이션에서 열지 마세요.
7. 각 신원마다 별도의 세션/컨텍스트를 사용하세요. “새 회로”는 브라우저/애플리케이션의 신원을 지우는 것과 다릅니다. 상황에 따라 **새 신원**을 사용하거나 격리된 환경을 재시작하세요.
8. 인증된 HTTPS 또는 인증된 onion 서비스를 우선 사용하세요. Tor 출구는 암호화되지 않은 HTTP 트래픽을 관찰할 수 있습니다.

### <span class="translation-source-anchor" id="tor-plus-vpn"></span>Tor와 VPN 함께 사용하기

함께 사용한다고 해서 자동으로 더 안전해지는 것은 아닙니다. Tor 앞에 VPN을 두면 VPN은 출발지를 알지만 ISP에는 Tor 릴레이에 직접 연결하는 것이 숨겨질 수 있습니다. VPN을 Tor 뒤에 두면 VPN이 Tor 이후 활동을 일관되게 볼 수 있어 익명성 집합이 작아질 수 있습니다. 잘못 설정하면 정보가 유출될 수 있습니다. Tor Project는 명시적인 위협 모델을 가진 고급 사용자에게만 이러한 조합을 권장합니다.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="public-and-guest-wi-fi"></span>공용 및 게스트 Wi-Fi

최신 HTTPS를 사용하면 주변 사용자가 적절히 암호화된 웹 콘텐츠를 읽지 못하는 경우가 대부분이지만, 게스트 Wi-Fi는 익명성을 보장하지 않습니다. 장소 운영자는 연결 시각, 기기 식별자, 캡티브 포털 데이터, 접속 대상 및 DHCP 세부 정보를 기록할 수 있습니다. 카메라, 구매 내역, 이동 수단 및 현장 관찰을 통해 사용자의 신원을 알아낼 수도 있습니다. 이름이 비슷한 가짜 핫스팟도 포털 로그인 정보를 수집하거나 암호화되지 않은 트래픽을 조작할 수 있습니다.<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="lawful-guest-network-workflow"></span>합법적인 게스트 네트워크 사용 절차

1. 게스트용으로 제공된 네트워크나 소유자가 명시적으로 사용을 허가한 네트워크만 사용하세요. 직원에게 정확한 SSID와 포털 사용 절차를 확인하세요.
2. 도착하기 전에 엔드포인트와 여행용 라우터를 업데이트하세요. 파일/프린터 공유, 인바운드 검색, 자동 연결 및 저장된 네트워크 검색을 비활성화하세요.
3. 운영체제의 비공개/임의 Wi-Fi 주소 기능을 켜세요. 최신 Apple 시스템은 개방형/보안이 취약한 네트워크에서 주소를 주기적으로 변경할 수 있으며, 최신 Android의 무작위 주소는 일반적으로 SSID별로 계속 유지됩니다. 이렇게 해도 로컬 식별자 하나만 줄어듭니다.<sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>
4. 권한이 있는 워크스테이션과 게스트 네트워크 사이에 조직이 관리하는 여행용 라우터나 신뢰도가 낮은 브리지 기기를 사용하는 것이 좋습니다. 이렇게 하면 방화벽/VPN 정책을 한곳에서 관리할 수 있지만, 장소 운영자에게 라우터가 숨겨지는 것은 아닙니다.<sup>[[12]](#references)</sup>
5. 캡티브 포털은 지정된 저신뢰 기기/브라우저를 통해서만 완료하세요. 익명으로 보이는 환경에서는 개인 자격 증명이나 재사용 중인 자격 증명을 절대 입력하지 마세요. 연결이 설정되면 포털 브라우저를 닫으세요.
6. 민감한 활동을 하기 전에 전체 터널 VPN 또는 Tor를 시작하고, 연결이 끊기면 트래픽이 차단되는지 확인하세요.
7. 사용 후 네트워크를 삭제하고 포털의 계정/데이터 보존 정책을 확인하세요.

{% hint style="danger" %}
이웃의 Wi-Fi를 해킹하거나, 포털을 우회하거나, 유출된 게스트 자격 증명을 사용하거나, 다른 게스트의 접속 권한을 복제하거나, 카페에 라즈베리 파이를 숨기는 것은 무단 행위이지 개인정보 보호 기법이 아닙니다. 안전한 대안은 합법적인 게스트 네트워크, 고객이 승인한 장소, 또는 부동산 소유자의 서면 동의를 얻어 설치하고 회수하는 문서화된 드롭 노드입니다.
{% endhint %}

## <span class="translation-source-anchor" id="travel-routers"></span>여행용 라우터

여행용 라우터를 사용하면 워크스테이션을 신뢰할 수 없는 로컬 브로드캐스트로부터 격리하고, 방화벽을 적용하고, 일관된 내부 SSID를 제공하며, VPN에 자동으로 다시 연결할 수 있습니다. 하지만 **익명성을 보장하지는 않습니다** . 상위 네트워크는 라우터의 무선 식별 정보와 트래픽 발생 시점을 볼 수 있고, VPN 제공업체는 터널의 출발지를 볼 수 있습니다.

- 지원되는 OpenWrt/제조업체 펌웨어를 사용하고 사용하지 않는 서비스를 제거하세요.
- 이더넷이나 고유한 비밀번호가 설정된 전용 관리 SSID를 통해 관리하세요.
- WAN 측 관리, UPnP, WPS, 파일 공유, 원치 않는 인바운드 트래픽을 비활성화하세요.
- 지원되고 허용되는 경우에만 WAN MAC 주소 무작위화/비공개 설정을 사용하세요.
- DNS와 IPv6를 포함해 라우터에 VPN 정책을 적용하고, 터널에 장애가 발생하면 외부로 나가는 트래픽을 차단하세요.
- 휴대폰 핫스팟이 테더링된 기기의 트래픽을 휴대폰 VPN으로 터널링한다고 가정하지 말고 직접 테스트하세요.

## <span class="translation-source-anchor" id="cellular-sims-and-esims"></span>셀룰러, SIM 및 eSIM

셀룰러는 편리하지만 익명성을 보장하지 않습니다. 통신사는 가입자/기기 식별 정보와 네트워크 접속으로 파악한 위치를 보관합니다. eSIM도 여전히 모바일 가입 서비스입니다. 선불 요금제가 미등록을 의미한다고 단정할 수 없습니다. 등록 요건은 국가마다 다르며 변경됩니다.<sup>[[13]](#references)</sup>

Operationally:

- 가상의 가입자를 만들려는 것이 아니라 개인 데이터 노출을 줄이려는 목적으로, 별도의 지원 기기를 사용하세요.
- 위협 모델에 함께 있는 위치가 포함된다면 개인 휴대전화와 별도의 기기를 계속 나란히 휴대하지 마세요.
- 사용하지 않는 셀룰러, Wi-Fi, Bluetooth 및 위치 접근을 비활성화하세요. 전원을 끄는 것이 UI 설정을 전환하는 것보다 더 확실한 무선 차단 방법입니다.
- 민감한 트래픽은 승인된 VPN/Tor 경로 안에서 전송하되, 통신사는 가입 정보/기기 위치와 터널의 엔드포인트를 여전히 알고 있다는 점을 인식하세요.
- 현행 등록 및 보존 규정은 국가 규제기관이나 현지 법률 전문가에게 확인하고, 온라인의 “익명 SIM 국가” 목록에 의존하지 마세요.

## <span class="translation-source-anchor" id="dns-and-tls-metadata"></span>DNS 및 TLS 메타데이터

- **DoH/DoT/DoQ**는 클라이언트와 리졸버 사이의 DNS를 암호화해 로컬에서 간단히 읽거나 수정하지 못하게 하지만, 리졸버는 여전히 쿼리와 전송 식별 정보를 확인할 수 있습니다. 이는 신뢰 대상을 바꿀 뿐 익명성을 제공하지 않습니다.<sup>[[14]](#references)</sup>
- **ODoH**는 프록시를 추가해 프록시와 대상 서버가 공모하지 않는 한 리졸버가 클라이언트 IP를 알 필요가 없도록 합니다. 트래픽 분석은 명시적으로 범위에 포함되지 않습니다.<sup>[[15]](#references)</sup>
- **TLS 암호화 클라이언트 헬로(ECH)** 는 클라이언트, DNS 및 서버가 이를 지원할 때 TLS 핸드셰이크에서 내부 서버 이름을 보호할 수 있습니다. 대상 IP, 시점, 트래픽 양, 그리고 엔드포인트는 여전히 보입니다.<sup>[[16]](#references)</sup>
- 올바르게 구성된 VPN 또는 Tor 환경에서는 DNS가 해당 환경에서 지원하는 경로를 따라야 합니다. 별도의 리졸버를 추가하면 새로운 관찰자나 지문이 생길 수 있습니다.

### <span class="translation-source-anchor" id="encrypted-dnsech-verification-workflow"></span>암호화 DNS/ECH 검증 절차

1. DNS를 VPN/Tor 환경, 운영체제 또는 애플리케이션 중 어디에서 제어할지 결정합니다. 서로 관련 없는 리졸버를 여러 개 겹쳐 사용하지 말고, 의도한 **한** 계층에서 구성하세요.
2. 공개된 개인정보 보호 및 보존 정책을 기준으로 리졸버를 선택하고, 플랫폼이 지원하는 경우 엄격한 암호화 모드를 사용 설정합니다. 기회적 폴백은 눈에 띄지 않게 평문 방식으로 되돌아갈 수 있습니다.
3. 직접 관리하는 권한 테스트 영역의 고유한 하위 도메인을 조회하고, 권한 서버 로그에서 의도한 재귀 리졸버가 확인되는지 검증합니다.
4. 승인을 받은 상태에서 테스트 기기의 트래픽만 캡처합니다. 액세스 네트워크가 평문 DNS를 읽을 수 없는지 확인하되, 암호화된 리졸버 또는 터널의 엔드포인트는 볼 수 있다는 점에 유의하세요.
5. 암호화된 리졸버가 차단되거나 연결되지 않는 상황을 테스트합니다. 통과 기준은 선택한 폐쇄 우선 동작 또는 문서화된 폴백 동작이지, 실수로 평문 쿼리가 나가는 것이 아닙니다.
6. ECH의 경우, 직접 관리하는 ECH 지원 호스트를 사용하고 클라이언트/서버 진단 정보를 살펴 **내부** ClientHello가 수락되었는지 확인합니다. HTTPS 레코드가 제공된다는 사실만으로 ECH 성공이 입증되지는 않습니다.
7. 네트워크 변경, 캡티브 포털 접속, 브라우저 업데이트 및 VPN 재연결 후 다시 확인합니다. 나중에 관리자가 우회 경로를 만들지 않도록 DNS/ECH를 어느 구성 요소가 담당하는지 기록하세요.

## <span class="translation-source-anchor" id="mixnets"></span>믹스넷

Nym이나 Katzenpost 같은 믹스넷은 타이밍 상관관계 분석을 막기 위해 고정 크기 패킷, 지연, 순서 변경 및 커버 트래픽을 추가합니다. 이러한 특성에는 지연 시간과 대역폭 비용이 따르며, 독립적인 대규모 배포 근거는 제한적입니다. 현재의 소비자용 믹스넷은 Tor/VPN보다 빠르거나 이를 대체한다고 보장되는 수단이 아니라 **새롭게 부상하는 고지연 옵션**으로 간주하세요.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="evaluation-workflow"></span>평가 절차

1. 유지 관리가 이루어지는 클라이언트와 정확히 지원되는 애플리케이션을 확인합니다. 문서화되지 않은 프록시를 통해 임의의 브라우저/시스템 트래픽을 강제로 보내지 마세요.
2. 진입 노드, 믹스 노드, 게이트웨이, 대상 및 공모 관련 가정을 다룬 최신 위협 모델을 읽으세요.
3. 공식 서명된 출처에서 별도의 테스트 환경에 설치하고, 안전하며 직접 관리하는 엔드포인트만 사용하세요.
4. 전달 지연 시간, 메시지 크기 제한, 신뢰성, 재전송 및 게이트웨이를 사용할 수 없을 때의 동작을 측정합니다.
5. 로컬 트래픽과 직접 관리하는 엔드포인트를 살펴 의도한 경로와 출처를 확인합니다. 응답에도 동일한 개인정보 보호 설계가 적용되는지 점검하세요.
6. 종료 및 장애 상황을 테스트합니다. 애플리케이션이 아무런 알림 없이 인터넷에 직접 연결되는 방식으로 폴백해서는 안 됩니다.
7. 속도를 높이려고 커버 트래픽을 끄거나 지연을 줄이거나 특이한 고정 경로를 선택하지 마세요. 이러한 변경은 명시된 익명성 모델을 무효화할 수 있습니다.
8. 구체적인 배포 환경, 독립적인 분석 및 운영 안정성이 결과의 중대성에 부합할 때까지는 실험 단계로 유지하세요.

## <span class="translation-source-anchor" id="network-preflight-checklist"></span>네트워크 사전 점검 목록

- [ ] 승인은 액세스 네트워크, 대상, 날짜 및 출발지 인프라를 포함합니다.
- [ ] 엔드포인트에 관련 없는 계정이나 활성 동기화 세션이 없습니다.
- [ ] IPv4, IPv6, DNS 및 재연결 동작이 계획과 일치합니다.
- [ ] 통제된 DHCP/로컬 서브넷 경로 주입으로 테스트 트래픽이 물리적 인터페이스를 통해 전송되지 않습니다.
- [ ] 대상에는 예상된 송신 트래픽만 표시됩니다.
- [ ] 민감한 트래픽 없이 캡티브 포털 및 핫스팟 동작을 테스트했습니다.
- [ ] 로컬 공유/검색 및 자동 네트워크 연결이 비활성화되어 있습니다.
- [ ] 관찰자 표와 잔여 트래픽 상관관계 위험을 수용했습니다.
- [ ] 제공업체 정책, 데이터 보존 및 긴급 연락처가 최신 상태입니다.

분할 지식 릴레이, 경로 적용 워크로드, 플러그형 전송, 어니언 서비스, I2P 및 일회용 원격 브라우저에 대한 자세한 내용은 [고급 네트워크 개인정보 보호 아키텍처](advanced-network-privacy-architectures.md)를 참조하세요.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [EFF — 나에게 맞는 VPN 선택하기](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [영국 NCSC — 기기 보안 지침: 가상 사설망](https://www.ncsc.gov.uk/collection/device-security-guidance/infrastructure/virtual-private-networks)
- [3] [Tor 프로젝트 — Tor가 제공하는 개인정보 보호 및 익명성 보호](https://support.torproject.org/about-tor/introduction/protections/)
- [4] [Tor 사양 — Tor 간략 소개](https://spec.torproject.org/intro/)
- [5] [Tor 프로젝트 — 다른 브라우저에서 Tor 사용하기](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/)
- [6] [Tor 프로젝트 — Tor 브라우저의 플러그인 및 부가 기능](https://support.torproject.org/tor-browser/features/plugins/)
- [7] [Tor 프로젝트 — Tor 차단 해제하기](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [8] [Tor 프로젝트 — VPN과 함께 Tor 브라우저 사용하기](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [9] [FTC 소비자 안내 — 공용 Wi-Fi 네트워크는 안전한가요?](https://consumer.ftc.gov/articles/are-public-wi-fi-networks-safe-what-you-need-know)
- [10] [Apple 플랫폼 보안 — Apple 기기의 Wi-Fi 개인정보 보호](https://support.apple.com/guide/security/wi-fi-privacy-with-apple-devices-sec31e483abf/web)
- [11] [Android 오픈소스 프로젝트 — MAC 주소 무작위화 구현하기](https://source.android.com/docs/core/connect/wifi-mac-randomization)
- [12] [영국 NCSC — 보안 권한 액세스 워크스테이션 원칙](https://www.ncsc.gov.uk/files/ncsc-principles-for-secure-privileged-access-workstations--paws-.pdf)
- [13] [GSMA — 의무적 SIM 등록: 정책 및 규제 관점](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [RFC 8932 — DNS 개인정보 보호 서비스 운영자를 위한 권고 사항](https://www.rfc-editor.org/rfc/rfc8932.html)
- [15] [RFC 9230 — 망각형 DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc9230.html)
- [16] [RFC 9849 — TLS 암호화 클라이언트 헬로](https://www.rfc-editor.org/rfc/rfc9849.html)
- [17] [Katzenpost — 위협 모델](https://katzenpost.network/docs/threat_model/)
- [18] [Xue 외 — 터널 우회: 라우팅 테이블 악용으로 VPN 클라이언트 트래픽 유출](https://www.usenix.org/system/files/usenixsecurity23-xue.pdf)
- [19] [Leviathan Security — TunnelVision: 공격자가 라우팅 기반 VPN의 정체를 드러내 VPN 트래픽을 완전히 유출하는 방법](https://www.leviathansecurity.com/blog/tunnelvision)
- [20] [Yggdrasil FAQ: Yggdrasil은 익명인가요?](https://yggdrasil-network.github.io/faq.html#is-yggdrasil-anonymous)
- [21] [Yggstack README](https://github.com/yggdrasil-network/yggstack)
{{#include ../banners/hacktricks-training.md}}
