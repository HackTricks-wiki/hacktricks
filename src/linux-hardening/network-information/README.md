# <span class="translation-source-anchor" id="network-information"></span>네트워크 정보

{{#include ../../banners/hacktricks-training.md}}

로컬 리스너, Unix 소켓, 네트워크에 연결된 소프트웨어는 외부 스캔에서 보이지 않는 경로를 노출할 수 있습니다. 먼저 호스트의 수신 대기 서비스와 각 엔드포인트를 소유한 프로세스를 확인하세요.

- [트래픽 캡처, 방화벽 및 송신 트래픽 분류](traffic-capture-and-firewall-egress.md)에서는 패킷 캡처, 필터링, 프록시 및 연결 테스트를 다룹니다.
- [Iptables 방화벽과 Suricata IDS/IPS](iptables-and-suricata.md)에서는 규칙 예시, 영구 적용, 시그니처 및 인라인 검사를 다룹니다.
- [로컬 네트워크 및 소켓 분류](local-network-and-socket-triage.md)에서는 루프백 서비스, Unix 소켓 및 컨테이너 네트워크를 다룹니다.
- [소켓 명령 주입](socket-command-injection.md)에서는 노출된 로컬 소켓을 통해 허용되는 명령을 다룹니다.
- Cisco SD-WAN Manager 어플라이언스에 발판이 마련된 경우는 [vManage 로컬 권한 상승](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md)을 참조하세요. 해당 제품의 ConfD CLI, REST API 및 root 소유 가져오기 경로는 일반적인 소켓 점검과는 별개입니다.

또한 [소켓 활성화 서비스](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access)도 파악하세요. 데몬이 비활성 상태여도 systemd가 보유한 리스너를 통해 연결할 수 있습니다.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [systemd.socket — 소켓 유닛 구성](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
