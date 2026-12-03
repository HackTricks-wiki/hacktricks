# <span class="translation-source-anchor" id="authorized-adversary-emulation-labs"></span>승인된 공격자 에뮬레이션 실습실

{{#include ../banners/hacktricks-training.md}}

이 실습은 무단 침해가 아니라 **관찰 가능한 아키텍처**를 재현합니다. 민감한 자격 증명을 두지 않고 타사 대상에 연결되지 않은 전용 Linux 실습 호스트에서 Docker를 사용해 실행하세요. 명시적인 정리를 위해 이름은 고정되어 있습니다.

{% hint style="danger" %}
아래의 자체 소유 컨테이너, AP, 라우터, 계정 또는 합성 거래를 공개 프록시, 이웃의 Wi-Fi, 제어 권한이 없는 프로덕션 CDN 테넌트 또는 실제 불법 자금으로 대체하지 마세요. 서면 승인은 모든 시스템과 무선 환경을 대상으로 해야 합니다.
{% endhint %}

## <span class="translation-source-anchor" id="lab-1-owned-orb-and-redirector-chain"></span>실습 1: 자체 소유 ORB 및 리디렉터 체인

**목표:** 각 릴레이가 인접한 홉만 보는 동안 대상에는 출구만 기록된다는 점을 보여줍니다. 이는 손상된 장치를 사용하지 않고 T1090.003/T1584 구조를 에뮬레이션합니다.

**요구 사항:** Docker Engine 및 `ht-orb-`로 시작하는 미사용 컨테이너 이름.

### <span class="translation-source-anchor" id="build"></span>빌드

```bash
docker network create ht-orb-entry
docker network create ht-orb-transit
docker network create ht-orb-target

docker run -d --name ht-orb-target --network ht-orb-target nginx:alpine

docker run -d --name ht-orb-r2 --network ht-orb-transit \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-target:80
docker network connect ht-orb-target ht-orb-r2

docker run -d --name ht-orb-r1 --network ht-orb-entry \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-r2:8080
docker network connect ht-orb-transit ht-orb-r1

docker run --rm --network ht-orb-entry curlimages/curl:latest \
  -sS http://ht-orb-r1:8080/ >/dev/null
```

### <span class="translation-source-anchor" id="verify-the-visibility-boundaries"></span>가시성 경계 확인

```bash
docker logs ht-orb-target
docker logs ht-orb-r1
docker logs ht-orb-r2
docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{println}}{{end}}' \
  ht-orb-r1 ht-orb-r2 ht-orb-target
```

예상 결과: Nginx는 `ht-orb-target`에서 일회성 클라이언트가 아니라 `ht-orb-r2` 주소를 기록합니다. 릴레이 로그에는 인접한 네트워크에서 들어온 연결만 표시됩니다. Docker 컨트롤 플레인 검사를 통해서는 전체 경로를 재구성할 수 있으며, 이는 제공업체/컨트롤러 증거와 유사합니다.

### <span class="translation-source-anchor" id="detection-experiments"></span>탐지 실험

1. 60초마다 요청을 반복하고 도착 간격과 바이트 수를 그래프로 표시합니다.
2. 동일한 주기와 애플리케이션 요청은 유지하면서 `ht-orb-r2`를 새 이름의 컨테이너/주소로 바꿉니다. IP만 사용하는 규칙은 체인을 놓치지만 동작 패턴으로는 연결할 수 있음을 확인합니다.
3. 실습 호스트에서 `tcpdump`로 세 개의 Docker 브리지에서 캡처하고 타임스탬프를 비교합니다.
4. `ht-orb-r2`를 중지하고 진입점에서 대상으로 직접 연결되는 대체 경로가 없는지 확인합니다.

### <span class="translation-source-anchor" id="teardown"></span>정리

```bash
docker rm -f ht-orb-r1 ht-orb-r2 ht-orb-target
docker network rm ht-orb-entry ht-orb-transit ht-orb-target
```

## <span class="translation-source-anchor" id="lab-2-snihost-mismatch-and-redirector-logging"></span>실습 2: SNI/Host 불일치 및 리디렉터 로깅

**목표:** 비공개 로컬 엣지에서 도메인 프론팅의 기반이 되는 라우팅 원리를 재현하고 어디에서 확인할 수 있는지 보여줍니다. 공개 CDN은 사용하지 않습니다.

### <span class="translation-source-anchor" id="build-a-local-tls-edge"></span>로컬 TLS 엣지 구축

```bash
ht_front_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=front.lab' \
  -keyout "$ht_front_dir/key.pem" -out "$ht_front_dir/cert.pem"

cat >"$ht_front_dir/default.conf" <<'EOF'
log_format routing '$remote_addr sni=$ssl_server_name host=$host request="$request"';
server {
    listen 443 ssl;
    server_name front.lab;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    access_log /var/log/nginx/access.log routing;
    location / {
        if ($host != origin.lab) { return 404; }
        proxy_pass http://ht-front-target:80;
    }
}
EOF

docker network create ht-front-net
docker run -d --name ht-front-target --network ht-front-net nginx:alpine
docker run -d --name ht-front-edge --network ht-front-net -p 127.0.0.1:8443:443 \
  -v "$ht_front_dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$ht_front_dir:/etc/nginx/tls:ro" nginx:alpine
```

### <span class="translation-source-anchor" id="send-and-observe-the-mismatch"></span>불일치 요청을 보내고 관찰

```bash
curl -k --resolve front.lab:8443:127.0.0.1 \
  -H 'Host: origin.lab' https://front.lab:8443/
docker logs ht-front-edge
```

예상 로그 필드에는 `sni=front.lab host=origin.lab`가 포함됩니다. ECH를 사용하지 않으면 클라이언트와 엣지 사이의 패킷 캡처에서 SNI가 노출됩니다. 해당 링크에서는 HTTP Host가 암호화됩니다. TLS를 종료하는 엣지에서는 둘 다 확인할 수 있습니다.

이제 일반 요청을 보내 정책에서 거부하는지 확인합니다:

```bash
curl -k --resolve front.lab:8443:127.0.0.1 https://front.lab:8443/
```

### <span class="translation-source-anchor" id="detection-assertion"></span>탐지 확인

포트와 대소문자를 정규화하고 알려진 리버스 프록시 예외를 확인한 후에만 `sni != host`를 경고 대상으로 삼습니다. 심각도를 지정하기 전에 프로세스와 테넌트/오리진 컨텍스트를 추가합니다.

### <span class="translation-source-anchor" id="teardown-1"></span>정리

```bash
docker rm -f ht-front-edge ht-front-target
docker network rm ht-front-net
rm -rf -- "$ht_front_dir"
```

## <span class="translation-source-anchor" id="lab-3-fast-flux-dns-telemetry"></span>실습 3: 패스트 플럭스 DNS 텔레메트리

**목표:** 안전한 저 TTL/다중 ASN 유사 DNS 데이터 세트를 생성하고 분석 규칙을 검증합니다. 반환되는 RFC 5737 문서용 주소는 이 목적상 라우팅할 수 없습니다.

### <span class="translation-source-anchor" id="run-an-authoritative-server"></span>권한 DNS 서버 실행

```bash
ht_dns_dir="$(mktemp -d)"
cat >"$ht_dns_dir/Corefile" <<'EOF'
.:53 {
    log
    errors
    file /zones/db.lab lab
}
EOF

mkdir -p "$ht_dns_dir/zones"
cat >"$ht_dns_dir/zones/db.lab" <<'EOF'
$ORIGIN lab.
@ 60 IN SOA ns.lab. hostmaster.lab. 1 60 60 60 5
@ 60 IN NS ns.lab.
ns 60 IN A 192.0.2.53
flux 5 IN A 192.0.2.10
flux 5 IN A 198.51.100.20
flux 5 IN A 203.0.113.30
EOF

docker run -d --name ht-flux-dns -p 127.0.0.1:1053:53/udp \
  -v "$ht_dns_dir/Corefile:/Corefile:ro" \
  -v "$ht_dns_dir/zones:/zones:ro" coredns/coredns:latest -conf /Corefile

for query_number in 1 2 3 4 5; do
  dig @127.0.0.1 -p 1053 flux.lab A +noall +answer
done
docker logs ht-flux-dns
```

예상 결과: 각 응답에는 문서용 IP 주소 3개와 TTL 5초가 포함됩니다. 실제 패스트 플럭스는 시간에 따라 일부 주소도 바꿉니다. 여러 시점을 만들려면 영역 일련번호/주소를 변경하고 이 일회용 서버를 다시 시작하세요.

### <span class="translation-source-anchor" id="analytic-validation"></span>분석 규칙 검증

5분 구간에서 `median(TTL)`, 고유 응답 수, 고유한 가상 ASN/지역 레이블 수 및 응답 변동을 계산합니다. 의심스러운 지표가 최소 두 가지 이상이고 프로세스/후속 이벤트도 있어야 합니다. 오탐률을 측정하려면 동일한 분석 규칙을 알려진 CDN 샘플에도 적용하세요.

### <span class="translation-source-anchor" id="teardown-2"></span>정리

```bash
docker rm -f ht-flux-dns
rm -rf -- "$ht_dns_dir"
```

## <span class="translation-source-anchor" id="lab-4-nearest-neighbor-wireless-pivot"></span>실습 4: 근거리 무선 네트워크 피벗

**목표:** 소유한 두 “조직”으로 APT28의 경계 불일치 상황을 재현합니다. Wi-Fi 하드웨어/드라이버 명령은 제각각이므로, 이 실습에서는 `hostapd` 명령 하나가 모든 무선 장치에 적용된다고 가장하지 않고 검증 가능한 역할과 증거를 명시합니다.

### <span class="translation-source-anchor" id="equipment"></span>장비

- 격리된 실습 채널/SSID `HT-NEIGHBOR` 및 `HT-TARGET`에서 사용할 소유 AP 2대;
- `HT-TARGET`에서만 접근할 수 있는 대상 서비스 1개;
- 두 AP에 모두 연결할 수 있는 소유 듀얼 라디오 Linux 피벗 1대;
- `HT-NEIGHBOR` 뒤에 있는 원격 제어 워크스테이션 1대;
- RADIUS/NAC 또는 AP 연결 로그, DHCP 로그, 피벗 감사/프로세스 로그.

### <span class="translation-source-anchor" id="procedure"></span>절차

1. SSID가 승인된 구역 밖으로 새어 나가지 않도록 장비를 물리적으로 격리하거나 신호를 약화합니다. 스펙트럼 조사를 통해 확인합니다.
2. `HT-TARGET`에 실습용 ID를 설정하고, 첫 실행에서는 의도적으로 장치 인증서/보안 상태 검증을 생략합니다. 이를 테스트 조건으로 기록합니다.
3. 피벗의 첫 번째 인터페이스를 `HT-NEIGHBOR`에, 두 번째 인터페이스를 `HT-TARGET`에 연결합니다. 일반 브리지는 **활성화하지 말고** , 호스트 방화벽을 통해 대상 서비스/포트만 허용합니다.
4. 워크스테이션에서 피벗으로 인증된 터널을 열고, 해당 터널을 통해 대상 서비스를 요청합니다.
5. 피벗 프로세스/인터페이스 생성, 두 AP 연결, 대상 RADIUS 이벤트, DHCP 임대 및 대상이 인식한 소스 주소를 기록합니다.
6. 컨트롤러 맵 없이 이 연결 과정을 재구성해 보도록 탐지 팀에 요청합니다.
7. `HT-TARGET`에서 EAP-TLS/관리 장치 보안 상태 검증을 활성화하고, 피벗에서 승인된 대상 인증서를 제거한 뒤 다시 시도합니다. 접속 단계에서 접근이 거부되어야 합니다.
8. 처음 보는 무작위 MAC 주소로 반복합니다. 인증서/장치 검증이 계속 작동하는지, MAC 주소만으로 신원을 판단하는 규칙은 없는지 확인합니다.

### <span class="translation-source-anchor" id="success-criteria"></span>성공 기준

- 대상은 처음에 워크스테이션이 아니라 로컬 Wi-Fi 클라이언트를 보게 됩니다.
- 통합 텔레메트리에서 이웃 제어 경로와 대상 무선 경로가 동시에 존재하는 피벗 하나를 식별합니다.
- 인증서/기기 기반 접근 허용으로 두 번째 실행이 차단됩니다.
- 격리된 실험실 외부의 네트워크에는 패킷이 전송되지 않습니다.

## <span class="translation-source-anchor" id="lab-5-dead-drop-resolver-sequence"></span>실습 5: 데드 드롭 리졸버 시퀀스

**목표:** 정상적으로 보이는 개체를 읽고, 포인터를 디코딩한 뒤 즉시 두 번째 서비스에 접속하는 프로세스를 탐지합니다.

### <span class="translation-source-anchor" id="build-1"></span>빌드

```bash
docker network create ht-ddr-net
docker run -d --name ht-ddr-c2 --network ht-ddr-net nginx:alpine

docker run -d --name ht-ddr-web --network ht-ddr-net python:3-alpine \
  sh -c 'mkdir -p /srv && printf aHR0cDovL2h0LWRkci1jMjo4MC8= > /srv/profile.txt && python -m http.server 8000 -d /srv'

docker run --rm --name ht-ddr-client --network ht-ddr-net python:3-alpine \
  python -c 'import base64,urllib.request; p=urllib.request.urlopen("http://ht-ddr-web:8000/profile.txt").read(); u=base64.b64decode(p).decode(); print(urllib.request.urlopen(u).status)'

docker logs ht-ddr-web
docker logs ht-ddr-c2
```

인코딩된 콘텐츠는 `http://ht-ddr-c2:80/`입니다. 효과적인 탐지는 동일한 단기 실행 프로세스/컨테이너가 `/profile.txt`를 읽고, 콘텐츠를 디코딩한 뒤 몇 초 이내에 `ht-ddr-c2`에 접속하는 것을 연계합니다. 개체 응답의 해시를 계산하고 보존합니다.

### <span class="translation-source-anchor" id="teardown-3"></span>실습 환경 해체

```bash
docker rm -f ht-ddr-web ht-ddr-c2
docker network rm ht-ddr-net
```

## <span class="translation-source-anchor" id="lab-6-synthetic-peel-chain-and-bridge-graph"></span>실습 6: 합성 필 체인 및 브리지 그래프

**목표:** 실제 자산, 계정 또는 서비스를 사용하지 않고 값 추적을 연습합니다.

### <span class="translation-source-anchor" id="create-and-trace-the-dataset"></span>데이터 세트 생성 및 추적

```bash
ht_graph_dir="$(mktemp -d)"
cat >"$ht_graph_dir/edges.csv" <<'EOF'
time,chain,source,destination,amount,label
10:00,A,theft,a1,100,source
10:10,A,a1,shop1,3,payment
10:10,A,a1,a2,96.9,change
10:20,A,a2,shop2,4,payment
10:20,A,a2,a3,92.8,change
10:30,A,a3,bridge_in,90,bridge_deposit
10:36,X,bridge_in,bridge_out,89.5,bridge_link_inference
10:36,B,bridge_out,b1,89.5,bridge_withdrawal
10:50,B,b1,exchange,89,service_deposit
EOF

python3 - "$ht_graph_dir/edges.csv" <<'PY'
import csv, sys
edges = list(csv.DictReader(open(sys.argv[1], newline="")))
frontier, seen = {"theft"}, set()
while frontier:
    src = frontier.pop()
    for e in edges:
        if e["source"] == src and (src, e["destination"]) not in seen:
            seen.add((src, e["destination"]))
            print(f'{e["time"]} {e["chain"]}: {src} -> {e["destination"]} {e["amount"]} [{e["label"]}]')
            frontier.add(e["destination"])
PY
```

분석가는 필/변경 패턴을 식별하고, 브리지 링크는 별도의 근거가 뒷받침되는 추론으로 다루며, 수수료/가치 차이를 계산하고, 거래소 관련 항목을 오프체인 증거 요청으로 표시해야 합니다. 값/시간 하나를 변경하고 신뢰도가 어떻게 달라지는지 기록합니다.

### <span class="translation-source-anchor" id="teardown-4"></span>실습 환경 해체

```bash
rm -rf -- "$ht_graph_dir"
```

## <span class="translation-source-anchor" id="lab-7-passive-traffic-signaling-sensor"></span>실습 7: 수동 트래픽 신호 센서

**목표:** 셸, 지속성 또는 원격 액세스를 만들지 않고, 매직 값으로 활성화되는 수동 임플란트의 네트워크 시그니처를 모방합니다. 리스너는 루프백에만 바인딩하고 무해한 이벤트를 기록합니다.

```bash
ht_signal_dir="$(mktemp -d)"
cat >"$ht_signal_dir/listener.py" <<'PY'
import hmac, socket

token = b"HT-LAB-ACTIVATE"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 45679))
for _ in range(2):
    data, peer = sock.recvfrom(1024)
    if hmac.compare_digest(data, token):
        print(f"authorized lab activation from {peer[0]}", flush=True)
PY

python3 "$ht_signal_dir/listener.py" >"$ht_signal_dir/events.log" &
ht_signal_pid=$!
sleep 1

python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"ordinary-traffic", ("127.0.0.1", 45679))
s.sendto(b"HT-LAB-ACTIVATE", ("127.0.0.1", 45679))
PY

wait "$ht_signal_pid"
cat "$ht_signal_dir/events.log"
rm -rf -- "$ht_signal_dir"
```

예상 결과: 일반 트래픽은 애플리케이션 이벤트를 발생시키지 않으며, 지정된 토큰만 이벤트를 발생시킵니다. 실행 중 루프백 트래픽을 캡처하고 네트워크 센서가 두 데이터그램을 모두 확인할 수 있는지 검증합니다. 그런 다음 예기치 않게 장시간 실행되는 패킷 리스너나 패킷 캡처 필터를 탐지하는 호스트 제어 기능을 평가합니다. 실제 RedPenguin 수동 임플란트는 라우터에서 트래픽을 검사하고 위험한 기능을 제공했지만, 이 실습에서는 의도적으로 둘 다 수행하지 않습니다.

## <span class="translation-source-anchor" id="exercise-report-template"></span>훈련 보고서 템플릿

각 실습에서 다음을 기록합니다:

- 승인 및 격리된 범위;
- 가설 및 ATT&CK 기법;
- 토폴로지 및 관찰자 표;
- 정확한 시작/종료 시간 및 구성 해시;
- 센서별 예상 이벤트;
- 실제로 관찰된 이벤트 및 보존 공백;
- 분석 로직, 임계값 및 오탐 샘플;
- 대상 팀이 공격 경로를 재구성했는지 여부;
- 완화 조치 재테스트 결과; 그리고
- 해체/복구 증거.

완화 조치 후 탐지를 다시 실행하고 모든 실험실 리소스를 제거하기 전까지는 훈련이 완료된 것이 아닙니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [MITRE ATT&CK — 다중 홉 프록시(T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [2] [MITRE ATT&CK — 도메인 프론팅(T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [3] [MITRE ATT&CK — 패스트 플럭스 DNS(T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [4] [Volexity — 가장 가까운 이웃 공격](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [5] [MITRE ATT&CK — 데드 드롭 리졸버(T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [6] [MITRE ATT&CK — 트래픽 시그널링(T1205)](https://attack.mitre.org/techniques/T1205/)
{{#include ../banners/hacktricks-training.md}}
