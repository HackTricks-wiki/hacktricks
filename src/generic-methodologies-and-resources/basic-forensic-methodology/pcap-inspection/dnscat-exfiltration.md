# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat pcap 분석

{{#include ../../../banners/hacktricks-training.md}}

DNSCat을 통해 데이터가 **유출된** PCAP이 있고 암호화를 사용하지 않았다면, 유출된 내용을 복구할 수 있을지도 모릅니다.

DNSCat2 명령 및 제어 터널 설정에 관한 별도의 작업은 [DNSCat2를 사용한 DNS 터널링](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2)을 참조하세요. 아래 디코딩은 캡처된 암호화되지 않은 트래픽에 적용됩니다.

아래에서 언급한 BSidesSF 2017 캡처의 분석 글에서는 디코딩된 각 쿼리가 전송된 콘텐츠 앞에 dnscat 전용 데이터 9바이트로 시작한다고 추론했습니다. dnscat2는 서로 다른 패킷 유형과 헤더 레이아웃을 정의하므로, 다른 트래픽에 이 오프셋을 적용하기 전에 해당 프레이밍을 확인하세요.<sup>[[1]](#references)[[2]](#references)</sup>

```python
from scapy.all import rdpcap, DNSQR, DNSRR
import struct

f = ""
last = ""
for p in rdpcap('ch21.pcap'):
	if p.haslayer(DNSQR) and not p.haslayer(DNSRR):

		qry = p[DNSQR].qname.replace(".jz-n-bs.local.","").strip().split(".")
		qry = ''.join(_.decode('hex') for _ in qry)[9:]
		if last != qry:
			print(qry)
			f += qry
		last = qry

#print(f)
```

자세한 내용은 [BSidesSF 2017 분석 글](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)과 [dnscat2 프로토콜 문서](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)를 참조하세요.

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) 저장소는 지정한 도메인의 DNS 쿼리를 필터링하여 PCAP에서 스트림을 추출하는 Python 3 디코더를 제공합니다.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [dnscat2 프로토콜 문서](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap 포렌식 분석 글 – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
