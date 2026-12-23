# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat pcap 분석

{{#include ../../../banners/hacktricks-training.md}}

DNSCat을 통해 데이터가 **유출된** PCAP이 있고 암호화를 사용하지 않았다면, 유출된 내용을 복구할 수 있을지도 모릅니다.

DNSCat2 명령 및 제어 터널 설정에 관한 별도의 작업은 [DNSCat2를 사용한 DNS 터널링](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2)을 참조하세요. 아래 디코딩은 캡처된 암호화되지 않은 트래픽에 적용됩니다.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>암호화되지 않은 클라이언트 쿼리 디코딩

[BSidesSF 2017 분석 글](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)에서는 쿼리 레이블을 디코딩하고 프로토콜 메타데이터를 건너뛰며 재전송을 제거해 PNG를 복원했습니다. 인접 페이로드 비교는 해당 캡처에만 적용되는 지름길이지, 일반적인 스트림 재조립 방법은 아닙니다.<sup>[[2]](#references)</sup>

**암호화되지 않은 `MSG` 패킷(`message_type = 0x01`)** 의 경우 디코딩된 처음 9바이트는 `packet_id`(2), `message_type`(1), `session_id`(2), `seq`(2), `ack`(2)이며, 다중 바이트 필드는 모두 네트워크 바이트 순서입니다. 이 헤더 뒤의 바이트만 스트림 데이터입니다. 이 레이아웃을 `SYN`, `FIN` 또는 암호화된 본문에 적용하지 마세요.<sup>[[1]](#references)[[4]](#references)</sup>

먼저 [Wireshark 필터링 절차](wireshark-tricks.md#filters)를 사용해 한 클라이언트의 트래픽만 분리한 다음, 아래에서 캡처 경로와 터널 도메인을 설정합니다. Python 3 예제는 바이너리 페이로드를 16진수로 유지하고, 응답 레코드가 없다는 점으로 방향을 추론하는 대신 `DNS.qr == 0`을 사용해 쿼리를 선택하며, 탭으로 구분된 **청크 목록**을 출력합니다.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: 재전송을 버리지 않고 암호화되지 않은 MSG 청크 검사하기</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

이 예제는 완전한 DNS 메시지와 `<encoded-data>.<domain>` 쿼리 형식을 가정합니다. 직접 모드 쿼리에는 대신 `dnscat.<encoded-data>`을 사용할 수 있습니다. 쿼리만 추출해서는 DNS 응답에 담긴 서버에서 클라이언트 방향의 데이터를 복원할 수 없으며, 응답의 프레이밍 방식은 레코드 유형에 따라 달라집니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>데이터 추출 전에 재조립하기

동일한 페이로드가 서로 다른 스트림 오프셋에서 유효할 수 있으므로, 콘텐츠만으로 중복을 제거하면 복원한 파일이 손상될 수 있습니다.<sup>[[6]](#references)</sup> 대신 프로토콜의 세션 및 시퀀스 필드를 사용하세요.<sup>[[1]](#references)[[8]](#references)</sup>

- 각 엔드포인트/도메인, 세션 수명 및 방향을 분리해서 처리하세요. `SYN` 교환을 사용해 초기 시퀀스 번호와 세션 옵션을 식별합니다.
- 페이로드 바이트를 시퀀스 오프셋에 배치합니다. 기대 시퀀스 번호는 페이로드 길이만큼 증가시키되 65536을 기준으로 나머지를 취합니다. 16비트 값을 숫자순으로 정렬하는 대신 래핑어라운드를 처리하고, 누락된 범위를 표시해 간극을 이어 붙이지 마세요.
- 겹치는 바이트 범위를 비교해 재전송을 식별합니다. 오프셋이 서로 다른 곳의 동일한 콘텐츠는 유지합니다. 무작위 `packet_id`는 DNS 캐싱을 피하기 위한 것이며, 스트림 순서 지정이나 중복 제거용이 아닙니다.
- 반대 방향의 `ack`를 사용해 어떤 바이트가 확인 응답을 받았는지 점검합니다. 캡처의 누락과 전달이 확인된 바이트를 구분하세요.

클라이언트의 `SYN`에 `OPT_COMMAND`(`0x20`)이 있으면 재조립된 스트림 데이터에는 명령 패킷이 포함됩니다. 명령 패킷은 4바이트 빅엔디안 길이(길이 필드 제외), 2바이트 `packed_id`, 2바이트 `command_id`, 그리고 명령별 필드로 구성됩니다. 하나의 명령이 여러 `MSG` 패킷에 걸쳐 있을 수 있습니다. `COMMAND_DOWNLOAD`(`0x0003`) 응답에는 이 명령 헤더 뒤에 파일 바이트가 포함되므로, 모든 DNS 패킷에서 고정 헤더를 하나 더 제거하지 말고 스트림을 재조립한 후 명령 길이를 파싱하세요.<sup>[[7]](#references)</sup>

원시 콘솔 스트림이나 기타 내장 아티팩트에는 스트림을 재구성한 후에만 [파일 카빙](../partitions-file-systems-carving/file-data-carving-recovery-tools.md)을 적용하세요. BSidesSF 샘플에서는 추가 애플리케이션 메타데이터 뒤에 PNG 시그니처가 있었으며, 각 DNSCat 헤더 바로 뒤에 있지는 않았습니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>텍스트 기반 디코더

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) 저장소에는 지정한 도메인의 DNS 쿼리 이름에서 읽을 수 있는 텍스트를 추출하는 Python 3 헬퍼가 있습니다. UTF-8 디코딩에 실패하는 청크는 건너뛰고, 인쇄할 수 없는 문자를 필터링하며, 텍스트 내용 기준으로 중복을 제거하므로 **손실 없는 바이너리 파일 디코더도, 시퀀스 인식 스트림 디코더도 아닙니다**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [dnscat2 프로토콜 문서](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap 포렌식 분석 글 – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat 디코더](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2 패킷 파서 및 직렬화기](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNS 계층 참조](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap 공략](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2 명령 프로토콜](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2 세션 처리 및 시퀀스 래핑](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
