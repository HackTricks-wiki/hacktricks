# DNSCat pcap analysis

{{#include ../../../banners/hacktricks-training.md}}

If you have a PCAP with data being **exfiltrated by DNSCat** (without using encryption), you may be able to recover the exfiltrated content.

For the separate task of setting up a DNSCat2 command-and-control tunnel, see [DNS tunneling with DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). The decoding below applies to captured, unencrypted traffic.

## Decode unencrypted client queries

The [BSidesSF 2017 write-up](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) recovered a PNG by decoding query labels, skipping protocol metadata and removing retransmissions. Its adjacent-payload comparison was a capture-specific shortcut, not general stream reassembly.<sup>[[2]](#references)</sup>

For an **unencrypted `MSG` packet (`message_type = 0x01`)**, the first 9 decoded bytes are `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) and `ack` (2), all multibyte fields in network byte order. Only bytes after this header are stream data. Do not apply this layout to `SYN`, `FIN` or encrypted bodies.<sup>[[1]](#references)[[4]](#references)</sup>

First isolate one client's traffic using the [Wireshark filtering workflow](wireshark-tricks.md#filters), then set the capture path and tunnel domain below. The Python 3 example outputs a tab-separated **chunk inventory**, keeping binary payloads as hex and selecting queries with `DNS.qr == 0` rather than inferring direction from the absence of answer records.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: inspect unencrypted MSG chunks without discarding retransmissions</summary>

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

This example assumes complete DNS messages and the `<encoded-data>.<domain>` query form. Direct-mode queries can instead use `dnscat.<encoded-data>`. Query-only extraction does not recover server-to-client data from DNS answers, whose framing depends on the record type.<sup>[[1]](#references)</sup>

## Reassemble before carving

Identical payloads can be valid at different stream offsets, so content-only deduplication can corrupt a recovered file.<sup>[[6]](#references)</sup> Use the protocol's session and sequence fields instead:<sup>[[1]](#references)[[8]](#references)</sup>

- Keep each endpoint/domain, session lifetime and direction separate. Use the `SYN` exchange to identify the initial sequence numbers and session options.
- Place payload bytes at their sequence offsets. Advance the expected sequence by the payload length modulo 65536. Account for wraparound instead of numerically sorting all 16-bit values, and mark missing ranges rather than joining across gaps.
- Compare overlapping byte ranges to identify retransmissions. Preserve equal content at different offsets. The randomized `packet_id` is for avoiding DNS caching, not stream ordering or deduplication.
- Use the opposite direction's `ack` to check which bytes were acknowledged. Keep capture gaps distinct from bytes confirmed as delivered.

When the client's `SYN` has `OPT_COMMAND` (`0x20`), reassembled stream data contains command packets: a 4-byte big-endian length (excluding the length field), a 2-byte `packed_id`, a 2-byte `command_id`, then command-specific fields. One command can span several `MSG` packets. A `COMMAND_DOWNLOAD` (`0x0003`) response carries file bytes after this command header, so parse the command length after stream reassembly rather than stripping another fixed header from every DNS packet.<sup>[[7]](#references)</sup>

For raw console streams or other embedded artifacts, apply [file carving](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) only after reconstructing the stream. The BSidesSF sample contained a PNG signature after additional application metadata, not immediately after every DNSCat header.<sup>[[2]](#references)</sup>

## Text-oriented decoder

The [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) repository provides a Python 3 helper that extracts readable text from DNS query names for a specified domain. It skips chunks that fail UTF-8 decoding, filters nonprintable characters and deduplicates by text content, so **it is not a lossless binary-file or sequence-aware stream decoder**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## References

- [1] [dnscat2 protocol documentation](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap forensics writeup – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2 packet parser and serializer](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNS layer reference](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap Walkthrough](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2 command protocol](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2 session handling and sequence wraparound](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
