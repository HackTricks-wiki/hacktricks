# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Análise de PCAP do DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Se você tiver um PCAP com dados **exfiltrados pelo DNSCat** (sem usar criptografia), talvez seja possível recuperar o conteúdo exfiltrado.

Para a tarefa separada de configurar um túnel de comando e controle com DNSCat2, consulte [Tunelamento DNS com DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). A decodificação abaixo se aplica ao tráfego capturado e não criptografado.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Decodificar consultas de cliente não criptografadas

O [relato da BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) recuperou um PNG decodificando os rótulos das consultas, ignorando os metadados do protocolo e removendo retransmissões. A comparação de payloads adjacentes era um atalho específico dessa captura, não uma remontagem geral do fluxo.<sup>[[2]](#references)</sup>

Para um pacote **`MSG` não criptografado (`message_type = 0x01`)**, os primeiros 9 bytes decodificados são `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) e `ack` (2), todos os campos multibyte na ordem de bytes da rede. Somente os bytes após esse cabeçalho são dados do fluxo. Não aplique esse formato a `SYN`, `FIN` nem a corpos criptografados.<sup>[[1]](#references)[[4]](#references)</sup>

Primeiro, isole o tráfego de um cliente usando o [fluxo de trabalho de filtragem do Wireshark](wireshark-tricks.md#filters); em seguida, defina abaixo o caminho da captura e o domínio do túnel. O exemplo em Python 3 gera um **inventário de blocos** separado por tabulações, mantém os payloads binários em hexadecimal e seleciona as consultas com `DNS.qr == 0`, em vez de inferir a direção pela ausência de registros de resposta.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: inspecionar blocos MSG não criptografados sem descartar retransmissões</summary>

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

Este exemplo pressupõe mensagens DNS completas e o formato de consulta `<encoded-data>.<domain>`. As consultas em modo direto podem usar `dnscat.<encoded-data>`. A extração somente de consultas não recupera dados do servidor para o cliente a partir das respostas DNS, cujo enquadramento depende do tipo de registro.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Remonte antes de extrair arquivos

Payloads idênticos podem ser válidos em diferentes posições do fluxo; portanto, a deduplicação baseada apenas no conteúdo pode corromper um arquivo recuperado.<sup>[[6]](#references)</sup> Use, em vez disso, os campos de sessão e sequência do protocolo:<sup>[[1]](#references)[[8]](#references)</sup>

- Mantenha separados cada endpoint/domínio, o tempo de vida da sessão e a direção. Use a troca `SYN` para identificar os números de sequência iniciais e as opções da sessão.
- Posicione os bytes do payload nos deslocamentos de sequência. Avance a sequência esperada pelo comprimento do payload, módulo 65536. Leve em conta a volta ao início em vez de ordenar numericamente todos os valores de 16 bits, e marque os intervalos ausentes em vez de unir dados através de lacunas.
- Compare intervalos de bytes sobrepostos para identificar retransmissões. Preserve conteúdo igual em posições diferentes. O `packet_id` aleatório serve para evitar o cache DNS, não para ordenar o fluxo nem para deduplicar.
- Use o `ack` da direção oposta para verificar quais bytes foram confirmados. Mantenha as lacunas da captura distintas dos bytes cuja entrega foi confirmada.

Quando o `SYN` do cliente contém `OPT_COMMAND` (`0x20`), os dados remontados do fluxo contêm pacotes de comando: um comprimento de 4 bytes em big-endian (sem incluir o campo de comprimento), um `packed_id` de 2 bytes, um `command_id` de 2 bytes e, em seguida, campos específicos do comando. Um comando pode abranger vários pacotes `MSG`. Uma resposta `COMMAND_DOWNLOAD` (`0x0003`) contém bytes do arquivo após esse cabeçalho de comando; portanto, analise o comprimento do comando depois de remontar o fluxo, em vez de remover outro cabeçalho fixo de cada pacote DNS.<sup>[[7]](#references)</sup>

Para fluxos de console brutos ou outros artefatos incorporados, aplique a [extração de arquivos](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) somente depois de reconstruir o fluxo. A amostra da BSidesSF continha uma assinatura PNG após metadados adicionais da aplicação, não imediatamente após cada cabeçalho DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Decodificador orientado a texto

O repositório [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) oferece um utilitário auxiliar em Python 3 que extrai texto legível dos nomes de consulta DNS para um domínio especificado. Ele ignora blocos que não conseguem ser decodificados como UTF-8, filtra caracteres não imprimíveis e elimina duplicatas com base no conteúdo do texto; portanto, **não é um decodificador de fluxo sem perdas para arquivos binários nem sensível à sequência**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [documentação do protocolo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [artigo sobre forense de PCAP do DNSCat – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Decodificador de DNScat](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [analisador e serializador de pacotes do dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [referência da camada DNS do Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – passo a passo do DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [protocolo de comandos do dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [gerenciamento de sessões e volta do número de sequência no dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
