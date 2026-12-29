# <span class="translation-source-anchor" id="pcap-inspection"></span>Inspeção de Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** e **PCAPNG** são formatos de captura distintos; **PCAPNG é um sucessor flexível e extensível do PCAP**, mas o suporte varia entre as ferramentas. Se uma ferramenta não conseguir ler PCAPNG, converta-o para PCAP com o Wireshark ou outra ferramenta compatível.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Ferramentas online para arquivos pcap

- Se o cabeçalho do seu arquivo pcap estiver **corrompido**, tente **corrigi-lo** usando: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Extraia **informações** e procure **malware** dentro de um pcap no [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Procure por **atividades maliciosas** usando [**www.virustotal.com**](https://www.virustotal.com) e [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Análise completa de arquivos pcap pelo navegador em** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Análise completa de pcap/PCAPNG pelo navegador com análise local** em [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Extrair informações

As ferramentas a seguir são úteis para extrair estatísticas, arquivos etc.

### Wireshark

> [!TIP]
> **Se você pretende analisar um PCAP, basicamente precisa saber usar o Wireshark**

Você pode encontrar algumas dicas sobre o Wireshark em:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Análise de arquivos pcap pelo navegador.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Framework Xplico

[**Xplico**](https://github.com/xplico/xplico) é uma ferramenta de perícia de rede para sistemas Unix que decodifica arquivos PCAP e pode extrair e-mails via POP/IMAP/SMTP, conteúdo HTTP, chamadas VoIP por SIP, dados FTP e dados TFTP.<sup>[[6]](#references)</sup>

**Instalar**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Executar**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Acesse _**127.0.0.1:9876**_ com as credenciais _**xplico:xplico**_

Em seguida, crie um **novo caso**, crie uma **nova sessão** dentro do caso e **envie o arquivo pcap** .

### NetworkMiner

Assim como o Xplico, o [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) analisa o tráfego PCAP para extrair artefatos como arquivos, imagens, e-mails e senhas, além de reunir informações sobre os hosts; sua edição gratuita destina-se principalmente ao Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Você pode baixar o [**NetWitness Investigator por aqui**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Funciona no Windows)**.\
O fornecedor descreve o freeware como uma ferramenta interativa de análise de sessões de rede para triagem de atividades maliciosas e, atualmente, oferece acesso por meio de um formulário de contato.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Os módulos documentados do BruteShark podem analisar credenciais de HTTP, FTP, Telnet, IMAP e SMTP; exportar hashes de autenticação Kerberos, NTLM, CRAM-MD5 e HTTP-Digest para o Hashcat; mapear nós e usuários da rede; extrair consultas DNS; reconstruir sessões TCP/UDP; e extrair arquivos.<sup>[[9]](#references)</sup>

### Capinfos

O `capinfos` do Wireshark imprime um relatório detalhado de um arquivo de captura por padrão.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

O `ngrep` pesquisa cargas úteis de pacotes usando expressões regulares e aceita filtros BPF; `-I` lê um arquivo de captura compatível com pcap.<sup>[[11]](#references)</sup> O exemplo combina esses recursos para pesquisar uma solicitação HTTP no tráfego selecionado.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Extração de arquivos

O uso de técnicas comuns de extração pode ser útil para recuperar arquivos e informações do pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Captura de credenciais

Você pode usar o [PCredz](https://github.com/lgandx/PCredz) para analisar credenciais de um arquivo PCAP armazenado ou de uma interface ativa.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Verificar exploits/malware

### Suricata

**Instalação e configuração**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Verificar o pcap**

A opção `-r` do Suricata reproduz um PCAP no modo offline; neste exemplo, `-k none` desativa as verificações de checksum, `-v` aumenta o nível de registro e `-l` seleciona o diretório de logs.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Para configurar a interface ao vivo, configurar o IPS em linha e consultar a sintaxe das assinaturas, veja [Instalação e regras do Suricata](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). O fluxo de trabalho offline com PCAP acima permanece aqui.

### YaraPcap

O [**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) processa fluxos HTTP de arquivos PCAP, opcionalmente descompacta fluxos gzip, verifica os arquivos extraídos com YARA, grava `report.txt` e pode salvar os arquivos correspondentes em um diretório.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Análise de malware

Verifique se você consegue encontrar algum indício de um malware conhecido:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Para logs estruturados em vez de um PCAP, use [Zeek e análise de conexões com RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) e [análise de logs DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Outras técnicas de análise de pcap

Para uma captura que contém **exfiltração via DNSCat não criptografada**, consulte [Decodificação de consultas DNSCat e recuperação de fluxo](dnscat-exfiltration.md). A configuração do túnel DNSCat é uma tarefa separada.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia do usuário do Wireshark: abrir arquivos de captura](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - serviço online de reparo de pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Visão geral da API v3 do VirusTotal](https://docs.virustotal.com/reference/overview)
- [4] [Análise híbrida](https://www.hybrid-analysis.com/)
- [5] [Analisador de PCAP do A-Packets](https://apackets.com/)
- [6] [Xplico - Sobre](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Versão gratuita do NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Repositório do BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Manual do Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Documentação do ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Repositório do PCredz](https://github.com/lgandx/PCredz)
- [13] [Opções de linha de comando do Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Repositório do YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Documentação do Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Anúncio da API de upload do PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
