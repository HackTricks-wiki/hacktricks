# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Captura de tráfego, firewall e triagem de saída

{{#include ../../banners/hacktricks-training.md}}

Depois de localizar [listeners locais e sockets Unix](local-network-and-socket-triage.md), verifique quais interfaces transportam o tráfego e quais regras de firewall ou proxy afetam a acessibilidade. Um serviço disponível apenas pelo loopback pode transportar cabeçalhos HTTP confidenciais mesmo quando não está acessível a partir de outro host.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Verifique as permissões de captura e escolha uma interface

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

O `dumpcap` pode ter recursos de captura de pacotes mesmo quando o usuário atual não tem acesso ao sudo. Verifique os recursos efetivos do executável e as permissões do grupo. Capture a menor interface, duração e filtro que sejam úteis; uma captura pode conter credenciais ou dados pessoais.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

O `tcpflow` reconstrói fluxos TCP em texto simples; o `tshark` pode filtrar e extrair campos de uma captura. Para tráfego TLS, a descriptografia exige chaves do endpoint ou um cliente compatível configurado com `SSLKEYLOGFILE` antes da conexão. A [página de triagem da rede local](local-network-and-socket-triage.md#tls-key-logging) apresenta esse fluxo de trabalho. Não considere uma captura criptografada como texto simples legível.

Artefatos de incidentes armazenados podem mudar essa avaliação. Um [core dump do Linux é uma imagem da memória do processo](https://man7.org/linux/man-pages/man5/core.5.html), que pode reter uma chave de sessão; se um dump legível e uma captura de pacotes vierem do mesmo processo e da mesma sessão, um analista talvez consiga descriptografar esse tráfego. Primeiro, faça o inventário dos caminhos e das permissões dos artefatos; depois, verifique separadamente a identidade do processo, o horário da captura, o protocolo e o formato da chave. Tráfego descriptografado ou um arquivo recuperado indicam uma possível exposição, mas não provam o acesso à conta de outra pessoa: qualquer material parcial de uma chave SSH ainda precisa ser reconstruído, comparado à chave pública correspondente e aceito pela política SSH dessa conta. Evite exibir o conteúdo de core dumps ou os payloads de captura em saídas amplas de enumeração.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Identifique as camadas de firewall

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

O `nftables` e o `iptables` podem ser disponibilizados por wrappers da distribuição, como UFW ou firewalld. Leia as regras ativas e a configuração persistida do wrapper; uma regra visível em uma representação pode ter sido gerada por outra ferramenta. Antes de atribuir o bloqueio de um serviço a uma regra específica, verifique a interface, a direção, a origem, o destino, o protocolo, a porta e o estado da conexão. Veja [análise de regras do nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) para um exemplo específico.

Para consultar as regras, veja [cadeias, filtragem e persistência do iptables](iptables-and-suricata.md#iptables). Para instalação, configuração em linha e assinaturas de IDS/IPS, veja [configuração e regras do Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Teste o tráfego de saída e o comportamento do proxy

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Diferencie falhas de DNS de falhas de TCP, TLS ou proxy. Teste o destino e o protocolo específicos relevantes para a avaliação; a conectividade por ICMP não significa que TCP ou UDP sejam permitidos. Se houver um proxy configurado, compare a solicitação que deveria passar pelo proxy com uma solicitação ao mesmo destino usando as regras `no_proxy` aplicáveis. Um encaminhamento de porta local também pode disponibilizar um serviço de loopback em outro lugar; portanto, revise os listeners ativos e os túneis SSH quando a visão do firewall e a exposição observada não corresponderem.
{{#include ../../banners/hacktricks-training.md}}
