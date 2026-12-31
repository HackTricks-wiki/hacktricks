# <span class="translation-source-anchor" id="network-information"></span>Informações de rede

{{#include ../../banners/hacktricks-training.md}}

Serviços locais em escuta, sockets Unix e softwares expostos à rede podem revelar caminhos invisíveis em uma varredura externa. Comece pelos serviços em escuta do host e pelo processo proprietário de cada endpoint.

- [Análise de captura de tráfego, firewall e tráfego de saída](traffic-capture-and-firewall-egress.md) abrange captura de pacotes, filtragem, proxies e testes de conectividade.
- [Firewall Iptables e IDS/IPS Suricata](iptables-and-suricata.md) aborda exemplos de regras, persistência, assinaturas e inspeção em linha.
- [Análise de rede local e sockets](local-network-and-socket-triage.md) abrange serviços de loopback, sockets Unix e redes de contêineres.
- [Injeção de comandos em sockets](socket-command-injection.md) abrange comandos aceitos por meio de sockets locais expostos.
- Para pontos de apoio no appliance Cisco SD-WAN Manager, consulte [escalonamento local de privilégios no vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); a CLI do ConfD, a API REST e os caminhos de importação de propriedade do root são distintos da triagem geral de sockets.

Mapeie também os [serviços ativados por socket](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): um daemon inativo ainda pode ser acessível por meio de um listener mantido pelo systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [systemd.socket — Configuração de unidade de socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
