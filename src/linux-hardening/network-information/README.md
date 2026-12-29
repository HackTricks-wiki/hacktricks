# <span class="translation-source-anchor" id="network-information"></span>Informações de rede

{{#include ../../banners/hacktricks-training.md}}

Serviços locais em escuta, sockets Unix e softwares expostos à rede podem revelar caminhos invisíveis em uma varredura externa. Comece pelos serviços em escuta do host e pelo processo proprietário de cada endpoint.

- [Análise de captura de tráfego, firewall e tráfego de saída](traffic-capture-and-firewall-egress.md) abrange captura de pacotes, filtragem, proxies e testes de conectividade.
- [Firewall Iptables e IDS/IPS Suricata](iptables-and-suricata.md) aborda exemplos de regras, persistência, assinaturas e inspeção em linha.
- [Análise de rede local e sockets](local-network-and-socket-triage.md) abrange serviços de loopback, sockets Unix e redes de contêineres.
- [Injeção de comandos em sockets](socket-command-injection.md) abrange comandos aceitos por meio de sockets locais expostos.
- Para acessos iniciais ao appliance Cisco SD-WAN Manager, consulte [escalonamento local de privilégios no vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); sua CLI ConfD, API REST e caminhos de importação de propriedade do root são distintos da análise geral de sockets.
{{#include ../../banners/hacktricks-training.md}}
