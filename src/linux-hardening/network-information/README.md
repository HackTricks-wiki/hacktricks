# <span class="translation-source-anchor" id="network-information"></span>Taarifa za Mtandao

{{#include ../../banners/hacktricks-training.md}}

Visikilizaji vya ndani, soketi za Unix na programu zinazowasiliana na mtandao zinaweza kufichua njia ambazo hazionekani katika uchanganuzi wa nje. Anza na huduma zinazosikiliza kwenye mashine na mchakato unaomiliki kila sehemu ya mwisho.

- [Uchunguzi wa awali wa kunasa trafiki, ngome na trafiki inayotoka](traffic-capture-and-firewall-egress.md) unahusu kunasa pakiti, uchujaji, seva mbadala na majaribio ya muunganisho.
- [Ngome ya moto ya Iptables na IDS/IPS ya Suricata](iptables-and-suricata.md) inashughulikia mifano ya sheria, udumishaji, sahihi na ukaguzi wa ndani ya mtiririko.
- [Uchunguzi wa awali wa mtandao wa ndani na soketi](local-network-and-socket-triage.md) unahusu huduma za loopback, soketi za Unix na mitandao ya kontena.
- [Uingizaji wa amri kupitia soketi](socket-command-injection.md) unahusu amri zinazokubaliwa kupitia soketi za ndani zilizo wazi.
- Kwa njia za kuingia kwenye kifaa cha Cisco SD-WAN Manager, angalia [vManage local privilege escalation](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); CLI yake ya ConfD, REST API na njia za uingizaji zinazomilikiwa na root ni tofauti na uchunguzi wa jumla wa soketi.

Pia chunguza [huduma zinazoanzishwa na soketi](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): daemon isiyotumika bado inaweza kufikiwa kupitia kisikilizaji kinachoshikiliwa na systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [systemd.socket — Usanidi wa kitengo cha soketi](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
