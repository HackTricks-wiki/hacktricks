# <span class="translation-source-anchor" id="network-information"></span>Ağ Bilgileri

{{#include ../../banners/hacktricks-training.md}}

Yerel dinleyiciler, Unix soketleri ve ağa açık yazılımlar, dış taramalarda görünmeyen yolları açığa çıkarabilir. Önce ana makinenin dinleme hizmetlerini ve her uç noktanın sahibi olan süreci belirleyin.

- [Trafik yakalama, güvenlik duvarı ve dışa giden trafik incelemesi](traffic-capture-and-firewall-egress.md); paket yakalama, filtreleme, proxy’ler ve bağlantı testlerini kapsar.
- [Iptables güvenlik duvarı ve Suricata IDS/IPS](iptables-and-suricata.md) kural örneklerini, kalıcılığı, imzaları ve satır içi denetimi ele alır.
- [Yerel ağ ve soket incelemesi](local-network-and-socket-triage.md); döngü geri besleme hizmetlerini, Unix soketlerini ve kapsayıcı ağlarını kapsar.
- [Soket üzerinden komut enjeksiyonu](socket-command-injection.md), açıkta bulunan yerel soketler üzerinden kabul edilen komutları kapsar.
- Cisco SD-WAN Manager cihazlarına erişim sağlanan durumlarda [vManage yerel ayrıcalık yükseltme](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md) konusuna bakın; ConfD CLI’si, REST API’si ve root sahipliğindeki içe aktarma yolları, genel soket incelemesinden farklıdır.
{{#include ../../banners/hacktricks-training.md}}
