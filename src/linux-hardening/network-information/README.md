# <span class="translation-source-anchor" id="network-information"></span>Ağ Bilgileri

{{#include ../../banners/hacktricks-training.md}}

Yerel dinleyiciler, Unix soketleri ve ağa açık yazılımlar, dış taramalarda görünmeyen yolları açığa çıkarabilir. Önce ana makinenin dinleme hizmetlerini ve her uç noktanın sahibi olan süreci belirleyin.

- [Trafik yakalama, güvenlik duvarı ve dışa giden trafik incelemesi](traffic-capture-and-firewall-egress.md); paket yakalama, filtreleme, proxy’ler ve bağlantı testlerini kapsar.
- [Iptables güvenlik duvarı ve Suricata IDS/IPS](iptables-and-suricata.md) kural örneklerini, kalıcılığı, imzaları ve satır içi denetimi ele alır.
- [Yerel ağ ve soket incelemesi](local-network-and-socket-triage.md); döngü geri besleme hizmetlerini, Unix soketlerini ve kapsayıcı ağlarını kapsar.
- [Soket üzerinden komut enjeksiyonu](socket-command-injection.md), açıkta bulunan yerel soketler üzerinden kabul edilen komutları kapsar.
- Cisco SD-WAN Manager aygıtlarındaki kalıcılık noktaları için [vManage yerel ayrıcalık yükseltme](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md) konusuna bakın; ConfD CLI, REST API ve root tarafından sahip olunan içe aktarma yolları, genel soket incelemesinden farklıdır.

Ayrıca [soketle etkinleştirilen hizmetleri](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access) de haritalandırın: etkin olmayan bir arka plan programına, systemd tarafından tutulan bir dinleyici üzerinden hâlâ erişilebilir.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [systemd.socket — Soket birimi yapılandırması](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
