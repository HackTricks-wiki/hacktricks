# <span class="translation-source-anchor" id="oorsig-van-container-beskerming"></span><span class="translation-source-anchor" id="container-protections-overview"></span>Oorsig van houerbeskermings

{{#include ../../../../banners/hacktricks-training.md}}

Die belangrikste idee in houerverharding is dat daar nie ’n enkele beheermaatreël genaamd "houersekuriteit" is nie. Wat mense houerisolasie noem, is eintlik die resultaat van verskeie Linux-sekuriteits- en hulpbronbestuurmeganismes wat saamwerk. As dokumentasie net een daarvan beskryf, is lesers geneig om die sterkte daarvan te oorskat. As dokumentasie hulle almal lys sonder om te verduidelik hoe hulle op mekaar inwerk, kry lesers ’n katalogus name, maar geen werklike model nie. Hierdie afdeling probeer albei foute vermy.

**Namespaces** staan sentraal in die model; hulle isoleer wat die werklading kan sien. Hulle gee die proses ’n private of gedeeltelik private weergawe van lêerstelselmonterings, PID’s, netwerkverbindings, IPC-objekte, gasheername, gebruiker-/groepkarterings, cgroup-paaie en sommige klokke. Maar namespaces alleen bepaal nie wat ’n proses mag doen nie. Dit is waar die volgende lae ter sprake kom. <sup>[[1]](#references)</sup>

**cgroups** beheer hulpbrongebruik. Hulle is nie hoofsaaklik ’n isolasiegrens in dieselfde sin as mount- of PID-namespaces nie, maar hulle is operasioneel van kardinale belang omdat hulle geheue, CPU, PID’s, I/O en toesteltoegang beperk. Hulle is ook sekuriteitsrelevant omdat historiese uitbraaktegnieke skryfbare cgroup-kenmerke misbruik het, veral in cgroup v1-omgewings. <sup>[[2]](#references)</sup>

**Capabilities** verdeel die ou, almagtige root-model in kleiner eenhede van bevoorregting. Dit is fundamenteel vir houers, want baie werkladings loop steeds as UID 0 binne die houer. Die vraag is dus nie bloot "is die proses root?" nie, maar eerder "watter capabilities het behoue gebly, binne watter namespaces, en onder watter seccomp- en MAC-beperkings?" Daarom kan ’n root-proses in een houer relatief beperk wees, terwyl ’n root-proses in ’n ander houer in die praktyk byna nie van host root te onderskei is nie. <sup>[[3]](#references)</sup>

**seccomp** filtreer stelseloproepe en verklein die kernaanvalsoppervlak waaraan die werklading blootgestel word. Dit is dikwels die meganisme wat gevaarlike oproepe soos `unshare`, `mount`, `keyctl` en ander stelseloproepe wat in uitbraakkettings gebruik word, blokkeer wanneer die aktiewe profiel dit weier. Selfs al het ’n proses ’n capability wat andersins ’n bewerking sou toelaat, kan seccomp steeds die stelseloproep-paad blokkeer voordat die kern dit volledig verwerk. <sup>[[4]](#references)</sup>

**AppArmor** en **SELinux** voeg Verpligte Toegangsbeheer bo-op normale lêerstelsel- en bevoorregtingskontroles. Dit is veral belangrik omdat hulle steeds saak maak, selfs wanneer ’n houer meer capabilities het as wat hy behoort te hê. ’n Werklading het dalk die teoretiese bevoorregting om ’n handeling te probeer uitvoer, maar kan steeds verhinder word om dit uit te voer omdat sy etiket of profiel toegang tot die betrokke pad, objek of bewerking verbied.

Laastens is daar bykomende verhardingslae wat minder aandag kry, maar in werklike aanvalle gereeld saak maak: `no_new_privs`, gemaskerde procfs-paaie, leesalleen-stelselpaaie, leesalleen-wortellêerstelsels en versigtige verstekwaardes vir die runtime. Hierdie meganismes keer dikwels die "laaste entjie" van ’n kompromittering, veral wanneer ’n aanvaller kode-uitvoering in ’n wyer bevoorregtingsverhoging probeer omskep.

Die res van hierdie vouer verduidelik elkeen van hierdie meganismes in meer besonderhede, insluitend wat die kernprimitief werklik doen, hoe om dit plaaslik waar te neem, hoe algemene runtimes dit gebruik en hoe operateurs dit per ongeluk verswak.

## <span class="translation-source-anchor" id="lees-volgende"></span><span class="translation-source-anchor" id="read-next"></span>Lees hierna

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

Baie werklike ontsnappings hang ook af van watter gasheerinhoud in die werklading gemonteer is, so nadat jy die kernbeskermings gelees het, is dit nuttig om voort te gaan met:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [namespaces(7) - Linux-handleidingbladsy](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Beheergroep v2 - Linux-kern-dokumentasie](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Linux-handleidingbladsy](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - Linux-kern-dokumentasie](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
