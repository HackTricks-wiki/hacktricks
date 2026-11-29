# <span class="translation-source-anchor" id="container-protections-overview"></span>Pregled zaštita kontejnera

{{#include ../../../../banners/hacktricks-training.md}}

Najvažnija ideja pri jačanju bezbednosti kontejnera jeste da ne postoji jedna jedina kontrola koja se zove „bezbednost kontejnera“. Ono što ljudi nazivaju izolacijom kontejnera zapravo je rezultat zajedničkog delovanja nekoliko mehanizama Linuxa za bezbednost i upravljanje resursima. Ako dokumentacija opisuje samo jedan od njih, čitaoci obično precenjuju njegovu snagu. Ako dokumentacija navodi sve njih, a ne objašnjava kako međusobno deluju, čitaoci dobijaju katalog naziva, ali ne i stvarni model. Ovaj odeljak nastoji da izbegne obe greške.

U središtu modela su **namespaces**, koji izoluju ono što workload može da vidi. Oni procesu daju privatni ili delimično privatni prikaz mount-ova sistema datoteka, PID-ova, umrežavanja, IPC objekata, imena hostova, mapiranja korisnika/grupa, putanja cgroup-a i nekih časovnika. Ali namespaces sami po sebi ne određuju šta proces sme da radi. Tu stupaju na scenu naredni slojevi. <sup>[[1]](#references)</sup>

**cgroups** upravljaju korišćenjem resursa. Oni prvenstveno nisu granica izolacije u istom smislu kao mount ili PID namespaces, ali su operativno ključni jer ograničavaju memoriju, CPU, PID-ove, I/O i pristup uređajima. Važni su i za bezbednost zato što su istorijske tehnike za bekstvo zloupotrebljavale funkcije cgroup-a sa mogućnošću upisivanja, naročito u okruženjima sa cgroup v1. <sup>[[2]](#references)</sup>

**Capabilities** dele nekadašnji model root-a sa svim privilegijama na manje jedinice privilegija. To je od suštinskog značaja za kontejnere jer se mnogi workload-i i dalje pokreću kao UID 0 unutar kontejnera. Zato pitanje nije samo „da li je proces root?“, već i „koje capabilities su preostale, unutar kojih namespaces, i pod kojim ograničenjima seccomp-a i MAC-a?“ Zato root proces u jednom kontejneru može biti relativno ograničen, dok se root proces u drugom kontejneru u praksi gotovo ne razlikuje od root-a na hostu. <sup>[[3]](#references)</sup>

**seccomp** filtrira sistemske pozive i smanjuje površinu napada na kernel kojoj je workload izložen. Često je to mehanizam koji blokira opasne pozive kao što su `unshare`, `mount`, `keyctl` i drugi sistemski pozivi koji se koriste u lancima za bekstvo, kada ih aktivni profil zabranjuje. Čak i ako proces ima capability koja bi inače dozvoljavala neku operaciju, seccomp i dalje može da blokira putanju sistemskog poziva pre nego što je kernel u potpunosti obradi. <sup>[[4]](#references)</sup>

**AppArmor** i **SELinux** dodaju obaveznu kontrolu pristupa (MAC) povrh uobičajenih provera sistema datoteka i privilegija. Oni su naročito važni zato što ostaju bitni i kada kontejner ima više capabilities nego što bi trebalo. Workload može imati teorijsku privilegiju da pokuša neku radnju, ali i dalje može biti sprečen da je izvrši zato što njegova oznaka ili profil zabranjuje pristup relevantnoj putanji, objektu ili operaciji.

Konačno, postoje dodatni slojevi ojačavanja bezbednosti kojima se poklanja manje pažnje, ali su redovno važni u stvarnim napadima: `no_new_privs`, maskirane putanje u procfs-u, putanje sistema koje su samo za čitanje, korenski sistemi datoteka samo za čitanje i pažljivo podešene podrazumevane vrednosti runtime-a. Ovi mehanizmi često sprečavaju „poslednji korak“ kompromitovanja, naročito kada napadač pokuša da izvršavanje koda pretvori u šire sticanje privilegija.

Ostatak ovog direktorijuma detaljnije objašnjava svaki od ovih mehanizama, uključujući šta tačno radi primitiv kernela, kako ga lokalno posmatrati, kako ga koriste uobičajeni runtime-ovi i kako ga operatori slučajno oslabe.

## <span class="translation-source-anchor" id="pročitajte-sledeće"></span><span class="translation-source-anchor" id="read-next"></span>Sledeće za čitanje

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

Mnoga stvarna bekstva zavise i od sadržaja hosta koji je montiran u workload, pa je nakon čitanja o osnovnim zaštitama korisno nastaviti sa:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [namespaces(7) - Linux stranica priručnika](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Kontrolna grupa v2 - dokumentacija Linux kernela](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Linux stranica priručnika](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - dokumentacija Linux kernela](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
