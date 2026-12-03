# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

**seccomp** is die meganisme waarmee die kern ’n filter kan toepas op die stelseloproepe wat ’n proses mag aanroep. In gecontaineriseerde omgewings word seccomp gewoonlik in filtermodus gebruik, sodat die proses nie bloot in ’n vae sin as “beperk” gemerk word nie, maar eerder aan ’n konkrete beleid vir stelseloproepe onderworpe is. Dit is belangrik omdat baie uitbreekpogings uit houers vereis dat baie spesifieke kernkoppelvlakke bereik word. As die proses nie die betrokke stelseloproepe suksesvol kan aanroep nie, verdwyn ’n groot klas aanvalle nog voordat enige nuanse oor naamruimtes of vermoëns ter sprake kom.

Die kernidee is eenvoudig: naamruimtes bepaal **wat die proses kan sien**, vermoëns bepaal **watter bevoorregte aksies die proses nominaal mag probeer uitvoer**, en seccomp bepaal **of die kern selfs die stelseloproep se toegangspunt vir die poging sal aanvaar**. Daarom keer seccomp dikwels aanvalle wat andersins op grond van vermoëns alleen moontlik sou lyk.

## <span class="translation-source-anchor" id="security-impact"></span>Sekuriteitsimpak

Baie gevaarlike kernoppervlakke is slegs via ’n betreklik klein stel stelseloproepe bereikbaar. Voorbeelde wat herhaaldelik belangrik is vir die beveiliging van houers, sluit in `mount`, `unshare`, `clone` of `clone3` met spesifieke vlae, `bpf`, `ptrace`, `keyctl` en `perf_event_open`. ’n Aanvaller wat hierdie stelseloproepe kan bereik, kan moontlik nuwe naamruimtes skep, kernsubsisteme manipuleer of met aanvalsvlakke in aanraking kom wat ’n gewone toepassingshouer glad nie nodig het nie.

Daarom is die verstek-seccomp-profiele van looptydomgewings so belangrik. Hulle is nie bloot “ekstra verdediging” nie. In baie omgewings maak hulle die verskil tussen ’n houer wat ’n groot deel van die kern se funksionaliteit kan benut en een wat beperk is tot ’n stel stelseloproepe wat nader aansluit by wat die toepassing werklik nodig het.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>Modusse en filterkonstruksie

seccomp het histories ’n streng modus gehad waarin slegs ’n piepklein stel stelseloproepe beskikbaar gebly het, maar die modus wat vir moderne looptydomgewings vir houers ter sake is, is seccomp-filtermodus, dikwels genoem **seccomp-bpf**. In hierdie model evalueer die kern ’n filterprogram wat bepaal of ’n stelseloproep toegelaat, met ’n errno geweier, vasgevang of aangeteken moet word, of die proses beëindig moet word.<sup>[[1]](#references)</sup> Looptydomgewings vir houers gebruik hierdie meganisme omdat dit uitdrukkingskragtig genoeg is om breë klasse gevaarlike stelseloproepe te blokkeer, terwyl normale toepassinggedrag steeds toegelaat word.

Twee laevlakvoorbeelde is nuttig omdat hulle die meganisme konkreet maak, eerder as iets geheimsinnigs. Streng modus illustreer die ou model waarin “slegs ’n minimale stel stelseloproepe oorbly”:

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

Die laaste `open` veroorsaak dat die proses beëindig word omdat dit nie deel is van streng modus se minimale stel nie.

’n Voorbeeld van ’n libseccomp-filter wys die moderne beleidsmodel duideliker:

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

Dit is die soort beleid waaraan die meeste lesers behoort te dink wanneer hulle aan seccomp-profiele vir looptydomgewings dink.

## <span class="translation-source-anchor" id="lab"></span>Laboratorium

’n Eenvoudige manier om te bevestig dat seccomp in ’n houer aktief is, is:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Jy kan ook ’n bewerking probeer wat verstekprofiele gewoonlik beperk:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

As die houer met ’n gewone verstek-seccomp-profiel loop, word `unshare`-agtige bewerkings dikwels geblokkeer. Dit is ’n nuttige demonstrasie omdat dit wys dat selfs al bestaan die gebruikersruimte-nutsding binne die beeld, die kernpad wat dit nodig het steeds moontlik nie beskikbaar is nie.
As die houer met ’n gewone verstek-seccomp-profiel loop, word `unshare`-agtige bewerkings dikwels geblokkeer, selfs wanneer die gebruikersruimte-nutsding binne die beeld bestaan.

Om die prosesstatus meer algemeen te ondersoek, voer die volgende uit:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>Gebruik in looptye

Docker ondersteun sowel verstek- as pasgemaakte seccomp-profiele en laat administrateurs toe om hulle te deaktiveer met `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> Podman bied soortgelyke ondersteuning en kombineer seccomp dikwels met wortellose uitvoering in ’n baie sinvolle verstekopstelling. Kubernetes stel seccomp deur werkladingkonfigurasie beskikbaar, waar `RuntimeDefault` gewoonlik die verstandige basislyn is en `Unconfined` as ’n uitsondering beskou moet word wat regverdiging vereis, eerder as ’n gerieflike skakelaar.<sup>[[3]](#references)</sup>

In omgewings gebaseer op containerd en CRI-O is die presiese proses meer gelaagd, maar die beginsel is dieselfde: die hoërvlak-enjin of -orkestreerder besluit wat moet gebeur, en die looptyd installeer uiteindelik die resulterende seccomp-beleid vir die houerproses. Die uitkoms hang steeds af van die finale looptydkonfigurasie wat die kern bereik.

### <span class="translation-source-anchor" id="custom-policy-example"></span>Voorbeeld van ’n pasgemaakte beleid

Docker en soortgelyke enjins kan ’n pasgemaakte seccomp-profiel vanaf JSON laai. ’n Minimale voorbeeld wat `chmod` weier terwyl alles anders toegelaat word, lyk só:

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

Pas dit toe met:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

Die opdrag misluk met `Operation not permitted`, wat demonstreer dat die beperking deur die stelseloproepbeleid veroorsaak word en nie bloot deur gewone lêertoestemmings nie. In werklike verharding is toelaatlyste oor die algemeen sterker as permissiewe verstekinstellings met ’n kort swartlys.

## <span class="translation-source-anchor" id="misconfigurations"></span>Verkeerde konfigurasies

Die grootste flater is om seccomp op **unconfined** te stel omdat ’n toepassing onder die verstekbeleid misluk het. Dit gebeur dikwels tydens foutopsporing en is baie gevaarlik as ’n permanente oplossing. Sodra die filter verwyder is, word baie ontsnappingsmeganismes wat op stelseloproepe berus weer bereikbaar, veral wanneer kragtige vermoëns of die deel van gasheernaamruimtes ook teenwoordig is.

Nog ’n algemene probleem is die gebruik van ’n **pasgemaakte permissiewe profiel** wat van ’n blog of interne tydelike oplossing gekopieer is sonder dat dit deeglik nagegaan is. Spanne behou soms byna al die gevaarlike stelseloproepe bloot omdat die profiel gebou is rondom “keer dat die toepassing breek” eerder as “gee slegs wat die toepassing werklik nodig het”. ’n Derde wanopvatting is om aan te neem dat seccomp minder belangrik is vir houers wat nie as wortel loop nie. In werklikheid bly ’n groot deel van die kern se aanvalsvlak relevant, selfs wanneer die proses nie UID 0 is nie.

## <span class="translation-source-anchor" id="abuse"></span>Misbruik

As seccomp afwesig is of ernstig verswak is, kan ’n aanvaller moontlik naamruimte-skeppingsisteemoproepe uitvoer, die bereikbare aanvalsvlak van die kern uitbrei via `bpf` of `perf_event_open`, `keyctl` misbruik, of daardie sisteemoproep-roetes kombineer met gevaarlike vermoëns soos `CAP_SYS_ADMIN`. In baie werklike aanvalle is seccomp nie die enigste ontbrekende beheermaatreël nie, maar die afwesigheid daarvan verkort die uitbuitingsroete dramaties omdat dit een van die min verdedigingsmaatreëls verwyder wat ’n riskante sisteemoproep kan stop voordat die res van die voorregtemodel hoegenaamd ter sprake kom.

Die nuttigste praktiese toets is om die presiese families van sisteemoproepe te probeer wat verstekprofiele gewoonlik blokkeer. As hulle skielik werk, het die houer se sekuriteitsposisie aansienlik verander:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

As `CAP_SYS_ADMIN` of ’n ander sterk vermoë teenwoordig is, toets of seccomp die enigste ontbrekende versperring voor misbruik via mount is:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

Op sommige teikens is die onmiddellike waarde nie ’n volledige ontsnapping nie, maar inligtinginsameling en uitbreiding van die kern se aanvalsvlak. Hierdie opdragte help bepaal of besonder sensitiewe sisteemoproep-roetes bereikbaar is:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

As seccomp afwesig is en die houer ook op ander maniere bevoorreg is, is dit wanneer dit sin maak om oor te skakel na die meer spesifieke uitbreektegnieke wat reeds in die verouderde bladsye oor houer-ontsnapping gedokumenteer is.

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Volledige voorbeeld: seccomp was die enigste ding wat `unshare` geblokkeer het

Op baie teikens is die praktiese gevolg van die verwydering van seccomp dat naamruimte-skeppings- of mount-sisteemoproepe skielik begin werk. As die houer ook `CAP_SYS_ADMIN` het, kan die volgende volgorde moontlik word:

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

Op sigself is dit nog nie ’n ontsnapping na die gasheerstelsel nie, maar dit toon dat seccomp die versperring was wat uitbuiting met betrekking tot mount verhoed het.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Volledige voorbeeld: seccomp gedeaktiveer + cgroup v1 `release_agent`

As seccomp gedeaktiveer is en die houer cgroup v1-hiërargieë kan mount, word die `release_agent`-tegniek uit die cgroups-afdeling bereikbaar:

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

Dit is nie ’n uitbuiting wat slegs op seccomp staatmaak nie. Die punt is dat sodra seccomp onbeperk is, uitbraakreekse wat baie sisteemoproepe gebruik en voorheen geblokkeer is, dalk presies soos geskryf kan begin werk.

## <span class="translation-source-anchor" id="checks"></span>Kontroles

Die doel van hierdie kontroles is om vas te stel of seccomp enigsins aktief is, of `no_new_privs` daarmee saamgaan, en of die looptydkonfigurasie toon dat seccomp uitdruklik gedeaktiveer is.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Wat hier interessant is:

- ’n Nie-nul-waarde vir `Seccomp` beteken dat filtering aktief is; `0` beteken gewoonlik dat daar geen seccomp-beskerming is nie.
- As die looptyd se sekuriteitsopsies `seccomp=unconfined` insluit, het die werklas een van sy nuttigste verdedigingstegnieke op sisteemoproepvlak verloor.
- `NoNewPrivs` is nie seccomp self nie, maar as albei saam voorkom, dui dit gewoonlik op ’n noukeuriger verhardingsposisie as wanneer nie een voorkom nie.

As ’n houer reeds verdagte mount-punte, ruim vermoëns of gedeelde gasheernaamruimtes het, en seccomp ook onbeperk is, moet daardie kombinasie as ’n belangrike teken van eskalasie beskou word. Die houer is moontlik steeds nie maklik om binne te dring nie, maar die aantal kerningangspunte wat vir die aanvaller beskikbaar is, het skerp toegeneem.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Looptydstandaarde

| Looptyd / platform | Verstektoestand | Verstekgedrag | Algemene handmatige verswakking |
| --- | --- | --- | --- |
| Docker Engine | Gewoonlik by verstek geaktiveer | Gebruik Docker se ingeboude verstek-seccomp-profiel, tensy dit oorskryf word | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Gewoonlik by verstek geaktiveer | Pas die looptyd se verstek-seccomp-profiel toe, tensy dit oorskryf word | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Nie by verstek gewaarborg nie** | As `securityContext.seccompProfile` nie gestel is nie, is die verstek `Unconfined`, tensy die kubelet `--seccomp-default` aktiveer; anders moet `RuntimeDefault` of `Localhost` uitdruklik gestel word | `securityContext.seccompProfile.type: Unconfined`, wat seccomp ongestel laat op groepe sonder `seccompDefault`, `privileged: true` |
| containerd / CRI-O onder Kubernetes | Volg Kubernetes-node- en Pod-instellings | Die looptydprofiel word gebruik wanneer Kubernetes `RuntimeDefault` aanvra of wanneer kubelet-seccomp-verstekstelling geaktiveer is | Dieselfde as die Kubernetes-ry; direkte CRI/OCI-konfigurasie kan seccomp ook heeltemal weglaat |

Die Kubernetes-gedrag is die een wat operateurs die meeste verras. In baie groepe is seccomp steeds afwesig, tensy die Pod dit aanvra of die kubelet ingestel is om `RuntimeDefault` as verstek te gebruik.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Linux-kern-dokumentasie: Seccomp BPF (SECure COMPuting with filters)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetes-dokumentasie: Beperk ’n houer se stelseloproepfunksies met seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
