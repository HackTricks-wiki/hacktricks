# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Pregled

**seccomp** је механизам који омогућава језгру да примени филтер на системске позиве које процес може да упути. У контејнеризованим окружењима, seccomp се обично користи у режиму филтрирања, тако да процес није само неодређено означен као „ограничен“, већ подлеже конкретним правилима за системске позиве. Ово је важно зато што многи напади бекства из контејнера захтевају приступ врло специфичним интерфејсима језгра. Ако процес не може успешно да упути релевантне системске позиве, велики број напада отпада и пре него што питања о именским просторима или нијансама привилегија уопште постану важна.

Кључни ментални модел је једноставан: именски простори одређују **шта процес може да види**, привилегије одређују **које привилеговане радње процес номинално сме да покуша**, а seccomp одређује **да ли ће језгро уопште прихватити улазну тачку системског позива за радњу која се покушава**. Зато seccomp често спречава нападе који би, судећи само по привилегијама, иначе изгледали могући.

## <span class="translation-source-anchor" id="security-impact"></span>Утицај на безбедност

Великом делу опасних функционалности језгра може се приступити само преко релативно малог скупа системских позива. Примери који су редовно важни за ојачавање безбедности контејнера обухватају `mount`, `unshare`, `clone` или `clone3` са одређеним заставицама, `bpf`, `ptrace`, `keyctl` и `perf_event_open`. Нападач који може да приступи тим системским позивима можда ће моћи да креира нове именске просторе, манипулише подсистемима језгра или ступи у интеракцију са површином за напад која обичном контејнеру апликације уопште није потребна.

Зато су подразумевани seccomp профили извршних окружења толико важни. Они нису само „додатна одбрана“. У многим окружењима представљају разлику између контејнера који може да користи широк део функционалности језгра и оног који је ограничен на скуп системских позива ближи ономе што је апликацији заиста потребно.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>Режими и конструкција филтера

seccomp је историјски имао строги режим у којем је био доступан само мали скуп системских позива, али режим важан за савремена извршна окружења контејнера јесте режим seccomp филтера, који се често назива **seccomp-bpf**. У овом моделу, језгро процењује програм филтера који одлучује да ли системски позив треба дозволити, одбити уз errno, пресрести, евидентирати, или прекинути процес.<sup>[[1]](#references)</sup> Извршна окружења контејнера користе овај механизам јер је довољно изражајан да блокира широке класе опасних системских позива, а да истовремено омогући уобичајено понашање апликација.

Два примера ниског нивоа су корисна јер конкретно приказују механизам, уместо да делује као магија. Строги режим приказује стари модел „остаје само минимални скуп системских позива“:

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

Завршни `open` доводи до прекида процеса јер није део минималног скупа строгог режима.

Пример libseccomp филтера јасније приказује савремени модел правила:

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

Овако треба да замисли већина читалаца када размишља о seccomp профилима извршног окружења.

## <span class="translation-source-anchor" id="lab"></span>Лабораторија

Једноставан начин да се потврди да је seccomp активан у контејнеру је:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Можете да испробате и операцију коју подразумевани профили обично ограничавају:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Ако контејнер ради са уобичајеним подразумеваним seccomp профилом, операције налик на `unshare` често су блокиране. Ово је корисна демонстрација јер показује да чак и ако је алат корисничког простора доступан унутар слике, путања кроз језгро која му је потребна можда ипак није доступна.
Ако контејнер ради са уобичајеним подразумеваним seccomp профилом, операције налик на `unshare` често су блокиране чак и када је алат корисничког простора доступан унутар слике.

Да бисте уопштено прегледали статус процеса, покрените:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>Употреба у извршном окружењу

Docker подржава подразумеване и прилагођене seccomp профиле и омогућава администраторима да их онемогуће помоћу опције `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> Podman има сличну подршку и често комбинује seccomp са извршавањем без root привилегија, што представља веома разумну подразумевану поставку. Kubernetes омогућава подешавање seccomp-а кроз конфигурацију радног оптерећења, при чему је `RuntimeDefault` обично разумна основна поставка, а `Unconfined` треба сматрати изузетком који захтева образложење, а не погодним прекидачем.<sup>[[3]](#references)</sup>

У окружењима заснованим на containerd-у и CRI-O-у, тачан поступак има више слојева, али принцип је исти: механизам вишег нивоа или оркестратор одлучује шта треба да се деси, а извршно окружење на крају поставља одговарајућу seccomp политику за процес контејнера. Исход и даље зависи од коначне конфигурације извршног окружења која стиже до језгра.

### <span class="translation-source-anchor" id="custom-policy-example"></span>Пример прилагођене политике

Docker и слични механизми могу да учитају прилагођени seccomp профил из JSON-а. Минимални пример који забрањује `chmod`, а дозвољава све остало, изгледа овако:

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

Примењује се помоћу:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

Команда не успева уз поруку `Operation not permitted`, што показује да ограничење потиче од политике системских позива, а не само од уобичајених дозвола за датотеке. При стварном ојачавању безбедности, листе дозвољених операција углавном су сигурније од попустљивих подразумеваних поставки са кратком листом забрана.

## <span class="translation-source-anchor" id="misconfigurations"></span>Погрешне конфигурације

Најгрубља грешка је поставити seccomp на **unconfined** зато што апликација није радила са подразумеваном политиком. Ово је често током отклањања проблема и веома опасно као трајно решење. Када се филтер уклони, поново постају доступни многи механизми за излазак засновани на системским позивима, нарочито ако су присутне и моћне могућности или дељење простора имена са домаћином.

Још један чест проблем је употреба **прилагођеног попустљивог профила** преузетог са неког блога или из интерног заобилазног решења, без пажљивог прегледа. Тимови понекад задржавају готово све опасне системске позиве само зато што је профил направљен с циљем „спречити квар апликације“, а не „дозволити само оно што је апликацији заиста потребно“. Трећа заблуда је претпоставка да је seccomp мање важан за контејнере који не раде као root. У стварности, велики део површине за нападе у језгру остаје релевантан чак и када процес нема UID 0.

## <span class="translation-source-anchor" id="abuse"></span>Злоупотреба

Ako seccomp ne postoji ili je ozbiljno oslabljen, napadač može da poziva sistemske pozive za kreiranje imenskih prostora, proširi dostupnu površinu napada na jezgro preko `bpf` ili `perf_event_open`, zloupotrebi `keyctl`, ili da kombinuje te putanje sistemskih poziva sa opasnim mogućnostima kao što je `CAP_SYS_ADMIN`. U mnogim stvarnim napadima seccomp nije jedina kontrola koja nedostaje, ali njegovo odsustvo dramatično skraćuje put do eksploatacije jer uklanja jednu od retkih odbrana koje mogu da zaustave rizičan sistemski poziv pre nego što ostali delovi modela privilegija uopšte dođu do izražaja.

Najkorisniji praktični test jeste da pokušate sa tačnim grupama sistemskih poziva koje podrazumevani profili obično blokiraju. Ako odjednom rade, bezbednosno stanje kontejnera se znatno promenilo:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

Ako je prisutan `CAP_SYS_ADMIN` ili neka druga moćna mogućnost, proverite da li je seccomp jedina preostala prepreka zloupotrebi zasnovanoj na montiranju:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

Na nekim ciljnim sistemima neposredna korist nije potpuno bekstvo, već prikupljanje informacija i proširenje površine napada na jezgro. Ove komande pomažu da se utvrdi da li su dostupne naročito osetljive putanje sistemskih poziva:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

Ako seccomp ne postoji, a kontejner je privilegovan i na druge načine, tada ima smisla preći na konkretnije tehnike bekstva iz kontejnera koje su već dokumentovane na starijim stranicama o bekstvu iz kontejnera.

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Potpun primer: seccomp je bio jedina prepreka za `unshare`

Na mnogim ciljnim sistemima, praktična posledica uklanjanja seccomp-a jeste da sistemski pozivi za kreiranje imenskih prostora ili montiranje odjednom počinju da rade. Ako kontejner ima i `CAP_SYS_ADMIN`, sledeći niz radnji može postati moguć:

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

Samo po sebi, ovo još nije bekstvo na host, ali pokazuje da je seccomp bio prepreka eksploataciji povezanoj sa montiranjem.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Potpun primer: seccomp je onemogućen + cgroup v1 `release_agent`

Ako je seccomp onemogućen, a kontejner može da montira hijerarhije cgroup v1, postaje dostupna tehnika `release_agent` iz odeljka o cgroup-ovima:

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

Ovo nije eksploatacija koja se oslanja samo na seccomp. Poenta je da, kada seccomp više ne ograničava sistemske pozive, lanci bekstva koji se intenzivno oslanjaju na sistemske pozive i koji su ranije bili blokirani mogu početi da rade tačno onako kako su opisani.

## <span class="translation-source-anchor" id="checks"></span>Provere

Svrha ovih provera jeste da se utvrdi da li je seccomp uopšte aktivan, da li ga prati `no_new_privs` i da li konfiguracija okruženja izvršavanja pokazuje da je seccomp izričito onemogućen.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Šta je ovde zanimljivo:

- Vrednost `Seccomp` različita od nule znači da je filtriranje aktivno; `0` obično znači da nema seccomp zaštite.
- Ako bezbednosne opcije okruženja izvršavanja uključuju `seccomp=unconfined`, radno opterećenje je izgubilo jednu od najkorisnijih odbrana na nivou sistemskih poziva.
- `NoNewPrivs` nije sam seccomp, ali prisustvo oba obično ukazuje na pažljivije bezbednosno ojačavanje nego kada nema nijednog.

Ako kontejner već ima sumnjiva montiranja, široke mogućnosti ili deljene imenske prostore hosta, a seccomp je takođe bez ograničenja, tu kombinaciju treba smatrati ozbiljnim signalom eskalacije. Kontejner možda i dalje nije trivijalno probiti, ali broj ulaznih tačaka u jezgro dostupnih napadaču naglo se povećao.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Podrazumevane postavke okruženja izvršavanja

| Okruženje izvršavanja / platforma | Podrazumevano stanje | Подразумевано понашање | Често ручно ублажавање |
| --- | --- | --- | --- |
| Docker Engine | Обично је подразумевано омогућен | Користи подразумевани seccomp профил уграђен у Docker, осим ако није другачије подешено | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Обично је подразумевано омогућен | Примењује подразумевани seccomp профил окружења за извршавање, осим ако није другачије подешено | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Није подразумевано загарантовано** | Ако `securityContext.seccompProfile` није подешен, подразумевана вредност је `Unconfined`, осим ако kubelet не омогући `--seccomp-default`; у супротном, `RuntimeDefault` или `Localhost` морају да се подесе изричито | `securityContext.seccompProfile.type: Unconfined`, остављање seccomp-а неподешеним у кластерима без `seccompDefault`, `privileged: true` |
| containerd / CRI-O у оквиру Kubernetes-а | Прати подешавања Kubernetes чвора и Pod-а | Профил окружења за извршавање се користи када Kubernetes затражи `RuntimeDefault` или када је омогућено подразумевано подешавање seccomp-а у kubelet-у | Исто као у реду за Kubernetes; директна CRI/OCI конфигурација такође може у потпуности да изостави seccomp |

Понашање Kubernetes-а је оно које најчешће изненади администраторе. У многим кластерима seccomp и даље није подешен, осим ако га Pod не затражи или ако kubelet није конфигурисан да подразумевано користи `RuntimeDefault`.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Документација Linux кернела: Seccomp BPF (SECure COMPuting with filters)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetes документација: Ограничите системске позиве контејнера помоћу seccomp-а](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
