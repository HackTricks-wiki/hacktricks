# <span class="translation-source-anchor" id="cgroup-namespace"></span>cgroup imenski prostor

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Pregled

cgroup imenski prostor ne zamenjuje cgroups i sam po sebi ne sprovodi ograničenja resursa. Umesto toga, menja **način na koji se prikazuje hijerarhija cgroup-a** procesu. Drugim rečima, virtuelizuje vidljive informacije o putanji cgroup-a, tako da radno opterećenje vidi prikaz ograničen na kontejner, a ne celu hijerarhiju domaćina.

Ovo je prvenstveno funkcija za vidljivost i smanjenje količine dostupnih informacija. Pomaže da okruženje deluje samostalno i otkriva manje o rasporedu cgroup-a na domaćinu. To možda zvuči skromno, ali je i dalje važno jer nepotrebna vidljivost strukture domaćina može da pomogne u izviđanju i pojednostavi lance eksploatacije zavisne od okruženja.

## <span class="translation-source-anchor" id="operation"></span>Рад

Bez privatnog cgroup imenskog prostora, proces može da vidi putanje cgroup-a relativne u odnosu na domaćina, koje otkrivaju veći deo hijerarhije mašine nego što je korisno. Uz privatni cgroup imenski prostor, `/proc/self/cgroup` i srodni prikazi postaju više ograničeni na sopstveni prikaz kontejnera. Ovo je naročito korisno u savremenim stekovima izvršnih okruženja koji žele da radno opterećenje vidi čistije okruženje koje otkriva manje o domaćinu.

Virtuelizacija utiče i na `/proc/<pid>/mountinfo`, a ne samo na `/proc/<pid>/cgroup`. Kada posmatrate drugi proces iz perspektive drugog cgroup imenskog prostora, putanje izvan korena vašeg imenskog prostora prikazuju se sa početnim komponentama `../`, što je koristan znak da gledate iznad svog delegiranog podstabla. Korisna pojedinost za laboratorijska okruženja i aktivnosti nakon eksploatacije jeste da je za novokreirani cgroup imenski prostor često potrebno **ponovo montirati cgroupfs iz tog imenskog prostora** da bi `mountinfo` jasno prikazao novi koren. U suprotnom, možda ćete i dalje videti koren montiranja kao što je `/..`, što znači da nasleđeno montiranje i dalje prikazuje pogled zasnovan na korenu pretka, iako se sam imenski prostor već promenio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Лабораторија

Cgroup imenski prostor možete da pregledate pomoću:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Ako želite da `mountinfo` jasnije prikaže novi koren cgroup imenskog prostora, ponovo montirajte cgroup sistem datoteka iz novog imenskog prostora, pa uporedite rezultate:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

I uporedite ponašanje izvršnog okruženja pomoću:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Promena se uglavnom odnosi na ono što proces može da vidi, a ne na to da li postoji sprovođenje ograničenja cgroup-a.

## <span class="translation-source-anchor" id="security-impact"></span>Утицај на безбедност

Cgroup imenski prostor najbolje je shvatiti kao **sloj za ojačavanje zaštite vidljivosti**. Sam po sebi neće sprečiti bekstvo iz kontejnera ako kontejner ima cgroup montiranja sa dozvolom upisa, široke privilegije ili opasno cgroup v1 okruženje. Međutim, ako se deli cgroup imenski prostor domaćina, proces saznaje više o organizaciji sistema i možda će lakše povezati putanje cgroup-a relativne u odnosu na domaćina sa drugim zapažanjima.

U okruženju **cgroup v2**, imenski prostor postaje nešto važniji zato što su pravila delegiranja stroža. Ako je hijerarhija montirana sa `nsdelegate`, kernel tretira cgroup imenske prostore kao granice delegiranja: očekuje se da kontrolne datoteke predaka ostanu van domašaja delegiranog procesa, a upisivanje u korenu imenskog prostora ograničeno je na datoteke bezbedne za delegiranje, kao što su `cgroup.procs`, `cgroup.threads` i `cgroup.subtree_control`.<sup>[[2]](#references)</sup> To ipak ne čini imenski prostor sredstvom za bekstvo, ali menja šta kompromitovano radno opterećenje može da pregleda i gde može bezbedno da kreira podređene cgroup grupe.

Dakle, iako ovaj imenski prostor obično nije u prvom planu izveštaja o bekstvu iz kontejnera, ipak doprinosi širem cilju smanjenja curenja informacija o hostu i ograničavanja delegiranja cgroup grupa.

## <span class="translation-source-anchor" id="abuse"></span>Злоупотреба

Neposredna korist od zloupotrebe uglavnom se svodi na izviđanje. Ako je cgroup imenski prostor hosta zajednički, uporedite vidljive putanje i potražite detalje hijerarhije koji otkrivaju informacije o hostu:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Ako su izložene i putanje cgroup grupa u koje može da se upisuje, povežite tu vidljivost sa potragom za opasnim zastarelim interfejsima:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Sam imenski prostor retko omogućava trenutno bekstvo, ali često olakšava mapiranje okruženja pre testiranja mehanizama zloupotrebe zasnovanih na cgroup grupama.

Brza provera stvarnog stanja okruženja takođe pomaže da se odredi prioritet napadnog puta. Docker nudi `--cgroupns=host|private`, dok Podman podržava `host`, `private`, `container:<id>` i `ns:<path>`. Konkretno, u Podmanu je podrazumevana vrednost obično **`host` za cgroup v1** , a **`private` za cgroup v2**, tako da već samo utvrđivanje verzije cgroupa ukazuje na verovatniji režim imenskog prostora, čak i pre nego što pregledate celu OCI konfiguraciju.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Izviđanje na savremenom v2 sistemu: da li je ovo delegirana podstaza?

Na savremenim hostovima često je važnije pitanje da li se trenutni proces nalazi unutar delegirane podstaze **cgroup v2** sa dovoljnom vidljivošću ili dozvolom za upis da bi mogao da formira ugnježdene grupe, a ne `release_agent`:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Korisno tumačenje:

- `cgroup2fs` znači da ste u jedinstvenoj hijerarhiji v2, pa klasični lanci `release_agent` specifični za v1 ne bi trebalo da budu prva pretpostavka.
- `cgroup.controllers` prikazuje kontrolere dostupne iz nadređene grupe, a time i koje kontrolere trenutna podstava potencijalno može da prenese na podređene grupe.
- `cgroup.subtree_control` prikazuje koji su kontroleri zaista omogućeni za podređene grupe.
- `cgroup.events` prikazuje `populated=0/1`, što je korisno za praćenje da li je podstablo postalo prazno, ali to **nije** mehanizam za izvršavanje koda na hostu poput `release_agent` u v1.

Ako već imate dovoljno privilegija da direktno pregledate imenski prostor drugog procesa, uporedite prikaze pomoću:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Nasleđeni deskriptori za migraciju cgroup v2

**Deskriptor datoteke `cgroup.procs` otvoren za upis od strane privilegovanijeg procesa** može da zadrži ovlašćenje za migraciju i nakon promene akreditiva; kreiranje privatnog cgroup imenskog prostora ne opoziva taj deskriptor. Proverite ovo kada administrator uđe u imenski prostor pod kontrolom napadača pomoću `nsenter --join-cgroup` i tamo pokrene program: za razliku od opcije `nsenter -C`, `--join-cgroup` premešta novi proces i u cgroup grupu cilja. U nezakrpljenom util-linuxu, taj deskriptor otvoren uz privilegije može da ostane dostupan i nakon odbacivanja akreditiva i pokretanja ciljnog programa. Kernel proverava migraciju na osnovu akreditiva procesa koji je otvorio deskriptor, a koji se čuvaju uz taj deskriptor, a ne samo na osnovu trenutnog UID-a procesa koji vrši upis.<sup>[[3]](#references)[[4]](#references)</sup>

U izvršenom programu prvo potražite nasleđeni deskriptor, a zatim testirajte sa **privremenim PID-om vidljivim u PID prostoru imena procesa koji upisuje**. Upisujte u postojeći deskriptor; ponovno otvaranje `/proc/self/fd/N` ili putanje cgroup-a koristilo bi trenutne akreditive i moglo bi da ne uspe čak i kada nasleđeni deskriptor funkcioniše.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Ako se cilj nalazi izvan trenutnog PID prostora imena, proces na hostu mora da primi deskriptor (na primer, putem `SCM_RIGHTS`) i obezbedi PID vidljiv na hostu. Uspešna migracija može da podvrgne proces na hostu kontrolama resursa ili zamrzavanja odredišnog cgroup-a; to **nije** izvršavanje koda na hostu niti autonomno podizanje privilegija. Za ovo je neophodno da privilegovani operater pozove pomoćni program koji otkriva deskriptor.<sup>[[3]](#references)</sup>

Kada je uključen `nsdelegate`, cgroup v2 odbija migraciju preko granice cgroup prostora imena iznutra; za opisani efekat koji prelazi granicu potreban je relej na strani hosta.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Celovit primer: deljeni cgroup prostor imena + cgroup v1 sa dozvolom za upis

Sam cgroup prostor imena obično nije dovoljan za bekstvo. Do praktičnog podizanja privilegija dolazi kada se putanje cgroup-a koje otkrivaju informacije o hostu kombinuju sa interfejsima cgroup v1 koji dozvoljavaju upis:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Ako su te datoteke dostupne i dozvoljavaju upis, odmah pređite na celokupan tok eksploatacije `release_agent` iz dokumenta [cgroups.md](../cgroups.md). Posledica je izvršavanje koda na hostu iz kontejnera.

Bez interfejsa cgroup-a koji dozvoljavaju upis, posledica se obično svodi na izviđanje.

## <span class="translation-source-anchor" id="checks"></span>Provere

Svrha ovih komandi je da utvrdite da li proces ima zaseban prikaz cgroup prostora imena ili saznaje više o hijerarhiji hosta nego što mu je zaista potrebno.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Šta je ovde zanimljivo:

- Ako se identifikator prostora imena podudara sa identifikatorom procesa na hostu koji vas zanima, cgroup prostor imena možda je deljen.
- Putanje koje otkrivaju informacije o hostu u `/proc/self/cgroup` ili stavke u `mountinfo` koje vode do korena nadređenog direktorijuma korisne su za izviđanje, čak i kada se ne mogu neposredno iskoristiti.
- Ako se koristi `cgroup2fs`, usredsredite se na delegiranje, vidljive kontrolere i podstabla koja dozvoljavaju upis, umesto da pretpostavite da su i dalje dostupni stari primitivni mehanizmi v1.
- Ako cgroup tačke montiranja takođe dozvoljavaju upis, pitanje vidljivosti postaje mnogo važnije.

Cgroup prostor imena treba posmatrati kao sloj za ograničavanje vidljivosti, a ne kao primarni mehanizam za sprečavanje bekstva. Nepotrebno izlaganje strukture cgroup-a na hostu povećava njenu izviđačku vrednost za napadača.



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [cgroup_namespaces(7) — priručnik za Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — dokumentacija Linux kernela](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup otkriva ovlašćenje za migraciju u osnovni cgroup](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: zatvorite cgroup.procs fd nakon pridruživanja da biste sprečili curenje ovlašćenja](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
