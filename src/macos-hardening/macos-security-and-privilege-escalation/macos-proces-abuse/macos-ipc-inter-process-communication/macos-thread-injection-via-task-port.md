# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Ubacivanje niti u macOS-u preko porta zadatka

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Kod

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Preuzimanje kontrole nad niti

Najpre se nad portom zadatka poziva funkcija `task_threads()` kako bi se dobila lista niti udaljenog zadatka. Bira se nit nad kojom će se preuzeti kontrola. Ovaj pristup se razlikuje od konvencionalnih metoda ubacivanja koda jer je pravljenje nove udaljene niti zabranjeno usled mere zaštite koja blokira `thread_create_running()`.<sup>[[1]](#references)</sup>

Da bi se uspostavila kontrola nad niti, poziva se `thread_suspend()`, čime se zaustavlja njeno izvršavanje.<sup>[[1]](#references)</sup>

Jedine dozvoljene operacije nad udaljenom niti jesu njeno **zaustavljanje** i **pokretanje** , kao i **čitanje**/**izmena** vrednosti njenih registara. Pozivi udaljenih funkcija pokreću se postavljanjem registara `x0` do `x7` na **argumente**, podešavanjem registra `pc` tako da pokazuje na željenu funkciju i nastavljanjem izvršavanja niti. Da bi se sprečilo rušenje niti nakon povratka iz funkcije, potrebno je detektovati taj povratak.<sup>[[1]](#references)</sup>

Jedna strategija je registrovanje **rukovaoca izuzetkom** za udaljenu nit pomoću funkcije `thread_set_exception_ports()`, uz postavljanje registra `lr` na nevažeću adresu pre poziva funkcije. To nakon izvršavanja funkcije izaziva izuzetak i šalje poruku na port za izuzetke, što omogućava pregled stanja niti i preuzimanje povratne vrednosti. Druga mogućnost, preuzeta iz eksploita *triple_fetch* Iana Bira, jeste da se `lr` podesi tako da beskonačno ponavlja petlju; zatim se registri niti neprekidno nadgledaju sve dok `pc` ne pokaže na tu instrukciju.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Mach portovi za komunikaciju

Sledeća faza obuhvata uspostavljanje Mach portova radi komunikacije sa udaljenom niti. Ovi portovi su ključni za prenos proizvoljnih prava slanja i prijema između zadataka.<sup>[[1]](#references)</sup>

Za dvosmernu komunikaciju kreiraju se dva Mach prava prijema: jedno u lokalnom, a drugo u udaljenom zadatku. Zatim se pravo slanja za svaki port prenosi u odgovarajući drugi zadatak, čime se omogućava razmena poruka.<sup>[[1]](#references)</sup>

Kada je reč o lokalnom portu, pravo prijema pripada lokalnom zadatku. Port se kreira pomoću funkcije `mach_port_allocate()`. Izazov je preneti pravo slanja za ovaj port u udaljeni zadatak.<sup>[[1]](#references)</sup>

Jedna strategija je da se iskoristi `thread_set_special_port()` i pravo slanja za lokalni port postavi u `THREAD_KERNEL_PORT` udaljene niti. Zatim se udaljenoj niti nalaže da pozove `mach_thread_self()` kako bi preuzela pravo slanja.<sup>[[1]](#references)</sup>

Za udaljeni port postupak je u suštini obrnut. Udaljena nit dobija nalog da napravi Mach port pomoću funkcije `mach_reply_port()` (jer `mach_port_allocate()` nije prikladna zbog načina na koji vraća rezultat). Nakon kreiranja porta, udaljena nit poziva `mach_port_insert_right()` kako bi uspostavila pravo slanja. To pravo se zatim čuva u jezgru pomoću funkcije `thread_set_special_port()`. Po povratku u lokalni zadatak, nad udaljenom niti se koristi `thread_get_special_port()` da bi se pribavilo pravo slanja za novokreirani Mach port u udaljenom zadatku.<sup>[[1]](#references)</sup>

Po završetku ovih koraka uspostavljeni su Mach portovi, čime se postavlja osnova za dvosmernu komunikaciju.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Osnovni primitivi za čitanje i upis u memoriju

U ovom odeljku pažnja je usmerena na korišćenje primitiva za izvršavanje radi uspostavljanja osnovnih primitiva za čitanje i upis u memoriju. Ovi početni koraci su ključni za sticanje veće kontrole nad udaljenim procesom, mada primitivne operacije u ovoj fazi neće biti korisne za mnoge svrhe. Uskoro će biti unapređene u naprednije verzije.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Čitanje i upisivanje memorije pomoću primitivne operacije execute

Cilj je čitanje i upisivanje memorije pomoću određenih funkcija. Za **čitanje memorije**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Za **upisivanje u memoriju**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Ove funkcije odgovaraju sledećem asemblerskom kodu:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Pronalaženje odgovarajućih funkcija

Pretragom uobičajenih biblioteka pronađeni su odgovarajući kandidati za ove operacije:<sup>[[1]](#references)</sup>

1. **Čitanje memorije — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Upisivanje u memoriju — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Za upisivanje 64-bitne vrednosti na proizvoljnu adresu:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Pošto su ove primitivne operacije uspostavljene, stekli su se uslovi za kreiranje deljene memorije, što predstavlja značajan napredak u kontroli udaljenog procesa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Podešavanje deljene memorije

Cilj je uspostavljanje deljene memorije između lokalnih i udaljenih zadataka, čime se pojednostavljuje prenos podataka i olakšava pozivanje funkcija sa više argumenata. Ovaj pristup koristi `libxpc` i njen tip objekta `OS_xpc_shmem`, koji je zasnovan na Mach memorijskim unosima.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Pregled procesa

1. **Dodela memorije**
   * Dodelite memoriju za deljenje pomoću funkcije `mach_vm_allocate()`.  
   * Pomoću funkcije `xpc_shmem_create()` kreirajte objekat `OS_xpc_shmem` za dodeljeni memorijski region.
2. **Kreiranje deljene memorije u udaljenom procesu**
   * Dodelite memoriju za objekat `OS_xpc_shmem` u udaljenom procesu (`remote_malloc`).  
   * Kopirajte lokalni predložak objekta; i dalje je potrebno podesiti ugrađeno pravo slanja Mach poruke na pomeraju `0x18`.
3. **Ispravljanje Mach memorijskog unosa**
   * Umetnite pravo slanja pomoću funkcije `thread_set_special_port()` i zamenite polje `0x18` imenom udaljenog unosa.
4. **Završni koraci**
   * Proverite udaljeni objekat i mapirajte ga udaljenim pozivom funkcije `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Potpuna kontrola

Kada su dostupni proizvoljno izvršavanje i povratni kanal preko deljene memorije, praktično u potpunosti kontrolišete ciljni proces:<sup>[[1]](#references)</sup>

* **Proizvoljno čitanje/pisanje memorije** — koristite `memcpy()` između lokalnih i deljenih oblasti.  
* **Pozivi funkcija sa više od 8 argumenata** — dodatne argumente postavite na stek u skladu sa konvencijom pozivanja arm64.  
* **Prenos Mach portova** — prosleđujte prava u Mach porukama preko uspostavljenih portova.  
* **Prenos deskriptora datoteka** — koristite fileportove (pogledajte *triple_fetch*).

Sve ovo je objedinjeno u biblioteci [`threadexec`](https://github.com/bazad/threadexec), radi jednostavne ponovne upotrebe.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Specifičnosti Apple Silicon-a (arm64e)

Na uređajima sa Apple Silicon-om (arm64e), **kodovi za autentifikaciju pokazivača (PAC)** štite sve povratne adrese i mnoge pokazivače funkcija. Tehnike preuzimanja kontrole nad nitima koje *ponovo koriste postojeći kod* i dalje funkcionišu jer originalne vrednosti u `lr`/`pc` već imaju važeće PAC potpise. Problemi nastaju kada pokušate da skočite na memoriju koju kontroliše napadač:

1. Dodelite izvršnu memoriju unutar cilja (udaljeni `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Kopirajte svoj sadržaj.
3. Potpišite pokazivač unutar *udaljenog* procesa:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Postavite `pc = ptr` u stanju preuzete niti.

Druga mogućnost je da ostanete usklađeni sa PAC-om tako što ćete ulančavati postojeće džadžete/funkcije (tradicionalni ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Otkrivanje i ojačavanje bezbednosti pomoću EndpointSecurity

Okvir **EndpointSecurity (ES)** izlaže događaje jezgra koji omogućavaju odbrani da prati ili blokira pokušaje ubacivanja niti:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – aktivira se kada proces zatraži port zadatka drugog procesa (npr. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – emituje se svaki put kada se nit kreira u *drugom* zadatku.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (dodato u macOS 14 Sonoma) – ukazuje na manipulaciju registrima postojeće niti.

Minimalni Swift klijent koji ispisuje događaje udaljenih niti:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Upit pomoću **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Razmatranja u vezi sa pojačanim režimom izvršavanja

Distribuiranje aplikacije **bez** ovlašćenja `com.apple.security.get-task-allow` sprečava napadače koji nemaju root pristup da dobiju njen port zadatka. Zaštita integriteta sistema (SIP) i dalje blokira pristup mnogim Apple binarnim datotekama, ali softver nezavisnih proizvođača mora izričito da isključi ovu zaštitu.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Nedavno dostupni alati (2023–2025)

| Alat | Godina | Napomene |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Kompaktan PoC koji demonstrira otimanje niti uz uvažavanje PAC-a na sistemima Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Pomoćni program za EndpointSecurity koji nekoliko EDR proizvođača koristi za prikazivanje događaja `REMOTE_THREAD_CREATE` |

> Čitanje izvornog koda ovih projekata korisno je za razumevanje promena API-ja uvedenih u macOS 13/14 i za održavanje kompatibilnosti između Intel i Apple Silicon platformi.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Zaobilaženje ograničenja za binarne datoteke platforme pomoću funkcije task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine — GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Apple dokumentacija za programere](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
