# <span class="translation-source-anchor" id="euid-ruid-suid"></span>effektiewe gebruiker-ID, werklike gebruiker-ID, gestoorde gebruiker-ID

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Gebruikersidentifikasieveranderlikes

- **`ruid`**: Die **werklike gebruiker-ID** dui die gebruiker aan wat die proses begin het.<sup>[[1]](#references)</sup>
- **`euid`**: Dit staan bekend as die **effektiewe gebruiker-ID** en verteenwoordig die gebruikersidentiteit wat die stelsel gebruik om prosesvoorregte te bepaal. Oor die algemeen stem `euid` ooreen met `ruid`, behalwe in gevalle soos die uitvoering van ’n SetUID-binêre lêer (wanneer die set-user-ID-oorgang toegepas word), waar `euid` die lêereienaar se identiteit aanneem en sodoende spesifieke bedryfsregte verleen.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Hierdie **gestoorde gebruiker-ID** is noodsaaklik wanneer ’n proses met hoë voorregte (gewoonlik as root) tydelik sy voorregte moet prysgee om sekere take uit te voer, en daarna sy oorspronklike verhoogde status moet kan herwin.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Belangrike nota

’n Onbevoorregte proses kan sy `euid` slegs verander om met die huidige `ruid`, `euid` of `suid` ooreen te stem.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Begrip van set\*uid-funksies

- **`setuid`**: In teenstelling met aanvanklike aannames stel `setuid` die roepende proses se `euid` in. Vir ’n bevoorregte proses stel dit ook `ruid` en `suid` op die gespesifiseerde gebruiker; nadat alle ID’s op root gestel is, kan die proses nie met `setuid` ’n vorige identiteit herwin nie. Gedetailleerde inligting is beskikbaar op die [setuid-manblad](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** en **`setresuid`**: `setreuid` verander `ruid` en `euid`, terwyl `setresuid` al drie ID’s verander. Vir ’n onbevoorregte proses beperk `setresuid` elke teiken tot die huidige `ruid`, `euid` of `suid`; `setreuid` beperk `euid` tot daardie waardes en `ruid` tot die huidige `ruid` of `euid`. ’n Proses met `CAP_SETUID` kan arbitrêre waardes toeken aan die ID’s wat deur elke aanroep ondersteun word. Meer inligting is beskikbaar op die [setresuid-manblad](https://man7.org/linux/man-pages/man2/setresuid.2.html) en die [setreuid-manblad](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Hierdie funksionaliteite is nie as ’n sekuriteitsmeganisme ontwerp nie, maar om die beoogde bedryfsverloop te vergemaklik, soos wanneer ’n program ’n ander gebruiker se identiteit aanneem deur sy effektiewe gebruiker-ID te verander.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

’n Bevoorregte aanroep van `setuid` kan veral al drie ID’s toeken, terwyl `setreuid` en `setresuid` verskillende beheeropsies bied; dit is noodsaaklik om hierdie funksies van mekaar te onderskei om gebruiker-ID-oorgange te verstaan.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Programuitvoeringsmeganismes in Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve`-stelseloproep**

- **Funksionaliteit**: `execve` begin ’n program wat deur die eerste argument bepaal word. Dit neem twee skikkingargumente: `argv` vir argumente en `envp` vir die omgewing.<sup>[[5]](#references)</sup>
- **Gedrag**: Dit behou die oproeper se geheuespasie, maar verfris die stapel-, hoop- en datasegmente. Die program se kode word deur die nuwe program vervang.<sup>[[5]](#references)</sup>
- **Bewaring van gebruiker-ID’s**:
  - `ruid` en aanvullende groep-ID’s bly onveranderd.<sup>[[5]](#references)</sup>
  - `euid` bly gewoonlik onveranderd, maar kan verander as die nuwe program die SetUID-bis gestel het.<sup>[[5]](#references)</sup>
  - `suid` word ná uitvoering vanaf `euid` bygewerk.<sup>[[5]](#references)</sup>
- **Dokumentasie**: Gedetailleerde inligting is beskikbaar op die [`execve`-handleidingblad](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**`system`-funksie**

- **Funksionaliteit**: Anders as `execve` tree `system` op asof dit ’n kinderproses met `fork` skep en die opdrag binne daardie kinderproses met `execl` uitvoer.<sup>[[6]](#references)</sup>
- **Opdraguitvoering**: Voer die opdrag met `sh` uit deur `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Gedrag**: Aangesien `execl` ’n oproep uit die `exec`-familie is, werk dit soortgelyk aan `execve`, maar binne die konteks van ’n nuwe kinderproses.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Dokumentasie**: Verdere insigte is beskikbaar op die [`system`-handleidingblad](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Gedrag van `bash` en `sh` met SUID**

- **`bash`**:
  - Het ’n `-p`-opsie wat beïnvloed hoe `euid` en `ruid` hanteer word.<sup>[[7]](#references)</sup>
  - Sonder `-p` stel `bash` `euid` op `ruid` indien hulle aanvanklik verskil.<sup>[[7]](#references)</sup>
  - Met `-p` word die aanvanklike `euid` behou.<sup>[[7]](#references)</sup>
  - Meer besonderhede is beskikbaar op die [`bash`-handleidingblad](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` definieer nie ’n Bash-styl `-p`-opsie om voorregte te behou nie.<sup>[[8]](#references)</sup>
  - Die POSIX-opsielys bevat `-i`, wat interaktiewe modus kies en moontlik afgekeur word wanneer die werklike en effektiewe ID’s verskil.<sup>[[8]](#references)</sup>
  - Bykomende inligting is beskikbaar op die [`sh`-handleidingblad](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Hierdie meganismes, wat in hul werking van mekaar verskil, bied ’n veelsydige reeks opsies om programme uit te voer en tussen hulle oor te skakel, met spesifieke nuanses in hoe gebruikers-ID’s bestuur en behou word.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Toetsing van gebruikers-ID-gedrag tydens uitvoering

Voorbeelde geneem uit https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, raadpleeg dit vir verdere inligting.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Geval 1: Gebruik van `setuid` met `system`

**Doelstelling**: Om die uitwerking van `setuid` in kombinasie met `system` en `bash` as `sh` te verstaan.

**C-kode**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**Samestelling en toestemmings:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ontleding:**

- `ruid` en `euid` begin onderskeidelik as 99 (niemand) en 1000 (frank).
- In hierdie onbevoorregte konteks laat `setuid(1000)` `ruid` op 99 en `euid` op 1000.<sup>[[1]](#references)</sup>
- `system` voer `/bin/bash -c id` uit weens die simboliese skakel van sh na bash.
- `bash`, sonder `-p`, pas `euid` aan sodat dit met `ruid` ooreenstem; gevolglik is albei 99 (niemand).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Geval 2: Gebruik van setreuid met system

**C-kode**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**Samestelling en toestemmings:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Uitvoering en resultaat:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ontleding:**

- `setreuid` stel beide ruid en euid op 1000.
- `system` roep bash aan, wat die gebruiker-ID's behou omdat hulle gelyk is, en dus effektief as frank werk.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Geval 3: Gebruik van setuid met execve

Doelwit: Verkenning van die wisselwerking tussen setuid en execve.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**Uitvoering en resultaat:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ontleding:**

- `ruid` bly 99, maar euid word op 1000 gestel, in ooreenstemming met die uitwerking van setuid.<sup>[[1]](#references)</sup>

**C-kodevoorbeeld 2 (roep Bash aan):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**Uitvoering en resultaat:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ontleding:**

- Hoewel `euid` deur `setuid` op 1000 gestel word, stel `bash` euid terug na `ruid` (99) omdat `-p` ontbreek.<sup>[[1]](#references)</sup>

**C-kodevoorbeeld 3 (gebruik van bash -p):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**Uitvoering en resultaat:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [SetUID-konynhol - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid-manbladsy](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - setresuid-manbladsy](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - setreuid-manbladsy](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - execve-manbladsy](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - system-manbladsy](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - bash-manbladsy](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - POSIX sh-manbladsy](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
