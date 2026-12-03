# <span class="translation-source-anchor" id="euid-ruid-suid"></span>efektivni UID, stvarni UID, sačuvani UID

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Promenljive identifikacije korisnika

- **`ruid`**: **Stvarni korisnički ID** označava korisnika koji je pokrenuo proces.<sup>[[1]](#references)</sup>
- **`euid`**: Poznat kao **efektivni korisnički ID**, predstavlja identitet korisnika koji sistem koristi za utvrđivanje privilegija procesa. Uopšteno, `euid` odgovara vrednosti `ruid`, osim u slučajevima kao što je pokretanje SetUID binarne datoteke (kada se poštuje prelaz set-user-ID), kada `euid` preuzima identitet vlasnika datoteke i time dobija određene dozvole za rad.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Ovaj **sačuvani korisnički ID** ima ključnu ulogu kada proces sa visokim privilegijama (obično pokrenut kao root) treba privremeno da se odrekne svojih privilegija radi obavljanja određenih zadataka, a zatim ponovo preuzme prvobitni povišeni nivo pristupa.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Važna napomena

Neprivilegovani proces može da promeni svoj `euid` samo tako da odgovara trenutnom `ruid`, `euid` ili `suid`.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Funkcije set\*uid

- **`setuid`**: Suprotno početnim pretpostavkama, `setuid` postavlja `euid` procesa koji je poziva. Za privilegovani proces, ona takođe postavlja `ruid` i `suid` na vrednost navedenog korisnika; kada se svi ID-jevi postave na root, proces ne može pomoću `setuid` da povrati prethodni identitet. Detaljnije informacije potražite na [stranici priručnika za setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** i **`setresuid`**: `setreuid` menja `ruid` i `euid`, dok `setresuid` menja sva tri ID-ja. Za neprivilegovani proces, `setresuid` ograničava svaku ciljnu vrednost na trenutni `ruid`, `euid` ili `suid`; `setreuid` ograničava `euid` na te vrednosti, a `ruid` na trenutni `ruid` ili `euid`. Proces sa privilegijom `CAP_SETUID` može da dodeli proizvoljne vrednosti ID-jevima koje podržava svaki poziv. Više informacija potražite na [stranici priručnika za setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) i [stranici priručnika za setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Ove funkcionalnosti nisu osmišljene kao bezbednosni mehanizam, već da omoguće predviđeni tok rada, na primer kada program preuzme identitet drugog korisnika promenom svog efektivnog korisničkog ID-ja.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Važno je napomenuti da privilegovani poziv funkcije `setuid` može da dodeli sva tri ID-ja, dok `setreuid` i `setresuid` pružaju različite mogućnosti upravljanja; razlikovanje ovih funkcija ključno je za razumevanje prelaza korisničkih ID-jeva.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mehanizmi izvršavanja programa u Linuxu

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Sistemski poziv `execve`**

- **Funkcionalnost**: `execve` pokreće program određen prvim argumentom. Prima dva niza argumenata: `argv` za argumente i `envp` za okruženje.<sup>[[5]](#references)</sup>
- **Ponašanje**: Zadržava memorijski prostor pozivaoca, ali osvežava stek, hip i segmente podataka. Kôd programa zamenjuje se novim programom.<sup>[[5]](#references)</sup>
- **Očuvanje korisničkog ID-ja**:
  - `ruid` i dopunski ID-jevi grupe ostaju nepromenjeni.<sup>[[5]](#references)</sup>
  - `euid` се обично не мења, али може да се промени ако је за нови програм постављен бит SetUID.<sup>[[5]](#references)</sup>
  - `suid` се ажурира према вредности `euid` након извршавања.<sup>[[5]](#references)</sup>
- **Документација**: Детаљне информације можете пронаћи на [ман страници за `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Функција `system`**

- **Функционалност**: За разлику од `execve`, `system` се понаша као да креира подређени процес помоћу `fork` и извршава команду у том подређеном процесу помоћу `execl`.<sup>[[6]](#references)</sup>
- **Извршавање команде**: Команду извршава преко `sh`, користећи `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Понашање**: Пошто је `execl` позив из породице `exec`, функционише слично као `execve`, али у контексту новог подређеног процеса.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Документација**: Више информација можете пронаћи на [ман страници за `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Понашање `bash` и `sh` са SUID-ом**

- **`bash`**:
  - Има опцију `-p` која утиче на то како се третирају `euid` и `ruid`.<sup>[[7]](#references)</sup>
  - Без опције `-p`, `bash` поставља `euid` на вредност `ruid` ако су им се почетне вредности разликовале.<sup>[[7]](#references)</sup>
  - Уз опцију `-p`, почетна вредност `euid` се чува.<sup>[[7]](#references)</sup>
  - Више детаља можете пронаћи на [ман страници за `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` не дефинише опцију за очување привилегија `-p` налик оној у Bash-у.<sup>[[8]](#references)</sup>
  - Његова листа POSIX опција садржи `-i`, која бира интерактивни режим и може бити одбијена када се стварни и ефективни ИД-ови разликују.<sup>[[8]](#references)</sup>
  - Додатне информације доступне су на [ман страници за `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Ови механизми, различити по начину рада, нуде разноврсне могућности за извршавање програма и прелазак између њих, уз специфичности у начину управљања корисничким ИД-овима и њиховог очувања.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Тестирање понашања корисничких ИД-ова при извршавању

Примери су преузети са https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, погледајте тамо за више информација.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Случај 1: Коришћење `setuid` са `system`

**Циљ**: Разумети ефекат `setuid` у комбинацији са `system` и `bash` као `sh`.

**C код**:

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

**Компилација и дозволе:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Анализа:**

- `ruid` и `euid` поначалу равны 99 (nobody) и 1000 (frank) соответственно.
- В этом непривилегированном контексте `setuid(1000)` оставляет `ruid` равным 99, а `euid` — 1000.<sup>[[1]](#references)</sup>
- `system` запускает `/bin/bash -c id` из-за символической ссылки с sh на bash.
- `bash` без параметра `-p` приводит `euid` в соответствие с `ruid`, в результате чего оба равны 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Случай 2: использование setreuid с system

**Код на C**:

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

**Компиляция и разрешения:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Выполнение и результат:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Анализ:**

- `setreuid` устанавливает для ruid и euid значение 1000.
- `system` запускает bash, который сохраняет идентификаторы пользователя, поскольку они совпадают, и фактически работает от имени frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Случай 3: использование setuid с execve

Цель: изучить взаимодействие setuid и execve.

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

**Выполнение и результат:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Анализ:**

- `ruid` остаётся равным 99, а euid устанавливается в 1000 в соответствии с действием setuid.<sup>[[1]](#references)</sup>

**Пример кода на C 2 (вызов Bash):**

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

**Выполнение и результат:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Анализ:**

- Хотя `euid` устанавливается в 1000 с помощью `setuid`, `bash` сбрасывает euid до значения `ruid` (99), поскольку параметр `-p` не указан.<sup>[[1]](#references)</sup>

**Пример кода на C 3 (использование bash -p):**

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

**Выполнение и результат:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Ловушка SetUID — 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org — справочная страница setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org – страница приручника за setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org – страница приручника за setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org – страница приручника за execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org – страница приручника за system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org – страница приручника за bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org – страница приручника за POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
