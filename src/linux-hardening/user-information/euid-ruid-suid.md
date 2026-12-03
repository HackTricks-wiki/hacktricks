# <span class="translation-source-anchor" id="euid-ruid-suid"></span>efektywny UID, rzeczywisty UID, zapisany UID

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Zmienne identyfikatorów użytkownika

- **`ruid`**: **Rzeczywisty identyfikator użytkownika** oznacza użytkownika, który uruchomił proces.<sup>[[1]](#references)</sup>
- **`euid`**: Znany jako **efektywny identyfikator użytkownika**, określa tożsamość użytkownika wykorzystywaną przez system do ustalania uprawnień procesu. Zasadniczo `euid` jest taki sam jak `ruid`, z wyjątkiem sytuacji takich jak uruchomienie pliku binarnego SetUID (gdy respektowana jest zmiana set-user-ID), w której `euid` przyjmuje tożsamość właściciela pliku, nadając w ten sposób określone uprawnienia operacyjne.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Ten **zapisany identyfikator użytkownika** ma kluczowe znaczenie, gdy proces o wysokich uprawnieniach (zazwyczaj działający jako root) musi tymczasowo zrezygnować ze swoich uprawnień, aby wykonać określone zadania, a następnie odzyskać pierwotny, podwyższony poziom uprawnień.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Ważna uwaga

Proces bez uprawnień może zmienić swój `euid` wyłącznie na wartość zgodną z bieżącym `ruid`, `euid` lub `suid`.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Funkcje set\*uid — omówienie

- **`setuid`**: Wbrew początkowym przypuszczeniom funkcja `setuid` ustawia `euid` procesu wywołującego. W przypadku procesu uprzywilejowanego ustawia ona także `ruid` i `suid` na określonego użytkownika; gdy wszystkie identyfikatory zostaną ustawione na root, proces nie może odzyskać poprzedniej tożsamości za pomocą `setuid`. Szczegółowe informacje można znaleźć na [stronie podręcznika man setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** i **`setresuid`**: `setreuid` zmienia `ruid` i `euid`, natomiast `setresuid` zmienia wszystkie trzy identyfikatory. W przypadku procesu bez uprawnień `setresuid` ogranicza każdą wartość docelową do bieżącego `ruid`, `euid` lub `suid`; `setreuid` ogranicza `euid` do tych wartości, a `ruid` — do bieżącego `ruid` lub `euid`. Proces z uprawnieniem `CAP_SETUID` może przypisać dowolne wartości identyfikatorom obsługiwanym przez dane wywołanie. Więcej informacji można znaleźć na [stronie podręcznika man setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) oraz [stronie podręcznika man setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Funkcje te nie zostały zaprojektowane jako mechanizm bezpieczeństwa, lecz mają ułatwiać zamierzony przebieg działania, na przykład gdy program przyjmuje tożsamość innego użytkownika, zmieniając swój efektywny identyfikator użytkownika.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Warto zauważyć, że uprzywilejowane wywołanie `setuid` może ustawić wszystkie trzy identyfikatory, podczas gdy `setreuid` i `setresuid` zapewniają różne możliwości kontroli; rozróżnienie tych funkcji ma kluczowe znaczenie dla zrozumienia zmian identyfikatora użytkownika.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mechanizmy uruchamiania programów w Linuksie

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Wywołanie systemowe `execve`**

- **Działanie**: `execve` uruchamia program określony przez pierwszy argument. Przyjmuje dwa argumenty w postaci tablic: `argv` dla argumentów i `envp` dla środowiska.<sup>[[5]](#references)</sup>
- **Zachowanie**: Zachowuje przestrzeń pamięci wywołującego, ale odświeża stos, stertę i segmenty danych. Kod programu zostaje zastąpiony nowym programem.<sup>[[5]](#references)</sup>
- **Zachowanie identyfikatora użytkownika**:
  - `ruid` i dodatkowe identyfikatory grup pozostają bez zmian.<sup>[[5]](#references)</sup>
  - `euid` zwykle pozostaje niezmienione, ale może się zmienić, jeśli nowy program ma ustawiony bit SetUID.<sup>[[5]](#references)</sup>
  - `suid` jest aktualizowane na podstawie `euid` po wykonaniu programu.<sup>[[5]](#references)</sup>
- **Dokumentacja**: Szczegółowe informacje można znaleźć na [stronie podręcznika `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Funkcja `system`**

- **Działanie**: W przeciwieństwie do `execve`, `system` zachowuje się tak, jakby tworzyła proces potomny za pomocą `fork` i wykonywała polecenie w tym procesie potomnym za pomocą `execl`.<sup>[[6]](#references)</sup>
- **Wykonywanie poleceń**: Wykonuje polecenie za pośrednictwem `sh` przy użyciu `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Działanie**: Ponieważ `execl` jest wywołaniem z rodziny `exec`, działa podobnie do `execve`, ale w kontekście nowego procesu potomnego.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Dokumentacja**: Więcej informacji można znaleźć na [stronie podręcznika `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Działanie `bash` i `sh` z SUID**

- **`bash`**:
  - Ma opcję `-p`, która wpływa na sposób traktowania `euid` i `ruid`.<sup>[[7]](#references)</sup>
  - Bez `-p` `bash` ustawia `euid` na `ruid`, jeśli początkowo są różne.<sup>[[7]](#references)</sup>
  - Z opcją `-p` początkowa wartość `euid` zostaje zachowana.<sup>[[7]](#references)</sup>
  - Więcej informacji można znaleźć na [stronie podręcznika `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX-owy `sh` nie definiuje opcji `-p` służącej do zachowywania uprawnień, takiej jak w Bashu.<sup>[[8]](#references)</sup>
  - Lista opcji POSIX obejmuje `-i`, która włącza tryb interaktywny i może zostać odrzucona, gdy rzeczywiste i efektywne identyfikatory są różne.<sup>[[8]](#references)</sup>
  - Dodatkowe informacje można znaleźć na [stronie podręcznika `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Te mechanizmy, różniące się działaniem, zapewniają szeroki wachlarz możliwości uruchamiania programów i przechodzenia między nimi, z uwzględnieniem specyfiki zarządzania identyfikatorami użytkowników i ich zachowywania.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Testowanie zachowania identyfikatorów użytkowników podczas wykonywania programów

Przykłady pochodzą z https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, — więcej informacji znajdziesz w tym źródle.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Przypadek 1: użycie `setuid` z `system`

**Cel**: Zrozumienie wpływu `setuid` w połączeniu z `system` i `bash` jako `sh`.

**Kod C**:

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

**Kompilacja i uprawnienia:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiza:**

- `ruid` i `euid` początkowo mają wartości odpowiednio 99 (nobody) i 1000 (frank).
- W tym nieuprzywilejowanym kontekście `setuid(1000)` pozostawia `ruid` równy 99, a `euid` równy 1000.<sup>[[1]](#references)</sup>
- `system` uruchamia `/bin/bash -c id` z powodu dowiązania symbolicznego z sh do bash.
- `bash`, bez opcji `-p`, dostosowuje `euid` do wartości `ruid`, w wyniku czego oba identyfikatory mają wartość 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Przypadek 2: użycie setreuid z system

**Kod C**:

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

**Kompilacja i uprawnienia:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Uruchomienie i wynik:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiza:**

- `setreuid` ustawia zarówno ruid, jak i euid na 1000.
- `system` wywołuje bash, który zachowuje identyfikatory użytkownika, ponieważ są równe, działając w praktyce jako frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Przypadek 3: użycie setuid z execve

Cel: zbadanie interakcji między setuid a execve.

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

**Uruchomienie i wynik:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiza:**

- `ruid` pozostaje równy 99, natomiast euid zostaje ustawiony na 1000, zgodnie z działaniem setuid.<sup>[[1]](#references)</sup>

**Przykład kodu C 2 (wywołanie Bash):**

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

**Uruchomienie i wynik:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiza:**

- Chociaż `euid` zostaje ustawiony na 1000 przez `setuid`, `bash` resetuje euid do wartości `ruid` (99) z powodu braku opcji `-p`.<sup>[[1]](#references)</sup>

**Przykład kodu C 3 (użycie bash -p):**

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

**Uruchomienie i wynik:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Pułapka SetUID — 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org — strona podręcznika setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - strona podręcznika man dla setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - strona podręcznika man dla setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - strona podręcznika man dla execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - strona podręcznika man dla system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - strona podręcznika man dla bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - strona podręcznika man dla POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
