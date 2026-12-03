# <span class="translation-source-anchor" id="euid-ruid-suid"></span>effektive Benutzer-ID, reale Benutzer-ID, gespeicherte Benutzer-ID

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Variablen zur Benutzeridentifikation

- **`ruid`**: Die **reale Benutzer-ID** bezeichnet den Benutzer, der den Prozess gestartet hat.<sup>[[1]](#references)</sup>
- **`euid`**: Die **effektive Benutzer-ID** gibt die Benutzeridentität an, anhand derer das System die Berechtigungen eines Prozesses bestimmt. Im Allgemeinen entspricht `euid` der `ruid`. Eine Ausnahme sind beispielsweise Ausführungen einer SetUID-Binärdatei (wenn der Set-User-ID-Wechsel wirksam wird): Dabei nimmt `euid` die Identität des Dateieigentümers an und gewährt so bestimmte Betriebsberechtigungen.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Diese **gespeicherte Benutzer-ID** ist wichtig, wenn ein Prozess mit hohen Berechtigungen (der typischerweise als Root ausgeführt wird) seine Berechtigungen vorübergehend ablegen muss, um bestimmte Aufgaben auszuführen, und anschließend seinen ursprünglichen erhöhten Berechtigungsstatus wiederherstellen soll.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Wichtiger Hinweis

Ein Prozess ohne erhöhte Berechtigungen kann seine `euid` nur so ändern, dass sie der aktuellen `ruid`, `euid` oder `suid` entspricht.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Funktionen für set\*uid verstehen

- **`setuid`**: Anders als zunächst vielleicht angenommen, setzt `setuid` die `euid` des aufrufenden Prozesses. Bei einem privilegierten Prozess setzt die Funktion außerdem `ruid` und `suid` auf den angegebenen Benutzer. Nachdem alle IDs auf Root gesetzt wurden, kann der Prozess mithilfe von `setuid` keine vorherige Identität wiederherstellen. Ausführliche Informationen finden Sie in der [Manpage zu setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** und **`setresuid`**: `setreuid` ändert `ruid` und `euid`, während `setresuid` alle drei IDs ändert. Bei einem Prozess ohne erhöhte Berechtigungen kann `setresuid` jede Ziel-ID nur auf die aktuelle `ruid`, `euid` oder `suid` setzen. `setreuid` kann `euid` nur auf diese Werte und `ruid` nur auf die aktuelle `ruid` oder `euid` setzen. Ein Prozess mit `CAP_SETUID` kann den von den jeweiligen Aufrufen unterstützten IDs beliebige Werte zuweisen. Weitere Informationen finden Sie in den [Manpages zu setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) und [setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Diese Funktionen dienen nicht als Sicherheitsmechanismus, sondern sollen den vorgesehenen Programmablauf ermöglichen, etwa wenn ein Programm durch Ändern seiner effektiven Benutzer-ID die Identität eines anderen Benutzers annimmt.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Insbesondere kann ein privilegierter Aufruf von `setuid` alle drei IDs festlegen, während `setreuid` und `setresuid` unterschiedliche Steuerungsmöglichkeiten bieten. Die Unterscheidung dieser Funktionen ist entscheidend, um Übergänge zwischen Benutzer-IDs zu verstehen.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mechanismen zur Programmausführung unter Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve`-Systemaufruf**

- **Funktion**: `execve` startet ein Programm, das durch das erste Argument bestimmt wird. Die Funktion erhält zwei Array-Argumente: `argv` für die Argumente und `envp` für die Umgebung.<sup>[[5]](#references)</sup>
- **Verhalten**: Der Speicherbereich des Aufrufers bleibt erhalten, der Stack, der Heap und die Datensegmente werden jedoch neu initialisiert. Der Programmcode wird durch den des neuen Programms ersetzt.<sup>[[5]](#references)</sup>
- **Beibehaltung der Benutzer-IDs**:
  - `ruid` und die zusätzlichen Gruppen-IDs bleiben unverändert.<sup>[[5]](#references)</sup>
  - `euid` bleibt normalerweise unverändert, kann sich jedoch ändern, wenn das neue Programm das SetUID-Bit gesetzt hat.<sup>[[5]](#references)</sup>
  - `suid` wird nach der Ausführung anhand von `euid` aktualisiert.<sup>[[5]](#references)</sup>
- **Dokumentation**: Ausführliche Informationen finden Sie auf der [`execve`-Manpage](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Die Funktion `system`**

- **Funktionsweise**: Anders als `execve` verhält sich `system` so, als würde es mit `fork` einen Kindprozess erstellen und den Befehl in diesem Kindprozess mit `execl` ausführen.<sup>[[6]](#references)</sup>
- **Befehlsausführung**: Führt den Befehl über `sh` mit `execl("/bin/sh", "sh", "-c", command, (char *) NULL);` aus.<sup>[[6]](#references)</sup>
- **Verhalten**: Da `execl` ein Aufruf der `exec`-Familie ist, funktioniert es ähnlich wie `execve`, jedoch im Kontext eines neuen Kindprozesses.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Dokumentation**: Weitere Informationen finden Sie auf der [`system`-Manpage](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Verhalten von `bash` und `sh` mit SUID**

- **`bash`**:
  - Verfügt über die Option `-p`, die beeinflusst, wie `euid` und `ruid` behandelt werden.<sup>[[7]](#references)</sup>
  - Ohne `-p` setzt `bash` `euid` auf `ruid`, wenn sich ihre Werte anfangs unterscheiden.<sup>[[7]](#references)</sup>
  - Mit `-p` bleibt der anfängliche Wert von `euid` erhalten.<sup>[[7]](#references)</sup>
  - Weitere Informationen finden Sie auf der [`bash`-Manpage](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX-`sh` definiert keine Option `-p` im Bash-Stil zum Beibehalten von Berechtigungen.<sup>[[8]](#references)</sup>
  - Die POSIX-Optionsliste enthält `-i`, womit der interaktive Modus ausgewählt wird. Die Option wird möglicherweise abgelehnt, wenn sich die realen und effektiven IDs unterscheiden.<sup>[[8]](#references)</sup>
  - Weitere Informationen finden Sie auf der [`sh`-Manpage](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Diese Mechanismen unterscheiden sich in ihrer Funktionsweise und bieten vielfältige Möglichkeiten, Programme auszuführen und zwischen ihnen zu wechseln. Dabei gibt es spezielle Besonderheiten hinsichtlich der Verwaltung und Beibehaltung von Benutzer-IDs.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Testen des Verhaltens von Benutzer-IDs bei der Ausführung

Beispiele aus https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail,. Weitere Informationen finden Sie dort.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Fall 1: `setuid` mit `system`

**Ziel**: Die Wirkung von `setuid` in Kombination mit `system` und `bash` als `sh` verstehen.

**C-Code**:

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

**Kompilierung und Berechtigungen:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse:**

- `ruid` und `euid` beginnen jeweils mit 99 (nobody) und 1000 (frank).
- In diesem nicht privilegierten Kontext belässt `setuid(1000)` `ruid` bei 99 und `euid` bei 1000.<sup>[[1]](#references)</sup>
- `system` führt `/bin/bash -c id` aus, da sh ein Symlink auf bash ist.
- `bash` passt `euid` ohne `-p` an `ruid` an, sodass beide den Wert 99 (nobody) haben.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Fall 2: setreuid mit system verwenden

**C-Code**:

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

**Kompilierung und Berechtigungen:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Ausführung und Ergebnis:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse:**

- `setreuid` setzt sowohl ruid als auch euid auf 1000.
- `system` ruft bash auf, das die Benutzer-IDs aufgrund ihrer Gleichheit beibehält und somit effektiv als frank agiert.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Fall 3: setuid mit execve verwenden

Ziel: Das Zusammenspiel von setuid und execve untersuchen.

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

**Ausführung und Ergebnis:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse:**

- `ruid` bleibt 99, aber euid wird entsprechend der Wirkung von setuid auf 1000 gesetzt.<sup>[[1]](#references)</sup>

**C-Code-Beispiel 2 (Bash aufrufen):**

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

**Ausführung und Ergebnis:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse:**

- Obwohl `euid` durch `setuid` auf 1000 gesetzt wird, setzt `bash` euid mangels `-p` auf `ruid` (99) zurück.<sup>[[1]](#references)</sup>

**C-Code-Beispiel 3 (bash -p verwenden):**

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

**Ausführung und Ergebnis:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [SetUID-Kaninchenbau – 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid-Handbuchseite](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org – Handbuchseite zu setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org – Handbuchseite zu setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org – Handbuchseite zu execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org – Handbuchseite zu system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org – Handbuchseite zu bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org – Handbuchseite zu POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
