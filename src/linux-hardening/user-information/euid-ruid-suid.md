# <span class="translation-source-anchor" id="euid-ruid-suid"></span>ID utente effettivo, ID utente reale, ID utente salvato

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Variabili di identificazione utente

- **`ruid`**: L’**ID utente reale** indica l’utente che ha avviato il processo.<sup>[[1]](#references)</sup>
- **`euid`**: Noto come **ID utente effettivo**, rappresenta l’identità utente utilizzata dal sistema per determinare i privilegi del processo. In genere, `euid` corrisponde a `ruid`, tranne in casi come l’esecuzione di un binario SetUID (quando viene applicata la transizione set-user-ID), in cui `euid` assume l’identità del proprietario del file, concedendo così specifici permessi operativi.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Questo **ID utente salvato** è fondamentale quando un processo con privilegi elevati (in genere eseguito come root) deve rinunciare temporaneamente ai propri privilegi per svolgere determinate attività, per poi ripristinare il livello di privilegi iniziale.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Nota importante

Un processo senza privilegi può modificare il proprio `euid` solo per renderlo uguale all’attuale `ruid`, `euid` o `suid`.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Comprendere le funzioni set\*uid

- **`setuid`**: Contrariamente a quanto si potrebbe pensare, `setuid` imposta `euid` del processo chiamante. Per un processo con privilegi, imposta anche `ruid` e `suid` sull’utente specificato; una volta impostati tutti gli ID su root, il processo non può ripristinare l’identità precedente usando `setuid`. Per informazioni dettagliate, consultare la [pagina man di setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** e **`setresuid`**: `setreuid` modifica `ruid` e `euid`, mentre `setresuid` modifica tutti e tre gli ID. Per un processo senza privilegi, `setresuid` limita ciascun valore di destinazione all’attuale `ruid`, `euid` o `suid`; `setreuid` limita `euid` a questi valori e `ruid` all’attuale `ruid` o `euid`. Un processo con `CAP_SETUID` può assegnare valori arbitrari agli ID supportati da ciascuna chiamata. Per ulteriori informazioni, consultare la [pagina man di setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) e la [pagina man di setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Queste funzionalità non sono progettate come meccanismo di sicurezza, bensì per agevolare il flusso operativo previsto, ad esempio quando un programma assume l’identità di un altro utente modificando il proprio ID utente effettivo.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

In particolare, una chiamata privilegiata a `setuid` può assegnare tutti e tre gli ID, mentre `setreuid` e `setresuid` offrono controlli diversi; distinguere queste funzioni è fondamentale per comprendere le transizioni degli ID utente.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Meccanismi di esecuzione dei programmi in Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Chiamata di sistema `execve`**

- **Funzionalità**: `execve` avvia un programma, determinato dal primo argomento. Accetta due argomenti array: `argv` per gli argomenti e `envp` per l’ambiente.<sup>[[5]](#references)</sup>
- **Comportamento**: conserva lo spazio di memoria del chiamante, ma aggiorna lo stack, l’heap e i segmenti di dati. Il codice del programma viene sostituito da quello del nuovo programma.<sup>[[5]](#references)</sup>
- **Mantenimento degli ID utente**:
  - `ruid` e gli ID dei gruppi supplementari rimangono invariati.<sup>[[5]](#references)</sup>
  - `euid` normalmente rimane invariato, ma può cambiare se il nuovo programma ha impostato il bit SetUID.<sup>[[5]](#references)</sup>
  - `suid` viene aggiornato a partire da `euid` dopo l'esecuzione.<sup>[[5]](#references)</sup>
- **Documentazione**: informazioni dettagliate sono disponibili nella [pagina man di `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Funzione `system`**

- **Funzionalità**: a differenza di `execve`, `system` si comporta come se creasse un processo figlio usando `fork` ed eseguisse il comando all'interno di quel processo figlio usando `execl`.<sup>[[6]](#references)</sup>
- **Esecuzione del comando**: esegue il comando tramite `sh` con `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Comportamento**: poiché `execl` è una chiamata della famiglia `exec`, funziona in modo simile a `execve`, ma nel contesto di un nuovo processo figlio.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Documentazione**: ulteriori informazioni sono disponibili nella [pagina man di `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Comportamento di `bash` e `sh` con SUID**

- **`bash`**:
  - Dispone dell'opzione `-p`, che influenza il trattamento di `euid` e `ruid`.<sup>[[7]](#references)</sup>
  - Senza `-p`, `bash` imposta `euid` su `ruid` se inizialmente sono diversi.<sup>[[7]](#references)</sup>
  - Con `-p`, il valore iniziale di `euid` viene preservato.<sup>[[7]](#references)</sup>
  - Ulteriori dettagli sono disponibili nella [pagina man di `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` non definisce un'opzione per preservare i privilegi analoga a `-p` di Bash.<sup>[[8]](#references)</sup>
  - Il suo elenco di opzioni POSIX include `-i`, che seleziona la modalità interattiva e può essere rifiutata quando gli ID reali ed effettivi sono diversi.<sup>[[8]](#references)</sup>
  - Ulteriori informazioni sono disponibili nella [pagina man di `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Questi meccanismi, distinti nel loro funzionamento, offrono una gamma versatile di opzioni per eseguire programmi e passare dall'uno all'altro, con specifiche differenze nella gestione e nella conservazione degli ID utente.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Verifica del comportamento degli ID utente durante l'esecuzione

Esempi tratti da https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, consultalo per ulteriori informazioni.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Caso 1: uso di `setuid` con `system`

**Obiettivo**: comprendere l'effetto di `setuid` in combinazione con `system` e `bash` come `sh`.

**Codice C**:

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

**Compilazione e permessi:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analisi:**

- `ruid` e `euid` iniziano rispettivamente come 99 (nobody) e 1000 (frank).
- In questo contesto senza privilegi, `setuid(1000)` lascia `ruid` a 99 e `euid` a 1000.<sup>[[1]](#references)</sup>
- `system` esegue `/bin/bash -c id` a causa del collegamento simbolico da sh a bash.
- `bash`, senza `-p`, adegua `euid` a `ruid`, portandoli entrambi a 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Caso 2: uso di setreuid con system

**Codice C**:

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

**Compilazione e permessi:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Esecuzione e risultato:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analisi:**

- `setreuid` imposta sia ruid sia euid su 1000.
- `system` richiama bash, che mantiene gli ID utente poiché sono uguali, operando di fatto come frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Caso 3: uso di setuid con execve

Obiettivo: esplorare l'interazione tra setuid ed execve.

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

**Esecuzione e risultato:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analisi:**

- `ruid` rimane 99, mentre euid viene impostato su 1000, in linea con l'effetto di setuid.<sup>[[1]](#references)</sup>

**Esempio di codice C 2 (chiamata a Bash):**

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

**Esecuzione e risultato:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analisi:**

- Sebbene `euid` venga impostato su 1000 da `setuid`, `bash` reimposta euid su `ruid` (99) in assenza di `-p`.<sup>[[1]](#references)</sup>

**Esempio di codice C 3 (uso di bash -p):**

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

**Esecuzione e risultato:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Il labirinto di SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - pagina man di setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - pagina man di setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - pagina man di setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - pagina man di execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - pagina man di system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - pagina man di bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - pagina man di POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
