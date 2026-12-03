# <span class="translation-source-anchor" id="euid-ruid-suid"></span>uid efectivo, uid real, uid guardado

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Variables de identificación de usuario

- **`ruid`**: El **ID de usuario real** indica el usuario que inició el proceso.<sup>[[1]](#references)</sup>
- **`euid`**: Conocido como el **ID de usuario efectivo**, representa la identidad de usuario que el sistema utiliza para determinar los privilegios del proceso. Por lo general, `euid` coincide con `ruid`, salvo en casos como la ejecución de un binario SetUID (cuando se respeta la transición de set-user-ID), en los que `euid` adopta la identidad del propietario del archivo y, por tanto, concede permisos específicos para ejecutar operaciones.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Este **ID de usuario guardado** es fundamental cuando un proceso con privilegios elevados (normalmente ejecutado como root) necesita renunciar temporalmente a sus privilegios para realizar ciertas tareas y luego recuperar su estado elevado inicial.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Nota importante

Un proceso sin privilegios solo puede modificar su `euid` para que coincida con el `ruid`, el `euid` o el `suid` actuales.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Funciones set\*uid: cómo funcionan

- **`setuid`**: Contrariamente a lo que podría suponerse, `setuid` establece el `euid` del proceso que realiza la llamada. En un proceso con privilegios, también establece `ruid` y `suid` con el usuario especificado; una vez que todos los ID se establecen como root, el proceso no puede recuperar una identidad anterior mediante `setuid`. Encontrará información detallada en la [página del manual de setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** y **`setresuid`**: `setreuid` cambia `ruid` y `euid`, mientras que `setresuid` cambia los tres ID. En un proceso sin privilegios, `setresuid` limita cada valor de destino al `ruid`, el `euid` o el `suid` actuales; `setreuid` limita `euid` a esos valores y `ruid` al `ruid` o al `euid` actuales. Un proceso con `CAP_SETUID` puede asignar valores arbitrarios a los ID que admita cada llamada. Encontrará más información en las [páginas del manual de setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) y [setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Estas funciones no están diseñadas como mecanismo de seguridad, sino para facilitar el flujo operativo previsto; por ejemplo, cuando un programa adopta la identidad de otro usuario al cambiar su ID de usuario efectivo.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Cabe destacar que una llamada a `setuid` con privilegios puede asignar los tres ID, mientras que `setreuid` y `setresuid` ofrecen controles distintos; distinguir estas funciones es fundamental para comprender las transiciones de ID de usuario.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mecanismos de ejecución de programas en Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Llamada al sistema `execve`**

- **Funcionalidad**: `execve` inicia un programa, determinado por el primer argumento. Recibe dos argumentos de tipo matriz: `argv` para los argumentos y `envp` para el entorno.<sup>[[5]](#references)</sup>
- **Comportamiento**: Conserva el espacio de memoria del proceso que realiza la llamada, pero actualiza la pila, el montón y los segmentos de datos. El código del programa se sustituye por el del nuevo programa.<sup>[[5]](#references)</sup>
- **Conservación de los ID de usuario**:
  - `ruid` y los ID de grupo suplementarios permanecen sin cambios.<sup>[[5]](#references)</sup>
  - `euid` normalmente no cambia, pero podría hacerlo si el nuevo programa tiene activado el bit SetUID.<sup>[[5]](#references)</sup>
  - `suid` se actualiza a partir de `euid` después de la ejecución.<sup>[[5]](#references)</sup>
- **Documentación**: Se puede encontrar información detallada en la [página del manual de `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Función `system`**

- **Funcionalidad**: A diferencia de `execve`, `system` se comporta como si creara un proceso hijo mediante `fork` y ejecutara el comando dentro de ese proceso hijo mediante `execl`.<sup>[[6]](#references)</sup>
- **Ejecución de comandos**: Ejecuta el comando mediante `sh` con `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Comportamiento**: Como `execl` es una llamada de la familia `exec`, funciona de manera similar a `execve`, pero en el contexto de un nuevo proceso hijo.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Documentación**: Se puede obtener más información en la [página del manual de `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Comportamiento de `bash` y `sh` con SUID**

- **`bash`**:
  - Tiene una opción `-p` que influye en cómo se tratan `euid` y `ruid`.<sup>[[7]](#references)</sup>
  - Sin `-p`, `bash` establece `euid` en `ruid` si inicialmente son distintos.<sup>[[7]](#references)</sup>
  - Con `-p`, se conserva el valor inicial de `euid`.<sup>[[7]](#references)</sup>
  - Se puede encontrar más información en la [página del manual de `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` no define una opción de conservación de privilegios `-p` al estilo de Bash.<sup>[[8]](#references)</sup>
  - Su lista de opciones POSIX incluye `-i`, que selecciona el modo interactivo y puede rechazarse cuando los ID reales y efectivos son distintos.<sup>[[8]](#references)</sup>
  - Hay más información disponible en la [página del manual de `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Estos mecanismos, distintos en su funcionamiento, ofrecen una amplia variedad de opciones para ejecutar programas y pasar de uno a otro, con matices específicos en la forma de administrar y conservar los ID de usuario.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Pruebas del comportamiento de los ID de usuario durante la ejecución

Ejemplos tomados de https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, consúltelo para obtener más información.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Caso 1: Uso de `setuid` con `system`

**Objetivo**: Comprender el efecto de `setuid` en combinación con `system` y `bash` como `sh`.

**Código C**:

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

**Compilación y permisos:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análisis:**

- `ruid` y `euid` comienzan como 99 (nobody) y 1000 (frank), respectivamente.
- En este contexto sin privilegios, `setuid(1000)` deja `ruid` en 99 y `euid` en 1000.<sup>[[1]](#references)</sup>
- `system` ejecuta `/bin/bash -c id` debido al enlace simbólico de sh a bash.
- `bash`, sin `-p`, ajusta `euid` para que coincida con `ruid`, de modo que ambos quedan en 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Caso 2: Uso de setreuid con system

**Código C**:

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

**Compilación y permisos:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Ejecución y resultado:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análisis:**

- `setreuid` establece ruid y euid en 1000.
- `system` invoca bash, que mantiene los ID de usuario al ser iguales, por lo que opera efectivamente como frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Caso 3: Uso de setuid con execve

Objetivo: explorar la interacción entre setuid y execve.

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

**Ejecución y resultado:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análisis:**

- `ruid` permanece en 99, pero euid se establece en 1000, de acuerdo con el efecto de setuid.<sup>[[1]](#references)</sup>

**Ejemplo de código C 2 (llamada a Bash):**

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

**Ejecución y resultado:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análisis:**

- Aunque `euid` se establece en 1000 mediante `setuid`, `bash` restablece euid a `ruid` (99) debido a la ausencia de `-p`.<sup>[[1]](#references)</sup>

**Ejemplo de código C 3 (uso de bash -p):**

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

**Ejecución y resultado:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [La madriguera de SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - página del manual de setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - página del manual de setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - página del manual de setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - página del manual de execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - página del manual de system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - página del manual de bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - página del manual de POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
