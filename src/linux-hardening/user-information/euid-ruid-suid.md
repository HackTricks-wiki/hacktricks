# <span class="translation-source-anchor" id="euid-ruid-suid"></span>UID efetivo, UID real, UID salvo

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Variáveis de identificação do usuário

- **`ruid`**: O **ID de usuário real** denota o usuário que iniciou o processo.<sup>[[1]](#references)</sup>
- **`euid`**: Conhecido como **ID de usuário efetivo**, representa a identidade de usuário utilizada pelo sistema para determinar os privilégios do processo. Em geral, `euid` corresponde a `ruid`, exceto em casos como a execução de um binário SetUID (quando a transição de set-user-ID é respeitada), nos quais `euid` assume a identidade do proprietário do arquivo, concedendo assim permissões operacionais específicas.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Este **ID de usuário salvo** é fundamental quando um processo com privilégios elevados (normalmente executado como root) precisa abrir mão temporariamente de seus privilégios para realizar determinadas tarefas e, mais tarde, recuperar seu status elevado inicial.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Observação importante

Um processo sem privilégios só pode alterar seu `euid` para corresponder ao `ruid`, `euid` ou `suid` atual.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Entendendo as funções set\*uid

- **`setuid`**: Ao contrário do que se poderia supor inicialmente, `setuid` define o `euid` do processo chamador. Para um processo privilegiado, também define `ruid` e `suid` como o usuário especificado; depois que todos os IDs são definidos como root, o processo não pode recuperar uma identidade anterior usando `setuid`. Informações detalhadas podem ser encontradas na [página de manual de setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** e **`setresuid`**: `setreuid` altera `ruid` e `euid`, enquanto `setresuid` altera os três IDs. Para um processo sem privilégios, `setresuid` restringe cada valor de destino ao `ruid`, `euid` ou `suid` atual; `setreuid` restringe `euid` a esses valores e `ruid` ao `ruid` ou `euid` atual. Um processo com `CAP_SETUID` pode atribuir valores arbitrários aos IDs aceitos por cada chamada. Mais informações podem ser consultadas nas [página de manual de setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) e [página de manual de setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Essas funcionalidades não foram projetadas como um mecanismo de segurança, mas para facilitar o fluxo operacional previsto, como quando um programa adota a identidade de outro usuário alterando seu ID de usuário efetivo.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Vale destacar que uma chamada privilegiada a `setuid` pode atribuir os três IDs, enquanto `setreuid` e `setresuid` oferecem controles diferentes; distinguir essas funções é essencial para entender as transições de ID de usuário.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mecanismos de execução de programas no Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Chamada de sistema `execve`**

- **Funcionalidade**: `execve` inicia um programa determinado pelo primeiro argumento. Recebe dois argumentos de matriz: `argv`, para os argumentos, e `envp`, para o ambiente.<sup>[[5]](#references)</sup>
- **Comportamento**: Mantém o espaço de memória do chamador, mas atualiza a pilha, o heap e os segmentos de dados. O código do programa é substituído pelo do novo programa.<sup>[[5]](#references)</sup>
- **Preservação do ID de usuário**:
  - `ruid` e os IDs de grupo suplementares permanecem inalterados.<sup>[[5]](#references)</sup>
  - `euid` normalmente permanece inalterado, mas pode mudar se o novo programa tiver o bit SetUID definido.<sup>[[5]](#references)</sup>
  - `suid` é atualizado com o valor de `euid` após a execução.<sup>[[5]](#references)</sup>
- **Documentação**: Para obter informações detalhadas, consulte a [página de manual de `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Função `system`**

- **Funcionalidade**: Ao contrário de `execve`, `system` comporta-se como se criasse um processo filho usando `fork` e executasse o comando dentro desse processo filho usando `execl`.<sup>[[6]](#references)</sup>
- **Execução de comandos**: Executa o comando por meio de `sh` com `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Comportamento**: Como `execl` é uma chamada da família `exec`, ela funciona de maneira semelhante a `execve`, mas no contexto de um novo processo filho.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Documentação**: Para obter mais informações, consulte a [página de manual de `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Comportamento de `bash` e `sh` com SUID**

- **`bash`**:
  - Tem uma opção `-p` que influencia o tratamento de `euid` e `ruid`.<sup>[[7]](#references)</sup>
  - Sem `-p`, `bash` define `euid` como `ruid` se inicialmente forem diferentes.<sup>[[7]](#references)</sup>
  - Com `-p`, o valor inicial de `euid` é preservado.<sup>[[7]](#references)</sup>
  - Para obter mais detalhes, consulte a [página de manual de `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - O `sh` POSIX não define uma opção de preservação de privilégios `-p` no estilo do Bash.<sup>[[8]](#references)</sup>
  - A lista de opções POSIX inclui `-i`, que seleciona o modo interativo e pode ser rejeitada quando os IDs real e efetivo são diferentes.<sup>[[8]](#references)</sup>
  - Mais informações estão disponíveis na [página de manual de `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Esses mecanismos, distintos em seu funcionamento, oferecem uma gama versátil de opções para executar programas e alternar entre eles, com nuances específicas na forma como os IDs de usuário são gerenciados e preservados.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Testando o comportamento dos IDs de usuário durante a execução

Exemplos retirados de https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, consulte-o para obter mais informações.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Caso 1: usando `setuid` com `system`

**Objetivo**: Entender o efeito de `setuid` em combinação com `system` e `bash` como `sh`.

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

**Compilação e permissões:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análise:**

- `ruid` e `euid` começam como 99 (nobody) e 1000 (frank), respectivamente.
- Neste contexto sem privilégios, `setuid(1000)` mantém `ruid` em 99 e `euid` em 1000.<sup>[[1]](#references)</sup>
- `system` executa `/bin/bash -c id` devido ao link simbólico de sh para bash.
- `bash`, sem `-p`, ajusta `euid` para corresponder a `ruid`, fazendo com que ambos sejam 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Caso 2: usando setreuid com system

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

**Compilação e permissões:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Execução e resultado:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análise:**

- `setreuid` define ruid e euid como 1000.
- `system` invoca bash, que mantém os IDs de usuário por serem iguais, operando efetivamente como frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Caso 3: usando setuid com execve

Objetivo: explorar a interação entre setuid e execve.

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

**Execução e resultado:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análise:**

- `ruid` permanece 99, mas euid é definido como 1000, de acordo com o efeito de setuid.<sup>[[1]](#references)</sup>

**Exemplo de código C 2 (chamando Bash):**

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

**Execução e resultado:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Análise:**

- Embora `euid` seja definido como 1000 por `setuid`, `bash` redefine euid para `ruid` (99) devido à ausência de `-p`.<sup>[[1]](#references)</sup>

**Exemplo de código C 3 (usando bash -p):**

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

**Execução e resultado:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Armadilha do SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - página de manual do setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - página de manual de setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - página de manual de setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - página de manual de execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - página de manual de system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - página de manual de bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - página de manual de POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
