# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG — генератор інтерфейсів Mach

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

MIG було створено, щоб **спростити створення коду Mach IPC** . По суті, він **генерує необхідний код** , щоб сервер і клієнт могли взаємодіяти відповідно до заданого визначення. Навіть якщо згенерований код негарний, розробнику достатньо імпортувати його, і його власний код стане набагато простішим.<sup>[[1]](#references)</sup>

Визначення задають мовою опису інтерфейсів (IDL), використовуючи розширення `.defs`.

Такі визначення мають 5 розділів:

- **Оголошення підсистеми**: ключове слово subsystem вказує на **назву** та **ідентифікатор**. Також її можна позначити як **`KernelServer`** , якщо сервер має працювати в ядрі.<sup>[[4]](#references)</sup>
- **Включення та імпорт**: MIG використовує препроцесор C, тому підтримує імпорт. Крім того, для згенерованого коду клієнта або сервера можна використовувати `uimport` і `simport`.
- **Оголошення типів**: можна визначати типи даних, хоча зазвичай імпортуються `mach_types.defs` і `std_types.defs`. Для власних типів можна використовувати такий синтаксис:
  - \[`n/out]tran`: функція, яка перетворює дані з вхідного або для вихідного повідомлення
  - `c[user/server]type`: зіставлення з іншим типом C.
  - `destructor`: виклик цієї функції під час звільнення типу.
- **Операції**: тут визначаються методи RPC. Є 5 різних типів:
  - `routine`: очікує на відповідь
  - `simpleroutine`: не очікує на відповідь
  - `procedure`: очікує на відповідь
  - `simpleprocedure`: не очікує на відповідь
  - `function`: очікує на відповідь

### <span class="translation-source-anchor" id="example"></span>Приклад

Створіть файл визначення — у цьому випадку з дуже простою функцією:

```cpp:myipc.defs
subsystem myipc 500; // Arbitrary name and id

userprefix USERPREF;        // Prefix for created functions in the client
serverprefix SERVERPREF;    // Prefix for created functions in the server

#include <mach/mach_types.defs>
#include <mach/std_types.defs>

simpleroutine Subtract(
    server_port :  mach_port_t;
    n1          :  uint32_t;
    n2          :  uint32_t);
```

Зверніть увагу: **перший аргумент — це порт для прив’язки** , а MIG **автоматично обробляє порт відповіді** (якщо в коді клієнта не викликається `mig_get_reply_port()`). Крім того, **ідентифікатори операцій** будуть **послідовними** , починаючи з указаного ідентифікатора підсистеми (тому, якщо операцію вилучено як застарілу, її видаляють і використовують `skip`, щоб зберегти її ідентифікатор).

Тепер скористайтеся MIG, щоб згенерувати код сервера й клієнта, які зможуть взаємодіяти між собою для виклику функції Subtract:

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

У поточному каталозі буде створено кілька нових файлів.

> [!TIP]
> Складніший приклад у вашій системі можна знайти за допомогою: `mdfind mach_port.defs`\
> Його можна скомпілювати з тієї самої папки, де міститься файл, командою: `mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

У файлах **`myipcServer.c`** і **`myipcServer.h`** можна знайти оголошення та визначення структури **`SERVERPREFmyipc_subsystem`**, яка визначає функцію для виклику на основі отриманого ідентифікатора повідомлення (ми вказали початкове значення 500):

{{#tabs}}
{{#tab name="myipcServer.c"}}

```c
/* Description of this subsystem, for use in direct RPC */
const struct SERVERPREFmyipc_subsystem SERVERPREFmyipc_subsystem = {
	myipc_server_routine,
	500, // start ID
	501, // end ID
	(mach_msg_size_t)sizeof(union __ReplyUnion__SERVERPREFmyipc_subsystem),
	(vm_address_t)0,
	{
          { (mig_impl_routine_t) 0,
          // Function to call
          (mig_stub_routine_t) _XSubtract, 3, 0, (routine_arg_descriptor_t)0, (mach_msg_size_t)sizeof(__Reply__Subtract_t)},
	}
};
```

{{#endtab}}

{{#tab name="myipcServer.h"}}

```c
/* Description of this subsystem, for use in direct RPC */
extern const struct SERVERPREFmyipc_subsystem {
	mig_server_routine_t	server;	/* Server routine */
	mach_msg_id_t	start;	/* Min routine number */
	mach_msg_id_t	end;	/* Max routine number + 1 */
	unsigned int	maxsize;	/* Max msg size */
	vm_address_t	reserved;	/* Reserved */
	struct routine_descriptor	/* Array of routine descriptors */
		routine[1];
} SERVERPREFmyipc_subsystem;
```

{{#endtab}}
{{#endtabs}}

На основі попередньої структури функція **`myipc_server_routine`** отримує **ідентифікатор повідомлення** і повертає відповідну функцію для виклику:

```c
mig_external mig_routine_t myipc_server_routine
	(mach_msg_header_t *InHeadP)
{
	int msgh_id;

	msgh_id = InHeadP->msgh_id - 500;

	if ((msgh_id > 0) || (msgh_id < 0))
		return 0;

	return SERVERPREFmyipc_subsystem.routine[msgh_id].stub_routine;
}
```

У цьому прикладі ми визначили лише 1 функцію, але якби функцій було більше, вони містилися б у масиві **`SERVERPREFmyipc_subsystem`** , причому першій відповідав би ідентифікатор **500**, другій — **501**...

Якби функція мала надсилати **відповідь** , існувала б також функція `mig_internal kern_return_t __MIG_check__Reply__<name>`.

Фактично цей зв’язок можна побачити у структурі **`subsystem_to_name_map_myipc`** з **`myipcServer.h`** (**`subsystem*to_name_map*\***`** в інших файлах):

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

Нарешті, ще одна важлива для роботи сервера функція — **`myipc_server`**. Саме вона фактично **викликає функцію** , пов’язану з отриманим ідентифікатором:<sup>[[3]](#references)</sup>

<pre class="language-c"><code class="lang-c">mig_external boolean_t myipc_server
	(mach_msg_header_t *InHeadP, mach_msg_header_t *OutHeadP)
{
	/*
	 * typedef struct {
	 * 	mach_msg_header_t Head;
	 * 	NDR_record_t NDR;
	 * 	kern_return_t RetCode;
	 * } mig_reply_error_t;
	 */

	mig_routine_t routine;

	OutHeadP->msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REPLY(InHeadP->msgh_bits), 0);
	OutHeadP->msgh_remote_port = InHeadP->msgh_reply_port;
	/* Minimal size: routine() will update it if different */
	OutHeadP->msgh_size = (mach_msg_size_t)sizeof(mig_reply_error_t);
	OutHeadP->msgh_local_port = MACH_PORT_NULL;
	OutHeadP->msgh_id = InHeadP->msgh_id + 100;
	OutHeadP->msgh_reserved = 0;

	if ((InHeadP->msgh_id > 500) || (InHeadP->msgh_id < 500) ||
<strong>	    ((routine = SERVERPREFmyipc_subsystem.routine[InHeadP->msgh_id - 500].stub_routine) == 0)) {
</strong>		((mig_reply_error_t *)OutHeadP)->NDR = NDR_record;
		((mig_reply_error_t *)OutHeadP)->RetCode = MIG_BAD_ID;
		return FALSE;
	}
<strong>	(*routine) (InHeadP, OutHeadP);
</strong>	return TRUE;
}
</code></pre>

Перегляньте виділені вище рядки, у яких за ідентифікатором знаходять функцію для виклику.

Нижче наведено код для створення простих **сервера** й **клієнта** , у якому клієнт може викликати на сервері функцію Subtract:

{{#tabs}}
{{#tab name="myipc_server.c"}}

```c
// gcc myipc_server.c myipcServer.c -o myipc_server

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcServer.h"

kern_return_t SERVERPREFSubtract(mach_port_t server_port, uint32_t n1, uint32_t n2)
{
    printf("Received: %d - %d = %d\n", n1, n2, n1 - n2);
    return KERN_SUCCESS;
}

int main() {

    mach_port_t port;
    kern_return_t kr;

    // Register the mach service
    kr = bootstrap_check_in(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_check_in() failed with code 0x%x\n", kr);
        return 1;
    }

    // myipc_server is the function that handles incoming messages (check previous exlpanation)
    mach_msg_server(myipc_server, sizeof(union __RequestUnion__SERVERPREFmyipc_subsystem), port, MACH_MSG_TIMEOUT_NONE);
}
```

{{#endtab}}

{{#tab name="myipc_client.c"}}

```c
// gcc myipc_client.c myipcUser.c -o myipc_client

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcUser.h"

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Port right name %d\n", port);
    USERPREFSubtract(port, 40, 2);
}
```

{{#endtab}}
{{#endtabs}}

### <span class="translation-source-anchor" id="the-ndr_record"></span>Запис NDR

Запис NDR експортується з `libsystem_kernel.dylib` і є структурою, яка дає змогу MIG **перетворювати дані так, щоб вони не залежали від системи** , у якій використовується код, адже MIG задумано для взаємодії між різними системами (а не лише в межах одного комп’ютера).

Це цікаво, оскільки наявність `_NDR_record` у бінарному файлі серед залежностей (`jtool2 -S <binary> | grep NDR` або виводі `nm`) означає, що цей файл є клієнтом або сервером MIG.

Крім того, **сервери MIG** містять таблицю диспетчеризації в `__DATA.__const` (або в `__CONST.__constdata` у ядрі macOS і в `__DATA_CONST.__const` в ядрах інших \*ОС). Її можна вивести за допомогою **`jtool2`**.

А **клієнти MIG** використовують `__NDR_record`, щоб надсилати повідомлення серверам за допомогою `__mach_msg`.

## <span class="translation-source-anchor" id="binary-analysis"></span>Аналіз бінарних файлів

### jtool

Оскільки багато бінарних файлів тепер використовують MIG для надання доступу до портів Mach, корисно знати, як **визначити використання MIG** та **функції, які MIG виконує** для кожного ідентифікатора повідомлення.

[**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2) може аналізувати інформацію MIG у бінарному файлі Mach-O, показуючи ідентифікатор повідомлення та визначаючи функцію для виконання:

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

Крім того, функції MIG є обгортками навколо фактично викликаної функції. Тому, отримавши дизасембльований код і знайшовши `BL`, можна визначити функцію, яку викликають:

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>Збірка

Раніше зазначалося, що за **виклик потрібної функції залежно від отриманого ідентифікатора повідомлення** відповідає функція `myipc_server`. Однак зазвичай символів бінарного файлу у вас не буде (тобто назв функцій), тому корисно **перевірити, який вигляд має декомпільований код** , адже він завжди буде дуже схожим (код цієї функції не залежить від того, які функції відкриті для виклику):

{{#tabs}}
{{#tab name="myipc_server decompiled 1"}}

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    if (*(int32_t *)(var_10 + 0x14) <= 0x1f4 && *(int32_t *)(var_10 + 0x14) >= 0x1f4) {
            rax = *(int32_t *)(var_10 + 0x14);
            // Call to sign_extend_64 that can help to identifyf this function
            // This stores in rax the pointer to the call that needs to be called
            // Check the used of the address 0x100004040 (functions addresses array)
            // 0x1f4 = 500 (the starting ID)
<strong>            rax = *(sign_extend_64(rax - 0x1f4) * 0x28 + 0x100004040);
</strong>            var_20 = rax;
            // If - else, the if returns false, while the else call the correct function and returns true
<strong>            if (rax == 0x0) {
</strong>                    *(var_18 + 0x18) = **_NDR_record;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
                    var_4 = 0x0;
            }
            else {
                    // Calculated address that calls the proper function with 2 arguments
<strong>                    (var_20)(var_10, var_18);
</strong>                    var_4 = 0x1;
            }
    }
    else {
            *(var_18 + 0x18) = **_NDR_record;
            *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
            var_4 = 0x0;
    }
    rax = var_4;
    return rax;
}
</code></pre>

{{#endtab}}

{{#tab name="myipc_server decompiled 2"}}
Це та сама функція, декомпільована в іншій безкоштовній версії Hopper:

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    r31 = r31 - 0x40;
    saved_fp = r29;
    stack[-8] = r30;
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f | 0x0;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    r8 = *(int32_t *)(var_10 + 0x14);
    r8 = r8 - 0x1f4;
    if (r8 > 0x0) {
            if (CPU_FLAGS & G) {
                    r8 = 0x1;
            }
    }
    if ((r8 & 0x1) == 0x0) {
            r8 = *(int32_t *)(var_10 + 0x14);
            r8 = r8 - 0x1f4;
            if (r8 < 0x0) {
                    if (CPU_FLAGS & L) {
                            r8 = 0x1;
                    }
            }
            if ((r8 & 0x1) == 0x0) {
                    r8 = *(int32_t *)(var_10 + 0x14);
                    // 0x1f4 = 500 (the starting ID)
<strong>                    r8 = r8 - 0x1f4;
</strong>                    asm { smaddl     x8, w8, w9, x10 };
                    r8 = *(r8 + 0x8);
                    var_20 = r8;
                    r8 = r8 - 0x0;
                    if (r8 != 0x0) {
                            if (CPU_FLAGS & NE) {
                                    r8 = 0x1;
                            }
                    }
                    // Same if else as in the previous version
                    // Check the used of the address 0x100004040 (functions addresses array)
<strong>                    if ((r8 & 0x1) == 0x0) {
</strong><strong>                            *(var_18 + 0x18) = **0x100004000;
</strong>                            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                            var_4 = 0x0;
                    }
                    else {
                            // Call to the calculated address where the function should be
<strong>                            (var_20)(var_10, var_18);
</strong>                            var_4 = 0x1;
                    }
            }
            else {
                    *(var_18 + 0x18) = **0x100004000;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                    var_4 = 0x0;
            }
    }
    else {
            *(var_18 + 0x18) = **0x100004000;
            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
            var_4 = 0x0;
    }
    r0 = var_4;
    return r0;
}

</code></pre>

{{#endtab}}
{{#endtabs}}

Насправді, якщо перейти до функції **`0x100004000`** , ви знайдете масив структур **`routine_descriptor`** . Перший елемент структури — це **адреса** , за якою реалізовано **функцію** , а **структура займає 0x28 байтів**, тож через кожні 0x28 байтів (починаючи з байта 0) можна отримати 8 байтів — це буде **адреса функції** , яку буде викликано:

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

Ці дані можна отримати [**за допомогою цього скрипту Hopper**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py).

Інформацію про робочий процес для ініціалізації стану та фаззингу послідовностей повідомлень MIG зі збереженням стану див. у статті [Фаззинг Mach IPC зі збереженням стану](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing).

### <span class="translation-source-anchor" id="debug"></span>Налагодження

Код, згенерований MIG, також викликає `kernel_debug`, щоб створювати журнали операцій під час входу та виходу. Їх можна переглянути за допомогою **`trace`** або **`kdv`**: `kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [bootstrap_cmds — `migcom.tproj` (сам компілятор MIG)](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs` (приклад визначення підсистеми MIG)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h` (структура заголовка повідомлення Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs` (визначення підсистеми task для MIG)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
