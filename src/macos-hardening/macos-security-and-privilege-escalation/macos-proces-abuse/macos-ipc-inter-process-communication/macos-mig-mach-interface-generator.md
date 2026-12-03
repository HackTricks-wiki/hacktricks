# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG - Jenereta ya Kiolesura cha Mach

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

MIG iliundwa ili **kurahisisha mchakato wa kuunda msimbo wa Mach IPC** . Kimsingi **huzalisha msimbo unaohitajika** ili seva na mteja wawasiliane kwa kutumia ufafanuzi fulani. Hata kama msimbo unaozalishwa si mzuri, msanidi atahitaji tu kuuleta na msimbo wake utakuwa rahisi zaidi kuliko awali.<sup>[[1]](#references)</sup>

Ufafanuzi hubainishwa katika Lugha ya Ufafanuzi wa Kiolesura (IDL) kwa kutumia kiendelezi cha `.defs`.

Ufafanuzi huu una sehemu 5:

- **Tamko la mfumo mdogo**: Neno kuu subsystem hutumika kuonyesha **jina** na **kitambulisho**. Pia inawezekana kuuweka alama ya **`KernelServer`** ikiwa seva inapaswa kuendeshwa kwenye kernel.<sup>[[4]](#references)</sup>
- **Ujumuishaji na uingizaji**: MIG hutumia kichakataji cha awali cha C, kwa hiyo inaweza kutumia uingizaji. Zaidi ya hayo, inawezekana kutumia `uimport` na `simport` kwa msimbo unaozalishwa wa mtumiaji au seva.
- **Tamko la aina**: Inawezekana kufafanua aina za data, ingawa kwa kawaida itaingiza `mach_types.defs` na `std_types.defs`. Kwa aina maalum, sintaksia fulani inaweza kutumika:
  - \[i`n/out]tran`: Chaguo za kukokotoa zinazohitajika kutafsiri ujumbe unaoingia au ujumbe unaotoka
  - `c[user/server]type`: Ulinganishaji na aina nyingine ya C.
  - `destructor`: Ita chaguo hili la kukokotoa aina inapoachiliwa.
- **Uendeshaji**: Haya ni maelezo ya mbinu za RPC. Kuna aina 5 tofauti:
  - `routine`: Hutarajia jibu
  - `simpleroutine`: Haitarajii jibu
  - `procedure`: Hutarajia jibu
  - `simpleprocedure`: Haitarajii jibu
  - `function`: Hutarajia jibu

### <span class="translation-source-anchor" id="example"></span>Mfano

Unda faili ya ufafanuzi, katika hali hii ikiwa na chaguo rahisi sana la kukokotoa:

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

Kumbuka kuwa **hoja ya kwanza ni kituo cha kuunganisha** na MIG **itashughulikia kiotomatiki kituo cha majibu** (isipokuwa ukiita `mig_get_reply_port()` kwenye msimbo wa mteja). Zaidi ya hayo, **vitambulisho vya uendeshaji** vitakuwa **mfululizo** kuanzia kwenye kitambulisho kilichoonyeshwa cha mfumo mdogo (kwa hiyo ikiwa uendeshaji umepitwa na wakati, hufutwa na `skip` hutumika kuendelea kutumia kitambulisho chake).

Sasa tumia MIG kuzalisha msimbo wa seva na mteja utakaoweza kuwasiliana ili kuita kitendakazi cha Subtract:

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

Faili kadhaa mpya zitaundwa katika saraka ya sasa.

> [!TIP]
> Unaweza kupata mfano changamano zaidi kwenye mfumo wako kwa kutumia: `mdfind mach_port.defs`\
> Na unaweza kuikompili kutoka folda ileile iliyo na faili kwa kutumia: `mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

Katika faili **`myipcServer.c`** na **`myipcServer.h`** unaweza kupata tangazo na ufafanuzi wa muundo **`SERVERPREFmyipc_subsystem`**, ambao kimsingi hufafanua kitendakazi cha kuitwa kulingana na kitambulisho cha ujumbe uliopokelewa (tulionyesha nambari ya kuanzia kuwa 500):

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

Kwa kuzingatia muundo uliotangulia, kitendakazi **`myipc_server_routine`** kitapokea **kitambulisho cha ujumbe** na kurudisha kitendakazi sahihi cha kuitwa:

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

Katika mfano huu tumefafanua kitendakazi 1 pekee katika ufafanuzi, lakini kama tungefafanua vitendakazi zaidi, vingekuwa ndani ya safu ya **`SERVERPREFmyipc_subsystem`** , na cha kwanza kingepewa kitambulisho **500**, cha pili kitambulisho **501**...

Ikiwa kitendakazi kilitarajiwa kutuma **jibu** , kitendakazi `mig_internal kern_return_t __MIG_check__Reply__<name>` nacho kingekuwepo.

Kwa kweli, inawezekana kutambua uhusiano huu katika muundo **`subsystem_to_name_map_myipc`** kutoka **`myipcServer.h`** (**`subsystem*to_name_map*\***`** katika faili nyingine):

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

Hatimaye, kitendakazi kingine muhimu cha kufanya seva ifanye kazi ni **`myipc_server`**, ambacho ndicho kitakachokuwa **kinaita kitendakazi** kinachohusiana na kitambulisho kilichopokelewa:<sup>[[3]](#references)</sup>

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

Kagua mistari iliyoangaziwa hapo awali inayofikia kitendakazi cha kuitwa kwa kutumia kitambulisho.

Ifuatayo ni msimbo wa kuunda **seva** na **mteja** rahisi ambapo mteja anaweza kuita kitendakazi cha Subtract kutoka kwenye seva:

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

### <span class="translation-source-anchor" id="the-ndr_record"></span>NDR_record

NDR_record inatolewa na `libsystem_kernel.dylib`, na ni muundo unaoiruhusu MIG **kubadilisha data ili isiathiriwe na mfumo** inayotumika, kwa kuwa MIG ilibuniwa kutumiwa kati ya mifumo tofauti (na si kwenye mashine moja pekee).

Hili linavutia kwa sababu ikiwa `_NDR_record` inapatikana katika faili jozi kama utegemezi (`jtool2 -S <binary> | grep NDR` au `nm`), inamaanisha kuwa faili hiyo jozi ni mteja au seva ya MIG.

Zaidi ya hayo, **seva za MIG** zina jedwali la usambazaji katika `__DATA.__const` (au katika `__CONST.__constdata` kwenye kiini cha macOS na `__DATA_CONST.__const` katika viini vingine vya \*OS). Jedwali hili linaweza kutupwa kwa kutumia **`jtool2`**.

Na **mteja wa MIG** atatumia `__NDR_record` kutuma ujumbe kwa seva kupitia `__mach_msg`.

## <span class="translation-source-anchor" id="binary-analysis"></span>Uchambuzi wa Faili Jozi

### jtool

Kwa kuwa faili nyingi jozi sasa hutumia MIG kufichua milango ya mach, inafaa kujua jinsi ya **kutambua matumizi ya MIG** na **vitendakazi ambavyo MIG hutekeleza** kwa kila kitambulisho cha ujumbe.

[**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2) inaweza kuchanganua maelezo ya MIG kutoka kwenye faili jozi ya Mach-O, ikionyesha kitambulisho cha ujumbe na kutambua kitendakazi cha kutekelezwa:

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

Zaidi ya hayo, vitendakazi vya MIG ni vifungashio vinavyozunguka kitendakazi halisi kinachoitwa. Kwa hiyo, ukipata disasemblaji na kutafuta `BL`, unaweza kupata kitendakazi halisi kinachoitwa:

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>Mkusanyiko

Ilielezwa awali kuwa kitendakazi kitakachoshughulikia **kuita kitendakazi sahihi kulingana na kitambulisho cha ujumbe kilichopokelewa** kilikuwa `myipc_server`. Hata hivyo, kwa kawaida hutakuwa na alama za faili jozi (majina ya vitendakazi), kwa hiyo inafaa **kuangalia jinsi inavyoonekana baada ya kuondoa mkusanyiko** , kwa kuwa itafanana sana kila wakati (msimbo wa kitendakazi hiki hautegemei vitendakazi vilivyofichuliwa):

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
Hii ni chaguo la kukokotoa lilelile lililofanyiwa dekompilishaji katika toleo tofauti la Hopper Free:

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

Kwa kweli, ukienda kwenye chaguo la kukokotoa **`0x100004000`** , utapata safu ya miundo ya **`routine_descriptor`** . Kipengee cha kwanza cha muundo huo ni **anwani** ambapo **chaguo la kukokotoa** limetekelezwa, na **muundo huo una ukubwa wa baiti 0x28**, kwa hiyo kila baada ya baiti 0x28 (kuanzia baiti ya 0) unaweza kupata baiti 8, ambazo zitakuwa **anwani ya chaguo la kukokotoa** litakaloitwa:

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

Data hii inaweza kutolewa [**kwa kutumia hati hii ya Hopper**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py).

Kwa mtiririko wa kazi unaoanzisha hali na kufanyia fuzzing mfuatano wa ujumbe wa MIG wenye hali, tazama [Ujaribishaji wa fuzzing wa Mach IPC wenye hali](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing).

### <span class="translation-source-anchor" id="debug"></span>Utatuzi wa hitilafu

Msimbo unaozalishwa na MIG pia huita `kernel_debug` ili kutoa kumbukumbu kuhusu shughuli wakati wa kuingia na kutoka. Inawezekana kuzichunguza kwa kutumia **`trace`** au **`kdv`**: `kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [bootstrap_cmds — `migcom.tproj` (mkusanyaji wa MIG wenyewe)](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs` (mfano wa ufafanuzi wa mfumo mdogo wa MIG)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h` (muundo wa kichwa cha ujumbe wa Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs` (ufafanuzi wa MIG wa mfumo mdogo wa task)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
