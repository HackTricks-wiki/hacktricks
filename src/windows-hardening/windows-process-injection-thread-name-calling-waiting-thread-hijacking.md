# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Ubrizgavanje u Windows procese putem naziva niti i niti na čekanju

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) prenosi bajtove u proces koji je u toku bez funkcije `WriteProcessMemory`; Waiting Thread Hijacking (WTH) izvršava ih na postojećoj niti bez funkcije `SetThreadContext` ili kreiranja udaljene niti.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Ovo su **primitivi za ubrizgavanje u procese, a ne ranjivosti za eskalaciju privilegija**: ubrizgivaču je i dalje potreban pristup ciljnom procesu i niti. API funkcije za opis niti zahtevaju Windows 10, verziju 1607 ili noviju.<sup>[[1]](#references)[[3]](#references)</sup> Pogledajte [Zaobilaženje antivirusne zaštite (AV)](av-bypass.md) za druge pristupe ubrizgavanju i izbegavanju detekcije.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: kopiranje sadržaja na strani cilja

`NtSetInformationThread(ThreadNameInformation)` kopira prosleđeni `UNICODE_STRING` u skladište naziva niti. Pozivanje funkcije `GetThreadDescription` **unutar ciljnog procesa** zatim stvara kopiju tog naziva na korisničkom hipu. Time se prenos sadržaja razdvaja od završnog kopiranja u memoriju: ubrizgivač može da pročita vraćeni **pokazivač** na hipu, dok APC koji izvršava `RtlMoveMemory` unutar ciljnog procesa kopira bajtove na njihovo odredište.<sup>[[1]](#references)</sup> Originalna tehnika podržava i posebne korisničke APC-ove; implementacija WhisperHijack umesto toga koristi običan `NtQueueApcThread` na niti koja čeka.<sup>[[1]](#references)[[3]](#references)</sup>

Za svaki segment od najviše `0xFFFE` bajtova, PoC koristi sledeći redosled. Duplirani događaj sa automatskim resetovanjem signalizira završetak tek kada cilj popuni privremeni slot; ubrizgivač čeka taj signal pre čitanja pokazivača. Događaj potvrđuje APC koji obrađuje pokazivač na hipu, a ne naredni APC za kopiranje. PoC šalje signal za buđenje istoj niti nakon stavljanja kopiranja u red i oslanja se na redosled APC-ova umesto na drugi signal završetka.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

Privremena adresa mora biti upisiva u ciljnom procesu i poznata ubrizgivaču, a da je prethodno ne upisuje. Originalni PoC koristi `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack nudi i `PEB.PostProcessInitRoutine`, a podrazumevano koristi `TEB.TlsSlots[63]` (pronađen pomoću `NtQueryInformationThread(ThreadBasicInformation)`). Nije **zagarantovano da je TLS slot neiskorišćen** u svakom ciljnom procesu; prepisivanje aktivnog slota može da poremeti tu nit. Omogućite tačno jednu opciju u `Main.c`. Provere tokom prevođenja odbacuju nedostajuće ili međusobno neusaglašene izbore PEB/TEB.<sup>[[4]](#references)</sup>

Uobičajeni poziv funkcije `RtlInitUnicodeString` zaustavio bi se na ugrađenom širokom nultom znaku. Da biste preneli binarne podatke, inicijalizujte dužinu niza `UNICODE_STRING` pomoću bafera za dopunu iste veličine koji ne sadrži nulte znakove, zamenite bajtove polja `Buffer` stvarnim segmentom, a zatim ga prosledite funkciji `NtSetInformationThread`. Ovaj prenos zasnovan na dužini razlikuje se od direktnog prosleđivanja šel-koda funkciji `SetThreadDescription` kao niza završenog nultim znakom.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: povratak iz čekanja u redu

Nabrojte niti pomoću funkcije `NtQuerySystemInformation(SystemProcessInformation)` i potražite `ThreadState == Waiting` uz `WaitReason == WrQueue`. Нит блокиран у омотачу системског позива као што је `NtWaitForWorkViaWorkerFactory` има сачувану повратну адресу позиваоца на `[Rsp]`. Замена тог места на стеку преусмерава `ret` омотача на заглавље без промене `Rip` помоћу функције `SetThreadContext`. Заглавље мора да сачува заставице и регистре, да **позове** повратни корисни терет, обнови стање, а затим скочи преко сачуване изворне повратне адресе.<sup>[[2]](#references)[[3]](#references)</sup>

У x64 PoC-у, заглавље има 8-бајтно место за сачувани повратак на `+0x00`, инструкције на `+0x08`, а корисни терет на `+0x45`. Место на стеку добија вредност `allocation_base + 0x08`, а не адресу места за податке. Сам `WrQueue` **није доказ** чекања у worker factory: изворно истраживање такође наводи `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` као путању чекања у реду. Проверите стварни стек чекања/позива и да ли је `[Rsp]` предвиђено место повратне адресе пре него што се ослоните на овај распоред.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Комбиновање TNC-а и WTH-а без уписа у други процес

WhisperHijack приказује комбиновани поступак над постојећим изворним x64 процесом. Његов Writer бира процес/нит кандидата, док Flipper подређени процес наслеђује ручице потребне за завршну предају. За ручицу процеса тражи се `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **а не** `PROCESS_VM_WRITE`; ипак, тренутни PoC отвара нит са `THREAD_ALL_ACCESS`. Провере приступа и даље се примењују, као и ублажавања ризика процеса.<sup>[[3]](#references)[[4]](#references)</sup>

Комбиновани PoC користи следећи низ корака; APC-ови за копирање меморије извршавају се у циљном процесу, а не преко ручице са правима за удаљени упис.<sup>[[4]](#references)</sup>

1. Резервишите слободне блокове поравнате на 64 KB у циљном процесу, а затим потврдите њихове странице од 4 KB као `PAGE_READWRITE`. PoC испитује фиксне адресе кандидате помоћу `NtQueryVirtualMemory`; те адресе су избор имплементације, а не захтев TNC-а или WTH-а.
2. Саставите `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, где је завршни показивач `allocation_base + 0x08`. Испоручите овај бафер помоћу TNC петље за дељење на делове.
3. У Flipper-у прибавите `Rsp` нити која чека помоћу `NtGetContextThread(CONTEXT_CONTROL)`. Ставите у ред APC за `RtlMoveMemory` у циљном процесу како бисте копирали изворну вредност од 8 бајтова на `[Rsp]` у место за податке заглавља.
4. Промените заштиту припремљене области у извршну помоћу `NtProtectVirtualMemory`. Овај PoC бира `PAGE_EXECUTE_READWRITE` јер се његов полиморфни корисни терет сам декодира; WTH-у није потребан корисни терет који сам себе мења.
5. Ставите у ред још један APC за `RtlMoveMemory` у циљном процесу како бисте копирали **унапред постављени показивач на завршетак** у `[Rsp]`, а затим позовите `NtAlertThread`. FIFO редослед APC-ова чува изворну повратну адресу пре њене замене; повратак из омотача улази у заглавље и, након повратка корисног терета, наставља извршавање изворног позиваоца.

Одсуство функције `NtWriteVirtualMemory` **не** значи да нема уписа у циљни процес: `GetThreadDescription` и `RtlMoveMemory` обављају их унутар циљног процеса.<sup>[[1]](#references)[[3]](#references)</sup> Испорука обичних корисничких APC-ова такође зависи од тога да ли изабрана нит обрађује свој APC ред; снимак `WrQueue` и сигнал упозорења не представљају општу гаранцију тренутног извршавања.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Пример избегава креирање удаљене нити, суспендовање и директну замену контекста, али се и даље може уочити преко APC-ова и промене заштите.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Check Point Research – Позивање именом нити](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Отмица нити на чекању](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – WhisperHijack PoC и README](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – implementacija WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
