# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Jezgro i sistemske ekstenzije macOS-a

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Jezgro XNU

**Jezgro macOS-a je XNU**. Naziv je skraćenica za „X is Not Unix“. To je hibridno jezgro koje objedinjuje Mach, komponente BSD-a i I/O Kit, okvir za upravljačke programe napisan u C++. Apple objavljuje stablo izvornog koda XNU-a, uključujući podsisteme `osfmk`, `bsd` i `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Iz ugla istraživača bezbednosti ili programera za Unix, **macOS** može delovati prilično **slično** sistemu **FreeBSD**, uz elegantan grafički interfejs i brojne sopstvene aplikacije. Većina aplikacija napravljenih za BSD može se kompajlirati i pokrenuti na macOS-u bez izmena, jer macOS uključuje alate komandne linije poznate korisnicima Unixa. Ipak, XNU uključuje Mach, pa se macOS u važnim aspektima razlikuje od tradicionalnih sistema sličnih Unixu. Te razlike mogu izazvati probleme ili doneti posebne prednosti.

Verzije XNU-a otvorenog koda dostupne su u zvaničnom Appleovom repozitorijumu za distribuciju. <sup>[[1]](#references)</sup>

### Mach

Mach je **mikrojezgro** projektovano da bude **kompatibilno sa UNIX-om**. Važan princip bio je **svesti na minimum** količinu **koda** koji se izvršava u prostoru **jezgra** i omogućiti tipičnim funkcijama jezgra, kao što su sistem datoteka, mreža i ulaz/izlaz, da se **izvršavaju kao zadaci u korisničkom prostoru**.

U XNU-u je Mach **odgovoran za brojne ključne operacije niskog nivoa** koje jezgro obično obavlja, poput raspoređivanja procesora, izvršavanja više zadataka i upravljanja virtuelnom memorijom.

### BSD

**Jezgro** XNU takođe **uključuje** znatan deo koda nastalog iz projekta **FreeBSD**. Ovaj kod **radi zajedno sa Mach-om kao deo jezgra**, u istom adresnom prostoru. FreeBSD kod u XNU-u može se znatno razlikovati od prvobitnog koda, jer su bile potrebne izmene radi kompatibilnosti sa Mach-om. FreeBSD doprinosi brojnim funkcijama jezgra:

- Upravljanje procesima
- Obrada signala
- Osnovni bezbednosni mehanizmi, uključujući upravljanje korisnicima i grupama
- Infrastruktura sistemskih poziva
- TCP/IP stek i soketi
- Zaštitni zid i filtriranje paketa

Interakciju BSD-a i Mach-a nije lako razumeti jer polaze od različitih modela. BSD koristi procese kao osnovne jedinice izvršavanja, dok Mach polazi od niti. XNU usklađuje razliku tako što **svaki BSD proces povezuje sa Mach zadatkom** koji sadrži tačno jednu Mach nit. Kada se koristi BSD sistemski poziv fork(), BSD kod u jezgru poziva Mach funkcije da napravi zadatak i strukturu niti.

**Mach i BSD koriste različite bezbednosne modele**. Mach se oslanja na prava pristupa portovima, dok BSD uzima u obzir akreditive i vlasništvo procesa. Neslaganja na granici modela ranije su omogućavala lokalno podizanje privilegija. Korisnički prostor komunicira sa tim slojevima putem Mach trapova i BSD sistemskih poziva. Ti elementi čine hibridnu arhitekturu jezgra macOS-a.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit i upravljački programi

I/O Kit je objektno orijentisan okvir otvorenog koda za upravljačke programe uređaja u XNU-u. Ekstenzije jezgra tradicionalno su ga koristile za dinamičko učitavanje modularnog koda upravljačkih programa u jezgro. U savremenim verzijama macOS-a sve više podržanih upravljačkih programa prelazi na DriverKit ekstenzije u korisničkom prostoru. I/O Kit nudi i interfejse korisničkih klijenata koji omogućavaju procesima da komuniciraju sa upravljačkim programima. Posebna stranica opisuje registar, model uparivanja, korisničke klijente i površinu napada.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-in-macos-architecture"></span><span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span>Koprocesori i namenski bezbednosni hardver

Računari Mac sa Apple silicon procesorom ili T2 čipom imaju **Secure Enclave** sa sopstvenim pokretačkim ROM-om i AES jedinicom. Podržava bezbedno generisanje i čuvanje ključeva, biometrijsku obradu i hijerarhiju ključeva koju koriste funkcije zaštite podataka. Apple platforme koriste i druge koprocesore da rasterete glavna procesorska jezgra od zadataka osetljivih na kašnjenje i izoluju bezbednosno kritične funkcije. Uloge i interfejsi zavise od modela i verzije operativnog sistema. Detalji niskog nivoa o firmveru i kanalima za poruke zavise od konkretne implementacije. Proverite ih na konkretnom uređaju. <sup>[[2]](#references)</sup>

Pri bezbednosnoj analizi treba uzeti u obzir da površina napada macOS-a obuhvata više od običnih korisničkih procesa i jezgra XNU. Upravljački programi, parseri firmvera, interfejsi deljene memorije i korisnički klijenti I/O Kit-a ili DriverKit-a mogu posredovati pri pristupu namenskom hardveru. Proverite komponentu, generaciju hardvera i granicu poverenja pre procene posledica iskorišćavanja ranjivosti.

U tabeli su navedene stavke niskog nivoa za proveru. Njihova primenljivost zavisi od modela računara Mac. Apple dokumentuje Secure Enclave i njegovu hardversku granicu bezbednosti. Asahi Linux i `m1n1` nude izvore o obrnutom inženjerstvu uređaja sa Apple silicon čipovima i komunikaciji sa njihovim koprocesorima. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Komponenta | Arhitektura i delovi površine napada za proveru na uređaju | Moguće posledice kompromitovanja |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Namenski ARM procesor sa sopstvenim mikrojezgrom, pokretačkim ROM-om i lancem bezbednog pokretanja. Obično se opisuje kao procesor koji radi u odvojenom bezbednom okruženju. Tačni nivoi izuzetaka zavise od SoC-a. Proverite ažuriranja firmvera SEP-a, upravljačke programe macOS-a koji komuniciraju sa kanalima za poruke i posrednike u korisničkom prostoru kao što su `seputil` i `securityd`. | Otkrivanje dugoročnog ključnog materijala, zaobilaženje biometrijskih pravila ili slabljenje zaštite FileVault-a i Apple Pay-a. |
| **System Management Controller (SMC)** | Vlasnički firmver na kontroleru van uobičajenog modela ARM nivoa izuzetaka aplikativnog procesora. macOS pristupa uslugama kroz upravljačke programe platforme i I/O Kit-a. Proverite napajanje preko USB-C, upravljanje ventilatorima i baterijom, interfejse senzora i postupke ažuriranja firmvera. | Zaobilaženje temperaturnih ograničenja, manipulacija napajanjem, lažni podaci senzora, uskraćivanje usluge ili trajni pristup kroz firmver ili NVRAM. |
| **Bezbednosni čipovi T1/T2** | Zasebni Apple SoC-ovi koji pokreću bridgeOS, sa sopstvenim ARM okruženjima za izvršavanje i mehanizmima bezbednog pokretanja. Sa macOS-om komuniciraju putem kanala koji se obično opisuju kao slični PCIe ili USB-u, uz posredovanje upravljačkih programa I/O Kit-a. Proverite postupke DFU-a i oporavka, IPC povezan sa `tccd`, multimedijalne tokove kroz most i ulazne usluge. | Slabljenje bezbednog pokretanja, otkrivanje SSD ključeva, zloupotreba kontrole pristupa kameri ili mikrofonu ili emuliranje HID ulaza. |
| **Display Coprocessor (DCP)** | Nalazi obrnutog inženjerstva opisuju firmver ekrana koji se izvršava u izolovanom okruženju sa deljenim baferima deskriptora, servisnim interfejsima DCP-a i zaštitom DART IOMMU. Potražite interfejse povezane sa `DCPAVService` i parsere slika firmvera. Potvrdite konkretan SoC pre zaključivanja o nivou izuzetaka. | Umetanje proizvoljnih kadrova, otkrivanje sadržaja bafera kadra ili uskraćivanje usluge u obradi prikaza. |
| **Apple Neural Engine (ANE)** | Namenski klaster za mašinsko učenje, odvojen od ARM jezgra opšte namene. macOS mu pristupa kroz Core ML, servise za kompajliranje poput `ANECompilerService`, kompajlirane `.ane` modele, interfejse I/O Kit-a i učitavače firmvera. | Otkrivanje modela ili obrađenih zvučnih i slikovnih podataka, manipulisanje rezultatima zaključivanja ili podizanje privilegija kroz grešku parsera ili upravljačkog programa. |
| **AGX GPU** | Firmver radi na prilagođenim GPU jezgrima sa sopstvenim raspoređivačem. Aplikacije na nivou EL0 šalju Metal komande i deljene bafere putem interfejsa koje proverava jezgro. To uključuje komponente AGX upravljačkih programa i firmvera kao što je `com.apple.AGXFirmware`. | Otkrivanje memorije dostupne putem DMA, izlazak iz sandboxa kroz GPU upravljački program ili trajno kompromitovanje firmvera. |
| **Apple Video Encoder i multimedijalne jedinice** | Opisi zasnovani na obrnutom inženjerstvu smeštaju multimedijalni firmver u izolovano okruženje nalik EL1. Tokovi bitova kodeka, skupovi parametara, baferi pod kontrolom korisnika, VideoToolbox i porodice upravljačkih programa kao što je `AppleAVE2` važna su mesta za analizu parsera. | Otkrivanje nekomprimovanih kadrova, zaobilaženje DRM-a ili izvršavanje koda sa pristupom DMA jedinicama. |
| **Image Signal Processor (ISP)** | Bezbednosni firmver za obradu slike kamere povezan je sa klasterom multimedijalnih jedinica, dok macOS upravljački programi kamere rade na aplikativnom procesoru. Za proveru su bitni HAL slojevi kamere, deskriptori sirovih kadrova, konfiguracioni redovi ISP-a, interfejsi I/O Kit-a i ažuriranja firmvera. | Neprimetno snimanje sirovih kadrova, zaobilaženje indikatora privatnosti, falsifikovanje slike ili kompromitovanje upravljačkog programa ili firmvera. |
| **Matrične jedinice AMX** | Jedinicama sličnim koprocesorima pristupa se putem instrukcija specifičnih za arhitekturu koje može koristiti generisani korisnički kod ili kod jezgra. Proverite virtuelizaciju stanja AMX u jezgru, promene konteksta, `thread_set_state` i generisanje koda u korisničkom prostoru. | Curenje sadržaja matričnih registara između procesa, prepoznavanje radnog opterećenja ili podizanje privilegija usled oštećenja mehanizma za upravljanje stanjem jezgra. |

Ovi koprocesori učestvuju u lancu poverenja platforme. Apple dokumentuje zasebne postupke bezbednog pokretanja za T2 čip i Secure Enclave, odobravanje ažuriranja koja Apple potpisuje i zaštitu integriteta firmvera koprocesora. Komponente ispitane obrnutim inženjerstvom mogu da koriste i autentifikovane protokole za kanale poruka ili upravljačke programe. Proverite svaki navodni mehanizam izazov–odgovor na konkretnom hardveru i firmveru jer se implementacije mogu razlikovati. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC i međuprocesna komunikacija

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Ekstenzije jezgra macOS-a

macOS **strogo ograničava učitavanje ekstenzija jezgra** (.kext) zato što se taj kod izvršava sa visokim privilegijama. Uz podrazumevana podešavanja učitavanje je praktično nemoguće dok ograničenja važe.

Na sledećoj stranici objašnjeno je i kako izdvojiti `.kext` datoteke koje macOS učitava u **keš jezgra**:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>Sistemske ekstenzije macOS-a

macOS nudi sistemske ekstenzije i DriverKit kako bi brojni bezbednosni i mrežni moduli, kao i upravljački programi, mogli da rade u korisničkom prostoru umesto u jezgru. Apple preporučuje te mehanizme kada obezbeđuju potrebne funkcije. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes--rsr-rapid-security-response"></span><span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span>Cryptex i brze bezbednosne ispravke

**Cryptex** je kriptografski zapečaćena ekstenzija u obliku zapečaćene slike diska. Apple tako može da isporuči i montira izabrane delove operativnog sistema odvojeno od zapečaćenog sistemskog volumena. Brze bezbednosne ispravke (Rapid Security Responses, RSR) koristile su taj mehanizam za isporuku važnih zakrpa između potpunih ažuriranja na podržanim verzijama. Raspored cryptexa, njegova integracija sa pokretanjem i dostupnost RSR-a zavise od verzije. Proverite ih na konkretnom sistemu pre nego što se oslonite na istorijski raspored. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Za Appleove operativne sisteme koji podržavaju RSR dokumentovani su, između ostalog, ovi detalji implementacije:

- Okviri, deljene biblioteke i aplikacije pogodne za RSR prebačeni su u optimizovane, kriptografski zapečaćene slike diska na volumenu Preboot.
- RSR može da izmeni sliku koja sadrži cryptex bez ponovnog pečaćenja celog sistemskog volumena.
- Cryptex sadržaj se inicijalizuje posle jezgra. Pečati sistema datoteka, merenja i keš poverenja predstavljeni su u posebnoj Image4 karti.
- Tokom rada provereni cryptex sadržaj montira se ili dodaje u prostor imena operativnog sistema, tako da aplikacije pronađu verzije koje pruža cryptex. Tehnički opisi pokretanja beleže i validaciju manifesta i korenskog heša pre nego što sve sistemske usluge postanu dostupne.
- Tokom instalacije RSR-a uređaj od Appleovog servisa za potpisivanje traži Cryptex1 Image4 manifest povezan sa tim uređajem. Postojeća karta za pokretanje aplikativnog procesora ostaje nepromenjena.
- Na macOS-u pojedine zakrpljene komponente aplikacija, na primer komponente Safarija, mogu da postanu aktivne pri ponovnom otvaranju aplikacije bez ponovnog pokretanja celog računara.
- Apple može da povuče problematičnu ispravku. Korisnik takođe može da ukloni RSR i kasnije ga ponovo primeni na podržanom sistemu.
- Tehnički opisi ranih verzija RSR-a nazivaju komponentu za vraćanje **antipatch**. Ona vraća cryptex sadržaj u oblik koji je imao u osnovnoj verziji sistema.
- RSR preuzimanja su obično manja od potpunih ažuriranja sistema. Istorijski su imala manje stroge zahteve za instalaciju, na primer niži minimalni nivo baterije. Ti uslovi mogu da se promene.


## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Hardware security overview](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple-silicon platform documentation](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1` Apple-silicon experimentation tools](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple operating systems](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Secure software updates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Operating system integrity](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
