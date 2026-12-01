# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Napad Golden gMSA/dMSA (Offline izvođenje lozinki Managed Service Account naloga)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Pregled

Windows Managed Service Account nalozi su domenski principal-i namenjeni pokretanju servisa bez potrebe da administrator rukuje dugotrajnom lozinkom:

1. **gMSA** (group Managed Service Account) mogu da koriste računari autorizovani preko `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (delegated Managed Service Account) uveden je u **Windows Server 2025**. On vezuje uobičajenu autentifikaciju za autorizovane identitete mašina i može da zameni nasleđeni servisni nalog kroz tok migracije.

Ne mešajte **Golden dMSA** sa **BadSuccessor**. Golden dMSA zahteva kompromitovanje materijala KDS root key-a i izvodi ključeve upravljanih naloga; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) umesto toga zloupotrebljava kontrolu nad dMSA objektom i njegovim atributima migracije.

DC ne čuva nezavisno generisanu lozinku u čistom tekstu za svaki gMSA. On izvodi lozinku naloga iz **KDS root key-a**, ključa Group Key Distribution Protocol (GKDI) indeksiranog po vremenu i SID-a naloga. Objekti root key-a su objekti `msKds-ProvRootKey` ispod `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; osetljiva vrednost je `msKds-RootKeyData`. `msDS-ManagedPasswordId` **nije GUID**: to je binarni identifikator ključa koji sadrži GUID KDS root key-a, indekse GKDI `L0`/`L1`/`L2` i metapodatke domena/šume. DC primenjuje KDF sa oznakom `GMSA PASSWORD` i binarnim SID-om kao kontekstom, a zatim izlaže `MSDS-MANAGEDPASSWORD_BLOB` samo principal-ima autorizovanim za preuzimanje gMSA lozinke.<sup>[[2]](#references)</sup>

dMSA se obično operativno razlikuje: očekuje se da njegova tajna ostane na DC-u, a KDC izdaje akreditive autorizovanoj mašini. Međutim, dMSA ponovo koriste osnovno izvođenje lozinke KDS/GKDI. Golden dMSA direktno rekonstruiše tu tajnu i time zaobilazi predviđeni tok vezan za mašinu i Credential Guard na servisnom hostu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Napad Golden gMSA / Golden dMSA

Nakon izdvajanja KDS root key-a, napadač može da izvede lozinke za naloge povezane sa tim ključem, bez čitanja `msDS-ManagedPassword`. Time se zaobilazi ACL za preuzimanje lozinke po nalogu, a napad opstaje i nakon uobičajenih rotacija upravljane lozinke sve dok se kompromitovani root key koristi. Za gMSA naloge, čitljivi `msDS-ManagedPasswordId` obično obezbeđuje tačan identifikator ključa. Za dMSA naloge čiji je pristup ograničen ACL-om, Golden dMSA svodi nedostajući identifikator na samo **1.024 kandidata**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Preduslovi

* Relevantni KDS root-key objekat, obično pribavljen uz prava Enterprise Admin / Domain Admin u korenskom domenu šume, `SYSTEM` na DC-u na koji je moguće upisivanje ili iz izložene baze podataka ili rezervne kopije DC-a na koji je moguće upisivanje.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* SID ciljnog naloga, DNS domen, naziv šume i `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Za direktno izračunavanje gMSA, njegov base64-kodirani `msDS-ManagedPasswordId`; za Golden dMSA on se umesto toga može pogoditi.<sup>[[1]](#references)[[2]](#references)</sup>
* x64 Windows host sa .NET Framework 4.7.2 za [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Faza 1 - Izdvajanje KDS root key-a

`GoldenDMSA` i [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) izvoze polja root-key objekta kao base64 blob. Ako se ne navede argument domena, alati upituju korenski domen šume i zahtevaju odgovarajući privilegovani pristup direktorijumu.<sup>[[1]](#references)[[2]](#references)</sup> Uz argument domena/šume, `SYSTEM` na DC-u na koji je moguće upisivanje može da upituje lokalnu repliku Configuration naming context-a tog DC-a.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Zabeležite i GUID korenskog ključa i base64 blob korenskog ključa. Izvoz registra hive-ova `SECURITY`/`SYSTEM` sam po sebi nije KDS korenski ključ: autoritativni materijal nalazi se u AD Configuration particiji.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Faza 2 - Nabrajanje gMSA / dMSA objekata

Za gMSA pribavite `sAMAccountName`, `objectSid` i binarni `msDS-ManagedPasswordId`. Potonji je obično čitljiv čak i kada pozivalac nema dozvolu da preuzme `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

Podrazumevani ACL za dMSA može da spreči LDAP enumeraciju korisnika sa niskim privilegijama. `GoldenDMSA info` može da upituje LDAP ili da nabroji kandidate za RID-ove i razreši SID-ove pomoću `LsaLookupSids` preko `\PIPE\lsarpc`, a zatim da razlikuje dMSA naloge od računarskih naloga i gMSA naloga.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Faza 3 - Rekonstruišite ili pogodite `msDS-ManagedPasswordId`

Identifikator ključa sadrži `L0Index`, `L1Index` i `L2Index`, a ne vremensku oznaku kreiranja naloga praćenu nasumičnim bitovima. Semperis je otkrio da putanja generisanja lozinke ne koristi kandidatski `L0Index`, dok su vrednosti za `L1Index` i `L2Index` ograničene na opseg `0..31`. Shodno tome, napadač koji zna GUID korenskog ključa, domen, šumu i SID može da konstruiše svih `32 * 32 = 1,024` kandidatskih identifikatora.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Derivacije se obavljaju van mreže, ali je za prepoznavanje aktivnog kandidata obično potrebno pokušati autentifikaciju. To može dovesti do niza neuspelih Kerberos predautentifikacija ili NTLM validacija pre nego što se pronađe važeći ključ. Za AES Kerberos ključeve, salt za upravljani nalog koji alat koristi je `UPPERCASE.DNS.DOMAIN` + `host` + UPN naloga napisan malim slovima, bez završnog znaka `$` (na primer, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Faza 4 - Izračunajte i upotrebite lozinku

Ako je tačan identifikator poznat, izračunajte bafer lozinke od 256 bajtova i konvertujte ga u NTLM/AES materijal. Base64 vrednost koju ovi alati ispisuju predstavlja kodirani bafer lozinke, **a ne sam LDAP `MSDS-MANAGEDPASSWORD_BLOB`**.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

NTLM rezultat može da se koristi tamo gde je NTLM prihvaćen; AES ključ može da se koristi za overpass-the-hash / TGT zahteve tamo gde upravljani nalog podržava samo AES. Time se dobijaju privilegije, SPN-ovi, konfiguracija delegiranja i pristup resursima kompromitovanog upravljanog servisnog naloga, a da se napadačeva mašina ne doda u `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Izvođenje van mreže iz rezervne kopije baze podataka DC-a

Za preuzimanje baze podataka pogledajte [krađu Windows akreditiva](../stealing-credentials/).

Ako već imate kopiju `ntds.dit` sa **DC-a sa dozvolom za upis**, DSInternals `Get-ADDBServiceAccount` čita objekte gMSA/dMSA i osnovne ključeve KDS iz te kopije i izvodi NT heš i Kerberos ključeve upravljanih naloga bez LDAP upita ili online petlje za validaciju kandidata dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Nisu mu potrebni `SYSTEM` hive ni BootKey, jer ti ulazni podaci nisu šifrovani u bazi podataka.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` bira ciklus ključa koji treba izvesti, tako da čak i starija rezervna kopija može dati trenutni ili budući ključ **ako** sadrži nalog i KDS root ključ koji su i dalje u upotrebi.<sup>[[6]](#references)[[7]](#references)</sup> Ovo nije put preko rezervne kopije RODC-a: `msKds-RootKeyData` se nalazi u skupu filtriranih atributa RODC-a, a cmdlet ne podržava baze podataka RODC-a.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Zloupotreba particije Configuration u drugim domenima

Objekti KDS root ključa nalaze se u kontekstu imenovanja Configuration šume.<sup>[[5]](#references)</sup> Njihov ključni materijal stiže do DC-ova sa mogućnošću upisa u podređenim domenima, ali se `msKds-RootKeyData` filtrira sa RODC-ova.<sup>[[5]](#references)[[6]](#references)</sup> Shodno tome, `SYSTEM` na DC-u podređenog domena sa mogućnošću upisa može da pročita KDS materijal korenskog domena šume iz lokalne replike, iako administratori podređenog domena ne mogu direktno da pročitaju objekat sa DC-a korenskog domena šume.<sup>[[5]](#references)</sup> Ako napadač može da pročita i `msDS-ManagedPasswordId` gMSA naloga nadređenog domena, GoldenGMSA može da izračuna lozinku tog nadređenog naloga; SID filtering ne sprečava ovaj kriptografski napad.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Otkrivanje, ograničavanje i oporavak

* Konfigurišite SACL na kontejneru **Master Root Keys**, nasleđen od objekata `msKds-ProvRootKey`, za uspešna čitanja `msKds-RootKeyData`. Kada je omogućena revizija pristupa direktorijumskoj službi, onlajn izdvajanje generiše bezbednosni događaj **4662**; istražite subjekte koji nisu očekivani DC-ovi ili Tier-0 operateri. Takođe revidirajte izmene ovih SACL-ova i ACL-ova objekata root-key.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Napad sa podređenog na nadređeni domen čita KDS objekat iz lokalne replike kompromitovanog podređenog DC-a, pa domen korena šume možda neće zabeležiti to čitanje. U nadređenom domenu revidirajte uspešna čitanja atributa `msDS-ManagedPasswordId` (schema GUID `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) na objektima `msDS-GroupManagedServiceAccount` i istražite čitanja koja obavljaju principal-i iz drugog domena.<sup>[[5]](#references)</sup>
* Povežite pristup KDS objektu sa neuobičajenim prijavama managed account-a i naletima Kerberos/NTLM grešaka za servisne naloge sa sufiksom `$`. Izračunavanje van mreže nakon prethodne krađe baze podataka ili rezervne kopije nije vidljivo aktivnom DC-u.<sup>[[1]](#references)[[3]](#references)</sup>
* Uobičajena rotacija lozinki nije dovoljna nakon izlaganja root-key-a. Trenutna Microsoftova procedura oporavka kreira novi KDS root key, ponovo pokreće KDS na svim relevantnim DC-ovima i premešta pogođene naloge na taj ključ. Ako obim/vreme izlaganja nisu poznati, a čekanje na bezbedno postepeno prebacivanje nije prihvatljivo, zamenite svaki gMSA koji je koristio kompromitovani ključ; ako je obim poznat, Microsoft dokumentuje postupak autoritativnog vraćanja kojim se forsira bezbedno postepeno prebacivanje. Pre brisanja starog ključa proverite novi GUID ključa u `msDS-ManagedPasswordId`.<sup>[[4]](#references)</sup>
* Tretirajte pristup bazi podataka DC-a i rezervnim kopijama, replikaciju Configuration particije i administraciju KDS root-key-a kao Tier-0. Smanjenje vrednosti `ManagedPasswordIntervalInDays` ograničava neke rokove za oporavak, ali ne opoziva već kompromitovani root key.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Alati

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - izvođenje ključa managed account-a van mreže iz rezervne kopije baze podataka DC-a sa mogućnošću upisivanja.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - popisivanje dMSA/gMSA naloga, generisanje identifikatora, validacija 1.024 kandidata, izračunavanje lozinki i konverzija NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - popisivanje gMSA/KDS naloga i izračunavanje lozinki onlajn, van mreže i između domena.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) i [`Impacket`](https://github.com/fortra/impacket) - koristite ili proverite izvedene NTLM/AES ključeve tokom ovlašćenog testiranja.



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Golden dMSA - zaobilaženje autentifikacije za delegirane Managed Service Accounts](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Napadi na gMSA u Active Directory-ju](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Semperis/GoldenDMSA GitHub repozitorijum](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Kako se oporaviti od Golden gMSA napada](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [SID filter kao bezbednosna granica između domena? Deo 5 - Golden gMSA napad poverenja](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Iscedite ntds.dit datoteke do poslednje kapi](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - dokumentacija za Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
