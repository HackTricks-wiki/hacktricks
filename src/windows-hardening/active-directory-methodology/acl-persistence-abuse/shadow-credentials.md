# Shadow Credentials

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Uvod <a href="#3f17" id="3f17"></a>

**Pogledajte originalnu objavu za [sve informacije o ovoj tehnici](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Ukratko, kontrola nad atributom **`msDS-KeyCredentialLink`** korisnika ili računara može napadaču omogućiti da doda akreditiv ključa, autentifikuje se kao taj objekat pomoću PKINIT-a i — kada KDC i nalog podržavaju potrebne tokove — upotrebi dobijenu kartu sa `S4U2Self`/user-to-user da bi pribavio NT hash objekta.<sup>[[1]](#references)</sup>

U objavi je opisana metoda za podešavanje **akreditiva za autentifikaciju pomoću javnog i privatnog ključa** radi pribavljanja jedinstvene **servisne karte** koja sadrži NTLM heš cilja. Ovaj proces obuhvata šifrovani NTLM_SUPPLEMENTAL_CREDENTIAL u okviru Privilege Attribute Certificate (PAC), koji se može dešifrovati.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Zahtevi

Da bi se primenila ova tehnika, moraju biti ispunjeni određeni uslovi:<sup>[[1]](#references)</sup>

- Potreban je najmanje jedan Windows Server 2016 Domain Controller.
- Na Domain Controller-u mora biti instaliran digitalni sertifikat za autentifikaciju servera.
- Šema direktorijuma mora da sadrži `msDS-KeyCredentialLink`; Windows Server 2016 ili noviji DC i sertifikat koji podržava PKINIT na KDC-u praktični su zahtevi platforme opisani u istraživanju. Proverite kombinaciju šeme i DC-ova u domenu umesto da pretpostavite da samo oznaka funkcionalnog nivoa domena određuje da li je eksploatacija moguća.
- Potreban je nalog sa delegiranim pravima za izmenu atributa msDS-KeyCredentialLink ciljnog objekta.

## <span class="translation-source-anchor" id="abuse"></span>Zloupotreba

Zloupotreba Key Trust-a za računarske objekte obuhvata korake koji idu dalje od pribavljanja Ticket Granting Ticket-a (TGT) i NTLM heša. Mogućnosti uključuju:<sup>[[1]](#references)</sup>

1. Kreiranje **RC4 silver ticket-a** radi delovanja kao privilegovani korisnici na predviđenom hostu.
2. Korišćenje TGT-a sa **S4U2Self** za lažno predstavljanje **privilegovanih korisnika**, pri čemu je potrebno izmeniti Service Ticket i dodati klasu usluge nazivu usluge.

Značajna prednost zloupotrebe Key Trust-a jeste to što je ograničena na privatni ključ koji je generisao napadač, čime se izbegava delegiranje na potencijalno ranjive naloge i uklanja potreba za kreiranjem računarskog naloga, koji bi moglo biti teško ukloniti.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Alati

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker koristi DSInternals za manipulaciju atributom `msDS-KeyCredentialLink` iz C#-a. Whisker i njegov pandan u Python-u, **pyWhisker**, podržavaju dodavanje, listanje, uklanjanje i brisanje svih akreditiva ključeva.<sup>[[2]](#references)[[4]](#references)</sup>

Funkcije alata **Whisker** obuhvataju:

- **Add**: Generiše par ključeva i dodaje akreditiv ključa.
- **List**: Prikazuje sve unose akreditiva ključeva.
- **Remove**: Briše navedeni akreditiv ključa.
- **Clear**: Briše sve akreditive ključeva, što potencijalno može da ometa legitimno korišćenje WHfB-a.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker donosi ovaj radni tok na **sisteme slične UNIX-u** uz Impacket i PyDSInternals, uključujući operacije izlistavanja/dodavanja/uklanjanja i uvoza/izvoza JSON-a.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray popisuje objekte domena nad kojima operator ima prava kao što su `GenericWrite`/`GenericAll`, pokušava da široko doda ključne kredencijale i uključuje režime za čišćenje i rekurzivni rad. Široko raspršivanje je ometajuće i upadljivo; koristite eksplicitno navedene ciljeve i zabeležite svaki dodati DeviceID radi preciznog uklanjanja.<sup>[[3]](#references)</sup>

ADWS može da prenosi upis ključnog kredencijala kada je direktni LDAP filtriran. Pogledajte [SOAPy ADWS tok rada](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Shadow Credentials: Zloupotreba mapiranja naloga pomoću Key Trust-a za preuzimanje naloga](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Alat za preuzimanje AD naloga manipulacijom atributa msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Alat za raspršivanje Shadow Credentials kroz domen](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Python verzija alata Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Eksploatacija nakon kompromitovanja](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
