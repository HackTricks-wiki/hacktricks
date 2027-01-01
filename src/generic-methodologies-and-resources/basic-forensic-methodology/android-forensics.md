# <span class="translation-source-anchor" id="android-forensics"></span>Forenzika Android uređaja

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Zaključan uređaj

Dajte prednost metodama pribavljanja podataka koje čuvaju stanje uređaja i dokumentujte svaku radnju. Ako je uređaj zaključan, dostupne opcije zavise od modela, verzije Androida, nivoa zakrpa i toga da li je pristup podešen pre zaplene. NIST preporučuje izbor metode u skladu sa uređajem i ovlašćenjem za ispitivanje.<sup>[[1]](#references)</sup>

- Proverite da li je omogućeno USB otklanjanje grešaka i da li je radna stanica za pribavljanje podataka već ovlašćena. Za ADB pristup je obično potrebno da korisnik otključa uređaj i potvrdi RSA ključ radne stanice.<sup>[[3]](#references)</sup>
- Razmotrite da li je biometrijski pristup i dalje dostupan u skladu sa važećim pravnim i proceduralnim pravilima.
- **Napad pomoću otisaka na ekranu** može otkriti šablon za otključavanje na osnovu tragova na ekranu, mada naknadni dodiri i čišćenje umanjuju pouzdanost ove metode.<sup>[[2]](#references)</sup>
- Kada ovlašćeni alati podržavaju konkretan uređaj i verziju softvera, mogu pokušati da oporave PIN, lozinku ili šablon, odnosno da ih otkriju metodom grube sile. Provera akreditiva zasnovana na hardveru, odlaganje ponovnih pokušaja i pravila brisanja čine ovu mogućnost veoma specifičnom za uređaj. Zato nemojte koristiti tehniku ili rezultat za iPhone kao dokaz da je podržan Android uređaj.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Pribavljanje podataka

Na starijim uređajima, zastarela funkcija [ADB backup](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) može da napravi datoteku `.backup`, koju Android Backup Extractor može da raspakuje:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Nemojte pretpostavljati da se time pribavljaju podaci iz svih aplikacija. ADB označava ovu komandu kao zastarelu, a Android 12 isključuje podatke iz aplikacija namenjenih API nivou 31 ili novijem, osim ako se aplikacija može otklanjati.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Root ili fizički pristup za otklanjanje grešaka

Ako imate root pristup aktivnom uređaju, prvo napravite inventar particija i tačaka montiranja; komande u nastavku ne mogu se direktno primeniti na fizičko pribavljanje podataka putem JTAG-a. Odgovarajući blok-uređaj zavisi od hardvera, zato nemojte pretpostavljati da je to uvek `mmcblk0`. Napravite sliku samo proverenog izvora na zasebnom medijumu:<sup>[[1]](#references)</sup>

Za JTAG pribavljanje podataka koristi se interfejs za testni pristup hardveru uređaja i kompatibilna oprema za pribavljanje, kako bi se očitala dostupna memorija. Raspored pinova, podrška čipseta, stanje uređaja i razlika između volatilnih i nevolatilnih odredišta zavise od uređaja; dokumentujte hardversku putanju i koristite validiranu proceduru za taj model.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Na primer, ako inventar particija potvrdi da je `/dev/block/mmcblk0` uređaj za celu fleš memoriju i da na odredištu ima dovoljno prostora, izvorna komanda za pribavljanje podataka postaje:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

Ovde `df /data` pomaže da se `/data` poveže sa montiranim sistemom datoteka; to ne treba smatrati dokazom da je `mmcblk0` odgovarajući izvor za ceo uređaj niti da je `4096` jedina ispravna veličina bloka za `dd`.

Izračunajte heš rezultata i zabeležite tačnu komandu, identifikatore uređaja, vreme i sve izmene napravljene tokom pribavljanja podataka.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Memorija

LiME može da pribavlja fizičku memoriju sa Linux i nekih Android uređaja, ali njegov modul jezgra mora biti napravljen za jezgro ciljnog uređaja i učitan sa dovoljnim privilegijama. Potpisivanje modula, zaključavanje jezgra i savremene bezbednosne mere Androida mogu sprečiti njegovo učitavanje.<sup>[[5]](#references)</sup>

Android tok rada projekta gura odgovarajući modul pomoću ADB-a, prosleđuje TCP port, učitava modul iz root ljuske i snima tok na forenzičkom računaru:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

LiME umesto toga može da upisuje podatke u skladište uređaja pomoću `path=/sdcard/ram.lime`, ali to menja skladište uređaja i zahteva dovoljno slobodnog prostora. Zabeležite tu sporednu posledicu i izračunajte heš pribavljene slike.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Za analizu memorijskih slika i početne tačke za analizu ispisa pada sistema u ovoj knjizi pogledajte [Analiza ispisa memorije](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [NIST SP 800-101 Rev. 1 - Smernice za forenziku mobilnih uređaja](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Napadi razmazivanjem na ekrane osetljive na dodir pametnih telefona](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android програмери - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers - Ograničenje ADB rezervnih kopija u Androidu 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Ekstraktor memorije za Linux (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Alat za izdvajanje Android rezervnih kopija](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
