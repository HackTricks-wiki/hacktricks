# <span class="translation-source-anchor" id="mediatek-xflash-carbonara-da2-hash-bypass"></span>MediaTek XFlash Carbonara DA2 zaobilaženje heša

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="summary"></span>Сажетак

„Carbonara“ zloupotrebljava MediaTek-ovu putanju za preuzimanje XFlash da bi pokrenuo izmenjeni Download Agent stage 2 (DA2), uprkos proverama integriteta DA1. DA1 čuva očekivani SHA-256 za DA2 u RAM-u i proverava ga pre prelaska na izvršavanje. Kod mnogih učitavača, host u potpunosti kontroliše adresu/veličinu učitavanja DA2, što omogućava nekontrolisani upis u memoriju koji može da prepiše taj heš u memoriji i preusmeri izvršavanje na proizvoljne korisne sadržaje (kontekst pre pokretanja OS-a, uz poništavanje keša koje obavlja DA).<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="trust-boundary-in-xflash-da1--da2"></span>Granica poverenja u XFlash-u (DA1 → DA2)

- **DA1** potpisuje/učitava BootROM/Preloader. Kada je omogućena autorizacija Download Agent-a (DAA), trebalo bi da se pokreće samo potpisani DA1.
- **DA2** se šalje preko USB-a. DA1 prima **veličinu**, **adresu učitavanja** i **SHA-256** , pa izračunava heš primljenog DA2 i upoređuje ga sa **očekivanim hešom ugrađenim u DA1** (kopiranim u RAM).
- **Slabost:** U nezaštićenim učitavačima, DA1 ne proverava adresu/veličinu učitavanja DA2 i ostavlja očekivani heš upisivim u memoriji, što hostu omogućava da manipuliše proverom.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="carbonara-flow-two-boot_to-trick"></span>Tok Carbonara napada („trik sa dva BOOT_TO“)

1. **Prvi `BOOT_TO`:** Pokrenuti pripremni tok DA1→DA2 (DA1 alocira memoriju, priprema DRAM i izlaže bafer očekivanog heša u RAM-u).
2. **Prepisivanje heš-slota:** Poslati mali korisni sadržaj koji pretražuje memoriju DA1 u potrazi za sačuvanim očekivanim hešom DA2 i prepisuje ga SHA-256 hešom izmenjenog DA2. Time se koristi učitavanje pod kontrolom korisnika kako bi se sadržaj smestio tamo gde se nalazi heš.
3. **Drugi `BOOT_TO` + sažetak:** Pokrenuti još jedan `BOOT_TO` sa izmenjenim metapodacima DA2 i poslati sirovi 32-bajtni sažetak koji odgovara izmenjenom DA2. DA1 ponovo izračunava SHA-256 nad primljenim DA2, upoređuje ga sa sada izmenjenim očekivanim hešom i uspešno prelazi na izvršavanje koda napadača.

Kod pogođenih učitavača, adresa i veličina koje se ne proveravaju mogu napadaču da omoguće primitivu za upis u memoriju pre pokretanja OS-a, po njegovom izboru, i izvan heš-slota. U zavisnosti od memorijske mape SoC-a i kasnijih faza verifikacije, to može da omogući implantate u ranoj fazi pokretanja, pomoćne alate za zaobilaženje bezbednog pokretanja ili korisne sadržaje nalik rootkit-u. Samo izvršavanje koda DA ne omogućava automatski trajno prisustvo niti potpuno zaobilaženje bezbednog pokretanja; i dalje su potrebni zaseban mehanizam trajnog prisustva i kompatibilan lanac verifikacije.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="minimal-poc-pattern-mtkclient-style"></span>Minimalni obrazac PoC-a (u stilu mtkclient-a)

```python
if self.xsend(self.Cmd.BOOT_TO):
    payload = bytes.fromhex("a4de2200000000002000000000000000")
    if self.xsend(payload) and self.status() == 0:
        import hashlib
        da_hash = hashlib.sha256(self.daconfig.da2).digest()
        if self.xsend(da_hash):
            self.status()
            self.info("All good!")
```

- 16-bajtni `payload` reprodukuje blok uočen u toku rada plaćenog alata i korišćen u objavljenoj implementaciji za izmenu bafera očekivanog heša. Specifičan je za učitavač; nije prenosiva zakrpa heš-slota za svaki SoC ili DA.<sup>[[1]](#references)[[2]](#references)</sup>
- `sha256(...).digest()` šalje sirove bajtove (ne heksadecimalni zapis), kako bi DA1 mogao da ih uporedi sa izmenjenim baferom.
- Na ranjivom učitavaču koji odgovara uređaju, DA2 može biti slika koju je napravio napadač, a izabrani metapodaci učitavanja određuju gde će biti smeštena u memoriji. Pre slanja proverite kombinaciju DA/SoC-a, jer pogrešne adrese mogu da blokiraju ili oštete cilj.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="patch-landscape-hardened-loaders"></span>Pregled zakrpa (ojačani učitavači)

- **Uočena mera ublažavanja**: Ojačani DA-ovi koje su istraživači ispitali nameću adresu učitavanja DA2 `0x40000000` i ignorišu adresu koju dostavlja host, čime sprečavaju upis u uočeni region heša DA1 blizu adrese `0x200000`. Obe adrese smatrajte specifičnim za implementaciju, a ne arhitektonskim konstantama.
- **Otkrivanje zakrpljenih DA-ova**: mtkclient/penumbra pretražuju DA1 u potrazi za obrascima koji ukazuju na ojačavanje adrese; ako ih pronađu, preskaču Carbonara. Stari DA-ovi izlažu upisive heš-slotove (često na pomerajima poput `0x22dea4` u V5 DA1) i ostaju podložni eksploataciji.
- **V5 naspram V6**: Neki V6 (XML) učitavači i dalje prihvataju adrese koje dostavi korisnik; noviji V6 binarni fajlovi obično nameću fiksnu adresu i otporni su na Carbonara napad, osim ako se ne vrate na stariju verziju.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="post-carbonara-heapb8-note"></span>Napomena nakon Carbonara napada (heapb8)

MediaTek je zakrpio Carbonara; novija ranjivost, **heapb8**, cilja rukovalac preuzimanjem USB datoteka DA2 na zakrpljenim V6 učitavačima i omogućava izvršavanje koda čak i kada je `boot_to` ojačan. Iskorišćava prekoračenje memorije na hipu tokom prenosa datoteka u segmentima da bi preuzeo kontrolu nad tokom izvršavanja DA2. Eksploat je javno dostupan u Penumbra/mtk-payloads i pokazuje da ispravke za Carbonara ne zatvaraju sve površine napada na DA.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="notes-for-triage-and-hardening"></span>Napomene za trijažu i ojačavanje bezbednosti

- Uređaji na kojima se ne proveravaju adresa/veličina DA2, a DA1 zadržava mogućnost upisivanja očekivanog heša, ranjivi su. Ako noviji Preloader/DA proverava granice adresa ili čuva heš nepromenljivim, Carbonara je ublažen.
- Omogućavanje DAA i obezbeđivanje da DA1/Preloader proveravaju parametre BOOT_TO (granice + autentičnost DA2) zatvara mogućnost eksploatacije. Samo zatvaranje zakrpe heša bez ograničavanja učitavanja i dalje ostavlja rizik od proizvoljnog upisa.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Carbonara: MediaTek eksploat koji niko nije poslužio](https://shomy.is-a.dev/blog/article/serving-carbonara)
- [2] [Dokumentacija o Carbonara eksploatu](https://shomy.is-a.dev/penumbra/Mediatek/Exploits/Carbonara)
- [3] [Izvorni kod Penumbra Carbonara](https://github.com/shomykohai/penumbra/blob/main/core/src/exploit/carbonara.rs)
- [4] [heapb8: eksploatacija zakrpljenih V6 agenata za preuzimanje](https://blog.r0rt1z2.com/posts/exploiting-mediatek-datwo/)

{{#include ../../banners/hacktricks-training.md}}
