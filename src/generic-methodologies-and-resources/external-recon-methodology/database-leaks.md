# <span class="translation-source-anchor" id="database-leaks"></span>Curenja baza podataka

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Pretraživači za pronalaženje kompromitovanih podataka

Za pristup API-ju i napomene specifične za pojedinačne usluge pri pretraživanju podataka o kompromitacijama ili reputaciji, pogledajte [katalog API-ja za izviđanje i obaveštajne podatke o pretnjama](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Pretražujte IP adrese i CIDR opsege i proveravajte aktivnosti skenera prema oznakama, CVE-ovima i metapodacima.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Pretražujte izložene podatke prema korisničkim imenima, imejl adresama, IP adresama i drugim kriterijumima; dostupni su i praćenje i API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Proverite da li se imejl adresa pojavljuje u poznatim kompromitacijama podataka ili zapisima sa paste sajtova; dostupna su i obaveštenja i API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Pretražujte prijavljene zapise o prevarantima prema profilnoj slici, imejlu, korisničkom imenu, broju telefona, kripto adresi ili veb-sajtu.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Pretražujte indeksirane izvore prema kriterijumima kao što su imejl adrese, domeni, URL-ovi, IP adrese i CIDR opsezi.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Proverite da li su poslovna imejl adresa ili domen izloženi podacima za prijavu, identitetima zaraženim infokradicama i ukradenim kolačićima sesije.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Pretražujte procurele baze podataka pomoću domena, imena, imejl adresa, ID-jeva, telefonskih brojeva, IP adresa, URL-ova ili heševa.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Proverite da li su vaša imejl adresa ili korisničko ime kompromitovani.
- [LeakCheck](https://leakcheck.io/) - Pretražujte izložene podatke o imejlovima, korisničkim imenima, telefonima, heševima ili domenima i pratite pojavu novih zapisa.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Pronađite imejl adrese za određenu kompaniju.
- [Library of Leaks](https://search.libraryofleaks.org/) - Pretražujte javne dokumente, kompanije i ljude, uključujući skupove podataka iz curenja.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Pretražujte procurele podatke za prijavu prema imejl adresi, domenu ili sirovom nizu znakova i pratite nova izlaganja.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Pretražujte evidencije infokradica sa zaraženih uređaja i pratite nove podatke.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Pretražujte kompromitacije podataka i pratite izlaganje podataka za prijavu.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Pretraživač kompromitacija baza podataka koji pokreće zajednica.
- [Leaked.domains](https://leaked.domains/) - Pretražujte procurele podatke za prijavu i povezane zapise prema domenu, imejlu, korisničkom imenu, lozinci, IP adresi i drugim kriterijumima.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Pratite aktivnosti na dark vebu, curenja podataka za prijavu, podatke infokradica i pominjanja brenda.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Platforma za pretraživanje i praćenje sadržaja sa Pastebina.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Proverite da li se imejl adresa, broj telefona, korisničko ime ili domen pojavljuje u podacima iz ucena ransomware-om, evidencijama infokradica ili kompromitacijama podataka; dostupan je i API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Pretražujte objave o ransomware-u i kompromitacijama podataka prikupljene sa sajtova za curenje podataka, uz izvor i datum otkrivanja svake objave; dostupan je i API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Alati za pronalaženje curenja podataka

- [Leaker](https://github.com/vflame6/leaker) - CLI alat za pasivno otkrivanje curenja podataka koji pretražuje više onlajn izvora prema imejlu, korisničkom imenu, domenu, ključnoj reči ili broju telefona.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Korišćenje alata GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Да ли су ми подаци компромитовани](https://haveibeenpwned.com/)
- [4] [Globalna baza podataka prevaranata - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Proverite da li ste izloženi - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Pretraživač kompromitovanih podataka - LeakCheck](https://leakcheck.io/)
- [9] [Biblioteka procurelih podataka](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Pretraživač kompromitovanih podataka](https://leak-lookup.com/)
- [13] [Leaked.Domains - Univerzalna pretraga](https://leaked.domains/)
- [14] [WhiteIntel - Platforma za obaveštajne podatke i praćenje dark weba](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Да ли сам био уцењен? API](https://haveibeenransom.com/howapi)
- [17] [Dokumentacija za Breach House API](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
