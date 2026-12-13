# <span class="translation-source-anchor" id="database-leaks"></span>Fuites de bases de données

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Moteurs de recherche de fuites de données

Pour accéder aux API et connaître les réserves propres à chaque service lors de la recherche de données de fuite ou de réputation, consultez le [catalogue des API de reconnaissance et de veille sur les menaces](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Recherchez des adresses IP et des blocs CIDR, et consultez l’activité des scanners par balises, CVE et métadonnées.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Recherchez des données exposées à partir de noms d’utilisateur, d’adresses e-mail, d’adresses IP et d’autres critères ; des services de surveillance et une API sont également disponibles.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Vérifiez si une adresse e-mail figure dans des fuites de données connues ou des archives de publications ; des notifications et une API sont également disponibles.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Recherchez des signalements d’escrocs à partir de leur photo de profil, adresse e-mail, nom d’utilisateur, numéro de téléphone, adresse crypto ou site Web.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Recherchez des critères tels que des adresses e-mail, des domaines, des URL, des adresses IP et des blocs CIDR dans des sources indexées.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Vérifiez si une adresse e-mail professionnelle ou un domaine est associé à des identifiants exposés, des identités infectées par un voleur d’informations et des cookies de session volés.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Recherchez des bases de données divulguées à l’aide de domaines, noms, adresses e-mail, identifiants, numéros de téléphone, adresses IP, URL ou hachages.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Vérifiez si votre adresse e-mail ou votre nom d’utilisateur a été compromis.
- [LeakCheck](https://leakcheck.io/) - Recherchez des données exposées liées à une adresse e-mail, un nom d’utilisateur, un numéro de téléphone, un hachage ou un domaine, et surveillez les nouvelles occurrences.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Trouvez les adresses e-mail associées à une entreprise.
- [Library of Leaks](https://search.libraryofleaks.org/) - Recherchez des documents publics, des entreprises et des personnes, y compris dans des jeux de données issus de fuites.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Recherchez des identifiants divulgués à partir d’une adresse e-mail, d’un domaine ou d’une chaîne brute, et surveillez les nouvelles expositions.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Recherchez les journaux de voleurs d’informations provenant d’appareils infectés et surveillez les nouvelles données.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Effectuez des recherches dans les fuites de données et surveillez l’exposition d’identifiants.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Moteur de recherche de fuites de bases de données, animé par la communauté.
- [Leaked.domains](https://leaked.domains/) - Recherchez des identifiants divulgués et des données connexes à partir d’un domaine, d’une adresse e-mail, d’un nom d’utilisateur, d’un mot de passe, d’une adresse IP et d’autres critères.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Surveillez l’activité du dark web, les fuites d’identifiants, les données de voleurs d’informations et les mentions de marque.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Plateforme de recherche et de surveillance des dumps Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Vérifiez si une adresse e-mail, un numéro de téléphone, un nom d’utilisateur ou un domaine figure dans des données de fuite de rançongiciel, des journaux de voleurs d’informations ou des fuites de données ; une API est également disponible.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Recherchez des publications sur les rançongiciels et les fuites de données collectées sur des sites de fuite, avec la source et la date de découverte de chaque publication ; une API est également disponible.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Outils pour recenser les fuites de données

- [Leaker](https://github.com/vflame6/leaker) - Outil CLI passif de recherche de fuites qui explore plusieurs sources en ligne à partir d’une adresse e-mail, d’un nom d’utilisateur, d’un domaine, d’un mot-clé ou d’un numéro de téléphone.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Utiliser le visualiseur GreyNoise](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Ai-je été piraté](https://haveibeenpwned.com/)
- [4] [Base de données mondiale des escrocs - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Vérifiez votre exposition - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Moteur de recherche de fuites de données - LeakCheck](https://leakcheck.io/)
- [9] [Bibliothèque des fuites](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Moteur de recherche de fuites de données](https://leak-lookup.com/)
- [13] [Leaked.Domains - Recherche universelle](https://leaked.domains/)
- [14] [WhiteIntel - Plateforme de renseignement et de surveillance du dark web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Ai-je été victime d’un rançongiciel ? API](https://haveibeenransom.com/howapi)
- [17] [Documentation de l’API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
