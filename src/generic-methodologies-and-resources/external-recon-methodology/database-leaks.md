# <span class="translation-source-anchor" id="database-leaks"></span>Filtraciones de bases de datos

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Motores de búsqueda de filtraciones de datos

Para obtener acceso a las API y consultar las advertencias específicas de cada servicio al buscar datos de filtraciones o reputación, consulta el [catálogo de API de reconocimiento e inteligencia sobre amenazas](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/): busca IP y CIDR, y consulta la actividad de los escáneres por etiquetas, CVE y metadatos.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/): busca datos expuestos por nombre de usuario, dirección de correo electrónico, dirección IP y otros criterios; también ofrece monitoreo y una API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/): comprueba si una dirección de correo electrónico aparece en filtraciones de datos conocidas o en registros de publicaciones; también ofrece notificaciones y una API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/): busca registros de estafadores denunciados por foto de perfil, correo electrónico, nombre de usuario, número de teléfono, dirección de criptomoneda o sitio web.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/): busca criterios como direcciones de correo electrónico, dominios, URL, IP y CIDR en fuentes indexadas.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/): comprueba si un correo electrónico o dominio empresarial tiene credenciales expuestas, identidades infectadas por infostealers y cookies de sesión robadas.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/): busca en bases de datos filtradas mediante dominios, nombres, correos electrónicos, identificadores, teléfonos, IP, URL o hashes.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/): comprueba si tu correo electrónico o nombre de usuario se ha visto comprometido.
- [LeakCheck](https://leakcheck.io/): busca datos expuestos de correo electrónico, nombre de usuario, teléfono, hash o dominio, y monitorea nuevas entradas.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/): encuentra direcciones de correo electrónico de una empresa determinada.
- [Library of Leaks](https://search.libraryofleaks.org/): busca documentos públicos, empresas y personas, incluidos conjuntos de datos filtrados.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/): busca credenciales filtradas por correo electrónico, dominio o cadena de texto sin procesar, y monitorea nuevas exposiciones.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info): busca registros de infostealers de dispositivos infectados y monitorea nuevos datos.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/): busca en filtraciones de datos y monitorea la exposición de credenciales.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/): motor de búsqueda de filtraciones de bases de datos gestionado por la comunidad.
- [Leaked.domains](https://leaked.domains/): busca credenciales filtradas y registros relacionados por dominio, correo electrónico, nombre de usuario, contraseña, IP y otros criterios.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/): monitorea la actividad en la web oscura, las filtraciones de credenciales, los datos de infostealers y las menciones de marcas.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/): plataforma de búsqueda y monitoreo de volcados de Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/): comprueba si una dirección de correo electrónico, número de teléfono, nombre de usuario o dominio aparece en datos de filtraciones de ransomware, registros de infostealers o filtraciones de datos; también ofrece una API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/): busca publicaciones sobre ransomware y filtraciones de datos recopiladas de sitios de filtraciones, con la fuente y la fecha de detección de cada publicación; también ofrece una API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Herramientas para enumerar filtraciones de datos

- [Leaker](https://github.com/vflame6/leaker): CLI pasiva para descubrir filtraciones que busca en múltiples fuentes en línea por correo electrónico, nombre de usuario, dominio, palabra clave o teléfono.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Uso del visualizador de GreyNoise](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [¿Me han pirateado?](https://haveibeenpwned.com/)
- [4] [Base de datos global de estafadores - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Comprueba tu exposición - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Motor de búsqueda de filtraciones de datos - LeakCheck](https://leakcheck.io/)
- [9] [Biblioteca de filtraciones](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Motor de búsqueda de filtraciones de datos](https://leak-lookup.com/)
- [13] [Leaked.Domains - Búsqueda universal](https://leaked.domains/)
- [14] [WhiteIntel - Plataforma de inteligencia y monitorización de la dark web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [¿Me han pedido un rescate? API](https://haveibeenransom.com/howapi)
- [17] [Documentación de la API de Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
