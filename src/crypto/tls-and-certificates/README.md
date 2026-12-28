# <span class="translation-source-anchor" id="tls-and-certificates"></span>TLS e certificati

{{#include ../../banners/hacktricks-training.md}}

Questa sezione tratta l’ispezione X.509, le codifiche, le conversioni e gli errori di convalida rilevanti per la sicurezza.

## <span class="translation-source-anchor" id="x509-parsing"></span>Analisi X.509

OpenSSL può visualizzare i campi decodificati di un certificato, mentre `asn1parse` mostra la struttura ASN.1 sottostante.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
openssl x509 -in cert.pem -noout -text
openssl asn1parse -in cert.pem
```

Esaminare almeno:

- il soggetto, l’emittente e il Subject Alternative Name (SAN);
- l’uso della chiave e l’uso esteso della chiave;
- i vincoli di base e i vincoli sulla lunghezza del percorso;
- i periodi di validità `notBefore` e `notAfter`;
- i parametri della chiave pubblica e l’algoritmo di firma.

Le firme obsolete, come quelle dei certificati basate su MD5 o SHA-1, sono risultati particolarmente importanti, anche se l’accettazione effettiva e l’impatto dipendono dal validatore e dal contesto di attendibilità.<sup>[[3]](#references)</sup>

RFC 5280 definisce il profilo Internet X.509 e le regole di elaborazione per estensioni quali SAN, uso della chiave, vincoli sui nomi e vincoli di base.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="encodings-and-containers"></span>Codifiche e contenitori

- **Codifica testuale in stile PEM:** dati Base64 racchiusi tra i delimitatori `BEGIN` e `END`.
- **DER:** rappresentazione binaria delle Distinguished Encoding Rules.
- **PKCS#7/CMS (`.p7b`):** contiene comunemente certificati e una catena di certificati, ma non chiavi private.
- **PKCS#12 (`.p12` o `.pfx`):** può contenere chiavi private, certificati e certificati di supporto.

RFC 7468 specifica le codifiche testuali usate per le strutture PKIX, PKCS e CMS; il comando `pkcs12` di OpenSSL crea e analizza file PKCS#12.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
openssl x509 -in cert.cer -outform PEM -out cert.pem
openssl x509 -in cert.pem -outform DER -out cert.der
openssl pkcs12 -in file.pfx -out out.pem
```

Trattare `out.pem` come dato sensibile: a meno che non si usino opzioni come `-nokeys`, l’output potrebbe contenere materiale relativo a chiavi private.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="security-review-checklist"></span>Lista di controllo per la revisione della sicurezza

Applicare i requisiti di elaborazione dei certificati definiti in RFC 5280 quando si esamina un validatore o una decisione di attendibilità.<sup>[[3]](#references)</sup>

- Verificare l’intera catena fino a un’ancora esplicitamente attendibile; non considerare implicitamente attendibili le radici fornite dall’utente.
- Verificare il nome host o l’identità del servizio rispetto ai valori SAN.<sup>[[8]](#references)</sup>
- Applicare i vincoli di base, i vincoli sui nomi, l’uso della chiave e l’uso esteso della chiave.
- Rifiuta i certificati scaduti o non ancora validi e gli algoritmi di chiave o firma non consentiti.
- Associa le identità dei certificati client all’account applicativo e al contesto di autorizzazione corretti.

## <span class="translation-source-anchor" id="certificate-transparency-logs"></span>Log di Certificate Transparency

Certificate Transparency fornisce log consultabili pubblicamente e verificabili dei certificati emessi.<sup>[[6]](#references)</sup> Cerca un dominio con crt.sh durante l’individuazione autorizzata degli asset.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di OpenSSL - `openssl-x509`](https://docs.openssl.org/master/man1/openssl-x509/)
- [2] [Documentazione di OpenSSL - `openssl-asn1parse`](https://docs.openssl.org/master/man1/openssl-asn1parse/)
- [3] [RFC 5280 - Profilo dell’infrastruttura a chiave pubblica Internet X.509 per certificati e CRL](https://www.rfc-editor.org/rfc/rfc5280)
- [4] [RFC 7468 - Codifiche testuali di strutture PKIX, PKCS e CMS](https://www.rfc-editor.org/rfc/rfc7468)
- [5] [Documentazione di OpenSSL - `openssl-pkcs12`](https://docs.openssl.org/master/man1/openssl-pkcs12/)
- [6] [RFC 9162 - Certificate Transparency versione 2.0](https://www.rfc-editor.org/rfc/rfc9162)
- [7] [crt.sh - Ricerca certificati](https://crt.sh/)
- [8] [RFC 9525 - Identità dei servizi in TLS](https://www.rfc-editor.org/rfc/rfc9525)

{{#include ../../banners/hacktricks-training.md}}
