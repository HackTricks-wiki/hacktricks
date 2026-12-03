# Proxmark 3

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="attacking-rfid-systems-with-proxmark3"></span>Kushambulia mifumo ya RFID kwa kutumia Proxmark3

Sakinisha mteja wa Proxmark3 wa RRG/Iceman unaodumishwa kikamilifu pamoja na programu dhibiti inayolingana, kisha thibitisha sintaksia ya amri kwa toleo hilo kwa kuwa amri za zamani zilizoonyeshwa hapa chini zinaweza kuwa zimebadilika.<sup>[[1]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="attacking-mifare-classic-1kb"></span>Kushambulia MIFARE Classic 1KB

MIFARE Classic 1K ina **sekta 16**, kila moja ikiwa na **vizuizi 4** vya **baiti 16**. Kizuizi cha mtengenezaji nambari 0 kina UID/data ya mtengenezaji na hakiwezi kusomwa upya kwenye kadi halisi za NXP; kadi maalum za nakala au “magic” zinaweza kuruhusu kukiandika upya.<sup>[[1]](#references)[[2]](#references)</sup>\
Ili kufikia kila sekta unahitaji **funguo 2** (**A** na **B**) ambazo zimehifadhiwa kwenye **kizuizi cha 3 cha kila sekta** (kibanda cha sekta). Kibanda cha sekta pia huhifadhi **biti za ufikiaji** zinazoamua ruhusa za **kusoma na kuandika** kwenye **kila kizuizi** kwa kutumia funguo hizo 2.\
Funguo 2 zinafaa kuweka ruhusa za kusoma ikiwa unaijua ya kwanza na kuandika ikiwa unaijua ya pili (kwa mfano).

Mashambulizi kadhaa yanaweza kutekelezwa

```bash
proxmark3> hf mf #List attacks

proxmark3> hf mf chk *1 ? t ./client/default_keys.dic #Keys bruteforce
proxmark3> hf mf fchk 1 t # Improved keys BF

proxmark3> hf mf rdbl 0 A FFFFFFFFFFFF # Read block 0 with the key
proxmark3> hf mf rdsc 0 A FFFFFFFFFFFF # Read sector 0 with the key

proxmark3> hf mf dump 1 # Dump the information of the card (using creds inside dumpkeys.bin)
proxmark3> hf mf restore # Copy data to a new card
proxmark3> hf mf eload hf-mf-B46F6F79-data # Simulate card using dump
proxmark3> hf mf sim *1 u 8c61b5b4 # Simulate card using memory

proxmark3> hf mf eset 01 000102030405060708090a0b0c0d0e0f # Write those bytes to block 1
proxmark3> hf mf eget 01 # Read block 1
proxmark3> hf mf wrbl 01 B FFFFFFFFFFFF 000102030405060708090a0b0c0d0e0f # Write to the card
```

Proxmark3 huruhusu kutekeleza vitendo vingine kama vile **kunasa mawasiliano** ya **mawasiliano kati ya lebo na kisomaji** ili kujaribu kupata data nyeti. Kwa kadi hii unaweza kunasa tu mawasiliano na kukokotoa ufunguo uliotumika kwa sababu **shughuli za kriptografia zinazotumika ni dhaifu** , na ukiijua maandishi wazi na maandishi fiche unaweza kuuhesabu (zana ya `mfkey64`).<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="mifare-classic-quick-workflow-for-stored-value-abuse"></span>Mtiririko wa haraka wa kazi wa MIFARE Classic wa kutumia vibaya thamani iliyohifadhiwa

Kwa mfuatano wa kurejesha ufunguo, kulinganisha tofauti za salio, sehemu ya uadilifu na kuiga UID—ikiwemo rekodi ya amri za mteja wa Proxmark3 na vikwazo vya kadi za magic—tazama [Kuharibu thamani iliyohifadhiwa ya MiFare Classic bila muunganisho](pentesting-rfid.md#mifare-classic-offline-stored-value-tampering-broken-crypto1).

### <span class="translation-source-anchor" id="raw-commands"></span>Amri ghafi

Mifumo ya IoT wakati mwingine hutumia **lebo zisizo na chapa au zisizo za kibiashara**. Katika hali hii, unaweza kutumia Proxmark3 kutuma **amri ghafi maalum kwa lebo**.

```bash
proxmark3> hf search UID : 80 55 4b 6c ATQA : 00 04
SAK : 08 [2]
TYPE : NXP MIFARE CLASSIC 1k | Plus 2k SL1
  proprietary non iso14443-4 card found, RATS not supported
  No chinese magic backdoor command detected
  Prng detection: WEAK
  Valid ISO14443A Tag Found - Quitting Search
```

Kwa maelezo haya unaweza kujaribu kutafuta taarifa kuhusu kadi na namna ya kuwasiliana nayo. Proxmark3 huruhusu kutuma amri ghafi kama vile: `hf 14a raw -p -b 7 26`

### <span class="translation-source-anchor" id="scripts"></span>Hati za script

Programu ya Proxmark3 huja na orodha iliyopakiwa awali ya **hati za script za kujiendesha** unazoweza kutumia kutekeleza kazi rahisi. Ili kupata orodha kamili, tumia amri ya `script list`. Kisha, tumia amri ya `script run`, ikifuatiwa na jina la hati ya script:

```
proxmark3> script run mfkeys
```

Unaweza kuunda hati ya **kujaribu visomaji vya lebo kwa pembejeo nasibu**; hivyo, baada ya kunakili data ya **kadi halali** , andika tu **hati ya Lua** inayoweza **kubadilisha kwa nasibu** **baiti** moja au zaidi na uangalie kama **kisomaji kinaanguka** katika marudio yoyote.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Wiki ya Proxmark3: HF MIFARE](https://github.com/RfidResearchGroup/proxmark3/wiki/HF-Mifare)
- [2] [Wiki ya Proxmark3: Kadi za HF Magic](https://github.com/RfidResearchGroup/proxmark3/wiki/HF-Magic-cards)
- [3] [Taarifa ya NXP kuhusu MIFARE Classic Crypto1](https://www.mifare.net/en/products/chip-card-ics/mifare-classic/security-statement-on-crypto1-implementations/)
- [4] [Unyonyaji wa udhaifu wa kadi ya NFC katika KioSoft Stored Value (SEC Consult)](https://sec-consult.com/vulnerability-lab/advisory/nfc-card-vulnerability-exploitation-leading-to-free-top-up-kiosoft-payment-solution/)
- [5] [RRG/Iceman Proxmark3 — usakinishaji wa Linux](https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/md/Installation_Instructions/Linux-Installation-Instructions.md)

{{#include ../../banners/hacktricks-training.md}}
