# Mashambulizi ya Fault Injection

{{#include ../../banners/hacktricks-training.md}}

Fault injection—mara nyingi huitwa **glitching** katika kazi za usalama wa hardware—huharibu kifaa kimakusudi kinapofanya kazi ili kikokotoe matokeo yasiyo sahihi. Hitilafu inayofaa inaweza kuruka instruction, kuharibu data, kukwepa ukaguzi wa usalama, au kutoa matokeo potovu ya cryptographic yanayoweza kutumiwa kupata taarifa za siri.<sup>[[1]](#references)</sup>

Mbinu za kawaida hudhibiti voltage ya usambazaji au clock, huingiza electromagnetic interference, au hutumia msisimko wa mwanga au laser.<sup>[[1]](#references)</sup> Usahihi na kiwango cha uvamizi wa mbinu hizi hutofautiana, lakini majaribio yenye mafanikio kwa kawaida huhitaji trigger inayoweza kurudiwa na majaribio ya kimfumo ya timing, upana wa pulse, na intensity. Anza na baseline thabiti, rekodi resets na matokeo yasiyo sahihi kando, na ubadilishe parameter moja tu kwa kila jaribio.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hayashi et al. - Mbinu ya Fault Injection isiyovamizi na isiyohitaji Trigger, inayotegemea Kuingiza kwa Makusudi Usumbufu wa Kielektromagnetiki](https://csrc.nist.gov/csrc/media/events/non-invasive-attack-testing-workshop/documents/04_hayashi.pdf)
- [2] [Nyaraka za ChipWhisperer - Muhtasari na Ulinganisho wa Vifaa vya Kunasa](https://chipwhisperer.readthedocs.io/en/latest/Capture/overview.html)

{{#include ../../banners/hacktricks-training.md}}
