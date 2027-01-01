# <span class="translation-source-anchor" id="android-forensics"></span>Uchunguzi wa Kidijitali wa Android

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Kifaa Kilichofungwa

Pendelea mbinu za kupata data zinazohifadhi hali ya kifaa na uandike kila hatua. Ikiwa kifaa kimefungwa, chaguo zinazopatikana hutegemea modeli, toleo la Android, kiwango cha masasisho ya usalama na iwapo ufikiaji ulisanidiwa kabla ya kifaa kukamatwa. NIST inapendekeza kuchagua mbinu kulingana na kifaa na mamlaka ya uchunguzi.<sup>[[1]](#references)</sup>

- Angalia ikiwa utatuzi wa USB ulikuwa umewashwa na ikiwa kituo cha kazi cha upataji data kiliidhinishwa tayari. Kwa kawaida, ufikiaji wa ADB huhitaji mtumiaji afungue kifaa na athibitishe ufunguo wa RSA wa kituo cha kazi.<sup>[[3]](#references)</sup>
- Fikiria ikiwa ufikiaji wa kibayometriki bado unapatikana chini ya sheria na taratibu zinazotumika.
- **Shambulio la alama za vidole** linaweza kufichua mchoro wa kufungua kifaa kwa kutumia mabaki kwenye skrini, ingawa miguso ya baadaye na usafishaji hupunguza uaminifu wake.<sup>[[2]](#references)</sup>
- Ikiwa zana zilizoidhinishwa zinaunga mkono kifaa na muundo wa programu husika, zinaweza kujaribu kurejesha au kubashiri PIN, nenosiri au mchoro. Uthibitishaji wa vitambulisho unaoungwa mkono na maunzi, ucheleweshaji wa majaribio tena na sera za kufuta data hutofautiana sana kulingana na kifaa; kwa hiyo, usitumie mbinu au matokeo ya iPhone kama ushahidi kwamba kifaa cha Android kinaungwa mkono.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Upataji wa data

Kwenye vifaa vya zamani, [hifadhi rudufu ya ADB](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) ya zamani inaweza kutoa faili ya `.backup` ambayo Android Backup Extractor inaweza kufungua:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Usidhani kuwa njia hii inanasa data ya kila programu. ADB inaweka amri hii kuwa imepitwa na wakati, na Android 12 haijumuishi data ya programu zinazolenga kiwango cha API 31 au cha juu zaidi, isipokuwa programu iweze kutatuliwa hitilafu.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Ufikiaji wa mzizi au utatuzi wa maunzi

Ukiwa na ufikiaji wa mzizi kwenye kifaa kinachofanya kazi, kwanza orodhesha sehemu na mifumo ya faili iliyopachikwa; amri zilizo hapa chini hazitumiki moja kwa moja kwa upataji data halisi wa JTAG. Kifaa sahihi cha kuzuia hutegemea maunzi, kwa hiyo usidhani kuwa ni `mmcblk0` kila wakati. Tengeneza taswira ya chanzo kilichothibitishwa pekee na uiweke kwenye hifadhi tofauti:<sup>[[1]](#references)</sup>

Upataji data wa JTAG hutumia kiolesura cha maunzi cha kifaa kwa ajili ya ufikiaji wa majaribio pamoja na vifaa vinavyooana vya upataji data ili kusoma kumbukumbu inayoweza kufikiwa. Mpangilio wa pini, usaidizi wa chipset, hali ya kifaa na tofauti kati ya maeneo lengwa tete na yasiyo tete hutegemea kifaa; andika njia ya maunzi na utumie utaratibu uliothibitishwa wa modeli hiyo.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Kwa mfano, ikiwa orodha ya sehemu inathibitisha kuwa `/dev/block/mmcblk0` ndiyo kifaa kizima cha hifadhi ya flash na lengwa lina nafasi ya kutosha, amri asilia ya upataji data inakuwa:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

Hapa, `df /data` husaidia kuhusisha `/data` na mfumo wake wa faili uliopachikwa; haipaswi kuchukuliwa kuwa uthibitisho kwamba `mmcblk0` ndicho chanzo sahihi cha kifaa kizima au kwamba `4096` ndicho saizi pekee halali ya kizuizi cha `dd`.

Kokotoa heshi ya matokeo na urekodi amri halisi, vitambulishi vya kifaa, muda na mabadiliko yoyote yaliyofanywa wakati wa upataji data.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Kumbukumbu

LiME inaweza kupata kumbukumbu halisi kutoka Linux na baadhi ya vifaa vya Android, lakini moduli yake ya kernel lazima ijengwe kwa kernel lengwa na ipakizwe ikiwa na ruhusa za kutosha. Uwekaji sahihi wa moduli kidijitali, kufungwa kwa kernel na ulinzi wa kisasa wa Android huenda vikazuia isipakizwe.<sup>[[5]](#references)</sup>

Mtiririko wa kazi wa Android wa mradi husukuma moduli inayolingana kwa kutumia ADB, huelekeza mlango wa TCP, hupakia moduli kutoka kwenye ganda la root, na hunasa mtiririko kwenye mashine mwenyeji ya uchunguzi:<sup>[[5]](#references)</sup>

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

LiME inaweza badala yake kuandika kwenye hifadhi ya kifaa kwa kutumia `path=/sdcard/ram.lime`, lakini hilo hubadilisha hifadhi ya kifaa na huhitaji nafasi ya kutosha iliyo wazi. Rekodi athari hiyo na uhakikishe thamani ya hash ya picha iliyopatikana.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Kwa uchanganuzi wa picha ya kumbukumbu na sehemu za kuanzia za uchanganuzi wa crash dump katika kitabu hiki, tazama [Uchanganuzi wa dump ya kumbukumbu](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [NIST SP 800-101 Rev. 1 - Mwongozo wa Uchunguzi wa Kiforensiki wa Vifaa vya Mkononi](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Mashambulizi ya Smudge kwenye Skrini za Kugusa za Simu Mahiri](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Wasanidi wa Android - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers - Kizuizi cha hifadhi rudufu ya ADB katika Android 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Kichimbaji cha Kumbukumbu cha Linux (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Kichimbuzi cha Nakala Rudufu ya Android](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
