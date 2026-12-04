# <span class="translation-source-anchor" id="utoaji-wa-entitlements-za-mach-o-na-uorodheshaji-wa-ipsw"></span><span class="translation-source-anchor" id="mach-o-entitlements-extraction--ipsw-indexing"></span>Utoaji wa Mach-O Entitlements na Uorodheshaji wa IPSW

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Ukurasa huu unaeleza jinsi ya kutoa entitlements kutoka kwenye faili za jozi za Mach-O kwa njia ya programu kwa kupitia LC_CODE_SIGNATURE na kuchanganua SuperBlob ya usaini wa msimbo, na jinsi ya kupanua mchakato huu kwenye firmware za Apple IPSW kwa kupachika na kuorodhesha maudhui yake ili kutafuta/kulinganisha ushahidi wa kidijitali.

Ikiwa unahitaji kukumbushwa kuhusu umbizo la Mach-O na usaini wa msimbo, tazama pia: usaini wa msimbo wa macOS na maelezo ya ndani ya SuperBlob.
- Angalia maelezo ya usaini wa msimbo wa macOS (SuperBlob, Code Directory, nafasi maalum): [Usaini wa Msimbo wa macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-code-signing.md)
- Angalia miundo ya jumla ya Mach-O/amri za kupakia: [Faili za jozi za Universal na Umbizo la Mach-O](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md)


## <span class="translation-source-anchor" id="entitlements-in-mach-o-where-they-live"></span>Entitlements katika Mach-O: zinapatikana wapi

Entitlements huhifadhiwa ndani ya data ya sahihi ya msimbo inayorejelewa na amri ya kupakia LC_CODE_SIGNATURE na kuwekwa katika segmenti ya __LINKEDIT. Sahihi ni CS_SuperBlob iliyo na blob nyingi (code directory, mahitaji, entitlements, CMS, n.k.). Blob ya entitlements ni CS_GenericBlob ambayo data yake ni orodha ya sifa iliyosawazishwa inayoweka funguo za entitlement kwenye thamani; vichanganuzi vinapaswa kukubali usimbaji wa XML na plist ya mfumo wa jozi.<sup>[[1]](#references)[[6]](#references)</sup>

Miundo muhimu (kutoka xnu):<sup>[[6]](#references)[[7]](#references)</sup>

```c
/* mach-o/loader.h */
struct mach_header_64 {
    uint32_t magic;
    cpu_type_t cputype;
    cpu_subtype_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};

struct load_command {
    uint32_t cmd;
    uint32_t cmdsize;
};

/* Entitlements live behind LC_CODE_SIGNATURE (cmd=0x1d) */
struct linkedit_data_command {
    uint32_t cmd;        /* LC_CODE_SIGNATURE */
    uint32_t cmdsize;    /* sizeof(struct linkedit_data_command) */
    uint32_t dataoff;    /* file offset of data in __LINKEDIT */
    uint32_t datasize;   /* file size of data in __LINKEDIT */
};

/* osfmk/kern/cs_blobs.h */
typedef struct __SC_SuperBlob {
    uint32_t magic;   /* CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0 */
    uint32_t length;
    uint32_t count;
    CS_BlobIndex index[];
} CS_SuperBlob;

typedef struct __BlobIndex {
    uint32_t type;    /* slot type, e.g. CSSLOT_ENTITLEMENTS = 5 */
    uint32_t offset;  /* offset of entry */
} CS_BlobIndex;

typedef struct __SC_GenericBlob {
    uint32_t magic;   /* blob magic, e.g. CSMAGIC_EMBEDDED_ENTITLEMENTS */
    uint32_t length;
    char data[];      /* serialized plist containing entitlements */
} CS_GenericBlob;
```

Konstanti muhimu kutoka kwenye vichwa vya Apple ni pamoja na:<sup>[[6]](#references)[[7]](#references)</sup>
- cmd ya LC_CODE_SIGNATURE = 0x1d
- magic ya CS SuperBlob = 0xfade0cc0
- Nafasi ya faharasa ya Entitlements (`CSSLOT_ENTITLEMENTS`) = 5; blob iliyo kwenye nafasi hiyo ina magic `CSMAGIC_EMBEDDED_ENTITLEMENTS` = 0xfade7171
- Entitlements za DER hutumia nafasi `CSSLOT_DER_ENTITLEMENTS` = 7 na magic ya blob `CSMAGIC_EMBEDDED_DER_ENTITLEMENTS` = 0xfade7172

Kumbuka: Faili za jozi za usanifu mwingi (fat) zina vipande vingi vya Mach-O. Lazima uchague kipande cha usanifu unaotaka kukagua kisha upitie amri zake za kupakia.


## <span class="translation-source-anchor" id="hatua-za-uchimbaji-generic-zenye-upotezaji-mdogo"></span><span class="translation-source-anchor" id="extraction-steps-generic-lossless-enough"></span>Hatua za utoaji (za jumla, zinazohifadhi data kwa kiasi cha kutosha)

1) Changanua kichwa cha Mach-O; pitia rekodi za amri ya kupakia kwa idadi ya ncmds.
2) Tafuta LC_CODE_SIGNATURE; soma dataoff/datasize za linkedit_data_command ili kupata SuperBlob ya Usaini wa Msimbo iliyowekwa katika __LINKEDIT.
3) Thibitisha CS_SuperBlob.magic == 0xfade0cc0; pitia maingizo ya count ya CS_BlobIndex.
4) Tafuta `index.type == CSSLOT_ENTITLEMENTS` (5), kisha thibitisha kwamba `CS_GenericBlob` inayoelekezwa ina magic `CSMAGIC_EMBEDDED_ENTITLEMENTS` (0xfade7171). Changanua data yake kama orodha ya sifa ili kupata entitlements za funguo/thamani.<sup>[[1]](#references)[[6]](#references)</sup>

Dokezo za utekelezaji:
- Miundo ya sahihi ya msimbo hutumia sehemu za big-endian; badilisha mpangilio wa baiti unapochanganua kwenye mifumo ya little-endian.
- Entitlements `GenericBlob` ina plist iliyoserialishwa; maktaba za kawaida za plist zinaweza kushughulikia uwakilishi wake wa XML au mfumo wa binary.
- Baadhi ya faili za binary za iOS zinaweza kuwa na entitlements za DER; XNU hutoa aina tofauti ya blob ya DER, na uwakilishi au nafasi za entitlements zinaweza kutofautiana kati ya mifumo na matoleo, kwa hiyo linganisha entitlements za kawaida na za DER inapohitajika.<sup>[[6]](#references)</sup>
- Kwa faili za binary za fat, tumia vichwa vya fat (FAT_MAGIC/FAT_MAGIC_64) kubaini slice na offset sahihi kabla ya kupitia amri za upakiaji za Mach-O.


## <span class="translation-source-anchor" id="muhtasari-wa-minimal-parsing-python"></span><span class="translation-source-anchor" id="minimal-parsing-outline-python"></span>Muhtasari wa uchanganuzi wa kiwango cha chini (Python)

Yafuatayo ni muhtasari mfupi unaoonyesha mtiririko wa udhibiti wa kutafuta na kufasiri entitlements. Kwa ufupi, haujumuishi ukaguzi thabiti wa mipaka wala usaidizi kamili wa faili za binary za fat.<sup>[[6]](#references)[[7]](#references)</sup>

```python
import plistlib, struct

LC_CODE_SIGNATURE = 0x1d
CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0
CSSLOT_ENTITLEMENTS = 5
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171

# all code-signing integers are big-endian per cs_blobs.h
be32 = lambda b, off: struct.unpack_from(">I", b, off)[0]

def parse_entitlements(macho_bytes):
    # assume already positioned at a single-arch Mach-O slice
    magic, = struct.unpack_from("<I", macho_bytes, 0)
    is64 = magic in (0xfeedfacf,)
    if is64:
        ncmds = struct.unpack_from("<I", macho_bytes, 0x10)[0]
        sizeofcmds = struct.unpack_from("<I", macho_bytes, 0x14)[0]
        off = 0x20
    else:
        # 32-bit not shown
        return None

    code_sig_off = code_sig_size = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", macho_bytes, off)
        if cmd == LC_CODE_SIGNATURE:
            # struct linkedit_data_command is little-endian in file
            _, _, dataoff, datasize = struct.unpack_from("<IIII", macho_bytes, off)
            code_sig_off, code_sig_size = dataoff, datasize
        off += cmdsize

    if code_sig_off is None:
        return None

    blob = macho_bytes[code_sig_off: code_sig_off + code_sig_size]
    if be32(blob, 0x0) != CSMAGIC_EMBEDDED_SIGNATURE:
        return None

    count = be32(blob, 0x8)
    # iterate BlobIndex entries (8 bytes each after 12-byte header)
    for i in range(count):
        idx_off = 12 + i*8
        btype = be32(blob, idx_off)
        boff  = be32(blob, idx_off+4)
        if btype == CSSLOT_ENTITLEMENTS:
            # GenericBlob is a big-endian header followed by a serialized plist
            glen = be32(blob, boff+4)
            if be32(blob, boff) != CSMAGIC_EMBEDDED_ENTITLEMENTS:
                return None
            data = blob[boff+8: boff+glen]
            return plistlib.loads(data)
    return None
```

Vidokezo vya matumizi:
- Ili kushughulikia faili za binary za fat, kwanza soma struct fat_header/fat_arch, chagua slice ya usanifu unaotaka, kisha peleka masafa hayo madogo kwa parse_entitlements.
- Kwenye macOS unaweza kuthibitisha matokeo kwa kutumia: codesign -d --entitlements :- /path/to/binary


## <span class="translation-source-anchor" id="mifano-ya-matokeo"></span><span class="translation-source-anchor" id="example-findings"></span>Matokeo ya mfano

Makala chanzo inaonyesha entitlements hizi katika faili ya binary ya macOS 14.0 `launchd`:<sup>[[1]](#references)</sup>
- com.apple.security.network.server = kweli
- com.apple.rootless.storage.early_boot_mount = kweli
- com.apple.private.kernel.system-override = kweli
- com.apple.private.pmap.load-trust-cache = ["cryptex1.boot.os", "cryptex1.boot.app", "cryptex1.safari-downlevel"]

Kutafuta hizi kwa wingi katika picha za firmware kuna thamani kubwa sana kwa kuchora ramani ya eneo la mashambulizi na kulinganisha matoleo/vifaa tofauti.


## <span class="translation-source-anchor" id="ku-scale-kwenye-ipsws-kufanya-mounting-na-indexing"></span><span class="translation-source-anchor" id="scaling-across-ipsws-mounting-and-indexing"></span>Kupanua uchanganuzi katika IPSW (kuweka kwenye mfumo na kuorodhesha)

Ili kuhesabu programu zinazotekelezeka na kutoa entitlements kwa wingi bila kuhifadhi picha nzima:<sup>[[1]](#references)</sup>

- Tumia zana ya ipsw ya @blacktop kupakua na kuweka mifumo ya faili za firmware kwenye mfumo. Kuweka kwenye mfumo hutumia apfs-fuse, hivyo unaweza kuvinjari ujazo wa APFS bila kutoa maudhui yote.<sup>[[1]](#references)[[3]](#references)</sup>

```bash
# Download latest IPSW for iPhone11,2 (iPhone XS)
ipsw download ipsw -y --device iPhone11,2 --latest

# Mount IPSW filesystem (uses underlying apfs-fuse)
ipsw mount fs <IPSW_FILE>
```

- Pitia ujazo uliowekwa kwenye mfumo ili kupata faili za Mach-O (angalia magic na/au tumia file/otool), kisha changanua entitlements na frameworks zilizoingizwa.
- Hifadhi mwonekano uliosanifishwa kwenye hifadhidata ya uhusiano ili kuepuka ukuaji wa mstari katika maelfu ya IPSW:
  - faili zinazotekelezeka, matoleo_ya_mifumo_endeshi, ruhusa, mifumo ya programu
  - uhusiano wa wengi-kwa-wengi: executable↔toleo la OS, executable↔entitlement, executable↔framework

Mfano wa hoja ya kuorodhesha matoleo yote ya OS yenye jina fulani la executable (iliyorekebishwa kutoka appledb_rs):<sup>[[1]](#references)</sup>

```sql
SELECT osv.version AS "Versions"
FROM device d
LEFT JOIN operating_system_version osv ON osv.device_id = d.id
LEFT JOIN executable_operating_system_version eosv ON eosv.operating_system_version_id = osv.id
LEFT JOIN executable e ON e.id = eosv.executable_id
WHERE e.name = 'launchd';
```

Vidokezo kuhusu uhamishikaji wa DB (ikiwa utatekeleza kiorodheshaji chako mwenyewe):<sup>[[1]](#references)</sup>
- Tumia ORM/abstraction (kwa mfano, SeaORM) ili kuweka msimbo usiotegemea DB (SQLite/PostgreSQL).
- SQLite inaruhusu `AUTOINCREMENT` tu kwenye `INTEGER PRIMARY KEY`; ufunguo huo hutumika kama ROWID yenye saini ya biti 64, ingawa SQLite inaweza kutumia upana mdogo wa nambari kamili kwenye diski. Ikiwa entiti za Rust zinazozalishwa na SeaORM zinahitaji vitambulisho vya i64, zalisha entiti kama i32 na ubadilishe aina kwenye mpaka.<sup>[[1]](#references)[[8]](#references)[[9]](#references)</sup>


## <span class="translation-source-anchor" id="open-source-tooling-and-references-for-entitlement-hunting"></span>Zana na marejeleo ya chanzo huria ya kutafuta entitlements

- Kupachika/kupakua firmware: https://github.com/blacktop/ipsw.<sup>[[3]](#references)</sup>
- Hifadhidata na marejeleo ya entitlement:
  - Hifadhidata ya entitlement ya Jonathan Levin: https://newosxbook.com/ent.php.<sup>[[4]](#references)</sup>
  - entdb: https://github.com/ChiChou/entdb.<sup>[[5]](#references)</sup>
- Kiweka faharasa cha kiwango kikubwa (Rust, UI ya Wavuti ya kujipangia + OpenAPI): https://github.com/synacktiv/appledb_rs.<sup>[[2]](#references)</sup>
- Vichwa vya Apple vya miundo na viambajengo:
  - loader.h (vichwa vya Mach-O, amri za upakiaji)
  - cs_blobs.h (SuperBlob, GenericBlob, CodeDirectory)

Kwa maelezo zaidi kuhusu mambo ya ndani ya kutia saini msimbo (Code Directory, nafasi maalum, entitlements za DER), tazama: [Uwekaji Saini wa Msimbo wa macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-code-signing.md)


## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Corentin Liaud (Synacktiv), appledb_rs: zana ya kusaidia utafiti wa majukwaa ya Apple](https://www.synacktiv.com/publications/appledbrs-un-outil-daide-a-la-recherche-sur-plateformes-apple.html)
- [2] [synacktiv/appledb_rs](https://github.com/synacktiv/appledb_rs)
- [3] [blacktop/ipsw](https://github.com/blacktop/ipsw)
- [4] [Hifadhidata ya entitlement ya Jonathan Levin](https://newosxbook.com/ent.php)
- [5] [ChiChou/entdb](https://github.com/ChiChou/entdb)
- [6] [XNU cs_blobs.h](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [7] [XNU mach-o/loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- [8] [Aina za Data za SQLite](https://sqlite.org/datatype3.html)
- [9] [SQLite Autoincrement](https://sqlite.org/autoinc.html)

{{#include ../../../banners/hacktricks-training.md}}
