# Blobrunner

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner) is ’n klein Windows-**shellcode-laaier vir ontfouting**: dit ken RWX-geheue toe, kopieer die blob, druk die basisadres / toegangspunt af, en dra uitvoering daarheen oor. Dit is handig wanneer die monster **rou shellcode**, ’n **gedekripteerde stadium wat uit wanware onttrek is**, of ’n **posisie-onafhanklike blob** sonder ’n PE-kopskrif is.

Die kodebrokkie hieronder behou die oorspronklike idee, maar gebruik **`%p` vir gedrukte wysers** , sodat die x64-bou nie adresse afkap terwyl jy ’n ontfouter probeer koppel of die blob in jou RE-nutsding probeer herbaseer nie.

## <span class="translation-source-anchor" id="build"></span>Bou

Die eenvoudigste manier om die oorspronklike projek te bou, is vanuit ’n **Visual Studio-ontwikkelaaropdragprompt**:

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

Jy kan ook die kode in ’n klein Visual Studio- / VS Code-C-projek plak en dit daar saamstel.

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>Nuttige gebruikspatrone

```bash
# Execute from the beginning of the blob
BlobRunner.exe shellcode.bin

# Start from a known offset inside the blob
BlobRunner.exe shellcode.bin --offset 0x100

# Don't stop before transferring execution
BlobRunner.exe shellcode.bin --nopause

# Force an access violation and let the configured JIT debugger catch it
BlobRunner.exe shellcode.bin --jit
```

- In **x86** wag BlobRunner en voer dan ’n direkte sprong na die blob se toegangspunt uit.
- In **x64** skep dit ’n **opgeskorte draad**, sodat jy by die draad se beginadres kan breek voordat jy uitvoering hervat.
- `--offset` is besonder nuttig wanneer die gedumpte blob met ’n **dekodeerder- / uitpak-stub** begin en jy reeds die werklike toegangspunt ken.

## <span class="translation-source-anchor" id="practical-notes"></span>Praktiese wenke

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>Maak die afgedrukte adresse in x64-laboratoriums reg

Ouer BlobRunner-kode druk adresse af deur middel van omskakelings soos `(int)(size_t)lpvBase` en `%08x` / `%016x`. In 64-bis-werkvloeie kan dit die hoë helfte van die wyser afkap en herbasering / breekpuntplasing lastig maak. Die kodebrokkie hieronder los dit reeds op deur **`%p`** -waardes direk af te druk.

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>`--jit` is nuttig vir breekpunte by die eerste instruksie

`--jit` verwyder uitvoertoegang van die eerste greep van die shellcode en laat Windows ’n **toegangsoortreding** veroorsaak wanneer die blob begin uitvoer. Dit is nuttig wanneer jy wil hê dat die **ingestelde JIT-ontfouter** (byvoorbeeld x64dbg) die eerste uitvoeringspoging moet opvang, eerder as om handmatig te jaag om te koppel. Nadat die ontfouter breek, herstel uitvoerregte en gaan voort.

’n Praktiese **x64dbg** -werkvloei is:

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

Die eerste twee opdragte registreer x64dbg as die JIT-ontfouter, en `setpagerights` herstel uitvoerregte op die geheuegebied wat BlobRunner afdruk nadat die ontfouter die toegangsoortreding opvang.

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>Tydreis deur die shellcode in plaas daarvan om dit regstreeks stap vir stap uit te voer

’n Baie praktiese, onlangse werkvloei is om BlobRunner onder **TTD** op te neem en dan die spoor in **Binary Ninja** / **WinDbg** te ondersoek. Dit is ideaal wanneer die blob homself dekripteer, API’s dinamies oplos, of verskeie kortstondige stadia uitvoer. Sedert **Binary Ninja 4.1** is TTD-ondersteuning nie meer net van beta-gehalte nie: dit kan omgekeerde ontfouting aandryf en die WinDbg- / TTD-werkvloei direk vanuit Binary Ninja vereenvoudig.<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

Die belangrike deel is om **kennis te neem van die toegekende basisadres wat deur BlobRunner vertoon word** en dan die shellcode-aansig na daardie adres te **herbaseer** voordat die spoor weer gespeel word. Let ook daarop dat Microsoft TTD-opname as **indringend** beskryf: voer dit vanaf ’n **verhoogde** opdragprompt uit, verwag ’n merkbare vertraging en hou die opnamevenster kort om massiewe spoorlêers te vermy.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>As die blob begeleidende data benodig, gebruik eerder ’n PE-omhulsel

Sommige shellcode verwag dat ’n **tweede blob**, ’n **gekoppelde lêer** of ander **gestruktureerde inhoud** in die geheue teenwoordig is. BlobRunner is doelbewus minimaal, dus kan ’n uitvoerder soos **SCLauncher** in hierdie gevalle geriefliker wees, omdat dit kan:<sup>[[2]](#references)</sup>

- voor uitvoering wag,
- ’n `INT3`-breekpunt invoeg,
- **bykomende inhoud** in die geheue laai,
- daardie ekstra inhoud geheuekaart, of
- die shellcode binne ’n tydelike **PE** omhul vir makliker ontleding in nutsprogramme wat gewone uitvoerbare lêers verkies.

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

Vir aanvullende werkvloeie soos **jmp2it**, **Cutter** -emulering of shellcode-nasporing gebaseer op **scdbg**, raadpleeg die [hoofblad oor die omgekeerde ontleding van shellcode](README.md).

## <span class="translation-source-anchor" id="source-code"></span>Bronkode

Die enigste gewysigde reëls van die [oorspronklike kode](https://github.com/OALabs/BlobRunner) is die reëls wat die wysers vertoon, om te voorkom dat x64-adresse afgekap word.  
Om dit te bou, **skep eenvoudig ’n C/C++-projek in Visual Studio Code, kopieer en plak die kode en bou dit**.

```c
#include <stdio.h>
#include <windows.h>
#include <stdlib.h>

#ifdef _WIN64
#include <WinBase.h>
#endif

// Define bool
#pragma warning(disable:4996)
#define true 1
#define false 0

const char* _version = "0.0.5";

const char* _banner = " __________.__        ___.  __________\n"
" \\______   \\  |   ____\\_ |__\\______   \\__ __  ____   ____   ___________     \n"
"  |    |  _/  |  /  _ \\| __ \\|       _/  |  \\/    \\ /    \\_/ __ \\_  __ \\  \n"
"  |    |   \\  |_(  <_> ) \\_\\ \\    |   \\  |  /   |  \\   |  \\  ___/|  | \\/ \n"
"  |______  /____/\\____/|___  /____|_  /____/|___|  /___|  /\\___  >__|          \n"
"         \\/                \\/       \\/           \\/     \\/     \\/    \n\n"
"                                                                     %s    \n\n";


void banner() {
	system("cls");
	printf(_banner, _version);
	return;
}

LPVOID process_file(char* inputfile_name, bool jit, int offset, bool debug) {
	LPVOID lpvBase;
	FILE* file;
	unsigned long fileLen;
	char* buffer;
	DWORD dummy;

	file = fopen(inputfile_name, "rb");

	if (!file) {
		printf(" [!] Error: Unable to open %s\n", inputfile_name);

		return (LPVOID)NULL;
	}

	printf(" [*] Reading file...\n");
	fseek(file, 0, SEEK_END);
	fileLen = ftell(file); //Get Length

	printf(" [*] File Size: 0x%04x\n", fileLen);
	fseek(file, 0, SEEK_SET); //Reset

	fileLen += 1;

	buffer = (char*)malloc(fileLen); //Create Buffer
	fread(buffer, fileLen, 1, file);
	fclose(file);

	printf(" [*] Allocating Memory...");

	lpvBase = VirtualAlloc(NULL, fileLen, 0x3000, 0x40);

	printf(".Allocated!\n");
	printf(" [*]   |-Base: %p\n", lpvBase);
	printf(" [*] Copying input data...\n");

	CopyMemory(lpvBase, buffer, fileLen);
	return lpvBase;
}

void execute(LPVOID base, int offset, bool nopause, bool jit, bool debug)
{
	LPVOID shell_entry;

#ifdef _WIN64
	DWORD   thread_id;
	HANDLE  thread_handle;
	const char msg[] = " [*] Navigate to the Thread Entry and set a breakpoint. Then press any key to resume the thread.\n";
#else
	const char msg[] = " [*] Navigate to the EP and set a breakpoint. Then press any key to jump to the shellcode.\n";
#endif

	shell_entry = (LPVOID)((UINT_PTR)base + offset);

#ifdef _WIN64

	printf(" [*] Creating Suspended Thread...\n");
	thread_handle = CreateThread(
		NULL,          // Attributes
		0,             // Stack size (Default)
		shell_entry,         // Thread EP
		NULL,          // Arguments
		0x4,           // Create Suspended
		&thread_id);   // Thread identifier

	if (thread_handle == NULL) {
		printf(" [!] Error Creating thread...");
		return;
	}
	printf(" [*] Created Thread: [%d]\n", thread_id);
	printf(" [*] Thread Entry: %p\n", shell_entry);

#endif

	if (nopause == false) {
		printf("%s", msg);
		getchar();
	}
	else
	{
		if (jit == true) {
			// Force an exception by making the first byte not executable.
			// This will cause
			DWORD oldp;

			printf(" [*] Removing EXECUTE access to trigger exception...\n");

			VirtualProtect(shell_entry, 1 , PAGE_READWRITE, &oldp);
		}
	}

#ifdef _WIN64
	printf(" [*] Resuming Thread..\n");
	ResumeThread(thread_handle);
#else
	printf(" [*] Entry: %p\n", shell_entry);
	printf(" [*] Jumping to shellcode\n");
	__asm jmp shell_entry;
#endif
}

void print_help() {
	printf(" [!] Error: No file!\n\n");
	printf("     Required args: <inputfile>\n\n");
	printf("     Optional Args:\n");
	printf("         --offset <offset> The offset to jump into.\n");
	printf("         --nopause         Don't pause before jumping to shellcode. Danger!!! \n");
	printf("         --jit             Forces an exception by removing the EXECUTE permission from the alloacted memory.\n");
	printf("         --debug           Verbose logging.\n");
	printf("         --version         Print version and exit.\n\n");
}

int main(int argc, char* argv[])
{
	LPVOID base;
	int i;
	int offset = 0;
	bool nopause = false;
	bool debug = false;
	bool jit = false;
	char* nptr;

	banner();

	if (argc < 2) {
		print_help();
		return -1;
	}

	printf(" [*] Using file: %s \n", argv[1]);

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--offset") == 0) {
			printf(" [*] Parsing offset...\n");
			i = i + 1;
			if (strncmp(argv[i], "0x", 2) == 0) {
			    offset = strtol(argv[i], &nptr, 16);
            }
			else {
			    offset = strtol(argv[i], &nptr, 10);
			}
		}
		else if (strcmp(argv[i], "--nopause") == 0) {
			nopause = true;
		}
		else if (strcmp(argv[i], "--jit") == 0) {
			jit = true;
			nopause = true;
		}
		else if (strcmp(argv[i], "--debug") == 0) {
			debug = true;
		}
		else if (strcmp(argv[i], "--version") == 0) {
			printf("Version: %s", _version);
		}
		else {
			printf("[!] Warning: Unknown arg: %s\n", argv[i]);
		}
	}

	base = process_file(argv[1], jit, offset, debug);
	if (base == NULL) {
		printf(" [!] Exiting...");
		return -1;
	}
	printf(" [*] Using offset: 0x%08x\n", offset);
	execute(base, offset, nopause, jit, debug);
	printf("Pausing - Press any key to quit.\n");
	getchar();
	return 0;
}
```



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Tydreis-ontfouting van shellcode met Binary Ninja](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [Ontleding van shellcode met SCLauncher](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
