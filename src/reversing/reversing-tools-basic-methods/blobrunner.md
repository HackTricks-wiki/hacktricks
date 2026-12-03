# Blobrunner

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner) to niewielki program ładujący shellcode dla systemu Windows, **przeznaczony do debugowania**: przydziela pamięć RWX, kopiuje do niej blob, wyświetla adres bazowy / punkt wejścia i przekazuje tam wykonanie. Przydaje się, gdy próbka to **surowy shellcode**, **odszyfrowany etap wyodrębniony ze złośliwego oprogramowania** lub **blob niezależny od położenia** , który nie ma nagłówka PE.

Poniższy fragment zachowuje pierwotny pomysł, ale używa **`%p` do wyświetlania wskaźników** , dzięki czemu kompilacja x64 nie obcina adresów podczas próby podłączenia debuggera lub zmiany bazy blobu w narzędziu RE.

## <span class="translation-source-anchor" id="build"></span>Kompilacja

Najprościej skompilować oryginalny projekt z poziomu **wiersza poleceń dewelopera programu Visual Studio**:

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

Możesz też wkleić kod do niewielkiego projektu C w Visual Studio / VS Code i skompilować go tam.

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>Przydatne sposoby użycia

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

- W **x86** BlobRunner wstrzymuje działanie, a następnie wykonuje bezpośredni skok do punktu wejścia blobu.
- W **x64** tworzy **wątek w stanie wstrzymania**, dzięki czemu możesz ustawić punkt przerwania pod adresem startowym wątku przed wznowieniem wykonania.
- Opcja `--offset` jest szczególnie przydatna, gdy zrzut blobu zaczyna się od **procedury dekodującej / rozpakowującej** , a znasz już właściwy punkt wejścia.

## <span class="translation-source-anchor" id="practical-notes"></span>Praktyczne uwagi

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>Naprawa wyświetlania adresów w laboratoriach x64

Starszy kod BlobRunner wyświetla adresy za pomocą rzutowań, takich jak `(int)(size_t)lpvBase`, oraz formatów `%08x` / `%016x`. W 64-bitowych środowiskach może to obciąć górną część wskaźnika i utrudnić zmianę bazy / ustawianie punktów przerwania. Poniższy fragment rozwiązuje ten problem, wyświetlając bezpośrednio wartości **`%p`** .

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>Opcja `--jit` przydaje się do ustawiania punktów przerwania na pierwszej instrukcji

Opcja `--jit` odbiera dostęp do wykonywania pierwszemu bajtowi shellcode'u i pozwala systemowi Windows zgłosić **naruszenie dostępu** przy rozpoczęciu wykonywania blobu. Przydaje się to, gdy chcesz, by **skonfigurowany debugger JIT** (na przykład x64dbg) przechwycił pierwszą próbę wykonania, zamiast ręcznie próbować zdążyć z podłączeniem debuggera. Gdy debugger się zatrzyma, przywróć prawa wykonywania i kontynuuj.

Praktyczny przebieg pracy w **x64dbg** wygląda tak:

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

Pierwsze dwa polecenia rejestrują x64dbg jako debugger JIT, a `setpagerights` przywraca prawa wykonywania w obszarze wskazanym przez BlobRunner po przechwyceniu przez debugger naruszenia dostępu.

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>Analizuj shellcode w czasie podróży zamiast śledzić go na żywo krok po kroku

Bardzo praktyczny, niedawno upowszechniony sposób pracy polega na nagraniu działania BlobRunnera za pomocą **TTD** , a następnie analizie śladu w **Binary Ninja** / **WinDbg**. Sprawdza się to świetnie, gdy blob sam się odszyfrowuje, dynamicznie rozwiązuje adresy API lub wykonuje kilka krótkotrwałych etapów. Od wersji **Binary Ninja 4.1** obsługa TTD nie jest już tylko w jakości beta: umożliwia debugowanie wstecz i upraszcza obsługę WinDbg / TTD bezpośrednio w Binary Ninja.<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

Ważne jest, aby **zanotować przydzielony adres bazowy wyświetlony przez BlobRunner** , a następnie **przenieść bazę** widoku shellcode’u pod ten adres przed ponownym odtworzeniem śladu. Pamiętaj też, że Microsoft opisuje nagrywanie TTD jako **inwazyjne**: uruchamiaj je z **podwyższonego poziomu uprawnień** , licz się z zauważalnym spowolnieniem i ogranicz czas nagrywania, aby uniknąć ogromnych plików śladu.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>Jeśli blob wymaga dodatkowych danych, użyj zamiast tego opakowania PE

Niektóre shellcode’y wymagają, aby w pamięci znajdował się **drugi blob**, **zamapowany plik** lub inna **ustrukturyzowana zawartość** . BlobRunner jest celowo minimalistyczny, dlatego w takich przypadkach wygodniejszy może być program uruchamiający, taki jak **SCLauncher** , który potrafi:<sup>[[2]](#references)</sup>

- wstrzymać działanie przed wykonaniem,
- wstawić punkt przerwania `INT3`,
- załadować **dodatkową zawartość** do pamięci,
- zamapować tę dodatkową zawartość w pamięci lub
- umieścić shellcode w tymczasowym pliku **PE** , aby ułatwić analizę w narzędziach preferujących zwykłe pliki wykonywalne.

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

Informacje o uzupełniających metodach pracy, takich jak **jmp2it**, emulacja w **Cutter** czy śledzenie shellcode’u z użyciem **scdbg**, znajdziesz na [stronie nadrzędnej poświęconej inżynierii wstecznej shellcode’u](README.md).

## <span class="translation-source-anchor" id="source-code"></span>Kod źródłowy

Jedyne zmodyfikowane wiersze w stosunku do [oryginalnego kodu](https://github.com/OALabs/BlobRunner) to wiersze wyświetlające wskaźniki, dzięki którym unikamy obcinania adresów x64.  
Aby go skompilować, po prostu **utwórz projekt C/C++ w Visual Studio Code, skopiuj i wklej kod, a następnie go zbuduj**.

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



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Debugowanie shellcode’u metodą Time Travel Debugging w Binary Ninja](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [Analiza shellcode’u za pomocą SCLauncher](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
