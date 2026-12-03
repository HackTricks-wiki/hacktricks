# Blobrunner

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner), hata ayıklama için kullanılan küçük bir Windows **shellcode yükleyicisidir**: RWX belleği ayırır, blob'u kopyalar, temel adresi / giriş noktasını yazdırır ve yürütmeyi oraya aktarır. Bu, örnek **ham shellcode**, **zararlı yazılımdan çıkarılmış şifresi çözülmüş bir aşama** veya PE başlığı olmayan **konumdan bağımsız bir blob** olduğunda işe yarar.

Aşağıdaki kod parçası özgün fikri korur, ancak hata ayıklayıcı eklemeye veya RE aracınızda blob'u yeniden tabanlandırmaya çalışırken x64 derlemesinin adresleri kesmemesi için yazdırılan işaretçilerde **`%p` kullanır** .

## <span class="translation-source-anchor" id="build"></span>Kurulum

Özgün projeyi derlemenin en kolay yolu, **Visual Studio Geliştirici Komut İstemi** kullanmaktır:

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

Kodu küçük bir Visual Studio / VS Code C projesine yapıştırıp orada da derleyebilirsiniz.

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>Yararlı kullanım örüntüleri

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

- **x86**'da BlobRunner bekler ve ardından blob'un giriş noktasına doğrudan atlar.
- **x64**'te, yürütmeyi sürdürmeden önce iş parçacığının başlangıç adresinde durabilmeniz için bir **askıya alınmış iş parçacığı** oluşturur.
- `--offset`, dökümü alınan blob bir **kod çözücü / paketten çıkarma saplamasıyla** başlıyorsa ve gerçek giriş noktasını zaten biliyorsanız özellikle kullanışlıdır.

## <span class="translation-source-anchor" id="practical-notes"></span>Pratik notlar

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>x64 laboratuvarlarında yazdırılan adresleri düzeltme

Eski BlobRunner kodu adresleri `(int)(size_t)lpvBase` gibi dönüştürmeler ve `%08x` / `%016x` biçimleriyle yazdırır. 64 bitlik iş akışlarında bu, işaretçinin üst yarısının kesilmesine ve yeniden tabanlandırmayı / kesme noktası yerleştirmeyi zorlaştırmasına neden olabilir. Aşağıdaki kod parçası, **`%p`** değerlerini doğrudan yazdırarak bunu zaten düzeltir.

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>`--jit`, ilk komut kesme noktaları için kullanışlıdır

`--jit`, shellcode'un ilk baytının yürütme iznini kaldırır ve blob yürütülmeye başladığında Windows'un bir **erişim ihlali** oluşturmasını sağlar. Bu, elle bağlanmak için zamanla yarışmak yerine **yapılandırılmış JIT hata ayıklayıcısının** (örneğin x64dbg) ilk yürütme girişimini yakalamasını istediğinizde kullanışlıdır. Hata ayıklayıcı durduktan sonra yürütme izinlerini geri yükleyip devam edin.

Kullanışlı bir **x64dbg** iş akışı şöyledir:

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

İlk iki komut, x64dbg'yi JIT hata ayıklayıcısı olarak kaydeder; `setpagerights` ise hata ayıklayıcı erişim ihlalini yakaladıktan sonra BlobRunner'ın yazdırdığı bölgedeki yürütme izinlerini geri yükler.

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>Shellcode'u canlı olarak adım adım yürütmek yerine zamanda yolculuk yapın

Son dönemdeki oldukça kullanışlı bir iş akışı, BlobRunner'ı **TTD** altında kaydedip izi **Binary Ninja** / **WinDbg** içinde incelemektir. Bu, blob kendi şifresini çözdüğünde, API'leri dinamik olarak çözümlendiğinde veya kısa ömürlü birkaç aşama yürüttüğünde çok işe yarar. **Binary Ninja 4.1**'den itibaren TTD desteği artık yalnızca beta kalitesinde değildir: ters hata ayıklamayı destekleyebilir ve WinDbg / TTD iş akışını doğrudan Binary Ninja içinden kolaylaştırabilir.<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

Önemli olan, **BlobRunner tarafından yazdırılan ayrılan temel adresi not etmek** ve izi yeniden oynatmadan önce shellcode görünümünü bu adrese **yeniden tabanlandırmaktır** . Microsoft’un TTD kaydını **müdahaleci** olarak tanımladığını da unutmayın: kaydı **yükseltilmiş** bir komut isteminden başlatın, belirgin bir yavaşlama bekleyin ve devasa iz dosyaları oluşmasını önlemek için kayıt süresini kısa tutun.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>Blob ek veriler gerektiriyorsa bunun yerine bir PE sarmalayıcı kullanın

Bazı shellcode’ların bellekte bir **ikinci bloba**, bir **eşlenmiş dosyaya** veya başka bir **yapılandırılmış içeriğe** ihtiyacı vardır. BlobRunner özellikle basit tutulmuştur; bu nedenle bu durumlarda **SCLauncher** gibi bir çalıştırıcı daha kullanışlı olabilir, çünkü şunları yapabilir:<sup>[[2]](#references)</sup>

- yürütme öncesinde duraklatma,
- bir `INT3` kesme noktası ekleme,
- belleğe **ek içerik** yükleme,
- bu ek içeriği belleğe eşleme veya
- shellcode’u, normal yürütülebilir dosyaları tercih eden araçlarda daha kolay analiz edilebilmesi için geçici bir **PE** içine sarmalama.

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

**jmp2it**, **Cutter** emülasyonu veya **scdbg** tabanlı shellcode izleme gibi tamamlayıcı iş akışları için [shellcode tersine mühendisliği ana sayfasına](README.md) göz atın.

## <span class="translation-source-anchor" id="source-code"></span>Kaynak kodu

[Orijinal koddaki](https://github.com/OALabs/BlobRunner) değiştirilmiş tek satırlar, x64 adresinin kesilmesini önlemek için kullanılan işaretçi yazdırma satırlarıdır.  
Derlemek için **Visual Studio Code’da bir C/C++ projesi oluşturun, kodu kopyalayıp yapıştırın ve derleyin**.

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



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Binary Ninja ile Shellcode’da Zaman Yolculuğu Hata Ayıklama](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [SCLauncher ile Shellcode Analizi](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
