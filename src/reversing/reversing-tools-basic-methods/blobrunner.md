# Blobrunner

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner)는 디버깅을 위한 작은 Windows **셸코드 로더**입니다. RWX 메모리를 할당하고, 블롭을 복사한 뒤, 기본 주소와 진입점을 출력하고 해당 위치로 실행을 넘깁니다. 샘플이 **원시 셸코드**, **악성코드에서 추출한 복호화된 스테이지** 또는 PE 헤더가 없는 **위치 독립적인 블롭**일 때 유용합니다.

아래 스니펫은 원래 아이디어를 유지하면서, 디버거를 연결하거나 RE 도구에서 블롭의 기준 주소를 조정할 때 x64 빌드에서 주소가 잘리지 않도록 포인터를 출력하는 데 **`%p`를 사용합니다** .

## <span class="translation-source-anchor" id="build"></span>빌드

원래 프로젝트를 빌드하는 가장 간단한 방법은 **Visual Studio 개발자 명령 프롬프트**에서 실행하는 것입니다:

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

코드를 작은 Visual Studio / VS Code C 프로젝트에 붙여 넣고 그곳에서 컴파일할 수도 있습니다.

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>유용한 사용 패턴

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

- **x86**에서 BlobRunner는 일시 정지한 다음 블롭 진입점으로 직접 점프합니다.
- **x64**에서는 **일시 중단된 스레드**를 생성하므로, 실행을 재개하기 전에 스레드 시작 주소에 중단점을 설정할 수 있습니다.
- 덤프한 블롭이 **디코더 / 언패킹 스텁**으로 시작하고 실제 진입점을 이미 알고 있다면 `--offset`이 특히 유용합니다.

## <span class="translation-source-anchor" id="practical-notes"></span>실전 참고 사항

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>x64 실습에서 출력 주소 수정하기

이전 BlobRunner 코드는 `(int)(size_t)lpvBase` 같은 캐스트와 `%08x` / `%016x`를 사용해 주소를 출력합니다. 64비트 작업 흐름에서는 포인터의 상위 절반이 잘릴 수 있어 기준 주소 조정이나 중단점 설정이 번거로워집니다. 아래 스니펫은 **`%p`** 값으로 직접 출력해 이 문제를 해결합니다.

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>첫 명령어 중단점에는 `--jit`이 유용합니다.

`--jit`은 셸코드 첫 바이트의 실행 권한을 제거하여 블롭 실행이 시작될 때 Windows에서 **액세스 위반**이 발생하도록 합니다. 수동으로 서둘러 디버거를 연결하는 대신, 구성된 **JIT 디버거** (예: x64dbg)가 첫 실행 시도를 포착하게 하려는 경우 유용합니다. 디버거가 중단되면 실행 권한을 복원하고 계속 진행합니다.

실용적인 **x64dbg** 작업 흐름은 다음과 같습니다:

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

처음 두 명령은 x64dbg를 JIT 디버거로 등록하고, `setpagerights`는 액세스 위반을 포착한 뒤 BlobRunner가 출력한 메모리 영역의 실행 권한을 복원합니다.

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>실시간으로 한 단계씩 실행하는 대신 셸코드의 시간 이동 디버깅하기

최근에 매우 실용적인 작업 흐름은 BlobRunner를 **TTD**로 기록한 다음 **Binary Ninja** / **WinDbg**에서 추적을 살펴보는 것입니다. 블롭이 자체적으로 복호화되거나, API를 동적으로 확인하거나, 수명이 짧은 여러 스테이지를 실행할 때 특히 유용합니다. **Binary Ninja 4.1**부터 TTD 지원은 더 이상 베타 수준에 그치지 않습니다. 역방향 디버깅을 수행하고 Binary Ninja에서 직접 WinDbg / TTD 작업 흐름을 간소화할 수 있습니다.<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

중요한 점은 **BlobRunner가 출력하는 할당된 기본 주소를 기록해 두고** , 추적을 재생하기 전에 셸코드 뷰를 해당 주소로 **리베이스**하는 것입니다. 또한 Microsoft는 TTD 기록을 **침습적**이라고 설명합니다. **관리자 권한으로 실행되는** 프롬프트에서 실행하고, 속도가 눈에 띄게 느려질 수 있으며, 추적 파일이 지나치게 커지지 않도록 기록 시간을 짧게 유지하세요.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>블롭에 추가 데이터가 필요한 경우 PE 래퍼를 사용하세요.

일부 셸코드는 **두 번째 블롭**, **매핑된 파일** 또는 다른 **구조화된 콘텐츠**가 메모리에 있어야 합니다. BlobRunner는 의도적으로 최소한의 기능만 제공하므로, 이런 경우에는 다음을 수행할 수 있는 **SCLauncher** 같은 실행기가 더 편리할 수 있습니다.<sup>[[2]](#references)</sup>

- 실행 전에 일시 중지,
- `INT3` 중단점 삽입,
- 메모리에 **추가 콘텐츠** 로드,
- 추가 콘텐츠를 메모리 매핑하거나,
- 일반 실행 파일을 선호하는 도구에서 더 쉽게 분석할 수 있도록 셸코드를 임시 **PE** 안에 래핑.

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

**jmp2it**, **Cutter** 에뮬레이션, **scdbg** 기반 셸코드 추적과 같은 상호 보완적인 워크플로는 [상위 셸코드 리버싱 페이지](README.md)를 참조하세요.

## <span class="translation-source-anchor" id="source-code"></span>소스 코드

[원본 코드](https://github.com/OALabs/BlobRunner)에서 수정한 부분은 x64 주소가 잘리는 것을 방지하기 위해 포인터를 출력하는 줄뿐입니다.  
컴파일하려면 **Visual Studio Code에서 C/C++ 프로젝트를 만들고, 코드를 복사해 붙여넣은 다음 빌드하세요**.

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



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Binary Ninja를 사용한 셸코드 시간 여행 디버깅](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [SCLauncher를 사용한 셸코드 분석](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
