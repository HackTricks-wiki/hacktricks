# <span class="translation-source-anchor" id="blobrunner"></span>ब्लॉबरनर

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner) एक छोटा Windows **डिबगिंग के लिए शेलकोड लोडर** है: यह RWX मेमोरी आवंटित करता है, ब्लॉब कॉपी करता है, बेस एड्रेस / एंट्री पॉइंट प्रिंट करता है और वहाँ निष्पादन शुरू करता है। यह तब काम आता है, जब सैंपल **रॉ शेलकोड**, **मैलवेयर से निकाला गया डिक्रिप्टेड स्टेज**, या ऐसा **पोज़िशन-इंडिपेंडेंट ब्लॉब** हो जिसमें PE हेडर न हो।

नीचे दिया गया स्निपेट मूल विचार को बनाए रखता है, लेकिन **प्रिंट किए गए पॉइंटर के लिए `%p` का उपयोग करता है** , ताकि x64 बिल्ड में पते कटें नहीं, जब आप डिबगर अटैच करने या अपने RE टूल में ब्लॉब को रीबेस करने की कोशिश कर रहे हों।

## <span class="translation-source-anchor" id="build"></span>बनाएँ

मूल प्रोजेक्ट को बिल्ड करने का सबसे आसान तरीका **Visual Studio Developer Command Prompt** से है:

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

आप कोड को एक छोटे Visual Studio / VS Code C प्रोजेक्ट में भी पेस्ट करके वहीं कंपाइल कर सकते हैं।

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>उपयोग के उपयोगी तरीके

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

- **x86** में, BlobRunner रुकता है और फिर ब्लॉब के एंट्री पॉइंट पर सीधे जंप करता है।
- **x64** में, यह एक **निलंबित थ्रेड** बनाता है, ताकि निष्पादन फिर से शुरू करने से पहले आप थ्रेड के स्टार्ट एड्रेस पर ब्रेक लगा सकें।
- `--offset` तब विशेष रूप से उपयोगी है, जब डंप किए गए ब्लॉब की शुरुआत में **डिकोडर / अनपैकिंग स्टब** हो और आपको असली एंट्री पॉइंट पहले से पता हो।

## <span class="translation-source-anchor" id="practical-notes"></span>व्यावहारिक टिप्पणियाँ

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>x64 लैब में प्रिंट किए गए पतों को ठीक करें

पुराना BlobRunner कोड `(int)(size_t)lpvBase` जैसे कास्ट और `%08x` / `%016x` के ज़रिए पते प्रिंट करता है। 64-बिट वर्कफ़्लो में इससे पॉइंटर का ऊपरी आधा हिस्सा कट सकता है और रीबेसिंग / ब्रेकपॉइंट लगाना झंझटभरा हो सकता है। नीचे दिया गया स्निपेट सीधे **`%p`** मान प्रिंट करके इसे ठीक कर देता है।

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>`--jit` पहली इंस्ट्रक्शन पर ब्रेकपॉइंट के लिए उपयोगी है

`--jit` शेलकोड के पहले बाइट से निष्पादन की अनुमति हटाता है और ब्लॉब का निष्पादन शुरू होने पर Windows को **एक्सेस वायलेशन** उठाने देता है। यह तब उपयोगी है, जब आप मैन्युअल रूप से अटैच करने की जल्दबाज़ी करने के बजाय **कॉन्फ़िगर किए गए JIT डिबगर** (उदाहरण के लिए x64dbg) से निष्पादन की पहली कोशिश पकड़ना चाहते हों। डिबगर के ब्रेक करने के बाद, निष्पादन की अनुमति बहाल करें और आगे बढ़ें।

**x64dbg** में एक व्यावहारिक तरीका है:

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

पहले दो कमांड x64dbg को JIT डिबगर के रूप में रजिस्टर करते हैं, और `setpagerights` एक्सेस वायलेशन पकड़े जाने के बाद BlobRunner द्वारा प्रिंट किए गए क्षेत्र पर निष्पादन की अनुमति बहाल करता है।

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>शेलकोड को लाइव स्टेप-बाय-स्टेप चलाने के बजाय समय में पीछे जाकर देखें

हाल का एक बेहद व्यावहारिक वर्कफ़्लो यह है कि BlobRunner को **TTD** के तहत रिकॉर्ड करें और फिर ट्रेस को **Binary Ninja** / **WinDbg** में देखें। यह तब बहुत उपयोगी है, जब ब्लॉब खुद को डिक्रिप्ट करता हो, API को गतिशील रूप से रिज़ॉल्व करता हो, या कई छोटे समय तक चलने वाले स्टेज चलाता हो। **Binary Ninja 4.1** से, TTD सपोर्ट अब सिर्फ़ बीटा स्तर का नहीं रहा: यह रिवर्स-डिबगिंग चला सकता है और Binary Ninja से ही WinDbg / TTD वर्कफ़्लो को आसान बना सकता है।<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

महत्वपूर्ण बात यह है कि **BlobRunner द्वारा प्रिंट किया गया आवंटित बेस पता नोट करें** और फिर ट्रेस को दोबारा चलाने से पहले शेलकोड दृश्य को उस पते पर **रीबेस** करें। यह भी ध्यान दें कि Microsoft, TTD रिकॉर्डिंग को **इनवेसिव** बताता है: इसे **एलिवेटेड** प्रॉम्प्ट से चलाएँ, उल्लेखनीय धीमेपन की अपेक्षा रखें, और विशाल ट्रेस फ़ाइलों से बचने के लिए रिकॉर्डिंग की अवधि कम रखें।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>यदि ब्लॉब के साथ अतिरिक्त डेटा की ज़रूरत हो, तो इसके बजाय PE रैपर का उपयोग करें

कुछ शेलकोड को मेमोरी में मौजूद **दूसरे ब्लॉब**, **मैप की गई फ़ाइल**, या किसी अन्य **संरचित सामग्री** की अपेक्षा होती है। BlobRunner जानबूझकर न्यूनतम रखा गया है, इसलिए ऐसे मामलों में **SCLauncher** जैसा रनर अधिक सुविधाजनक हो सकता है, क्योंकि यह ये काम कर सकता है:<sup>[[2]](#references)</sup>

- एक्ज़ीक्यूशन से पहले रुकना,
- `INT3` ब्रेकपॉइंट डालना,
- मेमोरी में **अतिरिक्त सामग्री** लोड करना,
- उस अतिरिक्त सामग्री को मेमोरी-मैप करना, या
- सामान्य एक्ज़ीक्यूटेबल पसंद करने वाले टूलों में आसान विश्लेषण के लिए शेलकोड को अस्थायी **PE** के भीतर लपेटना।

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

**jmp2it**, **Cutter** इम्यूलेशन, या **scdbg**-आधारित शेलकोड ट्रेसिंग जैसे पूरक वर्कफ़्लो के लिए, [मूल शेलकोड रिवर्सिंग पृष्ठ](README.md) देखें।

## <span class="translation-source-anchor" id="source-code"></span>सोर्स कोड

[मूल कोड](https://github.com/OALabs/BlobRunner) में केवल पॉइंटर प्रिंट करने वाली पंक्तियाँ बदली गई हैं, ताकि x64 पते ट्रंकेट न हों।  
इसे कंपाइल करने के लिए बस **Visual Studio Code में C/C++ प्रोजेक्ट बनाएँ, कोड कॉपी करके पेस्ट करें और बिल्ड करें**।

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



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Binary Ninja के साथ टाइम ट्रैवल डिबगिंग द्वारा शेलकोड](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [SCLauncher के साथ शेलकोड का विश्लेषण](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
