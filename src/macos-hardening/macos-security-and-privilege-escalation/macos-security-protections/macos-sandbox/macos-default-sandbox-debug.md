# Debugging der standardmäßigen macOS-Sandbox

{{#include ../../../../banners/hacktricks-training.md}}

Diese Seite erstellt einen kleinen Befehlsstarter und signiert ihn mit dem macOS App Sandbox entitlement. Mit `system()` gestartete Befehle übernehmen die Sandbox-Einschränkungen der App. Dies ist daher nützlich, um das Verhalten innerhalb einer Sandbox zu testen; es handelt sich nicht um einen sandbox escape.<sup>[[1]](#references)</sup>

1. Kompiliere die Anwendung:
```objectivec:main.m
#include <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        while (1) {
            char input[512];

            printf("Enter command to run (or 'exit' to quit): ");
            if (fgets(input, sizeof(input), stdin) == NULL) {
                break;
            }

            // Remove the trailing newline.
            size_t len = strlen(input);
            if (len > 0 && input[len - 1] == '\n') {
                input[len - 1] = '\0';
            }

            if (strcmp(input, "exit") == 0) {
                break;
            }

            system(input);
        }
    }
    return 0;
}
```
Kompiliere es mit:
```bash
clang -framework Foundation -o SandboxedShellApp main.m
```
2. Erstelle das `.app`-Bundle:
```bash
mkdir -p SandboxedShellApp.app/Contents/MacOS
mv SandboxedShellApp SandboxedShellApp.app/Contents/MacOS/

cat << EOF > SandboxedShellApp.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.SandboxedShellApp</string>
    <key>CFBundleName</key>
    <string>SandboxedShellApp</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleExecutable</key>
    <string>SandboxedShellApp</string>
</dict>
</plist>
EOF
```
3. Definieren Sie die Entitlements. Die zweite Variante gewährt außerdem Lese-/Schreibzugriff auf den Downloads-Ordner des Benutzers.<sup>[[2]](#references)</sup>

{{#tabs}}
{{#tab name="sandbox"}}
```bash
cat << EOF > entitlements.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
</dict>
</plist>
EOF
```
{{#endtab}}

{{#tab name="sandbox + downloads"}}
```bash
cat << EOF > entitlements.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.security.files.downloads.read-write</key>
    <true/>
</dict>
</plist>
EOF
```
{{#endtab}}
{{#endtabs}}

4. Signieren Sie die App mit einer im Schlüsselbund verfügbaren Signaturidentität und führen Sie sie anschließend aus. Beim manuellen Signieren bettet `codesign --entitlements` die Entitlement-Property-List in die Signatur der App ein.<sup>[[1]](#references)</sup>
```bash
codesign --entitlements entitlements.plist -s "YourIdentity" SandboxedShellApp.app
./SandboxedShellApp.app/Contents/MacOS/SandboxedShellApp

# Remove the signature if it is no longer needed.
codesign --remove-signature SandboxedShellApp.app
```
## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple Code Signing Guide: Entitlements für Sandboxing manuell hinzufügen](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html#//apple_ref/doc/uid/TP40005929-CH4-SW31)
- [2] [Apple: `com.apple.security.files.downloads.read-write`-Berechtigung](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.files.downloads.read-write)

{{#include ../../../../banners/hacktricks-training.md}}
