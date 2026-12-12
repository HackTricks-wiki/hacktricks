# HackTricks organization guide

## Principles

- One home per mechanism; link entry points; split by task.
- Main owns general techniques; Cloud provider/IAM; use public URLs.
- Preserve unique content before deletion; redirect old whole-page routes.

## Canonical boundaries

- Board/fault/side-channel/signal → Hardware; firmware/radio distinct.
- ADB TCP/5555 → `src/network-services-pentesting/5555-android-debug-bridge.md`; Android `adb-commands.md` is tool reference; mDNS links to service testing.
- DNSCat: tunnel → Generic Hacking; plain PCAP decode → Forensics.
- Messenger receipt timing and WhatsApp prekey refills are sibling mechanisms in Generic Methodologies, linked from Privacy communications.
- SSDP/UPnP/IGD/EvilSSDP → `src/network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md`; methodology/AD link there.
- Rlogin/Rsh trusted-host → `src/network-services-pentesting/pentesting-rlogin.md`; Rexec separate.
- SCMR PsExec/WinExec/SMBExec/SCMExec/SharpMove → `src/windows-hardening/lateral-movement/psexec-and-winexec.md`; scheduler/DCOM/WMI/WinRM/RDP separate.
- POSIX CPU timer TOCTOU/ptrace → `src/binary-exploitation/linux-kernel-exploitation/posix-cpu-timers-toctou-cve-2025-38352.md`; Linux links to Binary.
- AI serving → `src/AI/AI-Model-Tools-and-Platforms.md`; Burp MCP → Web; MCP testing → AI.
- WebRTC DTLS/ICE race DoS → `src/network-services-pentesting/webrtc-media-server-dtls-race-dos.md`; TURN relay distinct.
- OT safety → `src/industrial-control-systems/README.md`; Modbus → `src/network-services-pentesting/pentesting-modbus.md`; OPC UA/BACnet in Network.
- Android imaging/LiME → `src/generic-methodologies-and-resources/basic-forensic-methodology/android-forensics.md`; Mobile owns app tests; malware separate.
- Firmware acquisition/decryption/updates/boot → `src/hardware-physical-access/firmware-analysis/README.md`; XFlash Carbonara and Synology PAT/SPK stay.
- Referer leakage/Referrer-Policy → `src/pentesting-web/referer-header-and-referrer-policy.md`; OAuth links there.
- UTF-16 script/ICO sniffing → `src/pentesting-web/xs-search/README.md#content-sniffing-leaks-utf-16-scripts-and-ico-image-widths`; XSSI/headers/exfiltration link there.
- XSS exfiltration script → `src/pentesting-web/xss-cross-site-scripting/xss-information-exfiltration-payload.md`.
- Blockchain → top-level Blockchain; Bitcoin P2P stays in Network, DApp tests in Web, cryptocurrency privacy in Privacy.
- Editor execution (VSIX, MSBuild) → `src/desktop-application-security/`; Electron webview escapes stay Electron; OS plugin/DLL hijacking stays Windows.
- Electron renderer/IPC → `src/desktop-application-security/electron-desktop-apps/README.md`; updater/ASAR separate; OS injection stays with OS.
- VM guest surfaces → `src/binary-exploitation/vm-escape-and-hypervisor-exploitation.md`; Slirp allocator stays in `libc-heap/`.
- Web APIs → `src/pentesting-web/web-api-pentesting.md`; Swagger/WSDL children; GraphQL/Firebase siblings; Cloud owns provider APIs.
- Firebase RTDB rules/REST → `src/pentesting-web/firebase-realtime-database.md` under Web APIs; buckets stay Cloud.
- Go `ServeMux` `CONNECT` mismatch → `src/pentesting-web/403-and-401-bypasses.md#go-nethttp-servemux-connect-path-canonicalization`; web/TiDB link there.
- RDPexec → `src/network-services-pentesting/pentesting-rdp.md#remote-command-execution-with-an-authenticated-rdp-session`.
- Python `venv`/wheels → `src/generic-methodologies-and-resources/python/basic-python.md#virtual-environments-and-wheel-builds-venv`.
- 401/403 bypasses → `src/pentesting-web/403-and-401-bypasses.md`; other HTTP behavior → `src/pentesting-web/special-http-headers.md`.
- PHP temp-upload LFI crash → `src/pentesting-web/file-inclusion/lfi2rce-via-temp-file-uploads.md#segmentation-fault-variant-on-php-70-and-72`; LFI variants distinct.
- Chosen-input MD5/`0e` → `src/crypto/hashes/README.md#chosen-input-md5-hash-searches`; PHP type juggling → `network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling`. Distinct.
- AI fuzzing/PoV/patching → `src/AI/AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md`; review → `src/AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md`.
- Keras `.keras`/HDF5 deserialization, Lambda/gadgets, pickle allowlisting → `src/AI/keras-model-deserialization-rce-and-gadget-hunting.md`; AI Models RCE is the overview. Python/Linux sudo link to the deep dive.
- WSGI/uWSGI, Zabbix, CCTV → Network 80/443.
- Python expression probe → `src/generic-methodologies-and-resources/python/bypass-python-sandboxes/README.md#python-expression-evaluation-probe`; web links there.
- Remote MCP → `src/AI/AI-MCP-Servers.md#remote-mcp-server-testing-workflow`; local CLI delivery → Phishing Methodology.
- eSIM/eUICC, Java Card and OTA/APDU → `src/mobile-pentesting/esim-javacard-exploitation.md`; modem/IMS stays in `android-app-pentesting/baseband-and-soc-isolation-exploitation.md`.
- Android interception: CA/proxy → `src/mobile-pentesting/android-app-pentesting/install-burp-certificate.md`; user-CA trust → `make-apk-accept-ca-certificate.md`; pinning → `android-anti-instrumentation-and-ssl-pinning-bypass.md`.
- Rooting-framework manager auth bypass → `src/mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md`; Linux links there; kernel exploits stay Binary.
- vManage local ConfD/REST/import → `src/network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md`; UDP/12346 separate.
- macOS AppleDouble/ACL quarantine → `src/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md`; FS Tricks/Gatekeeper link; Gatekeeper keeps other variants.
- macOS PHP/Lua/Julia/Octave/R/Ruby/Erlang startup → `src/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-interpreter-startup-file-injection.md`; shell/Python/PowerShell separate.
- MIFARE Classic balance tampering → `src/hardware-physical-access/radio-hacking/pentesting-rfid.md#mifare-classic-offline-stored-value-tampering-broken-crypto1`; Proxmark is tool reference.
- Flipper iButton actions → `src/hardware-physical-access/radio-hacking/flipper-zero/fz-ibutton.md`; `radio-hacking/ibutton.md` owns 1-Wire background. Hub links both directly.
- PostgreSQL `lo_import`/`dblink_connect` exfiltration → `src/pentesting-web/sql-injection/postgresql-injection/README.md`; other dblink tasks remain separate.
- Legacy PHP `safe_mode` Windows command-path, `fopen`, Linux `proc_open` → `src/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/legacy-php-safe-mode-bypasses.md`; Perl extension stays separate.
- Apache `mod_cgi` handler → `src/network-services-pentesting/pentesting-web/cgi.md`; PHP `disable_functions` links there; not Shellshock.
- PHP `pcntl_exec` → `src/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md#pcntl_exec-command-execution-with-disabled-functions`.
- CSS `@import` → CSS injection; LESS distinct.
- PHAR metadata injection → `src/pentesting-web/deserialization/phar-deserialization.md`; File Inclusion retains distinct code-include example and links there.
- Format-string arbitrary-write `FmtStr` template → `src/binary-exploitation/format-strings/README.md#pwntools-template`; arbitrary-read examples stay separate.
- Rails `_json` collision → `src/pentesting-web/parameter-pollution.md#ruby-on-rails-_json-parameter-pollution`, not deserialization; retain version/JSON example.
- Adobe Reader PDF-upload XXE/SOP → `src/pentesting-web/file-upload/README.md#pdf-upload-adobe-reader-xxe-and-same-origin-policy-bypass`.
- FTP bounce scan → `src/network-services-pentesting/pentesting-ftp/ftp-bounce-attack.md`; relay → `ftp-bounce-protocol-relay.md`.
- Office VBA/UserForms → `src/generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms`; Revit → Binary.
- AD CS overview/enrollment/PKINIT/Schannel/hardening → `src/windows-hardening/active-directory-methodology/ad-certificates.md`; ESC exploitation/theft/persistence in siblings.
- Cross-surface tools → `src/generic-methodologies-and-resources/third-party-tools-and-resources.md`.
- SQLMap flags/`--eval`/tamper → `src/pentesting-web/sql-injection/sqlmap.md`; stored-payload workflow → `sqlmap/second-order-injection-sqlmap.md`.
- Disk carving → Forensics; recovered-file hidden-data triage → `src/stego/workflow/README.md`; audio → `src/stego/audio/README.md`. Link by artifact; forensic video remains.
- Unsorted-bin `global_max_fast` → `src/binary-exploitation/libc-heap/unsorted-bin-attack.md`; fastbin `__free_hook` PoCs → `src/binary-exploitation/arbitrary-write-2-exec/aw2exec-__malloc_hook.md`. Distinct cases.
- UDP RPC/Anno 1404 file transfer → `src/network-services-pentesting/custom-udp-rpc-file-transfer.md`; not HTTP. Asset relocation stays Binary.
- Cross-language SAST/C++ review → `src/generic-methodologies-and-resources/code-review-tools.md`; web/AI link there.

- Deserialization → `src/pentesting-web/deserialization/README.md`: surface-first links; SUMMARY groups by language. JSF ViewState and ASP.NET `__VIEWSTATE` remain distinct.

## Lookup terms

- Cookie-bomb → Cookies; `onerror` → XS-Leaks; SS-Leaks → Dangling Markup.
- `tel` URI `ext`/OTP delivery-rate keys → `src/pentesting-web/phone-number-injections.md#otp-rate-limit-bypass`; registration, MFA and rate-limit pages link directly.
- JSP `getContextPath()` XSS → `src/pentesting-web/xss-cross-site-scripting/README.md#jsp-context-path-resource-url-manipulation`; 80/443 and Tomcat link there.

## Deferred

- Audit mixed `network-services-pentesting/pentesting-web/` by task.
- Union-audit Blockchain/Privacy cryptocurrency.
- Union-audit Windows AppLocker/EFS/gMSA/LAPS/CLM before merges.
