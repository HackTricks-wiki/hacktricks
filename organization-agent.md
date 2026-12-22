# HackTricks organization guide

## Principles

- One home per mechanism; link entry points; split by task. Main owns general, Cloud provider/IAM. Preserve content; redirect deleted routes.

Paths omit `src/`; short paths use the topic subtree.

## Boundaries

- Digital Forensics is a top-level SUMMARY section; its family keeps `generic-methodologies-and-resources/basic-forensic-methodology/` paths for URL stability. Its overview routes by evidence type; acquisition, artifact inspection and Stego remain distinct.

- Board/fault/side-channel/signal → Hardware; firmware/radio distinct.
- ADB TCP/5555 → `network-services-pentesting/5555-android-debug-bridge.md`; Android `adb-commands.md` is tool reference; mDNS links to service testing.
- DNSCat: tunnel → Generic Hacking; PCAP decode → Forensics.
- Messenger receipt timing and WhatsApp prekey refills → Generic Methodologies; Privacy links there.
- SSDP/UPnP/IGD/EvilSSDP → `network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md`; methodology/AD link there.
- Rlogin/Rsh trusted-host → `network-services-pentesting/pentesting-rlogin.md`; Rexec separate.
- rusersd RPC 100002 (not port 1026) → `network-services-pentesting/pentesting-rusersd.md` under rpcbind; AFP TCP/548 → `network-services-pentesting/548-pentesting-afp.md`. Old routes redirect.
- SCMR PsExec/WinExec/SMBExec/SharpMove SCMExec → `windows-hardening/lateral-movement/psexec-and-winexec.md`; scheduler/DCOM/WMI/WinRM/RDP separate.
- Impacket Task Scheduler `atexec`/SMB `\\pipe\\atsvc` → `windows-hardening/lateral-movement/atexec.md#impacket-atexec-via-smb`; silver-ticket variants stay with AD.
- POSIX CPU timer TOCTOU/ptrace → `binary-exploitation/linux-kernel-exploitation/posix-cpu-timers-toctou-cve-2025-38352.md`; Linux links to Binary.
- AI serving → `AI/AI-Model-Tools-and-Platforms.md`; Burp MCP → Web; MCP testing → AI.
- WebRTC DTLS/ICE race DoS → `network-services-pentesting/webrtc-media-server-dtls-race-dos.md`; TURN relay distinct.
- OT safety/protocol entry → `industrial-control-systems/README.md`; refrigeration case → `industrial-control-systems/supervisory-refrigeration-controller-abuse.md`; protocol tests → Network; DDS/RTPS → `network-services-pentesting/dds-rtps-security.md`.
- Android imaging/LiME → `generic-methodologies-and-resources/basic-forensic-methodology/android-forensics.md`; Mobile owns app tests; malware separate.
- Firmware acquisition/decryption/updates/boot → `hardware-physical-access/firmware-analysis/README.md`; XFlash Carbonara and Synology PAT/SPK stay.
- Referer leakage/Referrer-Policy → `pentesting-web/referer-header-and-referrer-policy.md`; OAuth links there.
- UTF-16 script/ICO sniffing → `pentesting-web/xs-search/README.md#content-sniffing-leaks-utf-16-scripts-and-ico-image-widths`; XSSI/headers/exfiltration link there.
- XSS exfiltration script → `pentesting-web/xss-cross-site-scripting/xss-information-exfiltration-payload.md`.
- Blockchain → top-level Blockchain; Bitcoin P2P stays in Network, DApp tests in Web, cryptocurrency privacy in Privacy.
- Editor execution (VSIX, MSBuild) → `desktop-application-security/`; Electron webview escapes stay Electron; OS plugin/DLL hijacking stays Windows.
- Electron renderer/IPC → `desktop-application-security/electron-desktop-apps/README.md`; updater/ASAR separate; OS injection stays with OS.
- VM guest surfaces → `binary-exploitation/vm-escape-and-hypervisor-exploitation.md`; Slirp allocator stays in `libc-heap/`.
- Web APIs → `pentesting-web/web-api-pentesting.md`; Swagger/WSDL children; GraphQL/Firebase siblings; Cloud owns provider APIs.
- Firebase RTDB rules/REST → `pentesting-web/firebase-realtime-database.md` under Web APIs; buckets stay Cloud.
- Go `ServeMux` `CONNECT` mismatch → Web 401/403 bypasses; RDPexec → Network RDP; Python `venv`/wheels → Generic Python basics. Link to their canonical headings.
- 401/403 bypasses → `pentesting-web/403-and-401-bypasses.md`; other HTTP behavior → `pentesting-web/special-http-headers.md`.
- PHP temp-upload LFI crash → `pentesting-web/file-inclusion/lfi2rce-via-temp-file-uploads.md#segmentation-fault-variant-on-php-70-and-72`; LFI variants distinct.
- Chosen-input MD5/`0e` → `crypto/hashes/README.md#chosen-input-md5-hash-searches`; PHP type juggling → `network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling`. Distinct.
- AI fuzzing/PoV/patching → AI-assisted fuzzing; review → AI-assisted source review.
- Keras `.keras`/HDF5 deserialization, Lambda/gadgets, pickle allowlisting → `AI/keras-model-deserialization-rce-and-gadget-hunting.md`; AI Models RCE is the overview. Python/Linux sudo link to the deep dive.
- WSGI/uWSGI, Zabbix, CCTV → Network 80/443.
- Python expression probe → `generic-methodologies-and-resources/python/bypass-python-sandboxes/README.md#python-expression-evaluation-probe`; web links there.
- Remote MCP → `AI/AI-MCP-Servers.md#remote-mcp-server-testing-workflow`; local → Phishing.
- eSIM/eUICC, Java Card and OTA/APDU → `mobile-pentesting/esim-javacard-exploitation.md`; modem/IMS stays in `android-app-pentesting/baseband-and-soc-isolation-exploitation.md`.
- Android CA/proxy → `android-app-pentesting/install-burp-certificate.md`; user-CA trust → `make-apk-accept-ca-certificate.md`; pinning → `android-anti-instrumentation-and-ssl-pinning-bypass.md`.
- Rooting-framework manager auth bypass → `mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md`; Linux links there; kernel exploits stay Binary.
- vManage local ConfD/REST/import → `network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md`; UDP/12346 separate.
- Under `macos-hardening/macos-security-and-privilege-escalation/`: AppleDouble/ACL quarantine → `macos-security-protections/macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md` (FS Tricks/Gatekeeper link; other Gatekeeper variants stay); interpreter startup → `macos-proces-abuse/macos-interpreter-startup-file-injection.md` (shell/Python/PowerShell separate).
- MIFARE Classic balance tampering → `hardware-physical-access/radio-hacking/pentesting-rfid.md#mifare-classic-offline-stored-value-tampering-broken-crypto1`; Proxmark is tool reference.
- Flipper iButton actions → `hardware-physical-access/radio-hacking/flipper-zero/fz-ibutton.md`; `radio-hacking/ibutton.md` owns 1-Wire background. Hub links both directly.
- PostgreSQL `lo_import`/`dblink_connect` exfiltration → `pentesting-web/sql-injection/postgresql-injection/README.md`; other dblink tasks remain separate.
- Legacy PHP `safe_mode` command-path, `fopen`, `proc_open` → `network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/legacy-php-safe-mode-bypasses.md`; Perl extension separate.
- Apache `mod_cgi` handler → `network-services-pentesting/pentesting-web/cgi.md`; PHP `disable_functions` links there; not Shellshock.
- PHP `pcntl_exec` → `network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md#pcntl_exec-command-execution-with-disabled-functions`.
- CSS `@import` → CSS injection; LESS distinct.
- PHAR metadata injection → `pentesting-web/deserialization/phar-deserialization.md`; File Inclusion retains distinct code-include example and links there.
- Format-string arbitrary-write `FmtStr` template → `binary-exploitation/format-strings/README.md#pwntools-template`; arbitrary-read examples stay separate.
- Rails `_json` collision → `pentesting-web/parameter-pollution.md#ruby-on-rails-_json-parameter-pollution`, not deserialization; retain version/JSON example.
- Adobe Reader PDF-upload XXE/SOP → `pentesting-web/file-upload/README.md#pdf-upload-adobe-reader-xxe-and-same-origin-policy-bypass`.
- FTP bounce scan → `network-services-pentesting/pentesting-ftp/ftp-bounce-attack.md`; relay → `ftp-bounce-protocol-relay.md`.
- Office VBA/UserForms → `generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms`; Revit → Binary.
- AD CS overview/enrollment/PKINIT/Schannel/hardening → `windows-hardening/active-directory-methodology/ad-certificates.md`; ESC exploits in siblings.
- Cross-surface tools → `generic-methodologies-and-resources/third-party-tools-and-resources.md`.
- SQLMap flags/`--eval`/tamper → `pentesting-web/sql-injection/sqlmap.md`; stored-payload workflow → `sqlmap/second-order-injection-sqlmap.md`.
- Disk/media analysis → Forensics; hidden-data triage → `stego/workflow/README.md`; audio extraction → `stego/audio/README.md`.
- Unsorted-bin `global_max_fast` → `binary-exploitation/libc-heap/unsorted-bin-attack.md`; fastbin `__free_hook` PoCs → `binary-exploitation/arbitrary-write-2-exec/aw2exec-__malloc_hook.md`. Distinct cases.
- UDP RPC/Anno 1404 file transfer → `network-services-pentesting/custom-udp-rpc-file-transfer.md`; not HTTP. Asset relocation stays Binary.
- Cross-language SAST/C++ review → Generic code-review tools; web/AI link there.
- Forward shell over existing RCE (outbound blocked) → `generic-hacking/forward-shells-over-rce.md`; reverse-shell pages link there. Not connect-back or TTY upgrade.
- Deserialization → `pentesting-web/deserialization/README.md`: surface-first links; SUMMARY groups by language. JSF ViewState and ASP.NET `__VIEWSTATE` remain distinct.

## Lookup terms

- Cookie-bomb → Cookies; `onerror` → XS-Leaks; SS-Leaks → Dangling Markup.
- `tel` URI `ext`/OTP delivery-rate keys → `pentesting-web/phone-number-injections.md#otp-rate-limit-bypass`; registration, MFA and rate-limit pages link directly.
- JSP `getContextPath()` XSS → `pentesting-web/xss-cross-site-scripting/README.md#jsp-context-path-resource-url-manipulation`; 80/443 and Tomcat link there.

## Deferred

- Audit Network 80/443, SMB WMI/DCOM, macOS auto-start before splitting.
- Windows Security Controls duplicate: union details/citations before deletion.
