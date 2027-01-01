# HackTricks organization guide

## Principles

- One home per mechanism; link entry points; split by task. Main: general; Cloud: provider/IAM. Preserve content/routes.

Paths omit src/; shorthand is topic-relative. Prefixes: Network/ = network-services-pentesting/, Web/ = pentesting-web/ (also inside Network/).

## Boundaries

- Forensics: top-level SUMMARY; stable generic-methodologies-and-resources/basic-forensic-methodology/ paths. Route by evidence; separate acquisition/artifacts/Stego.
- Linux logs/journals/audit/history/usbrip → Forensics linux-log-analysis.md; acquisition/filesystems/traces/eBPF → linux-forensics.md#choose-by-evidence-or-task. Linux links in; keep journal filter/offline variants.
- Forensics EVTX/event IDs → windows-forensics/windows-event-logs.md; disk/app/hives → windows-forensics/README.md; thumbnails/registry peer Emails.
- RAM entry → Forensics memory-dump-analysis/README.md#choose-by-evidence-or-task; keep acquisition platform-specific and system/process/heap distinctions.

- Board/fault/side-channel/signal → Hardware; firmware/radio distinct.
- JTAG/TAP/boundary scan/SWD → Hardware hardware-hacking/jtag.md; README: interfaces only. SWO/ETM → arm-coresight-instruction-tracing.md: distinct trace-capture task.
- ADB TCP/5555 → Network/5555-android-debug-bridge.md; Android adb-commands.md: tool reference; mDNS links in.
- DNSCat: tunnel → Generic Hacking; PCAP → Forensics.
- Messenger receipt timing and WhatsApp prekey refills → Generic Methodologies; Privacy links there.
- SSDP/UPnP/IGD/EvilSSDP → Network/1900-udp-ssdp-upnp-spoofing.md; methodology/AD link there.
- Rlogin/Rsh trusted-host → Network/pentesting-rlogin.md; Rexec distinct.
- rusersd RPC 100002 (not 1026) → Network/pentesting-rusersd.md under rpcbind; AFP TCP/548 → Network/548-pentesting-afp.md. Old routes redirect.
- SCMR PsExec/WinExec/SMBExec/SharpMove SCMExec → windows-hardening/lateral-movement/psexec-and-winexec.md; scheduler/DCOM/WMI/WinRM/RDP separate.
- Task Scheduler atexec/SMB \\pipe\\atsvc → windows-hardening/lateral-movement/atexec.md#impacket-atexec-via-smb; silver-ticket variants stay with AD.
- Windows kernel primitives/token theft/MDL double-fetch/DKOM/NPFS → binary-exploitation/windows-kernel-exploitation/README.md + siblings; pathname races/access checks → Windows LPE; userland labs separate.
- POSIX CPU timer TOCTOU/ptrace → binary-exploitation/linux-kernel-exploitation/posix-cpu-timers-toctou-cve-2025-38352.md; Linux links to Binary.
- AI catalog → AI/AI-Model-Tools-and-Platforms.md; hardening → AI/AI-Self-Hosted-LLM-Inference-Hardening.md (deployment ≠ taxonomy/testing). Burp MCP → Web; MCP tests → AI.
- WebRTC DTLS/ICE race DoS → Network/webrtc-media-server-dtls-race-dos.md; TURN relay distinct.
- OT safety → industrial-control-systems/README.md; refrigeration → its supervisory-refrigeration-controller-abuse.md; protocol tests → Network; DDS/RTPS → Network/dds-rtps-security.md.
- Android imaging/LiME → Forensics android-forensics.md; Mobile owns app tests; malware separate.
- Firmware acquisition/decryption/updates/boot → hardware-physical-access/firmware-analysis/README.md; retain XFlash Carbonara/Synology PAT/SPK.
- Referer leakage/Referrer-Policy → Web/referer-header-and-referrer-policy.md; OAuth links there.
- UTF-16 script/ICO sniffing → Web/xs-search/README.md#content-sniffing-leaks-utf-16-scripts-and-ico-image-widths; XSSI/headers/exfiltration link there.
- XSS exfiltration script → Web/xss-cross-site-scripting/xss-information-exfiltration-payload.md.
- Blockchain → top-level Blockchain; Bitcoin P2P stays in Network, DApp tests in Web, cryptocurrency privacy in Privacy.
- VSIX/MSBuild editor execution → desktop-application-security/; Electron webviews stay Electron; OS plugin/DLL hijacking stays Windows.
- Electron renderer/IPC → desktop-application-security/electron-desktop-apps/README.md; updater/ASAR separate; OS injection stays with OS.
- VM guest surfaces → binary-exploitation/vm-escape-and-hypervisor-exploitation.md; Slirp allocator stays in libc-heap/.
- Web APIs → Web/web-api-pentesting.md; Swagger/WSDL children; GraphQL/Firebase siblings; Cloud owns provider APIs.
- Firebase RTDB rules/REST → Web/firebase-realtime-database.md under Web APIs; buckets stay Cloud.
- Go ServeMux CONNECT → Web 401/403; RDPexec → Network RDP; venv/wheels → Python basics. Link headings.
- 401/403 bypasses → Web/403-and-401-bypasses.md; other HTTP behavior → Web/special-http-headers.md.
- PHP temp-upload LFI crash → Web/file-inclusion/lfi2rce-via-temp-file-uploads.md#segmentation-fault-variant-on-php-70-and-72; LFI variants distinct.
- Chosen-input MD5/0e → crypto/hashes/README.md#chosen-input-md5-hash-searches; PHP type juggling → Network/Web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling. Distinct.
- AI fuzzing/PoV/patching → AI-assisted fuzzing; review → AI-assisted source review.
- Keras/HDF5/Lambda gadgets/pickle allowlists → AI/keras-model-deserialization-rce-and-gadget-hunting.md; linked from Models RCE/Python/Linux sudo.
- WSGI/uWSGI, Zabbix, CCTV → Network 80/443.
- Python expression probe → generic-methodologies-and-resources/python/bypass-python-sandboxes/README.md#python-expression-evaluation-probe; web links there.
- Remote MCP → AI/AI-MCP-Servers.md#remote-mcp-server-testing-workflow; local → Phishing.
- eSIM/eUICC, Java Card and OTA/APDU → mobile-pentesting/esim-javacard-exploitation.md; modem/IMS stays in android-app-pentesting/baseband-and-soc-isolation-exploitation.md.
- Android CA/proxy → android-app-pentesting/install-burp-certificate.md; user-CA trust → make-apk-accept-ca-certificate.md; pinning → android-anti-instrumentation-and-ssl-pinning-bypass.md.
- Android manager auth bypass → Mobile android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md; Linux links here; kernel exploits stay Binary.
- vManage local ConfD/REST/import → Network/cisco-sd-wan-manager-local-privilege-escalation.md; UDP/12346 separate.
- macOS: AppleDouble/ACL → macos-security-protections/macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md (FS Tricks/Gatekeeper link; keep variants). Interpreter startup → macos-proces-abuse/macos-interpreter-startup-file-injection.md; shell/Python/PowerShell separate.
- MIFARE Classic balance tampering → hardware-physical-access/radio-hacking/pentesting-rfid.md#mifare-classic-offline-stored-value-tampering-broken-crypto1; Proxmark is tool reference.
- Flipper iButton → hardware-physical-access/radio-hacking/flipper-zero/fz-ibutton.md; radio-hacking/ibutton.md: 1-Wire background. Hub links both.
- PostgreSQL lo_import/dblink_connect exfiltration → Web/sql-injection/postgresql-injection/README.md; other dblink tasks remain separate.
- Network PHP php-useful-functions-disable_functions-open_basedir-bypass/: safe_mode command-path/fopen/proc_open → legacy-php-safe-mode-bypasses.md; pcntl_exec → README.md#pcntl_exec-command-execution-with-disabled-functions; Perl separate.
- Apache mod_cgi handler → Network/Web/cgi.md; PHP disable_functions links there; not Shellshock.
- CSS @import → CSS injection; LESS distinct.
- PHAR metadata injection → Web/deserialization/phar-deserialization.md; File Inclusion retains distinct code-include example and links there.
- Format-string FmtStr arbitrary-write template → binary-exploitation/format-strings/README.md#pwntools-template; reads stay separate.
- Rails _json collision → Web/parameter-pollution.md#ruby-on-rails-_json-parameter-pollution, not deserialization; retain version/JSON example.
- Adobe Reader PDF-upload XXE/SOP → Web/file-upload/README.md#pdf-upload-adobe-reader-xxe-and-same-origin-policy-bypass.
- FTP bounce scan → Network/pentesting-ftp/ftp-bounce-attack.md; relay → ftp-bounce-protocol-relay.md.
- Office VBA/UserForms → Forensics specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms; Revit → Binary.
- AD CS overview/enrollment/PKINIT/Schannel/hardening → windows-hardening/active-directory-methodology/ad-certificates.md; ESC: siblings.
- Cross-surface tools → generic-methodologies-and-resources/third-party-tools-and-resources.md.
- SQLMap flags/--eval/tamper → Web/sql-injection/sqlmap.md; stored-payload workflow → sqlmap/second-order-injection-sqlmap.md.
- Disk/media analysis → Forensics; hidden-data triage → stego/workflow/README.md; audio extraction → stego/audio/README.md.
- Forensics Zeek/RITA logs → network-log-analysis.md; captures → pcap-inspection/README.md. SUMMARY peers by evidence; keep log examples together.
- Live iptables/Suricata → linux-hardening/network-information/iptables-and-suricata.md; offline PCAP → Forensics. Keep NFQUEUE/signatures together; commands link to baseline rules.
- Forensics file-integrity-monitoring.md: live FIM/baselines ≠ Docker snapshots. Cross-link.
- Unsorted-bin global_max_fast → binary-exploitation/libc-heap/unsorted-bin-attack.md; fastbin __free_hook PoCs → binary-exploitation/arbitrary-write-2-exec/aw2exec-__malloc_hook.md. Distinct cases.
- UDP RPC/Anno 1404 → Network/custom-udp-rpc-file-transfer.md, not HTTP; asset relocation → Binary.
- SAST/C++ → Generic code-review tools; Web/AI link in.
- Forward shell over RCE (outbound blocked) → generic-hacking/forward-shells-over-rce.md; reverse-shells link in. Not connect-back or TTY upgrade.
- Deserialization → Web/deserialization/README.md: surface-first; SUMMARY by language; JSF ≠ ASP.NET ViewState.

## Lookup terms

- Cookie-bomb → Cookies; onerror → XS-Leaks; SS-Leaks → Dangling Markup.
- tel URI ext/OTP delivery-rate keys → Web/phone-number-injections.md#otp-rate-limit-bypass; registration/MFA/rate-limit link directly.
- JSP getContextPath() XSS → Web/xss-cross-site-scripting/README.md#jsp-context-path-resource-url-manipulation; 80/443 and Tomcat link there.

## Deferred

- Audit Network 80/443, SMB WMI/DCOM, macOS auto-start before splitting.
- Windows Security Controls: verify AppLocker/EFS/gMSA/LAPS/CLM/citation union before merging.
