# Basic Forensic Methodology

{{#include ../../banners/hacktricks-training.md}}

## Choose by evidence type

Use the **Digital Forensics** section in the book navigation, or choose an entry point for the evidence you already have. The sections below also link to platform-specific artifacts and malware analysis.

| Evidence or task | Start here |
| --- | --- |
| Device or disk image to acquire | [Image acquisition and verification](image-acquisition-and-mount.md#acquisition) |
| Image to mount for examination | [Mounting images and handling hostile filesystems](image-acquisition-and-mount.md#mount) |
| Live-system memory to acquire | [Memory acquisition entry points by platform](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Memory image | [Memory dump analysis and Volatility](memory-dump-analysis/README.md#volatility) |
| Small crash dump | [Minidump crash-report inspection](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Network capture | [PCAP inspection and information extraction](pcap-inspection/README.md#extract-information) |
| Zeek logs | [Zeek connection and DNS log analysis](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windows filesystem, application, or registry evidence | [Windows artifact catalog](windows-forensics/README.md#choose-by-evidence-type) |
| Windows event logs (EVTX) | [Log locations, viewers, and event analysis](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux system/authentication logs and histories | [Linux log files and history artifacts](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd journals or audit records | [Journal preservation, offline inspection, and filtering](linux-log-analysis.md#systemd-journal-triage-journalctl); [auditd attribution and keyed searches](linux-log-analysis.md#audit-framework-triage-auditd) |
| File changes or baseline drift | [File integrity monitoring (FIM) and baseline comparison](file-integrity-monitoring.md#baseline) |
| Recovered application or file-format artifact | [Software- and file-type-specific inspection](specific-software-file-type-tricks/README.md) |

## Creating and Mounting an Image


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## Malware Analysis

This **isn't necessary the first step to perform once you have the image**. But you can use this malware analysis techniques independently if you have a file, a file-system image, memory image, pcap... so it's good to **keep these actions in mind**:


{{#ref}}
malware-analysis.md
{{#endref}}

## Inspecting an Image

if you are given a **forensic image** of a device you can start **analyzing the partitions, file-system** used and **recovering** potentially **interesting files** (even deleted ones). Learn how in:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Depending on the used OSs and even platform different interesting artifacts should be searched:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

For a locked Android device, acquisition paths, and memory imaging, see [Android forensics](android-forensics.md).

## Deep inspection of specific file-types and Software

If you have very **suspicious** **file**, then **depending on the file-type and software** that created it several **tricks** may be useful.\
Read the following page to learn some interesting tricks:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

For an image, audio, document, or other recovered file that may hide data, use the [steganography triage workflow](../../stego/workflow/README.md#quick-triage-checklist) before format-specific extraction.

I want to do a special mention to the page:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## Memory Dump Inspection


{{#ref}}
memory-dump-analysis/
{{#endref}}

## Pcap Inspection


{{#ref}}
pcap-inspection/
{{#endref}}

## **Anti-Forensic Techniques**

Keep in mind the possible use of anti-forensic techniques:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## File Integrity Monitoring and Baselines


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## References

{{#include ../../banners/hacktricks-training.md}}
