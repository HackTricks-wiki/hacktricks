# Windows Event Log Analysis

{{#include ../../../banners/hacktricks-training.md}}

## Log locations and viewers

Depending on the provider, Windows events can contain:

- What happened
- A `TimeCreated` timestamp that must be interpreted with the event schema and host time context
- Users involved
- Hosts involved (hostname, IP)
- Assets accessed (files, folders, printers, or services).<sup>[[6]](#references)</sup>

Before Windows Vista, event logs generally used the legacy binary format under `C:\Windows\System32\config`; Vista and later use the Windows Event Log format, normally under `C:\Windows\System32\winevt\Logs`, with `.evtx` files containing XML-rendered event data.<sup>[[3]](#references)[[4]](#references)</sup>

The SYSTEM registry stores channel configuration under **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, including the configured file path and retention settings.<sup>[[4]](#references)</sup>

They can be viewed with Windows Event Viewer (**`eventvwr.msc`**) or tools such as [**Event Log Explorer**](https://eventlogxp.com) and [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## Understanding Windows Security Event Logging

On Vista and later, the Security channel is commonly stored at `C:\Windows\System32\winevt\Logs\Security.evtx`. Its maximum size and retention policy are configurable; with circular logging, older records can be overwritten when the file reaches its limit. The channel can record authentication, logoff, privilege, audit-policy, and object-access events when the relevant auditing is enabled.<sup>[[3]](#references)[[4]](#references)</sup>

### Key Event IDs for User Authentication:

- **Event ID 4624**: A successful account logon.<sup>[[7]](#references)</sup>
- **Event ID 4625**: A failed account logon.<sup>[[8]](#references)</sup>
- **Event ID 4634**: A logon session was terminated.<sup>[[9]](#references)</sup>
- **Event ID 4647**: A user initiated a logoff.<sup>[[10]](#references)</sup>
- **Event ID 4672**: Special privileges were assigned to a new logon; this is common for system and administrator accounts, so it is not by itself proof of malicious activity.<sup>[[11]](#references)</sup>

#### Logon types commonly recorded in 4624, 4625, 4634, and 4647:

- **Interactive (2)**: An interactive local logon.
- **Network (3)**: Access to a shared resource.
- **Batch (4)**: A batch-process logon.
- **Service (5)**: A service logon.
- **Unlock (7)**: A workstation unlock.
- **NetworkCleartext (8)**: A network logon that supplies credentials in cleartext to the authentication package.
- **NewCredentials (9)**: A logon using supplied alternate credentials for outbound connections.
- **RemoteInteractive (10)**: Remote Desktop or Terminal Services logon.
- **CachedInteractive (11)**: An interactive logon using cached domain credentials.
- **CachedRemoteInteractive (12)**: A cached remote-interactive logon.
- **CachedUnlock (13)**: An unlock using cached credentials.<sup>[[7]](#references)[[8]](#references)</sup>

#### Status and Sub Status Codes for EventID 4625:

- **0xC0000064**: No such user.
- **0xC000006A**: Correct user name but wrong password.
- **0xC0000234**: Account locked out.
- **0xC0000072**: Account disabled.
- **0xC000006F**: Logon outside allowed hours.
- **0xC0000070**: Workstation restriction violation.
- **0xC0000193**: Account expired.
- **0xC0000071**: Password expired.
- **0xC0000133**: The client and server time difference is too large.
- **0xC0000224**: The account must change its password.
- **0xC0000225**: `STATUS_NOT_FOUND`; the code alone does not identify a system bug or an attack.
- **0xC000015B**: The requested logon type is not granted to the account.<sup>[[8]](#references)[[12]](#references)</sup>

#### EventID 4616:

- **Time Change**: The system time was changed. Many events reflect routine time-service correction, so correlate the actor and time source before treating it as tampering.<sup>[[13]](#references)</sup>

#### Event IDs 12, 13, 1074, 6005, 6006, 6008, and 6009:

- **Power and service context**: Event 12 records OS start, 13 records OS shutdown, 1074 records a planned shutdown or restart, 6008 indicates an unexpected shutdown, and 6009 records the Windows version at boot. Events 6005 and 6006 indicate that the Event Log service started and stopped, respectively; they are not themselves proof of OS startup and shutdown.<sup>[[14]](#references)[[15]](#references)</sup>

#### EventID 1102:

- **Log Deletion**: Event 1102 records that the Security audit log was cleared; investigate the actor and surrounding events rather than assuming intent from this event alone.<sup>[[19]](#references)</sup>

#### EventIDs for USB Device Tracking:

- **20001 / 20003**: `UserPnp` device-installation events that can help establish first-use or installation activity.
- **10000 / 10100**: `DriverFrameworks-UserMode` events that may accompany device activity.
- **Event ID 112**: `DeviceSetupManager/Admin` activity that can provide insertion-related timestamps.
- Provider, channel, and event semantics vary by Windows version; inspect the provider name and event payload before assigning meaning.<sup>[[16]](#references)</sup>

For practical examples on logon types and their associated credential material, see [Altered Security's detailed guide](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Event details, including the logon type, status, substatus, source address, and process fields, provide context for Event ID 4625; a status code or repeated failure pattern is an investigative lead, not a conclusion.<sup>[[8]](#references)[[12]](#references)</sup>

### Recovering Windows Events

Because event logs are commonly circular, records overwritten by the logger may be unrecoverable. Preserve a forensic image or working copy before interacting with a live system; use a validated parser or carver such as **Bulk_extractor** only after confirming that the tool version supports the target `.evtx` data, and do not unplug a running system solely to try to recover events.<sup>[[3]](#references)</sup>

### Identifying Common Attacks via Windows Events

For a practical event-ID reference, see the existing [Red Team Recipe](https://redteamrecipe.com/event-codes/) link and validate its examples against the provider documentation above.

#### Brute Force Attacks

Correlate repeated Event ID 4625 failures with a later 4624 success, logon type, status, source, and account context; the sequence is an indicator for investigation, not proof of an attack.<sup>[[7]](#references)[[8]](#references)</sup>

#### Time Change

Event ID 4616 records system-time changes, which can complicate timeline analysis; compare it with time-service and host evidence.<sup>[[13]](#references)</sup>

#### USB Device Tracking

USB event IDs are provider-specific; correlate `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100, and `DeviceSetupManager/Admin` 112 with [SetupAPI](README.md#setupapi) and [registry artifacts](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### System Power Events

Use 12/13/1074/6008/6009 for OS start, shutdown, restart, and unexpected-power context; 6005/6006 mark Event Log service start/stop.<sup>[[14]](#references)[[15]](#references)</sup>

#### Log Deletion

Security Event ID 1102 records that the Security audit log was cleared and should be correlated with the responsible account and process.<sup>[[19]](#references)</sup>

## Related Windows artifacts

For filesystem, application, and registry evidence, use the [Windows artifact catalog](README.md#choose-by-evidence-type).

## References

- [1] [Eric Zimmerman forensic tools](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI device installation log entries](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Event Log File Format](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog registry key](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated event property](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Event 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Event 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Event 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Event 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Event 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Troubleshoot unexpected reboots using system event logs](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Troubleshoot shutdown in process](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [USB Storage Device Forensics for Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Fantastic Windows Logon Types](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Event Log Explorer](https://eventlogxp.com)
- [19] [Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
