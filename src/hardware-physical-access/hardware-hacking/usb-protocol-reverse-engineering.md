# USB Device Protocol Reverse Engineering

{{#include ../../banners/hacktricks-training.md}}

A vendor application can be used as a protocol oracle when a USB gadget has no public command specification. Capture its traffic, label one action at a time, compare the host-to-device messages, then reproduce the command and any required session setup. `usb-rea` automates much of this workflow for `usbmon` and USBPcap captures; it produces a frame-linked report and a pyusb driver, but an inferred protocol still needs live-device verification.<sup>[[1]](#references)[[2]](#references)</sup>

This is different from [decoding USB keyboard reports](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/usb-keystrokes.md): here the goal is to recover a vendor-defined *control* protocol, including writes, replies and device state.

## Capture labeled actions

Start the capture **before opening** the vendor application so that its initial handshake is present. Change one setting at a time and record at least three distinct values for each numeric setting. On Linux, `usb-rea` uses `usbmon`; its capture workflow requires access to the USB monitor and device. On Windows, capture with USBPcap/Wireshark and provide action labels in order if timestamp markers are unavailable.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
pip install usb-rea
sudo modprobe usbmon
usb-rea capture start -o device.pcapng
usb-rea mark -m device.pcapng.actions.json "brightness 0%"   # perform this action in the app
usb-rea mark -m device.pcapng.actions.json "brightness 50%"  # repeat for other values
usb-rea mark -m device.pcapng.actions.json "brightness 100%"
usb-rea capture stop
usb-rea report device.pcapng -o report.md
usb-rea scaffold device.pcapng -o device_driver.py
usb-rea dissector device.pcapng -o device.lua
```

For an unmarked Windows capture, leave a short pause between actions and pass the labels in the same order, for example `usb-rea report device.pcapng --labels "brightness 0%; brightness 50%; brightness 100%"`. Without timestamps, `seen` observations cannot be matched to replies and initial handshake traffic may be absorbed into the first action; prefer markers when these matter. The synthetic `usb-rea demo --device fan --try` exercises generated commands, a fresh session token and a state-dependent color change without physical hardware.<sup>[[1]](#references)[[2]](#references)</sup>

## Infer commands without mistaking polls for actions

Diff packets for the *same* action at different values. Stable bytes suggest a header, command ID or flags; changing bytes may be little- or big-endian integers, scaled values, packed bitfields, lookup entries, a rolling counter or a trailing checksum. Require a proposed linear encoding to predict held-out observations. If it does not, retain an explicit lookup table rather than extrapolating from a coincidental fit.<sup>[[2]](#references)</sup> The project's Kraken X validation recovered the five-byte fan-duty command `02 4d <channel> 00 <duty>` and checked generated packets at unseen duty values against the independent implementation.<sup>[[3]](#references)</sup>

Before diffing, separate periodic host-to-device polls and keep-alives from user actions. `usb-rea` recognizes identical packets at a steady rhythm away from clicks. It also recognizes same-shape sequence-numbered polls when a byte increments and the checksum changes, but requires at least eight copies. Do **not** discard a constant packet merely because it repeats: a packet consistently following a setting write may be an apply/commit command, not background traffic.<sup>[[2]](#references)</sup>

## Recover state and replies

Treat the messages before the first marked action as possible session setup. Compare each request with its reply and later requests: a run copied from a reply into a subsequent request can be a session token. Reproduce the whole opening sequence with the *current* token and recompute checksums instead of replaying one captured session verbatim. Capture a reopen to distinguish a changing token from constant bytes, and capture alternative device replies if setup branches by status. `usb-rea` only recognizes verbatim copied tokens; a transformed challenge response is not inferred this way.<sup>[[2]](#references)</sup>

Record what the vendor application displays during capture, such as `usb-rea mark -m device.pcapng.actions.json "seen rpm 1180 temp 34"`. Correlate these observations with device-to-host replies to distinguish echoed query bytes from readings, signed values, on/off bits and enumerated modes. A generated query method can decode replies, but unlabeled varying bytes remain unknown readings rather than automatically acquiring a meaning. Also track mode-setting commands: if a color write occurs only after selecting a particular mode, the driver must establish that mode first.<sup>[[2]](#references)</sup>

For LCD gadgets, first separate display traffic from control writes by endpoint and transfer shape. Encoded image streams can be recognized by JPEG/PNG/GIF/BMP/WebP signatures, packet count/index headers and per-frame acknowledgements. Raw RGB565/RGB888 traffic instead needs size checks against the screen or a preceding draw-region command. This prevents high-volume frames from being misidentified as bytes changed by a brightness click; the generated driver can then chunk images according to the observed framing.<sup>[[2]](#references)</sup>

Inspect `report.md` frame links before trusting a field, then test the generated pyusb driver on the actual gadget with values absent from the capture. `usb-rea dissector` also generates a Lua Wireshark dissector for subsequent captures. Neither a VID:PID match nor a plausible inferred field alone proves that another hardware revision uses the same protocol.<sup>[[1]](#references)[[2]](#references)</sup>

## References

- [1] [usb-rea project README](https://github.com/emirmrkaljevic/usb-rea)
- [2] [usb-rea usage and inference workflow](https://github.com/emirmrkaljevic/usb-rea/blob/main/docs/usage.md)
- [3] [usb-rea validation](https://github.com/emirmrkaljevic/usb-rea/blob/main/docs/VALIDATION.md)

{{#include ../../banners/hacktricks-training.md}}
