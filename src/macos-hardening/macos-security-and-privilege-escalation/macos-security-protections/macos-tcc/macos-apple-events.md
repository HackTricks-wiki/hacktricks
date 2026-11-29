# macOS Apple Events

{{#include ../../../../banners/hacktricks-training.md}}

## बुनियादी जानकारी

**Apple events** संरचित interprocess messages होते हैं, जिनका उपयोग applications दूसरी applications से operations या data का अनुरोध करने के लिए करती हैं। **Apple Event Manager** इन messages को बनाने, भेजने, प्राप्त करने और उनका जवाब देने के लिए APIs प्रदान करता है।<sup>[[1]](#references)</sup>

macOS पर, मुख्य broker `/System/Library/CoreServices/appleeventsd` है, जो `com.apple.coreservices.appleevents` Mach service को register करता है। Events प्राप्त करने वाली applications इस service के साथ Apple-event Mach port register करती हैं; भेजने वाली applications इसके माध्यम से destination port प्राप्त करती हैं।<sup>[[3]](#references)</sup>

Sandbox rules और entitlements इस communication को सीमित करते हैं। Sandbox profile में आवश्यक operations आम तौर पर `allow appleevent-send` और `com.apple.coreservices.appleevents` के लिए Mach lookup के रूप में लिखे जाते हैं:<sup>[[3]](#references)</sup>

```scheme
(allow appleevent-send)
(allow mach-lookup (global-name "com.apple.coreservices.appleevents"))
```

सार्वजनिक `com.apple.security.temporary-exception.apple-events` entitlement, sandboxed application को नामित गंतव्य bundle identifiers तक सीमित कर सकता है। Apple-signed components का विश्लेषण करते समय, private `com.apple.private.appleevents` entitlement भी जाँचें; private Apple entitlements सामान्यतः third-party applications के लिए उपलब्ध नहीं होते।<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

> [!TIP]
> किसी process द्वारा भेजे गए Apple events की जानकारी log करने के लिए **`AEDebugSends`** environment variable सेट करें:<sup>[[3]](#references)</sup>
>
> ```bash
> AEDebugSends=1 osascript -e 'tell application "iTerm" to activate'
> ```

Automation grant को उसके sender और receiver से map करने के लिए, [TCC Apple Events grants](index.html#identify-apple-events-sender-and-target-grants) देखें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple डेवलपर दस्तावेज़ - Apple Event Manager](https://developer.apple.com/documentation/applicationservices/apple_event_manager)
- [2] [Apple डेवलपर दस्तावेज़ - App Sandbox Temporary Exception Entitlements](https://developer.apple.com/library/archive/documentation/Miscellaneous/Reference/EntitlementKeyReference/Chapters/AppSandboxTemporaryExceptionEntitlements.html)
- [3] [Mac OS X और iOS Internals - Apple-event debug environment variables](https://www.newosxbook.com/MOXiI.pdf)
{{#include ../../../../banners/hacktricks-training.md}}
