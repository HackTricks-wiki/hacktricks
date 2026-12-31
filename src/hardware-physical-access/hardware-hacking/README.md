# <span class="translation-source-anchor" id="hardware-hacking"></span>हार्डवेयर हैकिंग

{{#include ../../banners/hacktricks-training.md}}

भौतिक पहुँच वाले डिवाइस के लिए, उसके बोर्ड या सिग्नलों से उपलब्ध इंटरफ़ेस से शुरुआत करें: [UART सीरियल कंसोल](uart.md), [JTAG बाउंड्री स्कैन और TAP सिग्नल](jtag.md#jtag-and-boundary-scan), [SWD डिबग एक्सेस](jtag.md#serial-wire-debug-swd), [CoreSight इंस्ट्रक्शन ट्रेसिंग](arm-coresight-instruction-tracing.md), [I²C](i2c.md) और [SPI फ़्लैश](spi.md) बसें। [साइड-चैनल विश्लेषण](side_channel_analysis.md) और [फ़ॉल्ट इंजेक्शन](fault_injection_attacks.md) अलग-अलग मापन और ग्लिचिंग कार्यों के लिए हैं; [रेडियो सिग्नल विश्लेषण](radio.md) हवा के माध्यम से प्रवेश का तरीका कवर करता है। विशिष्ट लक्ष्य के लिए RFID/NFC, सब-गीगाहर्ट्ज़, इन्फ्रारेड, BLE, LoRaWAN और iButton प्रक्रियाओं हेतु [रेडियो हैकिंग और निकटता इंटरफ़ेस](../radio-hacking/README.md) देखें। टूल जोड़ने से पहले लक्ष्य के विद्युत स्तरों और संबंधित अध्याय में दी गई सीमाओं की जाँच करें।

{{#include ../../banners/hacktricks-training.md}}
