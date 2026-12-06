# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Phân tích tệp video và âm thanh

{{#include ../../../banners/hacktricks-training.md}}

**Thao tác với tệp âm thanh và video** là nội dung quen thuộc trong **các thử thách pháp chứng CTF**, vận dụng **kỹ thuật giấu tin** và phân tích siêu dữ liệu để che giấu hoặc tiết lộ thông điệp bí mật. Các công cụ như **[mediainfo](https://mediaarea.net/en/MediaInfo)** và **`exiftool`** rất cần thiết để kiểm tra siêu dữ liệu tệp và xác định loại nội dung.<sup>[[1]](#references)</sup>

Trong các thử thách âm thanh, **[Audacity](http://www.audacityteam.org/)** nổi bật như một công cụ hàng đầu để xem dạng sóng và phân tích phổ âm thanh, rất cần thiết để phát hiện văn bản được mã hóa trong âm thanh. **[Sonic Visualiser](http://www.sonicvisualiser.org/)** rất được khuyến nghị để phân tích phổ âm thanh chi tiết. **Audacity** cho phép thao tác âm thanh, chẳng hạn như làm chậm hoặc đảo ngược bản nhạc để phát hiện thông điệp ẩn. **[Sox](http://sox.sourceforge.net/)**, một tiện ích dòng lệnh, rất hữu ích trong việc chuyển đổi và chỉnh sửa tệp âm thanh.<sup>[[1]](#references)</sup>

Thao tác **các bit ít quan trọng nhất (LSB)** là một kỹ thuật phổ biến trong giấu tin âm thanh và video, tận dụng các khối có kích thước cố định của tệp đa phương tiện để nhúng dữ liệu một cách kín đáo. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** hữu ích để giải mã các thông điệp được giấu dưới dạng **âm báo DTMF** hoặc **mã Morse**.<sup>[[1]](#references)</sup>

Để xem các quy trình trích xuất phổ âm thanh, LSB trong WAV và DTMF dành riêng cho âm thanh, hãy xem [Giấu tin trong âm thanh](../../../stego/audio/README.md).

Các thử thách video thường liên quan đến những định dạng chứa gộp luồng âm thanh và video. **[FFmpeg](http://ffmpeg.org/)** là công cụ được ưu tiên để phân tích và thao tác các định dạng này, có khả năng tách kênh và phát lại nội dung. Đối với nhà phát triển, **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** tích hợp các khả năng của FFmpeg vào Python để hỗ trợ tương tác nâng cao có thể lập trình bằng tập lệnh.<sup>[[1]](#references)</sup>

Loạt công cụ này cho thấy tính linh hoạt cần có trong các thử thách CTF, nơi người tham gia phải vận dụng nhiều kỹ thuật phân tích và thao tác để phát hiện dữ liệu ẩn trong các tệp âm thanh và video.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Phân tích tệp video và âm thanh – Cẩm nang thực địa CTF của Trail of Bits](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
