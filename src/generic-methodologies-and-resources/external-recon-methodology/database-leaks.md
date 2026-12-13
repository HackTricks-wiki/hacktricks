# <span class="translation-source-anchor" id="database-leaks"></span>Rò rỉ cơ sở dữ liệu

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Công cụ tìm kiếm dữ liệu bị rò rỉ

Để biết quyền truy cập API và các lưu ý riêng cho từng dịch vụ khi tìm kiếm dữ liệu rò rỉ hoặc dữ liệu về danh tiếng, hãy xem [Danh mục API Trinh sát và Tình báo mối đe dọa](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Tra cứu IP và CIDR, đồng thời truy vấn hoạt động của máy quét theo thẻ, CVE và siêu dữ liệu.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Tìm kiếm dữ liệu bị lộ bằng tên người dùng, địa chỉ email, địa chỉ IP và các tiêu chí khác; cũng có dịch vụ giám sát và API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Kiểm tra xem địa chỉ email có xuất hiện trong các vụ rò rỉ dữ liệu đã biết hoặc bản ghi paste hay không; cũng có dịch vụ thông báo và API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Tìm kiếm hồ sơ về kẻ lừa đảo đã được báo cáo bằng ảnh đại diện, email, tên người dùng, số điện thoại, địa chỉ tiền mã hóa hoặc trang web.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Tìm kiếm các tiêu chí như địa chỉ email, tên miền, URL, IP và CIDR trên các nguồn đã được lập chỉ mục.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Kiểm tra email hoặc tên miền doanh nghiệp để tìm thông tin xác thực bị lộ, danh tính bị nhiễm mã đánh cắp thông tin và cookie phiên bị đánh cắp.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Tìm kiếm cơ sở dữ liệu bị rò rỉ theo tên miền, tên, email, ID, số điện thoại, IP, URL hoặc mã băm.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Kiểm tra xem email hoặc tên người dùng của bạn có bị xâm phạm hay không.
- [LeakCheck](https://leakcheck.io/) - Tìm kiếm dữ liệu email, tên người dùng, số điện thoại, mã băm hoặc tên miền bị lộ và theo dõi các mục mới.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Tìm địa chỉ email của một công ty bất kỳ.
- [Library of Leaks](https://search.libraryofleaks.org/) - Tìm kiếm tài liệu công khai, công ty và cá nhân, bao gồm cả bộ dữ liệu rò rỉ.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Tìm kiếm thông tin xác thực bị rò rỉ theo email, tên miền hoặc chuỗi văn bản thô và theo dõi các vụ lộ dữ liệu mới.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Tìm kiếm nhật ký từ mã đánh cắp thông tin trên các thiết bị bị nhiễm và theo dõi dữ liệu mới.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Tìm kiếm trên nhiều vụ rò rỉ dữ liệu và theo dõi thông tin xác thực bị lộ.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Công cụ tìm kiếm các vụ xâm phạm cơ sở dữ liệu do cộng đồng đóng góp.
- [Leaked.domains](https://leaked.domains/) - Tìm kiếm thông tin xác thực bị rò rỉ và hồ sơ liên quan theo tên miền, email, tên người dùng, mật khẩu, IP và các tiêu chí khác.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Theo dõi hoạt động trên dark web, thông tin xác thực bị rò rỉ, dữ liệu từ mã đánh cắp thông tin và các lượt nhắc đến thương hiệu.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Nền tảng tìm kiếm và giám sát các bản dump trên Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Kiểm tra xem địa chỉ email, số điện thoại, tên người dùng hoặc tên miền có xuất hiện trong dữ liệu rò rỉ của mã độc tống tiền, nhật ký stealer hoặc các vụ rò rỉ dữ liệu hay không; cũng có API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Tìm kiếm các bài đăng về mã độc tống tiền và rò rỉ dữ liệu được thu thập từ các trang rò rỉ, kèm nguồn và ngày phát hiện của từng bài; cũng có API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Công cụ liệt kê các vụ rò rỉ dữ liệu

- [Leaker](https://github.com/vflame6/leaker) - CLI phát hiện rò rỉ thụ động, tìm kiếm trên nhiều nguồn trực tuyến theo email, tên người dùng, tên miền, từ khóa hoặc số điện thoại.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Sử dụng GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Tôi có bị lộ dữ liệu không](https://haveibeenpwned.com/)
- [4] [Cơ sở dữ liệu lừa đảo toàn cầu - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Kiểm tra mức độ lộ thông tin - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Công cụ tìm kiếm dữ liệu bị rò rỉ - LeakCheck](https://leakcheck.io/)
- [9] [Thư viện dữ liệu rò rỉ](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Công cụ tìm kiếm dữ liệu bị rò rỉ](https://leak-lookup.com/)
- [13] [Leaked.Domains - Tìm kiếm toàn diện](https://leaked.domains/)
- [14] [WhiteIntel - Nền tảng tình báo và giám sát web đen](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Tôi có bị tống tiền không? API](https://haveibeenransom.com/howapi)
- [17] [Tài liệu API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
