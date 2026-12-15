# <span class="translation-source-anchor" id="database-leaks"></span>데이터 유출

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>데이터 유출 검색 엔진

침해 데이터나 평판 데이터를 검색할 때 API 액세스 및 서비스별 주의 사항은 [정찰 및 위협 인텔리전스 API 카탈로그](reconnaissance-and-threat-intelligence-apis.md)를 참조하세요.

- [GreyNoise Visualizer](https://viz.greynoise.io/) - IP 및 CIDR을 조회하고, 태그, CVE, 메타데이터로 스캐너 활동을 검색합니다.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - 사용자 이름, 이메일 주소, IP 주소 및 기타 검색 조건으로 노출된 데이터를 검색합니다. 모니터링 및 API도 이용할 수 있습니다.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - 이메일 주소가 알려진 데이터 유출 또는 페이스트 기록에 포함되어 있는지 확인합니다. 알림 및 API도 이용할 수 있습니다.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - 프로필 사진, 이메일, 사용자 이름, 전화번호, 암호화폐 주소 또는 웹사이트로 신고된 사기꾼 기록을 검색합니다.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - 이메일 주소, 도메인, URL, IP, CIDR 등의 검색 조건으로 색인된 소스를 검색합니다.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - 기업 이메일 또는 도메인에 노출된 자격 증명, 인포스틸러에 감염된 계정 정보, 탈취된 세션 쿠키가 있는지 확인합니다.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - 도메인, 이름, 이메일, ID, 전화번호, IP, URL 또는 해시를 사용해 유출된 데이터베이스를 검색합니다.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - 이메일 또는 사용자 이름이 유출되었는지 확인합니다.
- [LeakCheck](https://leakcheck.io/) - 노출된 이메일, 사용자 이름, 전화번호, 해시 또는 도메인 데이터를 검색하고 새 항목을 모니터링합니다.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - 특정 회사의 이메일 주소를 찾습니다.
- [Library of Leaks](https://search.libraryofleaks.org/) - 유출 데이터셋을 포함한 공개 문서, 기업, 인물을 검색합니다.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - 이메일, 도메인 또는 원문 문자열로 유출된 자격 증명을 검색하고 새로운 노출을 모니터링합니다.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - 감염된 기기에서 수집한 인포스틸러 로그를 검색하고 새 데이터를 모니터링합니다.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - 데이터 유출을 검색하고 자격 증명 노출을 모니터링합니다.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - 커뮤니티 기반 데이터베이스 유출 검색 엔진입니다.
- [Leaked.domains](https://leaked.domains/) - 도메인, 이메일, 사용자 이름, 비밀번호, IP 및 기타 검색 조건으로 유출된 자격 증명과 관련 기록을 검색합니다.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - 다크웹 활동, 자격 증명 유출, 인포스틸러 데이터 및 브랜드 언급을 모니터링합니다.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Pastebin 덤프 검색 및 모니터링 플랫폼입니다.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - 이메일 주소, 전화번호, 사용자 이름 또는 도메인이 랜섬웨어 유출 데이터, 스틸러 로그 또는 데이터 유출에 포함되어 있는지 확인합니다. API도 이용할 수 있습니다.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - 유출 사이트에서 수집한 랜섬웨어 및 데이터 유출 게시물을 검색할 수 있으며, 게시물마다 출처와 발견 날짜가 표시됩니다. API도 이용할 수 있습니다.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>데이터 유출을 조사하는 도구

- [Leaker](https://github.com/vflame6/leaker) - 이메일, 사용자 이름, 도메인, 키워드 또는 전화번호로 여러 온라인 소스를 검색해 유출 정보를 찾아내는 수동 유출 탐지 CLI입니다.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [GreyNoise 시각화 도구 사용](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [내 정보가 유출되었나요?](https://haveibeenpwned.com/)
- [4] [글로벌 사기꾼 데이터베이스 - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [노출 여부 확인 - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [데이터 유출 검색 엔진 - LeakCheck](https://leakcheck.io/)
- [9] [유출 정보 라이브러리](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - 데이터 유출 검색 엔진](https://leak-lookup.com/)
- [13] [Leaked.Domains - 통합 검색](https://leaked.domains/)
- [14] [WhiteIntel - 다크 웹 인텔리전스 및 모니터링 플랫폼](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [내 계정이 랜섬웨어 공격을 당했나요? API](https://haveibeenransom.com/howapi)
- [17] [Breach House API 문서](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
