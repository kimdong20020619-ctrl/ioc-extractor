# IOC Extractor

![CI](https://github.com/kimdong20020619-ctrl/ioc-extractor/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

위협 인텔 리포트·로그 텍스트에서 **침해지표(IOC)** 를 추출하는 위협 인텔/CERT용 방어 도구.
방어자가 흔히 쓰는 **defang 표기**(`hxxp`, `[.]`, `[at]`)를 자동 refang 후 추출한다.

> 방어 목적. 추출·정리만 하며 어떤 공격도 하지 않는다.

## 추출 항목
IPv4 · 도메인 · URL · 해시(MD5/SHA1/SHA256) · 이메일 · CVE

- **refang**: `hxxp://a[.]b[.]com` → `http://a.b.com` 로 복원 후 추출
- **중복 방지**: URL/이메일에 포함된 호스트는 도메인으로 중복 집계하지 않음
- **defang 출력**: `--defang`으로 공유 안전한 표기로 출력

## 사용법
```bash
# 표준 라이브러리만 — 설치 불필요 (Python 3.10+)
python -m ioc_extractor samples/sample_report.txt
python -m ioc_extractor samples/sample_report.txt --json
python -m ioc_extractor samples/sample_report.txt --defang
cat report.txt | python -m ioc_extractor -
```

## 예시 출력
```
[url] 1
  http://malicious.example.com/payload
[ipv4] 2
  198.51.100.23
  203.0.113.66
[sha256] 1
  e3b0c4...b855
```

## 실제 데이터 검증 (CISA 권고문)

공개 위협 리포트 **CISA AA25-203A — #StopRansomware: Interlock**(랜섬웨어)에 실제로 돌린 결과:

| 종류 | 추출 수 |
|------|:---:|
| SHA256 | 35 |
| SHA1 | 3 |
| URL | 9 |
| email | 4 |
| domain | 12 |

- 실제 Interlock 랜섬웨어 해시 **SHA256 35개·SHA1 3개**를 정확히 추출.
- **실데이터 테스트로 개선한 점**: 초기엔 `AnyDesk.exe`·`FortiClient.exe` 같은 **파일명이 도메인으로 오탐**(45건)됐다. 실행 확장자(`.exe`/`.dll` 등)를 도메인에서 제외하는 필터를 추가해 12건으로 정리했다(합성 테스트로는 못 잡은 결함을 실데이터가 드러낸 사례).
- 출처: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a>

> 재현: 권고문 페이지를 텍스트로 저장한 뒤 `python -m ioc_extractor <파일>`.

## 동작 원리

```
원시 텍스트
   │  refang (hxxp→http, [.]→.)
   ▼
종류별 순차 추출 (앞 종류 제거 → 중복 방지)
   cve → sha256 → sha1 → md5 → email → url → ipv4 → domain
   ▼
정렬·중복제거된 IOC dict  (+선택적 defang 출력)
```

## 설계 노트 & 한계

- **순차 제거로 중복 방지**: URL·이메일에 포함된 호스트가 도메인으로 이중 집계되지 않도록 매칭 후 제거한다.
- **IP octet 검증**: `999.1.1.1` 같은 잘못된 IP는 제외한다.
- **한계**: 화이트리스트가 없어 정상 도메인도 추출될 수 있다(오탐). IPv6·레지스트리 키는 미지원.

## 구조
```
src/ioc_extractor/
├── extractor.py   # refang + 추출 로직
└── __main__.py    # CLI
samples/  tests/
```

## 테스트
```bash
python -m unittest discover -s tests -v
```

## 향후 개선
- IPv6·mutex·레지스트리 키 추출, STIX/CSV 내보내기
- 오탐 필터(사설 IP·정상 도메인 화이트리스트), VirusTotal/OTX 평판 결합

## 윤리
허가된 분석에만 사용. 방어(트리아지) 도구다.
