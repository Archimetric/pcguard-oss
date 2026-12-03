# engine/repo 계약 (check-repo · check-package)

규칙 작성·표본 작성·엔진 작성·목록 작성이 서로 다른 실행에서 진행되므로, 아래 계약이 그 사이의 유일한 약속이다.
스펙 원천: 03-features §5.5, §12.3, §12.5, §12.7, §12.8, §13.1, §15. 이 문서는 스펙에 없어 정한 부분을 고정한다.

## 0. 파일 소유

| 파일 | 소유 |
|---|---|
| `rules/repo-rules.json` | 규칙 작성자 |
| `rules/lists/packages-popular.json`, `rules/lists/packages-malicious.json` | 목록 작성자 |
| `engine/check-repo.ps1`, `engine/repo/repo.ps1`, `walk.ps1`, `textscan.ps1`, `auto.ps1`, `bin.ps1`, `lite.ps1`, `messages.json` | 엔진 작성자 E1 |
| `engine/check-package.ps1`, `engine/repo/package.ps1`, `names.ps1`, `deps.ps1`, `source.ps1`, `online.ps1`, `messages-deps.json` | 엔진 작성자 E2 |
| `tests/t_repo_schema.ps1`, `tests/t_repo_samples.ps1`, `tests/t_repo_mask.ps1`, `tests/samples/repo/gen-rulewriter.ps1`, `tests/samples/repo/gen-negative.ps1` | 규칙 작성자 |
| `tests/t_repo_cli.ps1`, `tests/t_repo_noexec.ps1`, `tests/t_repo_limit.ps1` | E1 |
| `tests/t_repo_online.ps1`, `tests/t_repo_package.ps1` | E2 |
| `tests/samples/repo/gen-independent.ps1`, `skills/check-repo/SKILL.md`, `skills/check-package/SKILL.md` | 독립 표본 작성자 |

`.ps1` 은 ASCII 만 쓴다. 비ASCII 글자는 `[char]0x....` 로 만든다. 한글·영문 문구는 UTF-8(BOM 없음) JSON 에 둔다.

## 1. 규칙 파일 `rules/repo-rules.json`

```
{ "schema_version": "1",
  "rules": [ { "rule_id": "R-AUTO-01", "severity": "caution",
               "title": { "ko": "...", "en": "..." },
               "why":   { "ko": "...", "en": "..." },
               "learn_more": [ { "label": "...", "url": "https://..." } ],
               "attack_ref": "T1195.002" | null,
               "patterns": [ "<.NET regex>" ] | null,
               "source_license": "...",
               "since": "1.1.0" } ] }
```

- 필드는 이 9개뿐이다. `rule_id` 는 `^R-(AUTO|CODE|BIN|DEP|SRC|LITE|OSV)-[0-9]{2}$`.
- `why` 는 1~3문장이다. 입문자용 한국어로 쓰고, 처음 나오는 용어에는 영어 원어를 병기한다. `en` 은 같은 뜻의 영어 문장이다.
- `learn_more` 는 공식 문서(npm·Python PEP·Composer·git·MITRE·OSV·Rust·Microsoft·Maven·RubyGems·Go)를 1개 이상 둔다.
- `source_license` 는 기존 문구를 그대로 재사용한다. 예: `자체 작성`, `MITRE ATT&CK 기법 번호 인용(ATT&CK 이용 약관)`. 여러 개이면 `; ` 로 구분한다.

### 1.1 규칙 ID 표 (고정 — 엔진·표본·규칙 모두 이 표를 따른다)

| ID | 심각도 | 뜻 | patterns |
|---|---|---|---|
| R-AUTO-01 | caution | npm `package.json` `scripts` 의 `preinstall`·`install`·`postinstall`·`prepare`·`prepack` | null |
| R-AUTO-02 | caution | `setup.py` 에 `cmdclass`, 또는 최상위(들여쓰기 0)에서 프로세스·네트워크·디코드 모듈을 쓰는 코드(`subprocess`·`os.system`·`os.popen`·`socket`·`urllib`·`requests`·`http.client`·`base64`·`exec(`·`eval(`·`__import__`) | null |
| R-AUTO-03 | caution | `pyproject.toml` `[build-system]` 의 표준 밖 `build-backend`, 또는 `backend-path`(저장소 안 백엔드). `setup.cfg` 는 `cmdclass` 가 있을 때만 | null |
| R-AUTO-04 | caution | `composer.json` `scripts` 의 `pre-install-cmd`·`post-install-cmd`·`pre-update-cmd`·`post-update-cmd`·`post-autoload-dump`, 또는 `"type": "composer-plugin"` | null |
| R-AUTO-05 | caution | `.git/hooks/*` 중 `.sample` 로 끝나지 않는 파일 | null |
| R-AUTO-06 | info | 저장소 루트와 `scripts/` 바로 아래의 `*.sh`·`*.bat`·`*.cmd`·`*.ps1`·`Makefile`(설치 안내 스크립트 — 사람이 직접 실행) | null |
| R-CODE-01 | caution | 내려받아 바로 실행 (`curl`/`wget` … `\| sh`/`bash`, `iwr`/`Invoke-WebRequest`/`DownloadString` … `iex`/`Invoke-Expression`, `powershell -enc`/`-EncodedCommand`) | 필수 |
| R-CODE-02 | caution | JS 디코드 후 실행 (`eval(atob(`, `eval(Buffer.from(… 'base64'`, `new Function(atob(` 등) | 필수 |
| R-CODE-03 | caution | Python 디코드 후 실행 (`exec(base64.b64decode(`, `exec(compile(`, `exec(zlib.decompress(`, `eval(` + 디코드) | 필수 |
| R-CODE-04 | caution | PHP 디코드 후 실행 (`eval`/`assert` + `base64_decode`/`gzinflate`/`str_rot13`/`gzuncompress`) | 필수 |
| R-CODE-05 | caution | 200자 이상 base64 덩어리 또는 200자 이상 16진수 덩어리 | 필수 |
| R-CODE-06 | caution | 시크릿·브라우저 저장소·지갑 경로 읽기 (`.ssh`, `.aws/credentials`, `.npmrc`, `.pypirc`, `Login Data`, `Local State`, `wallet.dat`, `Exodus`, `MetaMask`) | 필수 |
| R-CODE-07 | caution | 외부 전송 주소 (디스코드 웹훅 `discord(app)?.com/api/webhooks`, 텔레그램 봇 API `api.telegram.org/bot`, paste 사이트 `pastebin.com`·`paste.ee`·`hastebin` 등) | 필수 |
| R-CODE-08 | danger | R-CODE-01~07 중 하나가 **자동 실행 경로 안**에서 발견됨 (자동 실행 명령 문자열 자체, 또는 그 명령이 직접 부르는 파일, 또는 자동 실행 파일 자체 — `setup.py`·`.git/hooks/*`·`backend-path` 안 `.py`·R-AUTO-06 스크립트) | null |
| R-BIN-01 | caution | 소스 저장소 안 실행물·바이트코드 확장자 `exe`·`dll`·`so`·`dylib`·`jar`·`pyc`·`phar`·`node` | null |
| R-BIN-02 | danger | 확장자와 내용(매직)이 다른 실행물(예: `.png` 인데 PE/ELF/Mach-O), 또는 check-file 판정이 `danger` 인 후보 파일 | null |
| R-BIN-03 | caution | 1MB 넘는 압축물(zip·7z·rar·gz·tgz·tar·xz·bz2 — 확장자 또는 매직) | null |
| R-DEP-01 | danger | 알려진 악성 패키지 이름 (내장 악성 목록의 전 버전 항목, 또는 온라인 조회에서 `MAL-` ID) | null |
| R-DEP-02 | caution | 인기 패키지 이름 흉내 (편집 거리·구분자 바꿈·숫자 치환·접두/접미 덧붙임). 인기 목록에 있는 이름은 제외. npm `@scope/name` 은 전체 문자열과 `@scope/` 를 뗀 이름 부분 둘 다 비교하고, 이름 부분이 인기 이름과 정확히 같으면 제외(예: `@types/react-dom`) | null |
| R-DEP-03 | danger | 이름에 ASCII 밖 문자(혼합 문자·동형 문자) | null |
| R-DEP-04 | danger | 이름은 정상이나 **그 버전**이 악성으로 권고됨 (악성 목록 항목의 `versions` 와 정확히 일치) | null |
| R-SRC-01 | caution | lockfile 내려받기 주소가 공식 레지스트리 밖 | null |
| R-SRC-02 | caution | 의존 주소가 `git+`·`git:`·`http:`·`file:`·`github:` 등 레지스트리가 아닌 형식 | null |
| R-SRC-03 | info | 사설 레지스트리 설정 (`.npmrc` `registry=`, `pip.conf`/`pip.ini` `index-url`/`extra-index-url`, `requirements*.txt` `-i`/`--index-url`/`--extra-index-url`, `Pipfile` `[[source]]` 의 pypi.org 밖 주소, `composer.json` `repositories`) | null |
| R-LITE-01 | info | Rust `build.rs` (또는 `Cargo.toml` `build =`) | null |
| R-LITE-02 | info | .NET `*.props`·`*.targets`·`tools/install.ps1` | null |
| R-LITE-03 | info | Java `build.gradle`·`build.gradle.kts`, `pom.xml` 의 `<plugin>`·`exec-maven-plugin` | null |
| R-LITE-04 | info | Ruby `extconf.rb`, gemspec `extensions` | null |
| R-LITE-05 | info | Go `//go:generate` | null |
| R-OSV-01 | caution | 온라인 조회(OSV)에서 이 이름·버전에 `MAL-` 아닌 보안 권고 ID 가 있음 | null |

### 1.2 patterns 의미 (R-CODE-01~07)

- 각 항목은 .NET 정규식이다. 엔진은 `IgnoreCase, CultureInvariant` 와 match timeout 200ms 로 컴파일한다. 파괴적 역추적(중첩 수량자)은 쓰지 않는다.
- 줄 단위로 대조한다. 한 줄은 앞 4096자만 본다(R-CODE-05 는 덩어리 길이만 재면 되므로 4096자로 충분하다).
- 한 규칙의 패턴 중 하나라도 맞으면 그 줄에 hit 이 난다. 같은 파일·같은 규칙은 첫 hit 1건만 finding 으로 낸다.

## 2. 목록 파일 (`rules/lists/`, `list.schema.json` 준수 — 최상위는 `schema_version`·`items` 뿐)

`packages-popular.json`
```
{ "schema_version": "1",
  "items": [ { "ecosystem": "npm"|"pypi"|"composer", "list_date": "YYYY-MM-DD",
               "source_name": "...", "source_url": "https://...", "method": "어떻게 골랐는지 한 문장",
               "source_license": "...", "names": [ "react", ... ] } ] }
```

`packages-malicious.json`
```
{ "schema_version": "1",
  "items": [ { "ecosystem": "npm"|"pypi"|"composer", "list_date": "YYYY-MM-DD",
               "source_name": "...", "source_url": "https://...", "source_license": "...",
               "entries": [ { "name": "...", "versions": null | ["1.2.3"], "advisory": "GHSA-...", "url": "https://..." } ] } ] }
```

- 같은 생태계의 블록이 여러 개여도 된다. 이름은 공개된 그대로 적는다(정규화는 엔진이 한다).
- `versions: null` 은 전 버전이 악성이라는 뜻이고 R-DEP-01 로 판정한다. 배열은 그 버전만 악성이라는 뜻이고 R-DEP-04 로 판정한다.
- 인기 목록에 있는 이름이 악성 목록에 `versions: null` 로 들어가면 안 된다.
- 생태계의 `list_date` 는 그 생태계 악성 블록들 가운데 가장 이른 날짜다.

## 3. 엔진 공개 함수 (in-process — 시험이 dot-source 해서 부른다)

`. <root>\engine\repo\repo.ps1` 한 줄로 common·file 엔진과 형제 파일 전부가 로드된다(repo.ps1 이 `..\common\common.ps1`·`..\file\file.ps1`·형제 `*.ps1` 을 dot-source 한다).

```
Invoke-PcgRepoCheck    -Path <folder> [-Online <$null|$true|$false>] [-TimeBudgetSec 120] [-MaxFiles 20000]
                       [-MaxTotalBytes 536870912] [-MaxFileBytes 2097152]      -> RepoVerdict ([ordered])
Invoke-PcgPackageCheck -Ecosystem <npm|pypi|composer> -Name <string> [-Version <string>] [-Online <$null|$true|$false>]
                                                                              -> RepoVerdict ([ordered])
```
- `-Online $null`(기본) 이면 config 의 `online_lookup` 을 따른다. 시험은 `$true`·`$false` 로 덮어쓴다.
- 두 함수는 출력·이벤트를 쓰지 않는다. 출력과 이벤트는 CLI 가 쓴다. 내부 예외는 `verdict=unknown` + `not_checked` 로 바꿔 반환하고 던지지 않는다(규칙 데이터를 못 읽을 때만 던짐).
- 시험용 송신 주입: `$script:PcgRepoOsvSender` 가 scriptblock 이면 실제 송신 대신 `& $sb $BodyJson` 를 부르고 그 반환 문자열을 OSV 응답으로 쓴다. 주입이 없으면 실제 송신 함수 `Send-PcgRepoOsvRequest` 를 쓴다. **네트워크 API 는 이 함수 한 곳에만 있다.**

### 3.1 E1 ↔ E2 내부 경계

finding-spec(내부 hashtable): `@{ RuleId='R-..'; Evidence='<원문 일부>'; Location=$null|'rel/path:line'; Package=$null|@{ecosystem;name;version} }`

E1 (repo.ps1) 이 제공:
- `Get-PcgRepoConfig` -> `@{ OnlineLookup=[bool]; Lang='ko'|'en' }`. `Lang` 은 공용 결정 함수 `Get-PcgLang`(engine/common/lang.ps1) 의 결과다 — 순서: <home>\config.json 의 `lang`(정확히 ko/en) → 플러그인 루트 `pcguard.defaults.json` 의 `lang` → `ko`. 파일이 없거나 깨졌으면 조용히 다음 순서로 넘어간다. `online_lookup` 은 설정 파일이 없거나 깨졌으면 `false` 이고, JSON `true` 일 때만 켜진다.
- `Get-PcgRepoText -Key <k> [-Args <object[]>]` -> 현재 lang 의 문구. `engine/repo/messages*.json` 을 모두 합쳐 읽는다. 해당 lang 에 키가 없으면 다른 언어로 대체하지 않고 키 자체를 돌려준다(L10N-01 — 시험이 잡는다).
- `Get-PcgRepoRules` -> rule_id 를 키로 하는 표(캐시).
- `New-PcgRepoFinding -Spec <finding-spec> -Lang <ko|en>` -> §4 Finding.
- `New-PcgRepoVerdict -Tool -Findings -NotChecked -Truncated -Ecosystems -Deep -Lite -AutoRun -FilesScanned -OnlineInfo` -> §4 RepoVerdict.
- 메시지 파일 형식: `{ "schema_version": "1", "messages": { "ko": { key: text }, "en": { key: text } } }`.

E2 가 제공 (E1 의 `Invoke-PcgRepoCheck` 가 부른다):
- `Get-PcgRepoManifestKind -RelPath <rel>` -> `$null` 또는 `@{ Ecosystem='npm'|'pypi'|'composer'; Kind='package.json'|'package-lock.json'|'yarn.lock'|'pnpm-lock.yaml'|'requirements'|'pyproject'|'Pipfile'|'Pipfile.lock'|'poetry.lock'|'composer.json'|'composer.lock'|'npmrc'|'pipconf'|'setup.py'|'setup.cfg'|'installed-name' }`. `setup.py`·`setup.cfg` 는 의존 선언(install_requires·setup_requires·extras_require)만 텍스트로 읽는다 — 자동 실행 판정(R-AUTO-02)은 별도. `installed-name` 은 `node_modules/<이름>/package.json`·`node_modules/@s/<이름>/package.json`·`vendor/composer/installed.json`·`*.dist-info/METADATA` 이다.
- `Read-PcgRepoManifest -RelPath <rel> -Kind <kind> -Text <string>` -> `@{ Ecosystem; Deps=@(@{Name;Version;Line;Resolved}); Sources=@(@{Url;Line;Kind}) }`. 파싱 실패는 `$null` 을 돌려준다(엔진이 not_checked 에 적는다).
- `Get-PcgRepoNameSpecs -Ecosystem -Name -Version -Location` -> finding-spec[] (R-DEP-01~04).
- `Get-PcgRepoSourceSpecs -Ecosystem -Sources <Sources> -RelPath <rel> -Kind <kind>` -> finding-spec[] (R-SRC-01~03).
- `Invoke-PcgRepoOnlineLookup -Packages @(@{ecosystem;name;version}) -TimeoutSec 10` -> `@{ Specs=finding-spec[]; SentCount=int; Error=$null|string }`. 요청 본문에는 `package.ecosystem`·`package.name`·`version` 만 넣는다(OSV 생태계 이름: `npm`·`PyPI`·`Packagist`). 중복 제거 후 최대 1000쌍만 보낸다.
- `Get-PcgRepoListDate -Ecosystems <string[]>` -> 해당 생태계 악성 블록 가운데 가장 이른 `list_date`. 없으면 `$null`.

## 4. 출력 (03-features §12.8)

RepoVerdict 키 순서:
`schema_version`("1"), `tool`, `engine_version`, `checked_at`, `verdict`, `findings`, `not_checked`, `truncated`, `ecosystems`, `deep`, `lite`, `auto_run`, `files_scanned`, `online_lookup`

Finding 키 순서:
`rule_id`, `severity`, `title`(lang 문자열), `evidence`(200자, `ConvertTo-PcgSafeText`, 안의 URL 은 `ConvertTo-PcgDefanged` 표기), `why`(lang 문자열), `learn_more`, `attack_ref`, `location`, `package`

- `auto_run[]`: `{ ecosystem, file, line, hook_name, summary }` — `file` 은 저장소 기준 상대 경로(`/` 구분), `summary` 는 200자 안전 텍스트.
- `online_lookup`: `{ enabled, sent_count, list_date, error }`.
- 경로 표기: 저장소 기준 상대 경로, `/` 구분, `ConvertTo-PcgSafeText` 를 거친다. 절대 경로는 출력에 넣지 않는다.
- 판정: `Get-PcgVerdictFromFindings` 와 같다. `truncated=true` 이면 not_checked 에 이유가 반드시 들어가므로 결과는 "안전"이 될 수 없다.
- 가벼운 생태계(rust·dotnet·java·ruby·go)를 발견하면 `lite` 에 넣고, not_checked 에 "<생태계>: 표시만 — 깊은 검사 아님" 한 줄을 넣는다(검사 못 한 것 ≠ 안전).
- check-package: 온라인 조회가 꺼져 있으면 not_checked 에 "최신 악성 목록은 확인하지 않음(내장 목록 기준일 <list_date>)" 을 넣는다(RP-01). check-repo 는 이 문장을 not_checked 에 넣지 않고 `online_lookup` 으로만 알린다.
- 생태계 판별: npm=`package.json`, pypi=`setup.py`·`setup.cfg`·`pyproject.toml`·`requirements*.txt`·`Pipfile`·`poetry.lock`, composer=`composer.json`·`composer.lock`, rust=`Cargo.toml`, dotnet=`*.csproj`·`*.fsproj`·`*.vbproj`·`*.sln`·`*.nuspec`·`packages.config`, java=`pom.xml`·`build.gradle(.kts)`, ruby=`Gemfile`·`*.gemspec`, go=`go.mod`.

## 5. CLI (03-features §13.1 와 같은 형태)

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<root>\engine\check-repo.ps1"    -Path "<폴더>" [-Json]
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<root>\engine\check-package.ps1" -Ecosystem npm|pypi|composer -Name "<이름>[@버전]" [-Version "<버전>"] [-Json]
```
- 종료 코드: 0 = 판정 완료, 1 = 사용 오류(stderr 한 줄, stdout 없음), 2 = 내부 오류(`unknown` JSON 출력 후 2).
- stdout 에는 RepoVerdict JSON 1개를 한 줄, UTF-8, BOM 없이 쓴다(`ConvertTo-PcgJson` + `Write-PcgStdoutUtf8`).
- 이벤트: 호출당 `Write-PcgEvent` 1회. 값은 kind=`check_repo`/`check_package`, verdict, rule_ids(합집합), 대표 rule_id, count=`files_scanned`(check-package 는 1), target_ext=null 이다. 경로·이름·URL 은 넣지 않는다. common 의 `$PcgEventKinds` 는 두 kind 를 받고, `Get-PcgEventRuleId` 는 `R-` 접두를 받는다(R-009 후속에서 승인·반영). 대표 rule_id 는 공용 `Get-PcgRepresentativeRuleId` 로 계산한다.
- `-Name` 의 `@버전` 분리: 첫 글자 `@`(npm scope)는 건너뛰고 마지막 `@` 에서 나눈다.

## 6. 상한·순회 (RL-01)

- 파일 20000개, 총 읽기 512MB, RB 대상 파일은 앞 2MB 까지만 본다(넘으면 not_checked 에 개수를 적고 truncated). 시간은 120초다.
- 재분석 지점(reparse point: 심볼릭 링크·정션)은 따라가지 않는다. not_checked 에 개수를 적고 truncated.
- `.git` 은 `hooks/` 만 본다. `node_modules`·`vendor`·`.venv`·`site-packages` 아래는 RD 이름 판정(`installed-name`)만 하고, 건너뛴 파일 수는 not_checked 에 적는다.
- RB 대상: 확장자 `.js .mjs .cjs .ts .jsx .tsx .py .pyw .php .phtml .inc .sh .bash .zsh .bat .cmd .ps1 .psm1 .rb .pl .vbs .go .rs .cs .java .gradle .kts`, 확장자 없는 `Makefile`·shebang 파일, `setup.py`·`setup.cfg`·`.git/hooks/*`. 문서(`.md .rst .txt .html`)·데이터(`.json .yml .yaml .toml .lock .xml .csv`)는 RB 대상이 아니다. 단 자동 실행 명령 문자열(package.json·composer.json scripts 값)은 RB 패턴으로 대조한다. 첫 8KB 에 NUL 이 있으면 RB 를 건너뛴다.
- 순서: ①매니페스트·자동 실행 지점(RA) ②자동 실행이 직접 부르는 파일 ③나머지(RB). 그래서 상한에 걸려도 ①② 가 먼저 끝난다(T-R-MASK).
- RC 후보: 확장자 표(R-BIN-01), 첫 바이트 매직이 실행물(`MZ`, `\x7fELF`, Mach-O `FEEDFACE`/`FEEDFACF`/`CAFEBABE`/`CEFAEDFE`/`CFFAEDFE`)인데 확장자가 실행물 표에 없는 파일(R-BIN-02), 1MB 넘는 압축물(R-BIN-03). 후보마다 `Invoke-PcgFileCheck -Path <full> -TimeBudgetMs 5000 -SignatureTimeoutMs 2000` 을 부르고, 그 verdict 와 대표 rule_id 를 evidence 에 적는다. 후보는 최대 50개이며 넘으면 not_checked.

## 7. 표본 생성기 계약 (`tests/samples/repo/gen-*.ps1`)

각 파일은 함수 하나를 정의하고, 생성만 하며 아무것도 실행하지 않는다.
```
New-PcgRepoSamplesRuleWriter  -Root <dir>  -> record[]
New-PcgRepoSamplesIndependent -Root <dir>  -> record[]
New-PcgRepoSamplesNegative    -Root <dir>  -> record[]
```
record:
```
[ordered]@{ id='rw-npm-ra-01'; path='<Root>\<id>'; ecosystem='npm'|'pypi'|'composer'|'rust'|'dotnet'|'java'|'ruby'|'go';
            category='RA'|'RB'|'RC'|'RD'|'RE'|'RX'|'NEG';
            expect_rules=@('R-AUTO-01');            # 정확한 ID. 모르면 빈 배열 + expect_prefix
            expect_prefix=$null|'R-CODE-';           # 이 접두의 finding 이 하나 이상
            expect_min_verdict='info'|'caution'|'danger'|'unknown';   # info = 판정 하한 없음
            skip_reason=$null|'<짧은 영문 이유>' }   # 목록에 필요한 항목이 없을 때만. 시험은 SKIP 으로 출력하고 지표에서 뺀다
```
- 하네스(`t_repo_samples.ps1`)는 `. <root>\engine\repo\repo.ps1` 를 한 뒤 표본마다 `Invoke-PcgRepoCheck -Path <path> -Online $false` 를 부른다.
- 양성은 `expect_rules` 의 ID 가 전부 나오고, `expect_prefix` 접두의 finding 이 1건 이상이며, 판정이 하한 이상이어야 통과한다.
- check-repo 의 모든 finding 은 `location` 이 비어 있지 않아야 하고 `why` 가 비어 있지 않아야 한다.
- 음성(NEG): `expect_rules=@()`, `expect_prefix=$null`, `expect_min_verdict='info'`. 시험은 severity 가 info 보다 높은 finding 이 0 인지 확인한다.
- 표본은 `[System.IO.File]::WriteAllText(path, text, (New-Object System.Text.UTF8Encoding($false)))` 로 쓴다.
- 위험 패턴 문자열은 조각을 이어 붙여 만든다. 도메인은 `.example`·`.test`·`.invalid` 만, 패키지 이름은 가짜만 쓴다. 단 악성 목록 표본은 시험 시점에 목록 파일에서 이름을 읽는다.
- 표본이 쓰는 인기 패키지 이름은 아래 고정 집합에서만 고른다(목록 작성자가 반드시 포함한다).
  - npm: `react` `react-dom` `express` `lodash` `axios` `chalk` `commander` `debug` `typescript` `jest`
  - pypi: `requests` `numpy` `pandas` `django` `flask` `urllib3` `setuptools` `six` `pyyaml` `click`
  - composer: `monolog/monolog` `guzzlehttp/guzzle` `symfony/console` `laravel/framework` `phpunit/phpunit` `psr/log` `nesbot/carbon` `vlucas/phpdotenv`
- 표본에서 지우는 일은 없다. `%TEMP%` 아래 실행 폴더에 남겨 둔다.
