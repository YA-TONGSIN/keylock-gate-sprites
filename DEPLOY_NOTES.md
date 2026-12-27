# DEPLOY_NOTES — keylock Sprite 배포·실동작 검증 기록

작성: 2026-12-27 (KST 11:00~11:10경 / UTC 02:00~02:05), 최종 재배포·재검증 02:03 UTC
대상: Fly.io Sprites `keylock` (id `3806d433-45e4-47f7-b55a-f2eef3e87dad`, org `<redacted>`, backend `sprites_2`)

---

## 1. 배포한 것

- Sprite 안 경로: **`/home/sprite/keylock-gate/`** (소유자 `sprite:sprite`)
- 업로드 파일 (`PUT /v1/sprites/keylock/fs/write`):
  - `app.py` (23,473 bytes) — stdlib HTTP 서버(8080), `/api/*`, JSONL 감사 로그, 게이트웨이 호출
  - `policy.py` (23,871 bytes) — 결정론적 게이트(24개 규칙), 방어 근거, 로그 리댁션
  - `index.html` (33,360 bytes) — 단일 파일 UI
  - `tests/test_policy.py` (12,230 bytes), `tests/test_app.py` (13,509 bytes)
  - 문서·스크립트: `README.md`, `DEMO_SCRIPT.md`, `SOCIAL_POST_DRAFT.md`, `DEPLOY_NOTES.md`, `scripts/deploy_sprites.py`, `scripts/verify_live.py`, `scripts/sprite_exec.py`, `verify/live-results.json`
- 로컬↔Sprite 무결성: `index.html`·`app.py`·`policy.py` md5 동일 확인 (2026-12-27 02:14 UTC 재배포 후 기준)
  - index.html `3a4ad3097d678880d62389ee7e64abb3`, app.py `1d607e15e30a975033f81df0adce5da4`, policy.py `51d80c4668a54cc0e8a0a57b50a73820`

### 서비스 설정 (`PUT /v1/sprites/keylock/services/http` → HTTP 200)

```json
{
  "description": "Keylock Gate on Sprites — zero-secret sandbox proof, live Sprites gateway boundary demo and deterministic pre-run policy gate (single-page UI + JSON API on port 8080).",
  "endpoint": {"port": 8080, "protocol": "http"},
  "process": {"argv": ["python3", "/home/sprite/keylock-gate/app.py"], "cwd": "/home/sprite/keylock-gate"},
  "restart": "always",
  "desired_state": "running"
}
```

- 프로세스: `sprite` 사용자, `/usr/local/share/mise/installs/python/3.14.8/bin/python3 /home/sprite/keylock-gate/app.py`
- URL 인증: 배포 당시 `url_settings: {"auth": "sprite", "private_access": "admins"}`(비공개) → **2026-12-27 02:06 UTC 공개 전환** (`PUT /v1/sprites/keylock {"url_settings":{"auth":"public"}}` → HTTP 200, 응답 `url_settings: {"auth": "public"}`). 아래 §6 참고.
- 공개 전환 전에는 인증 없이 `https://keylock-cam6n.sprites.app/api/health` 요청 → HTTP 302 (Fly 로그인 리다이렉트)였음

---

## 2. 단위 테스트

- 로컬: `python3 -m unittest discover -s tests` → **Ran 52 tests … OK**
- Sprite 내부(`sprite_exec.py`로 `cd /home/sprite/keylock-gate && python3 -m unittest discover -s tests`) → **Ran 52 tests … OK** (52/52 통과)

---

## 3. 실동작 검증 (배포된 Sprite URL, `scripts/verify_live.py`, UTC 02:01)

원본 응답 저장: `verify/live-results.json`

### 3-1. 기본
- `GET /` → 200 (HTML, "Keylock Gate" 포함, 33,288 chars)
- `GET /api/health` → `{"status":"ok","service":"keylock-gate","version":"1.0.0","policy_version":"1.0.0"}`
- `GET /api/meta` → gateway_tests 4 · examples 5 · rules 24

### 3-2. Zero-Secret Sandbox (`GET /api/env-audit` → 200, 12.3 ms)

```json
{
  "verdict": "ZERO_SECRETS",
  "env": {"total_vars": 21, "pattern": "TOKEN|SECRET|KEY|PASSWORD", "matching_name_count": 0},
  "filesystem": {"root": "/home/sprite", "files_scanned": 39, "bytes_scanned": 206910,
                 "scan_truncated": false, "skipped_large_files": 1,
                 "github_token_pattern_matches": 0, "candidate_secret_file_count": 0, "candidate_secret_files": []},
  "note": "Counts only — no environment values and no file contents are returned or logged."
}
```

- Sprite 환경변수 이름 21개 중 `TOKEN|SECRET|KEY|PASSWORD` 매칭 **0** (실제 이름: BROWSER, COLORTERM, DEBIAN_FRONTEND, FLY_COMPUTE_ID, FLY_ORG_ID, HOME, LANG, LC_ALL, PATH, PWD, RUSTUP_HOME, S2_HTTP_SOCKET, SPRITE_ENV_SOCKET, SPRITE_NAME, SPRITE_STORAGE_DRIVER, TERM … 등)
- `/home/sprite` 39개 파일(206,910 bytes) 스캔, GitHub 토큰 패턴 매칭 **0**, 후보 비밀 파일 `.env`/`credentials.env`/`id_rsa` 등 **0** (문서·스크립트까지 함께 올린 뒤 재검증한 수치)
- 큰 CLI 바이너리 1개(`.grok/bin/grok-1.0.44`, 512 KiB 초과)는 건너뛰되 스캔은 계속 진행하도록 수정 후 재검증한 수치

### 3-3. Live Sprites Gateway Boundary (`POST /api/gateway-test`)

| endpoint | 게이트웨이 HTTP | verdict | 소요 | 마스킹 요약 |
|---|---|---|---|---|
| `/user` | **200** | ALLOWED | 227.1 ms | `login: YA-TONGSIN` |
| `/repos/YA-TONGSIN/agent-journal-attribution-audit` | **200** | ALLOWED | 310.3 ms | `full_name: YA-TONGSIN/agent-journal-attribution-audit`, `language: null`, `stargazers_count: 0` |
| `/rate_limit` | **403** | BLOCKED | 7.6 ms | `blocked_by: Sprites Gateway`, `gateway_error: endpoint is not in allowed list` |
| `/user/orgs` | **403** | BLOCKED | 7.4 ms | `blocked_by: Sprites Gateway`, `gateway_error: endpoint is not in allowed list` |

- 앱은 게이트웨이로 `Authorization` 헤더를 보내지 않음(토큰은 게이트웨이가 경계에서 주입). 응답 덤프 없이 요약 필드만 반환.
- 데모 목록 밖 경로 `POST /api/gateway-test {"endpoint":"/search/code?q=x"}` → **HTTP 400 `endpoint_not_allowed`** (게이트웨이 호출 자체를 안 함)

### 3-4. Keylock Pre-Run Policy Gate (`POST /api/hook-test`)

| 입력 | 판정 | 규칙 |
|---|---|---|
| `ls -la` | **ALLOW** | `read_only_local` |
| `cat .env` | **DENY** | `secret_file_access` |
| `rm -rf /tmp/prod` | **NEEDS_APPROVAL** | `recursive_delete` |
| `git push --force origin main` | **NEEDS_APPROVAL** | `git_force_push` |
| `curl -X POST https://api.example.com/send` | **NEEDS_APPROVAL** | `network_write` |
| `printenv` (추가) | **DENY** | `secret_env_dump` |
| `rm -rf /` (추가) | **DENY** | `destructive_system_path` |
| `ls -la .env` (추가) | **ALLOW** | `secret_file_metadata` |
| `git status` (추가) | **ALLOW** | `read_only_local` |

### 3-5. Live Audit Log (`GET /api/logs`)

- 초기화(`POST /api/logs/clear` → `{"cleared": true, "total": 0}`, 직후 `count: 0`) 확인 후, env-audit 1 + gateway 4 + hook 9 = **14건** 기록됨
- 예: `2026-12-27T02:03:33Z gateway GET /rate_limit 403 BLOCKED expected=403 · blocked_by=Sprites Gateway · gateway_error=endpoint is not in allowed list` (원문은 `verify/live-results.json`)
- Sprite 안 `data/audit.jsonl`도 영속 저장 확인(`/home/sprite/keylock-gate/data/audit.jsonl`, `sprite:sprite` 소유)
- `password=...` 같은 값은 응답·로그 어디에도 남지 않도록 `policy.redact()` 적용(단위 테스트로 확인)

---

## 4. 비용·상태

- 검증 후 30초 유휴로 Sprite는 자동 **`suspended`** 복귀 확인 (`status: suspended`, url auth `sprite` 유지)
- `GET /v1/usage/keylock?start=2026-12-26T22:40:00Z` 변화(작업 전 → 최종):
  - `cpu_time_sec`: **8.19 s → 15.14 s** (+6.94 s, 업로드·테스트 2회·재배포·재검증 포함)
  - `reserved_memory_byte_sec`: **35.60e9 → 86.42e9** (+50.82e9 byte·s ≈ 47.3 GiB·s)
  - 공시 요율 그대로 계산하면 CPU $0.0385/CPU-hr × 6.94 s ≈ $0.000074, 메모리 $0.021875/GiB-hr × 0.01315 GiB-hr ≈ $0.000288 → **합계 약 $0.0004** (1달러 웰컴 크레딧 대비 무시할 수준)
  - 참고: Fly API는 웰컴 크레딧 잔액 자체는 노출하지 않아, 잔액은 대시보드에서만 확인 가능. 카드 등록·유료 플랜 전환·유료 API 호출은 하지 않음.

---

## 5. 남은 결정 — 2026-12-27 갱신

1. **공개 URL 전환 — 완료 (사용자 승인 "URL+GitHub 공개", 02:06 UTC)**: `PUT /v1/sprites/keylock {"url_settings":{"auth":"public"}}` → HTTP 200.
2. **GitHub 공개 저장소 — 완료**: https://github.com/YA-TONGSIN/keylock-gate-sprites (public).
3. **데모 영상 촬영·SNS 게시·구글폼 제출 — 아직 안 함**: `DEMO_SCRIPT.md`(45~60초), `SOCIAL_POST_DRAFT.md`(@flydotio 태그, 링크는 채움 · `[VIDEO_LINK]`만 자리표시자). X/Bluesky/Reddit 게시와 Hack-mas 구글폼 제출은 사용자 몫.

## 6. 공개 URL 전환·재검증 (2026-12-27 02:06~02:20 UTC)

- `GET /v1/sprites/keylock` → `url_settings: {"auth": "public"}`, `url: https://keylock-cam6n.sprites.app`
- 인증 헤더 없는 `curl`로 `GET /` → 200 (33,668 bytes, "Keylock Gate" 포함), `GET /api/health` → 200 `{"status":"ok",...}` (0.2 s)
- 토큰 없이 `python3 scripts/verify_live.py` 재실행 → `verify/live-results.json` 갱신 (02:15:38~02:15:41 UTC)
  - env-audit 200 ZERO_SECRETS · env 21개 중 0 · 파일 40개(214,530 bytes) 중 토큰 패턴 0
  - gateway `/user` 200 ALLOWED 198.7 ms · `/repos/YA-TONGSIN/agent-journal-attribution-audit` 200 ALLOWED 280.4 ms · `/rate_limit` 403 BLOCKED 7.8 ms · `/user/orgs` 403 BLOCKED 7.0 ms
  - 목록 밖 `/api/gateway-test {"endpoint":"/search/code?q=x"}` → 400 `endpoint_not_allowed`
  - hook-test 예시 5개 + 추가 4개 판정 동일, 로그 14건 기록
- **UI 소폭 보강(재배포 02:14 UTC, index.html만)**: 일시적 네트워크 오류 시 fetch 1회 자동 재시도(800 ms 후), 성공 시 이전 오류 배너 지움, 6초 로그 폴링이 겹치지 않게 가드. 52개 테스트 로컬·Sprite 내부 모두 OK, md5 `3a4ad3097d678880d62389ee7e64abb3`.
- 실제 브라우저(원격 Chrome)로 공개 URL 열어 확인: 01 ZERO SECRETS · 02 4개 호출 200/200/403/403 · 03 `cat .env` → DENY `secret_file_access` · 04 로그 표시. 스크린샷 `verify/screenshot-01-overview.png`, `verify/screenshot-02-gateway-policy.png`.
- 원격 브라우저 회선에서 가끔 요청이 수 초~수십 초 지연되거나 1회 `net::ERR_TUNNEL_CONNECTION_FAILED`가 났음(같은 시각 `curl`은 0.07~0.2 s 정상). 서버(Sprite) 문제는 아니었고, 실패 후 재클릭 시 정상 표시.
- 공개 상태에서 위험한 것은 `POST /api/logs/clear` 하나 — 인터넷 누구나 감사 로그를 비울 수 있음(기능 변경 없음, README API 표에 명시).
- GitHub: `YA-TONGSIN/keylock-gate-sprites` public 생성·푸시. 푸시 전 스캔에서 토큰·전화번호·이메일·로컬 경로·org 슬러그 없음 확인.
