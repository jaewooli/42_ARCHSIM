# archsim 프로젝트 WBS 및 향후 과제 백로그

> **기준일**: 2026-12-08 | **현재 버전**: `v0.1.0` (`4b65743`) | **목표 릴리즈**: `v1.0.0` (2026-12-19)
>
> *기준일(`2026-12-08`)부터 12일 압축 일일 스프린트 계획입니다.*

---

## 1. 핵심 개발 원칙

1. **모든 버그는 P0** — 버그·예외·논리적 결함은 발견 즉시 최우선 수정하며, **한 단계(WBS 항목)를 수행할 때마다 반드시 자동 검증(단위·회귀·경계값 테스트 및 스모크 체크)을 통과해야 완료(`✅`)로 처리**합니다.
2. **P1까지는 기존 기능의 완성도 극대화** — 새로운 외부 연동이나 부가 기능(P2)보다 현재 구현된 파서·예측기·시뮬레이터·익스포터·CLI/API가 **에러·버그·논리적 모순 없이 완벽히 동작**하도록 만드는 데 집중합니다.
3. **모든 코드·필드는 존재 이유를 가진다 (Zero Dead Code / Zero Unused Fields)** — 모델·파서·팩토리에 선언된 모든 필드와 변수가 실제 시뮬레이션·예측·검증에 사용되거나, 불필요하다면 제거되어야 합니다.
4. **LLM-First 의미 해석 + 결정론적 가드레일 + 테스트 격리** — 비정형 자연어·시나리오 설계는 OpenAI 호환 LLM(Structured Output)을 우선 활용하되, Pydantic 스키마·Enum·엣지 무결성 검증 및 대량 타임시리즈 시뮬레이션(`--seed` 재현성)은 결정론적 코드가 책임집니다. 또한 `pytest` 기본 실행은 `tests/conftest.py`로 라이브 LLM 호출을 차단하고 실제 연동 테스트는 `@pytest.mark.live_llm`으로 격리합니다.

---

## 2. 프로젝트 현황 요약

- **현재 상태**: **Phase 1 (Core Engine MVP) 완료** → **Phase 2 `2.1`·`2.1b` 완료, 다음 `2.2` 진행 대기**
- **코드베이스**: 커밋 `4b65743` (`Initial commit: archsim core engine`), 29개 파일 구성
- **검증 기준**: `.venv/bin/pytest -v` (**29/29 통과** — 기존 8건 + P0 검증 14건 + LLM 파서/격리 7건)

---

## 3. 압축 마일스톤 일정 (12일 스프린트: 2026-12-08 ~ 2026-12-19)

```mermaid
flowchart LR
    P1["Phase 1: Core Engine MVP<br/>(~12/08 · 완료)"]
    P2["Phase 2: P0/P1 기존 기능 완성도 극대화<br/>(12/08 ~ 12/10 · 3일)"]
    P3["Phase 3: 파서 확장 & 시나리오 고도화<br/>(12/11 ~ 12/13 · 3일)"]
    P4["Phase 4: 스트리밍, SIEM 연동 & 웹 UI<br/>(12/14 ~ 12/17 · 4일)"]
    P5["Phase 5: QA, CI/CD & v1.0.0 릴리즈<br/>(12/18 ~ 12/19 · 2일)"]

    P1 --> P2 --> P3 --> P4 --> P5
```

| Phase | 마일스톤명 | 일정 | 상태 | 핵심 목표 |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | Core Engine MVP | ~ 2026-12-08 | ✅ 완료 | 4종 파서, 예측기, 시뮬레이터, 5종 익스포터, CLI/API 기반 구축 |
| **Phase 2** | P0/P1 기존 기능 완성도 극대화 (무오류·무버그·데드코드 0) | 2026-12-08 ~ 2026-12-10 (3일) | 🚧 진행 중 | P0 버그·논리 오류·데드코드 제거, 미사용 필드 실사용 연결, OS/시간/토폴로지/OCSF 완결성 확보 |
| **Phase 3** | 파서 확장 & 공격 시나리오 고도화 | 2026-12-11 ~ 2026-12-13 (3일) | 📋 예정 | Terraform Plan JSON/모듈, K8s RBAC/Compose, 신규 MITRE 시나리오 & 커스텀 DSL |
| **Phase 4** | 스트리밍, SIEM 연동 & 웹 UI | 2026-12-14 ~ 2026-12-17 (4일) | 📋 예정 | 제너레이터 기반 스트리밍, 실시간 SIEM Sink/네이티브 포맷, 탐지 평가기, 웹 대시보드 |
| **Phase 5** | QA, CI/CD & `v1.0.0` 릴리즈 | 2026-12-18 ~ 2026-12-19 (2일) | 📋 예정 | 전체 회귀/성능 벤치마크 테스트, GitHub Actions CI, Docker 패키징 및 문서화 |

---

## 4. 미사용 필드 및 데드코드 감사표 (Zero Dead Code 추적)

현재 코드베이스에서 선언만 되어 있거나 실질적으로 미사용/부분 사용 중인 항목과 연결 목표 WBS입니다.

| 대상 파일 / 심볼 | 현재 상태 | 문제점 | 연결 / 정리 대상 |
| :--- | :--- | :--- | :--- |
| `natural_language.py` `matched_types` | 쓰기만 하고 미참조 | `parse_natural_language` 내 데드 코드 | ✅ `2.1`에서 제거 완료 |
| `ArchitectureSpec.edges` | 파싱만 되고 미사용 | 시뮬레이션 경로/연관 로그 생성 시 무시됨 | `2.2` (멀티홉 상관관계 연결) |
| `ArchitectureSpec.environments` | 파싱만 되고 미사용 | 환경(`production`/`staging` 등)이 이벤트·리스크에 미반영 | `2.2` (환경 메타데이터/타겟 반영) |
| `InfraComponent.tags` | 파싱만 되고 미사용 | 자산 태그가 이벤트 라벨·대상 선정에 미반영 | `2.2` (컴포넌트 컨텍스트 반영) |
| `BehaviorProfile.active_hours_utc` | 생성만 되고 미사용 | `simulate_telemetry()`가 균일 분포(`rng.randint`)만 사용 | `2.3` (시간대 가중치 분포 연결) |
| `BehaviorProfile.privilege_level` | 생성만 되고 미사용 | 권한 수준에 따른 액션·실패율·타겟 차등 미반영 | `2.3` (액션/타겟 권한 검증 연결) |
| `BehaviorProfile.typical_actions` | 생성만 되고 미사용 | 베이스라인 이벤트가 `typical_actions`를 무시하고 랜덤 선택 | `2.3` (액터별 대표 행위 가중치 연결) |
| `EndpointProfile.os_version` | 생성만 되고 미사용 | 이벤트 및 OS 분기 로직에서 미참조 | `2.4` (OS별 단말 메타/이벤트 연결) |
| `EndpointProfile.mac_address` | 생성만 되고 미사용 | EDR 네트워크/프로세스/OCSF device에 미노출 | `2.4` / `2.5` (단말 식별자 연결) |

---

## 5. 상세 WBS (Phase 1 ~ Phase 5)

### Phase 1. Core Engine MVP (`1.1`~`1.6`) — ✅ 완료 (`2026-12-08`)

| WBS ID | 작업 항목 | 주요 산출물 / 대상 경로 | 우선순위 | 상태 |
| :--- | :--- | :--- | :--- | :--- |
| `1.1` | Canonical 모델 및 카탈로그 설계 | `src/archsim/models.py`, `src/archsim/catalog.py` | - | ✅ 완료 (`2026-12-08`) |
| `1.2` | 기본 4종 인프라 파서 구현 (YAML/JSON, Terraform, K8s, 한/영 자연어) | `src/archsim/parsers/` | - | ✅ 완료 (`2026-12-08`) |
| `1.3` | 규칙 기반 액터 예측 및 결정론적 팩토리 구현 | `src/archsim/predictor/` | - | ✅ 완료 (`2026-12-08`) |
| `1.4` | 정상 베이스라인 + 4종 MITRE ATT&CK 공격 체인 시뮬레이터 | `src/archsim/simulator/` | - | ✅ 완료 (`2026-12-08`) |
| `1.5` | 5종 포맷 익스포터 구현 (`json`, `ndjson`, `ocsf`, `syslog`, `cef`) | `src/archsim/exporters/` | - | ✅ 완료 (`2026-12-08`) |
| `1.6` | Typer CLI, FastAPI REST API 및 통합 테스트 8건 작성 | `src/archsim/cli.py`, `src/archsim/api/app.py`, `tests/test_engine.py` | - | ✅ 완료 (`2026-12-08`) |

### Phase 2. P0/P1 기존 기능 완성도 극대화 (`2.1`~`2.5`) — 🚧 진행 중 (`2026-12-08` ~ `2026-12-10`)

| WBS ID | 일정 | 작업 항목 | 주요 내용, 대상 경로 및 필수 검증 기준 | 우선순위 | 상태 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2.1` | 12/08 | **P0 버그·논리적 오류·데드코드 제거** | `rules.py` 비매칭 override 누락·`total_actors` 합계 정합성·미등록 시나리오 예외 처리, `natural_language.py` `"웹 방화벽"` 오탐/중복 패턴·한글 조사(`re.ASCII`) 및 `matched_types` 데드코드 제거, `topology.py` 잘못된 `edges`/누락 `type` 검증, `api/app.py` 422 예외 핸들링, `README.md` Linux/macOS/Windows 가이드 정비. **검증**: `tests/test_p0_validation.py` + `pytest -v` (22/22) + CLI 스모크 체크 | **P0** | ✅ 완료 (`2026-12-08`) |
| `2.1b` | 12/08 | **OpenAI 호환 멀티 프로바이더 LLM 자연어 파서 전환 & 보안·격리 정비** | `src/archsim/llm.py` (`SecretStr`, `.env` 로더, `429`/`5xx` 백오프 재시도, `OpenAICompatibleLLMClient`), `natural_language.py` LLM Structured Output 우선 파싱 + Fallback, CLI `--llm/--no-llm`/`--strict-llm`, API `/health` 상태 & `use_llm`/`strict_llm`, `.gitignore`/`.env.example`, `tests/conftest.py` 테스트 격리. **검증**: `tests/test_llm_parser.py` + `pytest -v` (29/29) | **P1** | ✅ 완료 (`2026-12-08`) |
| `2.2` | 12/09 | **자산 고정 IP/FQDN 할당 & `edges`/`environments`/`tags` 실사용 연결** | 컴포넌트별 결정론적 사설 IP·FQDN 부여(하드코딩/랜덤 `dst_ip` 제거), `spec.edges`·`environments`·`tags`를 시뮬레이션 경로 및 컨텍스트에 연결. **검증**: 동일 컴포넌트 대상 IP 일관성·토폴로지 경로 기반 이벤트 상관관계 테스트 | **P0/P1** | ⬜ 대기 |
| `2.3` | 12/09 | **`active_hours_utc`/`privilege_level`/`typical_actions` 실사용 + Stateful 세션** | 시간대 가중치 분포(업무시간 집중/내부자 야간 이상치), 권한·행위 프로필 연동, 로그인→VPN→Bastion→DB 등 상태 전이 시퀀스 구현. **검증**: 시간대 분포·권한 일관성·세션 시퀀스 단위 테스트 | **P1** | ⬜ 대기 |
| `2.4` | 12/10 | **OS별 행위 현실화 & `os_version`/`mac_address` 반영 + 오탐 노이즈** | Windows/macOS/Linux별 프로세스·파일 경로·공격 체인 분기, 동적 PID/PPID 트리 생성, `os_version`/`mac_address` 반영, 오탐 유발 정상 행위(Benign Anomaly) 추가. **검증**: macOS/Linux 단말 Windows 경로 0건 및 PID 중복 제거 테스트 | **P1** | ⬜ 대기 |
| `2.5` | 12/10 | **OCSF v1.1 스키마 정합성 보강 및 검증** | `activity_id`, `type_uid` (`class_uid * 100 + activity_id`), `device.mac`/`os` 등 OCSF v1.1 필수 필드 보강 및 스키마 검증. **검증**: 모든 로그 소스별 OCSF 변환 스키마 검증 테스트 | **P1** | ⬜ 대기 |

### Phase 3. 파서 확장 & 공격 시나리오 고도화 (`3.1`~`3.4`) — 📋 예정 (`2026-12-11` ~ `2026-12-13`)

| WBS ID | 일정 | 작업 항목 | 주요 내용 및 필수 검증 기준 | 우선순위 | 상태 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `3.1` | 12/11 | **Terraform 파서 고도화** | `terraform show -json` Plan JSON 파싱, `module`/`variable`/`locals` 해석, 중첩 블록 안전 파싱. **검증**: 모듈/변수 포함 TF 및 Plan JSON 파싱 테스트 | **P1** | ⬜ 대기 |
| `3.2` | 12/12 | **Kubernetes 파서 고도화 & Docker Compose 지원** | `Service` 노출 타입, RBAC(`ClusterRoleBinding`) 과권한, `privileged` Pod 탐지, `docker-compose.yml` 파서 추가. **검증**: K8s RBAC/노출 및 Compose 파싱 테스트 | **P1** | ⬜ 대기 |
| `3.3` | 12/13 | **MITRE ATT&CK 시나리오 확장 (LLM 보조 초안 옵션 포함)** | Ransomware, CI/CD Supply Chain, Cloud IMDS/SSRF, DNS Tunneling, Impossible Travel, Container Escape 추가 및 아키텍처 맞춤형 LLM 시나리오 초안 생성 옵션 지원. **검증**: 각 시나리오 체인·MITRE 라벨·상관 ID 검증 | **P1** | ⬜ 대기 |
| `3.4` | 12/13 | **YAML 기반 사용자 정의 시나리오 DSL & LLM 생성기** | 사용자가 YAML로 커스텀 다단계 공격 체인을 정의하거나 자연어에서 LLM으로 DSL 초안을 생성·검증하는 로더 구현. **검증**: 커스텀 DSL 시뮬레이션 E2E 테스트 | **P2** | ⬜ 대기 |

### Phase 4. 대용량 스트리밍, SIEM 연동 & 웹 UI (`4.1`~`4.4`) — 📋 예정 (`2026-12-14` ~ `2026-12-17`)

| WBS ID | 일정 | 작업 항목 | 주요 내용 및 필수 검증 기준 | 우선순위 | 상태 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `4.1` | 12/14 | **메모리 효율적 제너레이터/스트리밍 파이프라인** | 5,000+ 액터 / 100만+ 이벤트 규모에서도 OOM 없이 NDJSON/OCSF/Syslog를 스트리밍 출력하는 아키텍처 전환. **검증**: 메모리 상한·스트리밍 출력 일관성 테스트 | **P1** | ⬜ 대기 |
| `4.2` | 12/15 | **실시간 리플레이 & SIEM Sink 전송 + 네이티브 포맷** | Syslog UDP/TCP, Splunk HEC, OpenSearch/Elasticsearch Sink 연동 및 CloudTrail/Okta/CrowdStrike 네이티브 포맷 지원. **검증**: Mock Sink 전송 테스트 | **P2** | ⬜ 대기 |
| `4.3` | 12/16 | **탐지 룰 벤치마크 평가기** | Ground-Truth 라벨 기반 Precision/Recall/F1, MTTD, Kill-Chain Coverage 리포트 생성 및 Sigma 룰 연동. **검증**: 평가 지표 계산 정확성 테스트 | **P2** | ⬜ 대기 |
| `4.4` | 12/17 | **인터랙티브 웹 대시보드** | 아키텍처 토폴로지 그래프, 액터 분포/스케일 조절, 이벤트 타임라인 & MITRE ATT&CK 히트맵 UI. **검증**: API 연동 및 프론트엔드 빌드/동작 확인 | **P2** | ⬜ 대기 |

### Phase 5. QA, 패키징 & 운영 자동화 (`5.1`~`5.3`) — 📋 예정 (`2026-12-18` ~ `2026-12-19`)

| WBS ID | 일정 | 작업 항목 | 주요 내용 및 필수 검증 기준 | 우선순위 | 상태 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `5.1` | 12/18 | **전체 회귀/경계값/성능 벤치마크 테스트** | 파서/예측기/시뮬레이터/익스포터 전수 테스트 및 5,000 액터 규모 벤치마크. **검증**: 전체 `pytest` 100% 통과 | **P1** | ⬜ 대기 |
| `5.2` | 12/18 | **CI/CD 파이프라인 구축** | GitHub Actions 워크플로(`pytest`, `ruff`, `mypy`, 커버리지 게이트). **검증**: 로컬 `ruff` & `mypy` 0 에러 | **P1** | ⬜ 대기 |
| `5.3` | 12/19 | **Docker 패키징 & `v1.0.0` 릴리즈 문서화** | `Dockerfile`, `docker-compose.yml` 데모 환경, 상세 API/CLI 레퍼런스 및 릴리즈 노트. **검증**: 컨테이너 빌드 및 헬스체크 통과 | **P2** | ⬜ 대기 |

---

## 6. 진행 리마인더 (작업 루프 규칙)

1. 새로운 WBS 항목 시작 전 [docs/WBS.md](file:///home/jaeu1341/42_ARCHSIM/docs/WBS.md)의 상태와 검증 기준을 확인합니다.
2. 구현 완료 후 **반드시 자동 검증 테스트를 작성·실행**하고 통과 여부를 확인한 뒤에만 `✅ 완료 (YYYY-MM-DD)`로 갱신합니다.
3. 완료 후 다음 WBS 항목(`2.2` → `2.3` → `2.4` → ...)을 즉시 상기시킵니다.
