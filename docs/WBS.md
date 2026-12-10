# archsim 프로젝트 WBS 및 향후 과제 백로그

> **기준일**: 2026-12-08 | **현재 버전**: `v0.1.0` (`4b65743`) | **목표 릴리즈**: `v1.0.0` (2026-12-19)
>
> *기준일(`2026-12-08`)부터 12일 압축 일일 스프린트 계획입니다.*

---

## 1. 프로젝트 10대 핵심 원칙 (Design & Engineering Rules)

1. **모든 버그는 P0** — 버그·예외·논리 결함은 발견 즉시 최우선 수정하며, 한 단계를 수행할 때마다 자동 검증(단위·회귀·스모크 체크)을 통과해야 완료(`✅`)로 처리합니다.
2. **동작 테스트보다 도메인 불변성(Invariant) 테스트 우선** — "에러 없이 끝난다"가 아니라 *"무권한 액터가 감사 로그를 내지 않는가", "로그인 전에 결제가 일어나지 않는가", "1분 창에서 시간이 넘치지 않는가"* 를 검증합니다.
3. **Zero Dead Code / Zero Unused Fields** — 모델·파서·팩토리에 선언된 모든 필드와 변수는 실제 시뮬레이션·예측·검증에 쓰여야 하며, 쓰지 않으면 제거합니다.
4. **단일 진실 공급원(Single Source of Truth)** — 서브넷 대역(`ZONE_SUBNET_PREFIX`), 시간대 기준, 카탈로그 규칙은 한 곳에만 정의하고 다른 모듈이 중복 하드코딩하지 않습니다.
5. **"What(내용)"은 LLM, "How(구조·실행)"는 결정론적 코드** — 도메인명·부서/서비스명·컴포넌트별 API/SQL/버킷·다채로운 작업 에피소드는 LLM 배치 생성으로 현실성을 확보하고, 스키마 검증·고유 ID/IP/MAC·시간/권한/OS 불변식·대량 실행(`--seed` 재현성)·포맷 직렬화는 코드 엔진이 책임집니다.
6. **LLM 가드레일 · 오프라인 Fallback · 테스트 격리** — 모든 LLM 출력은 Pydantic/Enum 가드레일로 정제하고, 무키/장애 시 결정론적 Fallback을 유지하며, 기본 `pytest`는 `tests/conftest.py`로 라이브 LLM 호출을 차단합니다(`@pytest.mark.live_llm` 분리).
7. **시크릿 보호 & 전역 상태 비변조** — API 키는 `SecretStr`과 `.gitignore`(`.env`)로 보호하고, `.env` 로더 등 설정 코드는 `os.environ` 같은 전역 상태를 변조하지 않습니다.
8. **하위 소비자(Downstream Consumer) 계약 존중** — 상위 모듈 변경 시 Syslog 앞 5개 키 순서, OCSF 스키마, REST API 422/502 상태 코드 등 소비자 계약을 함께 확인합니다.
9. **원자적 커밋(Atomic Commit) 단위 진행** — 한 번에 한 기능(1~2 핵심 파일 + 전용 테스트)만 구현·검증해 깔끔한 Git 이력을 유지합니다.
10. **P1 완성도 우선** — 외부 SIEM 연동·웹 UI(P2)로 넘어가기 전에 파서·예측기·시뮬레이터·익스포터의 무오류·무버그·리얼리즘을 완성합니다.

---

## 1-1. 설계 아키텍처 기준 (LLM vs 결정론적 코드 경계)

| # | 기능 단위 (모듈) | LLM 사용 | 공학적 역할 분담 |
| :-: | :--- | :-: | :--- |
| 1 | 정형 파서 (`topology.py`, `terraform.py`, `kubernetes.py`) | ❌ 미사용 | 엄격한 문법의 기계 가독 입력 — 정형 파서가 100% 정확·무료 |
| 2 | 비정형 자연어 파서 (`natural_language.py`) | ✅ 사용 (규칙 Fallback) | 부정문·다중 인스턴스·관계 추출(1회 호출 + `parse_topology_dict` 가드레일) |
| 3 | 정규화 · 토폴로지 인덱싱 (`base.py`, `context.py`) | ❌ 미사용 | 무충돌 IP/FQDN 할당, `edges` 그래프 무결성 보장 |
| 4 | 액터 수량/식별자 (`rules.py`, `factory.py`) + `DomainContext` | 🔀 하이브리드 | 수량 산술·IP/MAC/Agent ID는 코드, 도메인/부서/서비스명은 LLM 1회 주입(`DomainContext`) |
| 5 | 컴포넌트별 `TelemetryPlan` & `EpisodeGenerator` (Phase 3) | ✅ 사용 (기본 풀 Fallback) | 자산 의미별 SQL/URI/버킷 및 다양한 작업 에피소드 배치 생성 |
| 6 | 공격 시나리오 & 커스텀 DSL (`threats.py`, Phase 3 DSL) | 🔀 하이브리드 | 벤치마크용 기본 체인은 코드, 아키텍처 맞춤형 시나리오·DSL 초안은 LLM |
| 7 | 대량 실행 루프 (`simulator/__init__.py`, `baseline.py`, `sessions.py`) | ❌ 미사용 | LLM이 생성한 `DomainContext`/에피소드/DSL을 시간·권한·OS·`--seed` 규칙으로 고속 전개 |
| 8 | 멀티 포맷 익스포터 · 탐지 평가기 (`ocsf.py`, `syslog_cef.py`) | ❌ 미사용 | OCSF v1.1/Syslog/CEF 프로토콜 정합성 및 Precision/Recall/F1 수식 계산 |

---

## 2. 프로젝트 현황 요약

- **현재 상태**: **Phase 1 & Phase 2 + WBS `3.1`~`3.3` 완료** → **Phase 3 (`3.4` MITRE ATT&CK 시나리오 확장 & 커스텀 DSL + Blind Probing) 진행 대기**
- **코드베이스**: `WBS 3.3-1` 커밋 기반 확장 진행 중
- **검증 기준**: `.venv/bin/pytest -v` (**82/82 통과**)

---

## 3. 마일스톤 일정 (12일 스프린트: 2026-12-08 ~ 2026-12-19)

```mermaid
flowchart LR
    P1["Phase 1: Core Engine MVP<br/>(~12/08 · 완료)"]
    P2["Phase 2: P0/P1 기존 기능 완성도 극대화<br/>(12/08 ~ 12/10 · 3일)"]
    P3["Phase 3: 파서 확장 & 시나리오 고도화<br/>(12/11 ~ 12/13 · 3일)"]
    P4["Phase 4: 스트리밍, SIEM 연동 & 웹 UI<br/>(12/14 ~ 12/17 · 4일)"]
    P5["Phase 5: QA, CI/CD & v1.0.0 릴리즈<br/>(12/18 ~ 12/19 · 2일)"]

    P1 --> P2 --> P3 --> P4 --> P5
```

| Phase             | 마일스톤명                                                 | 일정                          | 상태       | 핵심 목표                                                                                     |
| :---------------- | :--------------------------------------------------------- | :---------------------------- | :--------- | :-------------------------------------------------------------------------------------------- |
| **Phase 1** | Core Engine MVP                                            | ~ 2026-12-08                  | ✅ 완료    | 4종 파서, 예측기, 시뮬레이터, 5종 익스포터, CLI/API 기반 구축                                 |
| **Phase 2** | P0/P1 기존 기능 완성도 극대화 (무오류·무버그·데드코드 0) | 2026-12-08 ~ 2026-12-10 (3일) | ✅ 완료 (`2026-12-09`) | P0 버그·논리 오류·데드코드 제거, 미사용 필드 실사용 연결, OS/시간/토폴로지/OCSF 완결성 확보 |
| **Phase 3** | 파서 확장 & 공격 시나리오 고도화                           | 2026-12-11 ~ 2026-12-13 (3일) | ✅ 완료 (`2026-12-10`) | Terraform Plan JSON/모듈, K8s RBAC/Compose, LLM `DomainContext`·`TelemetryPlan`·`EpisodeGenerator`, MITRE 10종 + Blind Probing & YAML/LLM 커스텀 DSL |
| **Phase 4** | 스트리밍, SIEM 연동 & 웹 UI                                | 2026-12-14 ~ 2026-12-17 (4일) | 🚧 진행 중 | 제너레이터 기반 스트리밍, 실시간 SIEM Sink/네이티브 포맷, 탐지 평가기, 웹 대시보드            |
| **Phase 5** | QA, CI/CD & `v1.0.0` 릴리즈                              | 2026-12-18 ~ 2026-12-19 (2일) | 📋 예정    | 전체 회귀/성능 벤치마크 테스트, GitHub Actions CI, Docker 패키징 및 문서화                    |

---

## 4. 미사용 필드 및 데드코드 감사표 (Zero Dead Code 추적)

현재 코드베이스에서 선언만 되어 있거나 실질적으로 미사용/부분 사용 중인 항목과 연결 목표 WBS입니다.

| 대상 파일 / 심볼                          | 현재 상태          | 문제점                                                        | 연결 / 정리 대상                       |
| :---------------------------------------- | :----------------- | :------------------------------------------------------------ | :------------------------------------- |
| `natural_language.py` `matched_types` | 쓰기만 하고 미참조 | `parse_natural_language` 내 데드 코드                       | ✅ `2.1`에서 제거 완료               |
| `ArchitectureSpec.edges`                | 파싱만 되고 미사용 | 시뮬레이션 경로/연관 로그 생성 시 무시됨                      | ✅ `2.2`에서 `TopologyContext`·멀티홉 상관관계 연결 완료 |
| `ArchitectureSpec.environments`         | 파싱만 되고 미사용 | 환경(`production`/`staging` 등)이 이벤트·리스크에 미반영 | ✅ `2.2`에서 FQDN·이벤트 `environment` 컨텍스트 연결 완료 |
| `InfraComponent.tags`                   | 파싱만 되고 미사용 | 자산 태그가 이벤트 라벨·대상 선정에 미반영                   | ✅ `2.2`에서 `component_tags`·환경 분기 연결 완료       |
| `BehaviorProfile.active_hours_utc`      | 생성만 되고 미사용 | `simulate_telemetry()`가 균일 분포(`rng.randint`)만 사용  | ✅ `2.3-1`에서 시간대 가중치·버스트·야간 편향 연결 완료 |
| `BehaviorProfile.privilege_level`       | 생성만 되고 미사용 | 권한 수준에 따른 액션·실패율·타겟 차등 미반영               | ✅ `2.3-2`에서 권한별 HTTP/SSH/K8s/DB/MFA 제약 연결 완료 |
| `BehaviorProfile.typical_actions`       | 생성만 되고 미사용 | 베이스라인 이벤트가 `typical_actions`를 무시하고 랜덤 선택  | ✅ `2.3-2`에서 가중 로그소스·액션 매핑 연결 완료 |
| `EndpointProfile.os_version`            | 생성만 되고 미사용 | 이벤트 및 OS 분기 로직에서 미참조                             | ✅ `2.4-1`/`2.4-2`에서 `EDR_*` 단말 메타 연결 완료 |
| `EndpointProfile.mac_address`           | 생성만 되고 미사용 | EDR 네트워크/프로세스/OCSF device에 미노출                    | ✅ `2.4`/`2.5`에서 `EDR_*` 및 OCSF `device.mac` 연결 완료 |

---

## 5. 상세 WBS (Phase 1 ~ Phase 5)

### Phase 1. Core Engine MVP (`1.1`~`1.6`) — ✅ 완료 (`2026-12-08`)

| WBS ID  | 작업 항목                                                                    | 주요 산출물 / 대상 경로                                                      | 우선순위 | 상태                     |
| :------ | :--------------------------------------------------------------------------- | :--------------------------------------------------------------------------- | :------- | :----------------------- |
| `1.1` | Canonical 모델 및 카탈로그 설계                                              | `src/archsim/models.py`, `src/archsim/catalog.py`                        | -        | ✅ 완료 (`2026-12-08`) |
| `1.2` | 기본 4종 인프라 파서 구현 (YAML/JSON, Terraform, K8s, 한/영 자연어)          | `src/archsim/parsers/`                                                     | -        | ✅ 완료 (`2026-12-08`) |
| `1.3` | 규칙 기반 액터 예측 및 결정론적 팩토리 구현                                  | `src/archsim/predictor/`                                                   | -        | ✅ 완료 (`2026-12-08`) |
| `1.4` | 정상 베이스라인 + 4종 MITRE ATT&CK 공격 체인 시뮬레이터                      | `src/archsim/simulator/`                                                   | -        | ✅ 완료 (`2026-12-08`) |
| `1.5` | 5종 포맷 익스포터 구현 (`json`, `ndjson`, `ocsf`, `syslog`, `cef`) | `src/archsim/exporters/`                                                   | -        | ✅ 완료 (`2026-12-08`) |
| `1.6` | Typer CLI, FastAPI REST API 및 통합 테스트 8건 작성                          | `src/archsim/cli.py`, `src/archsim/api/app.py`, `tests/test_engine.py` | -        | ✅ 완료 (`2026-12-08`) |

### Phase 2. P0/P1 기존 기능 완성도 극대화 (`2.1`~`2.5`) — ✅ 완료 (`2026-12-09`)

| WBS ID   | 일정  | 작업 항목                                                                                     | 주요 내용, 대상 경로 및 필수 검증 기준                                                                                                                                                                                                                                                                                                                                                                                                        | 우선순위        | 상태                     |
| :------- | :---- | :-------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------- | :----------------------- |
| `2.1`  | 12/08 | **P0 버그·논리적 오류·데드코드 제거**                                                 | `rules.py` 비매칭 override 누락·`total_actors` 합계 정합성·미등록 시나리오 예외 처리, `natural_language.py` `"웹 방화벽"` 오탐/중복 패턴·한글 조사(`re.ASCII`) 및 `matched_types` 데드코드 제거, `topology.py` 잘못된 `edges`/누락 `type` 검증, `api/app.py` 422 예외 핸들링, `README.md` Linux/macOS/Windows 가이드 정비. **검증**: `tests/test_p0_validation.py` + `pytest -v` (22/22) + CLI 스모크 체크 | **P0**    | ✅ 완료 (`2026-12-08`) |
| `2.1b` | 12/08 | **OpenAI 호환 멀티 프로바이더 LLM 자연어 파서 전환 & 보안·격리 정비**                  | `src/archsim/llm.py` (`SecretStr`, `.env` 로더, `429`/`5xx` 백오프 재시도, `OpenAICompatibleLLMClient`), `natural_language.py` LLM Structured Output 우선 파싱 + Fallback, CLI `--llm/--no-llm`/`--strict-llm`, API `/health` 상태 & `use_llm`/`strict_llm`, `.gitignore`/`.env.example`, `tests/conftest.py` 테스트 격리. **검증**: `tests/test_llm_parser.py` + `pytest -v` (29/29)                 | **P1**    | ✅ 완료 (`2026-12-08`) |
| `2.2`  | 12/09 | **자산 고정 IP/FQDN 할당 & `edges`/`environments`/`tags` 실사용 연결**            | 컴포넌트별 결정론적 사설 IP·FQDN 부여(`models.py`, `parsers/base.py`, `parsers/topology.py`), `TopologyContext`(`simulator/context.py`) 기반 `edges` 멀티홉 상관관계·`environments`·`tags` 실사용 연결(`baseline.py`, `threats.py`, `simulator/__init__.py`, `ocsf.py`). **검증**: `tests/test_topology_ip_and_edges.py` + `pytest -v` (32/32) | **P0/P1** | ✅ 완료 (`2026-12-08`) |
| `2.3`  | 12/09 | **`active_hours_utc`/`privilege_level`/`typical_actions` 실사용 + Stateful 세션** | `2.3-1` 시간대 가중치 분포·버스트(`simulator/__init__.py`), `2.3-2` 권한·행위 제약(`baseline.py`), `2.3-3` Stateful 세션 시퀀스(`simulator/sessions.py`). **검증**: `test_time_distribution.py`, `test_invariants.py`, `test_behavior_profile.py`, `test_sessions.py` + `pytest -v` (46/46) | **P1**    | ✅ 완료 (`2026-12-08`) |
| `2.4`  | 12/10 | **OS별 행위 현실화 & `os_version`/`mac_address` 반영 + 오탐 노이즈**                | `2.4-1` (`baseline.py` OS별 프로세스/경로·`os_version`/`mac_address`), `2.4-2` (`threats.py` OS별 공격 체인·동적 PID/PPID 트리), `2.4-3` (OS별 오탐 유발 정상 행위 Benign Anomaly). **검증**: `test_os_realism.py`, `test_benign_anomalies.py` + `pytest -v` (55/55) | **P1**    | ✅ 완료 (`2026-12-09`) |
| `2.5`  | 12/10 | **OCSF v1.1 스키마 정합성 보강 및 검증**                                                | `activity_id`, `type_uid` (`class_uid * 100 + activity_id`), `type_name`, `status_id`, `device.mac`/`device.os`, `file`/`query`/`email` 객체 보강(`exporters/ocsf.py`). **검증**: `tests/test_ocsf_exporter.py` 18종 전수 검증 + `pytest -v` (56/56) | **P1**    | ✅ 완료 (`2026-12-09`) |

### Phase 3. 파서 확장 & 공격 시나리오 고도화 (`3.1`~`3.4`) — ✅ 완료 (`2026-12-10`)

| WBS ID  | 일정  | 작업 항목                                                      | 주요 내용 및 필수 검증 기준                                                                                                                                                                                              | 우선순위     | 상태    |
| :------ | :---- | :------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- | :------ |
| `3.1` | 12/11 | **Terraform 파서 고도화**                                | 중첩 블록/주석(`#`,`//`,`/* */`)/heredoc/문자열(`$${`) 안전 HCL 스캐너, `.tf.json` 지원, `variable`·`locals`(다단 참조)·`merge()`·삼항연산자/인터폴레이션·`count` 해석, 원격(레지스트리 서브모듈 오분류 방지)/로컬 `module` 재귀(순환 방어), 충돌 없는 ID/경계·문자열 안전 엣지, `terraform show -json` Plan/State JSON 파싱(`parsers/terraform.py`, `parsers/__init__.py`). **검증**: `tests/test_terraform_parser.py` + `pytest -v` (70/70) + CLI 스모크 체크 | **P1** | ✅ 완료 (`2026-12-09`) |
| `3.2` | 12/12 | **Kubernetes 파서 고도화 & Docker Compose 지원**         | 2패스 K8s 파싱(`Service` `LoadBalancer`/`NodePort`/`externalIPs`·`Ingress`→`Service`→워크로드 정확 라우팅·네임스페이스 격리·`List`/null 안전성), RBAC(`ClusterRole`/`Role`+`Binding` 과권한 & `ServiceAccount` 연결), `privileged`/`hostPID`/`hostNetwork`/`docker.sock`/`cap_add` 탐지(`parsers/kubernetes.py`), Docker Compose 파서(`parsers/docker_compose.py`, 포트/루프백/위험 권한/`depends_on`), 통합 감지(`parsers/__init__.py`, `cli.py`). **검증**: `tests/test_k8s_and_compose_parser.py` + 자체 `/grill-me` 게이트 + `pytest -v` (75/75) + CLI 스모크 체크 | **P1** | ✅ 완료 (`2026-12-09`) |
| `3.3-1` | 12/13 | **LLM 기반 `DomainContext` · Per-Component `TelemetryPlan`** | 1회 배치 LLM 호출로 산업군/도메인/부서/서비스명(`DomainContext`) 및 컴포넌트별 SQL/URI/버킷/네임스페이스(`TelemetryPlan`) 생성(`llm_content.py`), Pydantic·권한·SQL·경로 가드레일, 한국어/영문 산업군 오프라인 Fallback, `factory.py`/`baseline.py`/`sessions.py`/`simulator/__init__.py`/`api/app.py`/`cli.py` 연결(`strict_llm` 502/종료1 포함). **검증**: `tests/test_telemetry_plan.py` + `pytest -v` (78/78) + Zero Dead Fields | **P1** | ✅ 완료 (`2026-12-09`) |
| `3.3-2` | 12/13 | **LLM 기반 `EpisodeGenerator`** | 역할·OS별 다채로운 작업 에피소드 라이브러리(`simulator/episodes.py`), `TelemetryPlan` 1회 배치 통합(`llm_content.py`), OS/권한/pre-login WAF/Syslog 불변식 가드레일, `sessions.py` 연결·경로 파싱 정합성, `threats.py`/`context.py`/`baseline.py` 전사 도메인·실존 자산 정렬 및 순환 참조 0건 해결. **검증**: `tests/test_episodes.py` + `tests/test_soc_realism_invariants.py` + 10종 모듈 임포트·자체 `/grill-me` 게이트 + `pytest -v` (86/86) | **P1** | ✅ 완료 (`2026-12-09`) |
| `3.4-1` | 12/13 | **MITRE ATT&CK 시나리오 6종 확장 & Blind Probing** | Ransomware, CI/CD Supply Chain, Cloud IMDS/SSRF, DNS Tunneling, Impossible Travel, Container Escape 6종 추가(`catalog.py`, `threats.py`), 카테고리별 다중 시나리오 배분(`models.py`, `predictor/rules.py`, `predictor/factory.py`), OCSF 동사 매핑 보강(`ocsf.py`), 실존 자산 기반 Blind Probing/오탐 시도(`404`/`403`/`AccessDenied`·무예외 처리) 구현. **검증**: `tests/test_scenarios_3_4.py` + `tests/test_soc_realism_invariants.py` + 원시 로그 육안 감사 + `pytest -v` (90/90) | **P1** | ✅ 완료 (`2026-12-10`) |
| `3.4-2` | 12/13 | **YAML/LLM 기반 커스텀 공격 시나리오 DSL 로더** | 사용자 정의 공격 체인 YAML 로더 & NL/LLM DSL 컴파일러(`simulator/dsl.py`, `examples/custom_scenario.yaml`), 공통 가드레일 모듈(`guardrails.py`), MITRE/OS(`any` 우회 차단)/RFC 1035/멀티라인 가드레일, `predictor`/`simulator`/`cli.py` `--custom-scenario`/`--scenario-prompt`·`api/app.py` `/api/v1/scenarios/compile` 연동, 실존 자산 매핑·무예외 Blind Probe 폴백. **검증**: `tests/test_custom_dsl.py` + 자체 `/grill-me` 감사 8건 반영 + `pytest -v` (98/98) | **P1/P2** | ✅ 완료 (`2026-12-10`) |

### Phase 4. 대용량 스트리밍, SIEM 연동 & 웹 UI (`4.1`~`4.4`) — ✅ 완료 (`2026-12-10`)

| WBS ID  | 일정  | 작업 항목                                                  | 주요 내용 및 필수 검증 기준                                                                                                                                    | 우선순위     | 상태    |
| :------ | :---- | :--------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- | :------ |
| `4.1` | 12/14 | **메모리 효율적 제너레이터/스트리밍 파이프라인**     | `stream_telemetry`/`TelemetryStream`/`StreamingSummaryTracker` & 64-way 다중 패스 외부 병합 정렬(`simulator/__init__.py`), 5종 포맷 O(1) 스트리밍 익스포터(`iter_export_lines`, `write_events_stream`), CLI `--chunk-size`/`--unsorted` 및 FastAPI `POST /api/v1/simulate/stream` 구현. **검증**: `tests/test_streaming.py`(1만+ 이벤트 `tracemalloc` 상한·다중 패스 일치·조기 종료 정리) + `pytest -v` (103/103) | **P1** | ✅ 완료 (`2026-12-10`) |
| `4.2` | 12/15 | **실시간 리플레이 & SIEM Sink 전송 + 네이티브 포맷** | Syslog UDP/TCP, Splunk HEC, OpenSearch `_bulk` Sink & 배속 리플레이(`sinks.py`, `replay_events`), 벤더 네이티브(AWS CloudTrail, Okta System Log, CrowdStrike Falcon FDR, `native` 라우터) 9종 포맷 확장(`exporters/native.py`, `exporters/__init__.py`), CLI `archsim replay` & API 포맷 연동. **검증**: `tests/test_sinks_and_native.py`(로컬 UDP/TCP 루프백·MockTransport 재시도/시크릿 마스킹·원시 샘플 검독) + `pytest -v` (108/108) | **P2** | ✅ 완료 (`2026-12-10`) |
| `4.3` | 12/16 | **탐지 룰 벤치마크 평가기**                          | Ground-Truth 라벨 기반 Precision/Recall/F1, FPR, MTTD/Median TTD, Kill-Chain Step Coverage, MITRE ATT&CK 기법/전술 커버리지 리포트 생성기(`BenchmarkReport`), 무-`eval()` 안전 Sigma 룰 컴파일러·평가 엔진(`evaluator.py`), 샘플 Sigma 룰셋 7종(`examples/sigma_rules.yaml`), CLI `archsim benchmark` & API `POST /api/v1/benchmark` 연동. **검증**: `tests/test_evaluator.py`(수치 정확성·연산자/AST·안티치팅·이종 아키텍처 프로브) + `pytest -v` (115/115) | **P2** | ✅ 완료 (`2026-12-10`) |
| `4.4` | 12/17 | **인터랙티브 웹 대시보드**                           | 아키텍처 토폴로지 그래프(존별 SVG·줌·노드 인스펙터), 액터 분포/로그소스 차트, 이벤트 타임라인 버킷 필터/로그 탐색기, MITRE ATT&CK 히트맵 & Sigma 벤치마크 UI(`api/static/index.html`, `styles.css`, `app.js`), FastAPI 정적 서빙(`/`, `/static/*`, `/api/v1/examples`, `/api/v1/simulate?include_architecture`), `pyproject.toml` package-data 번들링. **검증**: `tests/test_dashboard.py`(DOM ID·라우트·InputFormat/ExportFormat 계약·이종 예제 E2E) + `node --check` + `pytest -v` (118/118) | **P2** | ✅ 완료 (`2026-12-10`) |

### Phase 5. QA, 패키징 & 운영 자동화 (`5.1`~`5.3`) — 📋 예정 (`2026-12-18` ~ `2026-12-19`)

| WBS ID  | 일정  | 작업 항목                                          | 주요 내용 및 필수 검증 기준                                                                                                            | 우선순위     | 상태    |
| :------ | :---- | :------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------- | :----------- | :------ |
| `5.1` | 12/18 | **전체 회귀/경계값/성능 벤치마크 테스트**    | 파서/예측기/시뮬레이터/익스포터 전수 테스트 및 5,000 액터 규모 벤치마크. **검증**: 전체 `pytest` 100% 통과                     | **P1** | ⬜ 대기 |
| `5.2` | 12/18 | **CI/CD 파이프라인 구축**                    | GitHub Actions 워크플로(`pytest`, `ruff`, `mypy`, 커버리지 게이트). **검증**: 로컬 `ruff` & `mypy` 0 에러              | **P1** | ⬜ 대기 |
| `5.3` | 12/19 | **Docker 패키징 & `v1.0.0` 릴리즈 문서화** | `Dockerfile`, `docker-compose.yml` 데모 환경, 상세 API/CLI 레퍼런스 및 릴리즈 노트. **검증**: 컨테이너 빌드 및 헬스체크 통과 | **P2** | ⬜ 대기 |

---

## 6. 진행 리마인더 (작업 루프 규칙)

1. 새로운 WBS 항목 시작 전 [docs/WBS.md](file:///home/jaeu1341/42_ARCHSIM/docs/WBS.md)의 상태와 검증 기준을 확인합니다.
2. **필수 자가 검증 게이트 (완료 보고 전 강제)**: **코드 작성 → 정상/역공·경계 테스트 실행 → 자체 `/grill-me` 적대적 감사(엣지 입력·오분류·사일런트 에러·데드코드·미사용 반환값 점검) → 발견 결함 전수 수정 & 전수 재테스트 통과(0 결함)**를 확인한 뒤에만 `✅ 완료 (YYYY-MM-DD)`로 갱신합니다.
   - **생성 시점 통합 & 기존 소비자 전수 점검**: 사후 부분 덮어쓰기(post-mutation)를 지양하고, 신규 컨텍스트·스키마 추가 시 기존 소비자 모듈 전체를 grep 점검해 함께 갱신합니다.
   - **보편 물리/프로토콜 불변조건 매트릭스 테스트**: [tests/test_soc_realism_invariants.py](file:///home/jaeu1341/42_ARCHSIM/tests/test_soc_realism_invariants.py)를 통해 풀 스택(SaaS)·IaC(Terraform/K8s)·비-SaaS(병원/핀테크)·최소 스택(Bare Compose) 등 이종 아키텍처 매트릭스 전체에 대해 실존 자산 타깃팅, OS/경로 일치, RFC 규격, 시퀀스 연속성을 자동 검증합니다.
   - **실제 렌더링 로그 샘플 육안 감사 강제**: `pytest` 통과만으로 완료 처리하지 않고, 신규 기능이 생성한 실제 JSON/OCSF/Syslog 샘플 10~20건을 출력해 SOC 분석가 관점으로 직접 검독한 뒤 결함 0건일 때만 완료 보고합니다.
3. 완료 후 다음 WBS 항목(`3.1` → `3.2` → `3.3` → ...)을 즉시 상기시킵니다.
