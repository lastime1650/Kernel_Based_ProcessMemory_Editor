# 변경 기록 / Changelog / 修改记录 / Registro de cambios
## 2026-12-31 — HWBP WoW64 타깃 지원 · 트레이 프로그램 로드 경로 문서화

- **0x80A/0x80B/0x80C HWBP WoW64(32비트) 타깃 지원** (`helper.hpp`): `PsGetProcessWow64Process(t.Target)`이면 `STATUS_NOT_SUPPORTED`로 거부하던 제한을 제거해 32비트 타깃에도 DR0–DR7 하드웨어 브레이크포인트를 설정·조회·제거할 수 있습니다. DR0–7은 32/64 모드 공용 하드웨어 상태이고 `PsGetContextThread`/`PsSetContextThread`가 WoW64 스레드에도 64비트 `CONTEXT`를 그대로 전달합니다. 요청 프로세스는 계속 네이티브 x64여야 합니다. WoW64 타깃에서는 DR7 `LEN=10`(8바이트)이 정의되지 않으므로 `HARDWARE_BREAKPOINT_LENGTH::Byte8`을 `STATUS_INVALID_PARAMETER`로 거부합니다.
- **빌드**: `build\SampleKernel1.sys` 173,056 bytes, SHA256 `183818C61F6652C6B14F0331F81CF6E18E651052E1680C6C13B9137B27CB926C` (2026-12-30 15:43). 2026-12-31 00:33 KDU `-prv 21 -scv 4 -map` 로드 성공(`kdu_map_attempt63.log`) · `0x819` 응답 확인. WoW64 타깃 HWBP 실동작은 별도 검증 기록 없음.
- **README**: `🧰 트레이 프로그램에서 드라이버 로드·해제` 절과 mermaid 다이어그램 추가 — 트레이(`DriverTray.exe`) → `vgk` 차단 해제 → KDU `-map`(provider 21 CEDRIVER73 → victim PROCEXP152 → V4 로더 셸코드 → `DriverEntry`) → `0x901 AUTH` → `0x819` 관제 → `0x910 SELF_UNLOAD` 해제 흐름과 실측 근거 표.

## 2026-12-29 — P3-3~P3-5: ETW-TI 블라인딩 · 오브젝트 콜백 블라인딩 · ManualV4 TLS/스택 스푸핑

- **0x913 ETW_QUERY / 0x914 ETW_BLIND** (`etw.hpp`): `EtwThreatIntProvRegHandle`(nt RVA 0xEFFD78) → `_ETW_REG_ENTRY.GuidEntry`(+0x20) → `_ETW_GUID_ENTRY.ProviderEnableInfo`(+0x60)의 `IsEnabled`(ushort)/`Level`(uchar), `EnableMask`(+0x64)/`GroupEnableMask`(+0x66), `GroupEntry`(+0x28).IsEnabled를 0으로 만들고 원본을 저장해 복원합니다. TI GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}` 일치 검증, `GuidEntry+0x298` 푸시락(ExAcquirePushLockExclusiveEx) 하에 기록. 오프셋은 ntkrnlmp.pdb 10.0.26100.10248 TPI에서 추출.
- **0x915 OB_QUERY / 0x916 OB_BLIND** (`objcallbacks.hpp`): `ObTypeIndexTable`(nt RVA 0xFC8820) 256타입을 순회해 `OBJECT_TYPE.CallbackList`(+0xC8)의 엔트리를 열거합니다. 엔트리 레이아웃은 ObpPreInterceptHandleCreate 디스어셈블로 확인(+0x10 Operations, +0x14 Enabled/flags — 커널이 `test al,1`, +0x18 CallbackEntry, +0x20 ObjectType, +0x28 PreOperation, +0x30 PostOperation, +0x38 Lock). 블라인드는 Enabled 비트만 지우고(원본 저장) 복원 시 되돌립니다. 엔트리의 ObjectType 역참조로 검증.
- **ManualV4 TLS + 스택 스푸핑** (`MANUAL_KERNEL.hpp`): TLS 디렉터리(AddressOfCallBacks, NULL 종료, 최대 16개)를 검증·수집해 DllMain 전에 `callback(hModule, DLL_PROCESS_ATTACH, NULL)`로 호출합니다. 스레드 경로는 스텁 내 TLS 루프, APC 경로(0x04)는 TLS 콜백마다 APC를 큐잉하고 완료 카운터(g_ApcUserCompleted) 대기 + 20ms 정착 후 다음 APC를 큐잉해 순서를 보장합니다. 스텁은 `RtlAddFunctionTable`로 매핑 이미지의 예외 디렉터리를 등록한 뒤 RSP를 복원하고 DllMain으로 tail-jmp — DllMain의 반환 주소가 `kernel32!BaseThreadInitThunk+0x17`(실제 스레드 시작 호출의 반환 주소)이 되어 스택이 DllMain → BaseThreadInitThunk → ntdll!RtlUserThreadStart로 보입니다(스텁 페이지가 스택에 남지 않음).
- **검증** (attempt57, 빌드 173,056B SHA256 BD825801C8B04A3A89E30C6A6B3DE14B89438E403F91F45BABE87FE4E423AA66): -Stage etw: IsEnabled 1→0→1, Level 255→0→255, EnableMask 1→0→1, GuidMatched=1. -Stage obcb: types=51 cbTypes=3 entries=5(Process 2·Thread 1·Desktop 2), disable affected=5 → disabled=5, restore → enabled=5. -Stage tls: [thread] tlsOrder=1→dllOrder=2, retInK32=1, lookupFound=1, unwindInNtdll=1, slotRInNtdll=1 → stack_spoof_ok=True; [apc] tlsOrder=1→dllOrder=2 (3회 연속). 전 스테이지 EXITCODE=0, 신규 Minidump 0.
## 2026-12-29 — P3 우회 A- / 공격 A+ 업그레이드 (지문 제거 · 콜백 블라인딩 · 지연 임포트)

- 이름 랜덤화 강화: `\Device\Dv<8hex>`/`\Driver\Drv<8hex>` 고정 패턴 제거. 시드에서 32-bit LCG로 12자 랜덤 영숫자 이름(첫 글자 항상 문자)을 파생하고, 나머지 4자로 풀 태그를 만든다. live_probe.ps1·driver_bridge.py·native_client도 같은 파생식으로 갱신.
- 풀 태그 랜덤화: 'KmHA'/'pBwH'/'CPAK'/'DmVM' 고정 태그를 모두 시드 파생 태그로 교체(helper.hpp, APC.hpp, mouse.hpp, unload.hpp).
- DRIVER_OBJECT 지문 제거: DriverEntry에서 FindOwnImageBase(&DriverEntry)로 매핑 이미지 base/size를 구해 DriverStart/DriverSize에 기록(종전 NULL/0). SweepOrphans는 이름 기반 판별로 변경(레거시 Drv<8hex>도 인식).
- 신규 0x911 CALLBACK_QUERY / 0x912 CALLBACK_BLIND(callbacks.hpp): PspCreateProcessNotifyRoutine(nt+0xF06280)·PspCreateThreadNotifyRoutine(0xF06480)·PspLoadImageNotifyRoutine(0xF06680) 64슬롯을 MmCopyMemory로 열거하고 슬롯 하위 3비트 플래그를 마스킹해 EX_CALLBACK_ROUTINE_BLOCK(+0x00 Function)을 보고한다. 0x912는 슬롯을 InterlockedExchange64로 0으로 만들고(백업) 복원한다.
- ManualV4 지연 임포트 지원: 헤더 검증의 delay-import 거부 제거, MkmResolveDelayIAT 추가(Attributes bit0 RVA/VA, API-set·export 재사용), 실패 코드 140–149.
- 0x822 원격 호출 스텁 페이지 W^X: RWX 할당 → 기록 → PAGE_EXECUTE_READ 전환.
- 활성 IOCTL 59개(0x800–0x826, 0x878, 0x900–0x912). 최종 빌드 157,696 bytes SHA256 C0BADEC6F446F73A4EC506C058C61C7A5C5AF9F30DC5E58EE0D6FB772DEE16FD, KDU attempt52. 전 스테이지 + cb + delay EXITCODE=0, 신규 Minidump 0.

**English:** Removed the fixed `Dv`/`Drv` name pattern (seed-derived 12-char random name + 4-char pool tag; clients updated), replaced all fixed pool tags with the seed-derived tag, filled DriverStart/DriverSize with the mapped image base/size, added 0x911 CALLBACK_QUERY / 0x912 CALLBACK_BLIND (Psp*NotifyRoutine arrays at nt+0xF06280/0xF06480/0xF06680, 64 slots, low-3-bit flag mask, InterlockedExchange64 slot write with backup/restore), added ManualV4 delay-import resolution (MkmResolveDelayIAT, failcodes 140–149), and made the 0x822 stub page W^X (RW→RX). 59 active IOCTLs; final build SHA256 C0BADEC6…16FD; all stages + cb + delay EXITCODE=0; no new minidump.

## 2026-12-29 — Driver 2.6.0.2 강화 업데이트 (호출자 인증 · 랜덤화 · 신규 IOCTL · 안정성)

- 호출자 인증(0x901), 이름·IOCTL 랜덤화(레지스트리 Seed), 로그 게이트(0x902), APC 풀 회계(0x903)·드레인(0x907), 물리 메모리 R/W·CR3 워크(0x904–0x906), 공유 메모리 채널(0x908/0x909), HV 프로브·PTE 리맵(0x90A/0x90B), 로드 흔적 조회·정리(0x90C/0x90D), 커널 입력 에뮬레이션(0x90E/0x90F), 수동 매핑 드라이버 자체 언로드(0x910)을 추가했습니다.
- ObRegisterCallbacks 연결을 해제했습니다(0x827/0x828/0x829 → STATUS_INVALID_DEVICE_REQUEST). 구현 파일(ob_callbacks.hpp, ob_callbacks_protocol.h)은 유지합니다.
- attach + RtlCopyMemory를 전면 MmCopyVirtualMemory로 전환하고, MmCopyMemory 목적지 버퍼를 NON_PAGED로 고정했습니다(0x0A IRQL_NOT_LESS_OR_EQUAL 수정).
- 0x820 TERMINATE_THREAD(MmCopyMemory 패턴 스캔), 0x826 빌드 26300 EPROCESS(0x840), 0x878 API-set 버전 폴백·APC DllMain·매핑 흔적 옵션, 0x822 4인자 트램폴린을 반영했습니다.
- 활성 IOCTL 57개(0x800–0x826, 0x878, 0x900–0x910). 로컬 live_probe 전 스테이지 EXITCODE=0, BSOD 0x0A(14:25:49) 원인 경로 확인·수정 후 재발 없음.
- 0x910 SELF_UNLOAD: 요청 후 워커가 rundown 대기 → 채널/DLL 정리 종료 → 심볼릭링크·디바이스 삭제 → 열린 핸들 0 대기 → IoDeleteDriver → 실행 가능 풀 스텁 스레드가 이미지 풀 해제. 재부팅 없이 같은 시드로 재로드·`ro` 통과 확인.
- 패널 브리지(driver_bridge.py): 레지스트리 Seed 기반 장치 이름·IOCTL 코드 파생, 열기 시 0x901 AUTH·닫기 시 RELEASE, 시드 없으면 \\.\MyDriver 폴백.
- 고아 드라이버 오브젝트 정리(P2-17): DriverEntry에서 \Driver\Drv<8hex>·IoCreateDriver 생성(DriverStart==NULL) 오브젝트를 스윕(구 라이브 인스턴스는 DriverUnload 호출 후 삭제, 이미지 풀 회수). 0x910 언로드→재로드 사이클 재검증(attempt45/46, 전 스테이지 EXITCODE=0)에서 고아 3개+구 인스턴스 제거 확인.

**English:** Added caller authentication (0x901), seed-based device/IOCTL randomization, log gate (0x902), APC pool accounting/drain (0x903/0x907), physical R/W + CR3 walk (0x904–0x906), shared-memory channel (0x908/0x909), HV probe + PTE remap (0x90A/0x90B), load-trace query/clear (0x90C/0x90D), kernel mouse injection (0x90E/0x90F); disconnected ObRegisterCallbacks (0x827–0x829 now STATUS_INVALID_DEVICE_REQUEST); replaced attach+RtlCopyMemory with MmCopyVirtualMemory and made all MmCopyMemory destinations NON_PAGED (fixes 0x0A IRQL_NOT_LESS_OR_EQUAL); fixed 0x820/0x826/0x878/0x822; added 0x910 SELF_UNLOAD (unload and reload without reboot); driver_bridge.py now derives the seeded device/IOCTL codes and performs 0x901 AUTH/RELEASE; 57 active IOCTLs; P2-17 orphan driver-object sweep at load removes leftovers of earlier mapped instances (verified without reboot).
## 2026-10-17 — Driver 2.6.0.2 / Kernel Studio 3.2.3

- APC_NORMALIZE를 패널 탐색에 추가했습니다. 페이지 진입 시 선택 프로세스의 스레드를 조회하고, 표 행 선택·새로 고침과 네 개의 64-bit 주소 입력을 제공합니다.
- 커널 `IOCTL 0x900`과 48-byte 요청 구조체를 연결해 PID, TID, Normalize_Address, Normalize_Context, SystemBuffer 1/2를 전달하고 결과 NTSTATUS를 확인합니다.
- 신규 APC UI·HTTP·ABI 회귀 검사를 추가했습니다. 로컬 증거는 새 기능 전용 테스트와 x64 커널 컴파일 결과이며, WDK `InfVerif.dll` 누락으로 INF package verification은 생략했습니다.
- ManualV4 파일 선택을 Windows 기본 선택창으로 통일하고, 선택 DLL의 절대경로를 직접 커널 요청에 전달합니다. DLL 바이트를 업로드하거나 `assets`로 복사하지 않으며, 오래된 `/upload-map` 요청에는 HTTP 409와 강력 새로고침 안내를 반환합니다. 캐시 갱신 토큰을 바꾸고 패널 버전 `3.2.3`은 유지했습니다.
- 현재 계약 요약은 **44 IOCTL / 83 HTTP·WebSocket decorators / 47 ctypes layouts / 362 fields**입니다.

**English:** Added the APC_NORMALIZE thread picker and request form, connected IOCTL 0x900 with its 48-byte PID/TID/address packet, and added focused HTTP, ABI and browser regressions. ManualV4 now accepts OnlyMapping to skip DllMain while preserving its v3 packet size. ManualV4_Viewer validates process identity, mapped base and PDB GUID/Age before showing function addresses and parameters. The four READMEs describe all 28 sidebar entries individually. ManualV4 now sends the selected DLL’s original absolute path directly, with no DLL-byte upload or assets copy; stale upload clients receive HTTP 409 with a refresh instruction. The panel remains at version **3.2.3**. Current counts are **44 IOCTLs / 83 routes / 47 ctypes layouts / 362 fields**. The x64 kernel compiled; INF package verification was skipped because the local WDK lacks `InfVerif.dll`.

## 2026-10-12 — Driver 2.6.0.1 / Kernel Studio 3.2.2

- 현재 프로젝트의 커널 드라이버·공유 프로토콜·C++ 클라이언트·패널·테스트·패키징 소스를 동기화했습니다. 빌드 산출물과 개인 실행 기록은 공개 추적에서 제외합니다.
- ManualV4 요청·응답을 **v3 / 2104 bytes**로 업데이트했습니다. `ULONG failcode`와 `char failmessage[1024]`로 첫 실패 위치 및 ANSI 호환 진단을 보존합니다. UI와 이력은 성공·실패·불명 응답을 구분합니다.
- 보호 API 직전 페이지의 상태·타입·보호, 대상 동적 코드 정책과 프로세스 보호 상태를 진단에 추가했습니다. 조회 실패는 `UNAVAILABLE`이며 조회 결과가 매핑 보호 인자나 성공 조건을 바꾸지 않습니다.
- EPROCESS 조회·범위 제한 읽기와 OS별 preset, Ob observer V2 제어·상태, HWBP 수집, PDB 없는 함수 분석 및 공개 기호 경로 등 현재 프로젝트 기능을 포함했습니다.
- README 시각 구성과 최신 소스·API·ABI·검증 reference를 갱신했습니다. 현재 목록은 **43 IOCTL identifiers / 82 HTTP·WebSocket decorators**입니다.
- 로컬 검증 기록: **561 Python tests**, **8 ManualV4 mock UI groups**, **2009 native checks / 135 failure locations**, unsigned x64 Release/Debug rebuilds. 원격 CI 결과와 실제 드라이버·대상 실행 검증은 별도입니다.

**English:** Synchronized the current driver, shared protocols, panel, tests and packaging sources. ManualV4 now uses protocol **v3**, a **2104-byte** packet, numbered failure locations and a **1024-byte** diagnostic buffer. Protection failures include read-only pre-call page/policy/protection snapshots. Source references and visual README content now reflect driver **2.6.0.1** and panel **3.2.2**; CI adds mocked DOM suites and the native mapper harness. Local evidence is explicitly distinguished from remote CI and live target execution.

## 2026-10-06 — All-in-one README expansion

- 한국어: 네 언어 README를 전체 구현 설명서로 확장했습니다. 7개 설계도, 79개 Studio 동작, 기본 UI 정의 76개, 세션 action, 37개 IOCTL, 45개 ABI 구조/337개 필드, 네이티브 보조 구조, 요청 모델과 전체 74개 경로를 본문에 넣었습니다. 누락된 PUT 자산 업로드 경로를 API 목록에 추가했습니다. 원본 소스는 변경하지 않았습니다.
- English: Expanded all four READMEs with seven diagrams, 79 Studio operations, 76 base UI tools, session actions, 37 IOCTLs, 45 ABI layouts/337 fields, native support structures, request models and all 74 routes. Restored the omitted PUT asset-upload route in the reference. Original source remains unchanged.
- 简体中文：四语 README 扩展为完整实现文档，包含 7 图、79 Studio 操作、76 基础 UI、会话 action、37 IOCTL、45 ABI/337 字段、原生辅助结构、请求模型及全部 74 路由。补入遗漏 PUT 上传，原源码未改。
- Español: Ampliación de cuatro README: siete diagramas, 79 operaciones, 76 herramientas UI, acciones de sesión, 37 IOCTL, 45 estructuras ABI/337 campos, estructuras nativas, modelos y 74 rutas. Se añadió PUT de archivos omitido; código original intacto.

## 2026-10-06 — Source import and documentation

### 한국어

- 기존 저장소 이력을 유지하며 SampleKernel1 소스·테스트·UI를 바이트 변경 없이 가져왔습니다.
- 네 언어 README와 설치·사용·API·문제 해결 안내, 실제 웹 UI 캡처, 소스/ABI 목록을 추가했습니다.
- Git 제외 규칙, 기여·지원·보안·라이선스 상태, 이슈/PR 템플릿과 Windows 회귀 CI를 추가했습니다.
- 복사본의 314개 회귀 시험, x64 Release/Debug, DIA 도구 빌드와 로드된 v2.2의 읽기 전용 진단 7개를 확인했습니다. 소스 v2.3의 전체 실전 변경 시험은 수행하지 않았습니다.

### English

- Preserved existing Git history and imported sources, tests and UI without byte changes.
- Added four-language READMEs/guides, actual UI screenshots and source/ABI inventories.
- Added Git exclusions, contribution/support/security/license notices, issue/PR templates and Windows regression CI.
- Verified 314 regressions, x64 Release/Debug, DIA helper compilation and 7 read-only diagnostics on loaded v2.2. Full live mutation coverage of source v2.3 was not run.

### 简体中文

- 保留 Git 历史，按原字节导入源码、测试及界面。
- 添加四语 README/指南、真实界面截图、源码/ABI 列表。
- 添加 Git 排除、贡献/支持/安全/许可证说明、问题/PR 模板及 Windows 回归 CI。
- 验证 314 项回归、x64 Release/Debug、DIA 工具及已加载 v2.2 的 7 项只读诊断；未运行源码 v2.3 的全部真实修改测试。

### Español

- Se conservó el historial Git y se importaron código, pruebas e interfaz sin cambiar bytes.
- Se añadieron README/guías en cuatro idiomas, capturas reales e inventarios del código/ABI.
- Se añadieron exclusiones Git, documentos comunitarios, plantillas de incidencias/PR y CI de regresión en Windows.
- Se verificaron 314 regresiones, x64 Release/Debug, auxiliar DIA y 7 diagnósticos de lectura en v2.2 cargado. No se probó toda la modificación real de v2.3.
