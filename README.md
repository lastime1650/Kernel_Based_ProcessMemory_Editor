<div align="center">

# Kernel Studio

### Windows 커널에서 읽고, 작업 공간에서 이해하다.

**프로세스 · 메모리 · 검색 · 이미지 분석 · 스레드 · 작업 공간**

[![Driver](https://img.shields.io/badge/Driver-2.6.0.2-10b981?style=flat-square)](driver_version.h)
[![Panel](https://img.shields.io/badge/Panel-3.2.3-38bdf8?style=flat-square)](kernel_control_panel/build_info.py)
[![Platform](https://img.shields.io/badge/Platform-Windows_x64-64748b?style=flat-square)](#quick-start)
[![Manual ABI](https://img.shields.io/badge/Manual_ABI-v3_%C2%B7_2104_bytes-a78bfa?style=flat-square)](manual_map_protocol.h)
[![Regression](https://github.com/lastime1650/Kernel_Based_ProcessMemory_Editor/actions/workflows/regression.yml/badge.svg)](https://github.com/lastime1650/Kernel_Based_ProcessMemory_Editor/actions/workflows/regression.yml)

[한국어](README.md) · [English](README.en.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md)

![Kernel Studio architecture: local workspace, shared IOCTL contracts, kernel diagnostics](docs/images/project-overview.svg)

[빠른 시작](#quick-start) · [네비게이션별 기능](#features) · [구조](#architecture) · [트레이 로드](#tray-load) · [개발 문서](#documentation)

</div>

> **주소는 짧아도 이야기는 깁니다.** Kernel Studio는 그 이야기를 Hex, 그래프, 구조체, 그리고 오류 메시지로 펼쳐 놓습니다.

SampleKernel1 드라이버와 한국어 로컬 웹 패널을 함께 제공하는 Windows 프로세스 메모리 분석·편집 프로젝트입니다. Python 브리지가 공유 IOCTL 계약으로 드라이버와 통신하고, 반환된 바이트를 스캔·PE/PDB·디스어셈블리·비교·복구 작업으로 연결합니다.

> [!IMPORTANT]
> **현재 기준: 드라이버 `2.6.0.2` / 패널 `3.2.3` / 빌드 `20261017`.** ManualV4는 패킷 **v3 · 2104바이트**를 사용합니다. 이전 v1/v2 패널과 호환되지 않습니다. 화면의 드라이버 버전은 실제 로드된 장치가 응답한 버전입니다.

<a id="features"></a>

## 🧭 네비게이션별 기능 안내

아래 항목은 패널 사이드바 순서에 맞춰 각 화면의 역할을 하나씩 정리했습니다. 메뉴 이름은 실제 한국어 UI와 같습니다.

| 네비게이션 | 기능 |
|---|---|
| **대시보드** | 드라이버 연결 상태, 선택한 대상, 최근 작업을 한눈에 확인합니다. |
| **구조체 / 클래스** | 사용자 정의 메모리 구조의 필드와 오프셋을 정의하고 읽습니다. |
| **프로젝트 작업 공간** | 분석 설정과 주소, 스캔 상태를 프로젝트로 보관하고 복구합니다. |
| **변경 기록 / 묶음** | 변경 항목을 묶어 메모와 함께 기록하고 다시 살펴봅니다. |
| **변화 타임라인** | 선택한 값과 바이트를 시간에 따라 기록하고 두 시점을 비교합니다. |
| **프로세스 / 권한** | 프로세스 정보와 토큰·핸들·관련 스레드를 조회합니다. |
| **EPROCESS 구조체** | 버전별 레이아웃을 기준으로 커널 프로세스 객체의 필드를 살펴봅니다. |
| **메모리 편집** | 선택한 주소를 여러 데이터 형식과 바이트 단위로 읽고 편집합니다. |
| **읽기 / 쓰기 / 덤프** | 주소 범위의 원시 메모리 요청과 바이트 덤프를 수행합니다. |
| **메모리 할당** | 대상 프로세스의 메모리 영역을 할당하고 결과 주소를 확인합니다. |
| **메모리 관리** | 할당·해제·보호·복사·채우기와 메모리 스냅샷을 관리합니다. |
| **메모리 스캔** | 값·패턴·AOB·문자열 검색으로 후보 주소를 좁힙니다. |
| **Watch / 값 고정** | 관심 주소의 값을 추적하고 필요할 때 고정하거나 해제합니다. |
| **모듈 / PE / 주소** | 모듈·영역, PE 섹션·Import·Export와 주소 소속을 확인합니다. |
| **메모리 / 이미지 덤프** | 메모리 범위나 이미지 단위 덤프의 진행 상태와 결과를 확인합니다. |
| **메모리 맵 변화** | 메모리 영역 표본을 저장하고 시간에 따른 차이를 비교합니다. |
| **스레드 / 레지스터** | 스레드와 일반 레지스터를 조회하고 컨텍스트·우선순위 등을 관리합니다. |
| **APC_NORMALIZE** | 선택한 스레드에 User APC 루틴, 컨텍스트와 두 시스템 인자를 요청합니다. |
| **하드웨어 중단점** | 스레드 하드웨어 중단점을 설정·조회·삭제합니다. |
| **스냅샷 / 패치 / 분석** | 스냅샷 비교·복구, 패치 미리보기·적용·되돌리기와 포인터·구조 분석을 제공합니다. |
| **디스어셈블리** | 메모리의 x86/x64 명령을 표시하고 제어 흐름을 분석합니다. |
| **DLL / 이미지 함수** | 이미지 Export·함수와 PDB 정보를 연결해 함수 주소와 상세를 살펴봅니다. |
| **ManualV4** | Windows 파일 선택창에서 DLL 절대경로를 받아 직접 커널에 전달하고, 매핑만 수행 옵션과 결과를 확인합니다. |
| **ManualV4_Viewer** | 성공한 매핑의 시작 주소를 검증한 뒤 PDB 함수 주소와 매개변수를 분석합니다. |
| **ObRegisterCallback Panel** | 드라이버 전역 Object Callback의 상태를 확인하고 등록·해제합니다. |
| **작업 큐 / 시나리오** | JSON 시나리오와 묶음 요청을 큐에 넣고 진행 결과를 확인합니다. |
| **호출 이력 / 기능** | 드라이버 상태와 추적된 함수 호출의 결과를 살펴봅니다. |
| **메모리 Wide View (Beta)** | 메모리 맵과 주변 바이트·관측 변화를 넓은 화면으로 탐색합니다. |

**기술 스택:** C++ / WDK · Python / FastAPI · HTML / JavaScript · NumPy · Capstone · Keystone · DIA

> [!TIP]
> 처음에는 **대상 선택 → 메모리 맵 → 읽기 → 스캔 → 주소 분석** 순서로 둘러보세요. 주소 하나를 알아냈다면 다음 도구에 다시 타이핑할 필요가 없습니다. 손가락에도 캐시가 필요하니까요.

<details>
<summary><strong>📷 실제 화면 보기 — 기존 버전의 UI 참고 이미지</strong></summary>

아래 이미지는 이전 UI를 촬영한 참고 자료이며 현재 화면 구성이나 검증 결과를 나타내지 않습니다.

| 메모리 편집 | 메모리 스캔 |
|:--:|:--:|
| [![Memory editor](docs/images/02-memory-editor.jpg)](docs/images/02-memory-editor.jpg) | [![Memory scan](docs/images/03-memory-scan.jpg)](docs/images/03-memory-scan.jpg) |

[대시보드](docs/images/01-dashboard.jpg) · [디스어셈블리](docs/images/04-disassembly.jpg) · [이미지 출처](docs/images/README.md)

</details>

<a id="quick-start"></a>

## 🚀 빠른 시작

### 1. 소스 가져오기

```powershell
git clone https://github.com/lastime1650/Kernel_Based_ProcessMemory_Editor.git
cd Kernel_Based_ProcessMemory_Editor
```

### 2. 드라이버 빌드

**Visual Studio 2022 C++ 도구, Windows SDK, WDK**가 필요합니다. x64 Native Tools / Developer PowerShell에서:

```powershell
msbuild SampleKernel1.sln /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:SignMode=Off /m
```

결과는 `x64/Release/SampleKernel1.sys`입니다. `SignMode=Off` 결과물은 **서명되지 않은 빌드**입니다. 빌드 성공만으로 Windows의 드라이버 로드 요건을 충족하지는 않습니다. 드라이버 로드·서명은 사용하는 테스트 환경의 절차로 준비합니다.

### 3. 패널 실행

64비트 Python을 사용합니다. 현재 로컬 검증 환경은 Python 3.14이며, 의존성은 [requirements.txt](kernel_control_panel/requirements.txt)에 있습니다.

```powershell
cd kernel_control_panel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python kernel_studio.py
```

**<http://127.0.0.1:8005/>**를 열고 대상 프로세스를 선택합니다. 포트 변경은 `python kernel_studio.py --port 8006`입니다.

> [!NOTE]
> 패널은 `127.0.0.1`에서 실행되고 화면 파일은 로컬에서 제공합니다. 드라이버가 연결되지 않으면 연결 상태와 기능 지원을 먼저 확인하세요. 새로 고침은 조회이며 변경 작업을 자동으로 반복하지 않습니다.

<details>
<summary><strong>📦 패널을 EXE로 패키징하기</strong></summary>

`kernel_control_panel`에서:

```powershell
python -m pip install pyinstaller
.\tools\build_release.cmd
```

새 출력은 `dist/3.2.3/KernelStudio/KernelStudio.exe`에 생성됩니다. 같은 버전 폴더가 있으면 그 아래 새 `build-<timestamp>` 폴더를 사용합니다. 실행 중인 기존 배포 폴더와 사용자 데이터는 보존합니다. 패키징은 드라이버 설치·로드를 수행하지 않습니다.

</details>

> [!WARNING]
> **ATTENTION — 메모리 쓰기는 실제 대상에 적용됩니다.** 분석 권한이 있는 테스트 프로세스와 환경에서 사용하세요. 커널의 작은 오타는 파란 화면으로 큰 발표를 할 수 있습니다. [보안 안내](SECURITY.md)와 [라이선스 상태](LICENSE_STATUS.md)를 확인하세요.

<a id="architecture"></a>

## 🏛️ 구조를 한 장으로

```mermaid
flowchart TB
    UI["브라우저 작업 공간<br/>읽기 · 스캔 · 분석 · 편집"] --> API["FastAPI<br/>server.py / studio_api.py"]
    API --> Jobs["작업 관리 · 요청 스케줄러"]
    Jobs --> Bridge["Python / ctypes 브리지"]
    Bridge <-->|"공유 ABI · 57 IOCTL 계약"| Driver["SampleKernel1 드라이버"]
    Driver <-->|"메모리 · 이미지 · 스레드"| Target["대상 프로세스"]
    API --> Analysis["PE / PDB / Capstone / NumPy"]
    API --> Store["작업 파일 · JSON · SQLite"]
    classDef ui fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e;
    classDef kernel fill:#d1fae5,stroke:#059669,color:#064e3b;
    classDef local fill:#ede9fe,stroke:#7c3aed,color:#4c1d95;
    class UI,API,Jobs,Bridge ui;
    class Driver,Target kernel;
    class Analysis,Store local;
```

대상 메모리의 읽기·쓰기는 드라이버 IOCTL을 사용합니다. PE 해석·후보 비교·화면 구성은 반환된 자료를 바탕으로 유저 모드에서 수행합니다. 장치 연결 API와 별도 네이티브 분석 도구의 사용 범위는 [패널 안내](kernel_control_panel/README_ko.md)에 설명되어 있습니다.

### 읽은 주소가 작업으로 이어지는 흐름

```mermaid
flowchart LR
    P["대상 선택<br/>PID + 시작 키 확인"] --> M["메모리 맵 / 스캔"]
    M --> A["주소 확인<br/>Hex · PE · 함수"]
    A --> R["원본 저장 / 미리보기"]
    R --> W["명시적 변경 요청"]
    W --> V["재조회 / 비교 / 복구"]
```

> [!IMPORTANT]
> 여러 요청으로 읽은 데이터는 한 시점의 원자적 스냅샷이 아닙니다. 이미지 덤프는 메모리의 RVA 배치이며 디스크 PE를 복원한 실행 파일이 아닙니다. 읽지 못해 **0으로 채운 구간은 원본 데이터가 아닙니다.**

## 🧪 검증과 재현

| 검증 종류 | 현재 로컬 결과 | 확인하는 범위 |
|:--|:--|:--|
| 드라이버 x64 Release / Debug | 재빌드 통과 | 컴파일·링크·INF/카탈로그, 서명 제외 |
| Python 회귀 | 561개 통과 | 모의 전송·분석·작업·진단 계약 |
| ManualV4 UI | 8개 그룹 통과 | 표시·상태·진단·재요청 방지 |
| 네이티브 매퍼 harness | 2009 checks / 135 실패 위치 | 현재 커널 코드 + 모의 DDI |

<details>
<summary><strong>재현 명령 펼치기</strong></summary>

저장소 루트에서 PE/PDB 시험 자료를 먼저 생성합니다. 시험 DLL을 대상 프로세스에 로드하지 않습니다.

```powershell
.\samples\build_fixture.ps1
cd kernel_control_panel
.\native\build_pdb_symbols.cmd
python -m unittest discover -p 'test*.py' -v
node test_manual_v4_ui.js
python native/manual_map/run_selftest.py
```

나머지 UI 시험과 CI 구성은 [검증 문서](docs/VALIDATION.md)에 있습니다. 로컬 결과와 CI 실행 결과는 별개의 기록입니다.

</details>

> [!NOTE]
> 모의 시험과 빌드 통과는 모든 Windows 버전·프로세스의 실제 실행을 보장하지 않습니다. CI는 드라이버를 설치하거나 로드하지 않습니다. 실제 정책 집행과 대상 동작은 테스트 환경에서 별도로 확인해야 합니다.

<a id="hardening-2026-12-29"></a>

## 🛡️ 2026-12-29 드라이버 강화·안정성 업데이트

드라이버 2.6.0.2의 공격면을 줄이고 안정성을 높이기 위한 변경이 적용되었습니다. 활성 IOCTL은 **63개**(0x800–0x826, 0x878, 0x900–0x916)이며, `0x827`·`0x828`·`0x829`(ObRegisterCallbacks)는 연결이 해제되어 `STATUS_INVALID_DEVICE_REQUEST`를 반환합니다.

### 호출자 인증 · 랜덤화 · 로그

- **호출자 인증 (IOCTL 0x901)** — 첫 호출자의 PID + ProcessStartKey에 세션을 바인딩하고 64-bit 토큰을 발급합니다. 다른 프로세스의 요청은 `STATUS_ACCESS_DENIED`로 거부되며, `AUTH_FLAG_RELEASE`로 해제한 뒤 재바인딩할 수 있습니다.
- **이름·IOCTL 코드 랜덤화** — `HKLM\SOFTWARE\VeniceDriver\Seed`(REG_QWORD)에서 장치 이름(2026-12-29부터 `\\.\Dv<8hex>` 패턴 대신 12자 랜덤 영숫자 이름, 예: `\\.\VrkFctCfY6SU`), 장치 타입, IOCTL 함수 번호, 풀 태그(4자)를 파생합니다. 시드가 없으면 커널에서 생성해 기록합니다.
- **로그 게이트 (IOCTL 0x902)** — `VENICE_LOG` 출력은 기본 꺼짐이며 Emitted/Suppressed 카운터로 확인합니다.

### 신규 커널 기능

| IOCTL | 기능 |
|---|---|
| 0x903 | APC 풀 회계 (Allocated / Freed / Live) |
| 0x904 · 0x905 | 물리 메모리 읽기 / 쓰기 |
| 0x906 | CR3 페이지 테이블 워크로 가상 주소 → 물리 주소 읽기 |
| 0x907 | User APC 완료 추적 · 드레인 |
| 0x908 · 0x909 | 커널–유저 공유 메모리 명령 채널 |
| 0x90A · 0x90B | 하이퍼바이저 프로브 · PTE 리맵 |
| 0x90C · 0x90D | 드라이버 로드 흔적(MmUnloadedDrivers) 조회 · 정리 |
| 0x90E · 0x90F | 커널 입력 에뮬레이션 (MouClass 콜백 주입 · 진단) |
| 0x910 | 수동 매핑 드라이버 자체 언로드 (재부팅 없이 재로드) · 로드 시 이전 인스턴스의 고아 드라이버 오브젝트 정리 |
| 0x911 · 0x912 | 커널 알림 콜백(PspCreateProcessNotifyRoutine·PspCreateThreadNotifyRoutine·PspLoadImageNotifyRoutine) 슬롯 열거 · 블라인드/복원 |
| 0x913 · 0x914 | ETW-TI(Microsoft-Windows-Threat-Intelligence) 프로바이더 조회 · 블라인드/복원 (ProviderEnableInfo.IsEnabled/Level, EnableMask, GroupEnableMask) |
| 0x915 · 0x916 | 오브젝트(핸들) 콜백 열거 · Enabled 비트 블라인드/복원 (ObTypeIndexTable 256타입, OBJECT_TYPE+0xC8 CallbackList) |

### 안정성 · 보안 수정

- `attach + RtlCopyMemory` 패턴을 전면 `MmCopyVirtualMemory`로 전환했습니다(0x804/0x805/0x806/0x807/0x80E/0x815/0x816, HWBP, 리스트, ManualV4 IAT 해석 등). 수동 매핑 드라이버는 예외 디렉터리(.pdata)가 등록되지 않아 `__try/__except`가 무력하므로, 유저 메모리는 항상 ntoskrnl 내부에서 폴트를 처리하는 API로만 접근합니다.
- `MmCopyMemory` 목적지 버퍼를 NON_PAGED로 고정했습니다. 비상주 소스 페이지를 하이퍼스페이스 매핑(IRQL 2)한 상태에서 내부 memcpy가 수행되므로 PAGED 목적지는 `0x0A IRQL_NOT_LESS_OR_EQUAL`을 유발합니다.
- `0x820 TERMINATE_THREAD`: `ZwTerminateThread`를 수출하지 않는 빌드에서 `PspTerminateThreadByPointer` 패턴을 MmCopyMemory로 스캔해 호출합니다.
- `0x826 READ_PROCESS_OBJECT`: Windows 11 빌드 26300 `_EPROCESS` 크기(0x840)를 추가했습니다.
- `0x878 ManualV4`: API-set 버전 폴백(최고 버전 매칭), APC 기반 DllMain, 매핑 흔적 옵션, 새 프로세스 로더 초기화 레이스 재시도를 추가했습니다.
- `0x822`: 4인자(RCX/RDX/R8/R9) 트램폴린을 지원합니다.
- 2026-12-29 P3: DriverStart/DriverSize를 매핑 이미지 base/size로 채워 드라이버 오브젝트 지문을 제거했고, 고정 풀 태그(KmHA/pBwH/CPAK/DmVM)를 시드 파생 태그로 교체했습니다. 0x878 ManualV4는 지연 임포트(DELAY_IMPORT)를 해석합니다(MkmResolveDelayIAT). 0x822 스텁 페이지는 RWX 대신 RW→RX(W^X)로 전환합니다.
- 2026-12-29 P3-3~P3-5: **ETW-TI 블라인딩**(0x913/0x914) — EtwThreatIntProvRegHandle(RVA 0xEFFD78)→_ETW_REG_ENTRY.GuidEntry(+0x20)→_ETW_GUID_ENTRY.ProviderEnableInfo(+0x60)의 IsEnabled/Level, EnableMask/GroupEnableMask(+0x64/+0x66), GroupEntry.IsEnabled를 0으로 만들고 원본을 저장해 복원합니다(GUID 일치 검증, GuidEntry+0x298 푸시락). **오브젝트 콜백 블라인딩**(0x915/0x916) — ObTypeIndexTable(RVA 0xFC8820) 256타입을 돌며 OBJECT_TYPE.CallbackList(+0xC8)의 엔트리(+0x14 Enabled 비트, 커널은 test al,1로 검사)를 비활성화/복원합니다(엔트리 ObjectType 역참조 검증). **ManualV4 TLS + 스택 스푸핑** — TLS 콜백(AddressOfCallBacks, NULL 종료, 최대 16개)을 DllMain 전에 호출하고(스레드 경로는 스텁 루프, APC 경로는 완료 카운터 대기+20ms 정착으로 순서 보장), 스텁은 RtlAddFunctionTable로 예외 디렉터리를 등록한 뒤 RSP를 복원하고 DllMain으로 tail-jmp합니다 — DllMain의 반환 주소가 kernel32!BaseThreadInitThunk+0x17이 되어 호출 스택이 DllMain → BaseThreadInitThunk → ntdll!RtlUserThreadStart로 보입니다.
- **ObRegisterCallbacks 연결 해제** — 0x827/0x828/0x829는 이제 `STATUS_INVALID_DEVICE_REQUEST`를 반환합니다. 구현(`ob_callbacks.hpp`, `ob_callbacks_protocol.h`)은 저장소에 유지하지만 DriverEntry와 IOCTL 디스패치에서 연결하지 않습니다.

> [!NOTE]
> 패널의 Python 브리지(`kernel_control_panel/driver_bridge.py`)는 `HKLM\SOFTWARE\VeniceDriver\Seed`에서 장치 이름(`\\.\Dv<8hex>`)과 IOCTL 코드를 파생하고, 장치를 열 때 0x901 AUTH로 세션을 바인딩하며 닫을 때 RELEASE합니다. 시드가 없는 구 드라이버에서는 `\\.\MyDriver`와 원래 코드로 폴백합니다.

### 로컬 검증 (2026-12-29)

- `live_probe.ps1` 전 스테이지 `EXITCODE=0`: ro, rw, str, adv, adv2, mm2, mm3, mm4, apc, apc2, chan, hv, pte, trace, mouse, phys, auth, log, fix, ob, cb, delay, etw, obcb, tls
- `0x827`/`0x828`/`0x829` → Win32 err 1 (`STATUS_INVALID_DEVICE_REQUEST`) 확인
- BSOD `0x0A`(14:25:49) 원인 경로 확인·수정 후 재발 없음
- `0x910 SELF_UNLOAD`: 0x910 요청 → 디바이스·드라이버 오브젝트 삭제, 이미지 풀 해제 확인 → 같은 시드로 KDU `-map` 재로드(재부팅 없이) → `ro` 스테이지 통과
- 고아 드라이버 오브젝트 정리(P2-17): `DriverEntry`에서 `\Driver\Drv<8hex>`·`IoCreateDriver` 생성(`DriverStart == NULL`) 오브젝트를 스윕 — 실패 테스트로 남은 고아 3개(`DrvCCCC0888`·`DrvCCC48880`·`DrvC4448000`)와 구 라이브 인스턴스(`DrvCCCC0008`·`DvCCCC0008`, DriverUnload 호출)를 재부팅 없이 제거, `\Driver`·`\Device`에 현재 인스턴스만 남음 확인. 0x910 언로드→재로드 사이클 2회(attempt45/46) 후 전 스테이지 `EXITCODE=0`
- `driver_bridge.py`: 시드 파생·IOCTL 코드 변환·AUTH_REQUEST(32B) 레이아웃을 Python 3.12(WSL)에서 검증. 이 PC에는 Windows Python이 없어 패널 실연결은 live_probe의 동일 AUTH/코드 경로로 대체 검증
- 2026-12-29 P3: -Stage cb — 0x911 kind0=11·kind1=5·kind2=3개, 0x912 blind 11→10·restore→11. -Stage delay — probe_delay.dll(version.dll DELAYLOAD) 매핑 failcode=0, DllMain의 GetFileVersionInfoSizeW 호출 성공(called=1 result=1852 error=0). 전 스테이지 EXITCODE=0, 신규 Minidump 0
- 2026-12-29 P3-3~P3-5: -Stage etw — 0x913 IsEnabled=1 Level=255 EnableMask=1 GuidMatched=1(7C89E1F4…D344), 0x914 disable → IsEnabled=0 Level=0 EnableMask=0, restore → 1/255/1. -Stage obcb — 0x915 types=51 cbTypes=3 entries=5(Process 2·Thread 1·Desktop 2), 0x916 disable affected=5 → disabled=5, restore → enabled=5. -Stage tls — probe_tls.dll: [thread] tlsOrder=1→dllOrder=2, retAddr=kernel32!BaseThreadInitThunk+0x17(retInK32=1), RtlLookupFunctionEntry(&DllMain) 성공(RtlAddFunctionTable 등록), RtlVirtualUnwind → ntdll!RtlUserThreadStart(unwindInNtdll=1, slotRInNtdll=1), stack_spoof_ok=True; [apc] tlsOrder=1→dllOrder=2(3회 연속). 전 스테이지 EXITCODE=0, 신규 Minidump 0
<a id="os-support"></a>

## 🖥️ 지원 OS 버전 (2026-12-29 기준)

**지원 범위: Windows 11 24H2(26100) ~ 26H2(26300) x64 — 25H2(26200) 포함.** 실측 검증은 이 PC의 **26H2 26300.10253** (ntoskrnl `10.0.26100.10248`, kernel32 `10.0.26100.10068`)에서만 수행했습니다. 24H2/25H2/26H2는 같은 26100 커널 라인이라 같은 누적 업데이트 수준이면 동일 바이너리입니다. **26H1(28000)은 ARM 전용이라 x64 드라이버(KDU x64) 대상이 아닙니다.** 드라이버 바이너리 자체의 최소 요구는 **Windows 10 2004(19041) x64** 입니다(`ExAllocatePool2` import).

### OS 버전·빌드 계보

| Windows 버전 | 빌드 (세부) | 커널(ntoskrnl) 라인 | 플랫폼 | 이 드라이버 |
|---|---|---|---|---|
| Win10 2004–22H2 | 19041–19045 | 19041 | x64 | ⚠️ 핵심만 (바이너리 최소선) |
| Win11 21H2 | 22000.194 ~ 22000.3260 | 22000 | x64/ARM | ⚠️ 핵심만 |
| Win11 22H2 | 22621.382 ~ 22621.6060 | 22621 | x64/ARM | ⚠️ 핵심만 |
| Win11 23H2 | 22631.2428 ~ 22631.7376 | 22631 | x64/ARM | ⚠️ 핵심만 |
| Win11 24H2 | 26100.1742 ~ 26100.8875 | 26100 | x64/ARM | ◐ 동일 커널 라인 |
| **Win11 25H2** | **26200.6584 ~ 26200.8875** | **26100** (RTM 커널 26100.6584) | x64/ARM | **◐ 동일 커널 라인 — 지원 범위에 포함** |
| Win11 26H1 | 28000.1 ~ 28000.2526 | 28000 | **ARM 전용** | ❌ x64 드라이버 비대상 |
| **Win11 26H2** | **26300.9457 / 26300.10253** | **26100** (10248) | x64/ARM | **✅ 실측 검증 (이 PC)** |

### 기능별 × Windows 버전 지원 매트릭스

범례: ✅ 실측 검증 · ◐ 같은 커널 라인(설계상 지원, 미실측) · ⚠️ 부분(실패 시 오류 반환, BSOD 없음) · ❌ 미지원

| 기능 (IOCTL) | 21H2–23H2 (22000–22631) | 24H2/25H2 (26100/26200) | 26H2 (26300) | 26H1 (28000, ARM) | 의존 요소 |
|---|---|---|---|---|---|
| 핵심 R/W·스레드·HWBP·주입·토큰·핸들 (0x800–0x81F, 0x821–0x825, 0x80A–0x80E, 0x810–0x816) | ✅ | ✅ | ✅ | ❌ | 문서화 API (`PsGetProcessStartKey` 1607+, `MmCopyMemory` 1607+) |
| 0x826 READ_PROCESS_OBJECT | ✅ (표에 22000/22621/22631) | ✅ (26100/26200=0x840) | ✅ (26300=0x840) | ❌ `STATUS_NOT_SUPPORTED` | 빌드 표 `KnownProcessObjectSize` |
| 0x820 TERMINATE_THREAD | ⚠️ 패턴 미발견 시 실패 | ⚠️ 동일 | ✅ | ⚠️ | `PspTerminateThreadByPointer` 48B 프롤로그 (26100.10248) |
| 0x878 ManualV4 (API-set v6 폴백·지연 임포트·TLS 콜백·APC DllMain·헤더 제거·RWX) | ✅ | ✅ | ✅ | ❌ | PE 파싱 (버전 무관) |
| 0x878 스택 스푸핑 (BaseThreadInitThunk 반환 주소) | ⚠️ 패턴 미발견 시 자동 생략 | ⚠️ 동일 | ✅ | ⚠️ | kernel32 `E8 rel32; 8B C8` 패턴 (26100에서 확인) |
| 0x900/0x903/0x907 APC | ✅ | ✅ | ✅ | ❌ | `KeInitializeApc` 등 |
| 0x901 AUTH · 0x902 LOG | ✅ | ✅ | ✅ | ❌ | 문서화 API |
| 0x904–0x906 물리 R/W · CR3 워크 | ✅ | ✅ | ✅ | ❌ | `KPROCESS.DirectoryTableBase +0x28` (x64 안정) |
| 0x908/0x909 공유 채널 | ✅ | ✅ | ✅ | ❌ | 문서화 API |
| 0x90A HV_PROBE | OS 무관 (하드웨어 VMX/EPT 의존) | — | — | — | CPUID/MSR |
| 0x90B PTE_REMAP | ✅ | ✅ | ✅ | ❌ | `MmPteBase` 동적 탐색 |
| 0x90E/0x90F 마우스 주입 | ✅ | ✅ | ✅ | ❌ | 디바이스 확장 휴리스틱 스캔 |
| 0x910 SELF_UNLOAD | ✅ | ✅ | ✅ | ❌ | 문서화 API |
| **0x90C/0x90D TRACE** | ❌ | ◐ (커널 리비전 26100.10248 한정) | ✅ | ❌ | RVA `0xEF57D0`/`0xFDB490` |
| **0x911/0x912 notify 콜백** | ❌ | ◐ (동일 리비전 한정) | ✅ | ❌ | RVA `0xF06280`/`0xF06480`/`0xF06680` |
| **0x913/0x914 ETW-TI** | ❌ | ◐ (동일 리비전 한정) | ✅ | ❌ | RVA `0xEFFD78` + PDB 구조체 오프셋 |
| **0x915/0x916 오브젝트 콜백** | ❌ | ◐ (동일 리비전 한정) | ✅ | ❌ | RVA `0xFC8820` + `_OBJECT_TYPE` 오프셋 |
| KDU `-map` 로드 (BYOVD CEDRIVER73, KDU v1.5.1) | ✅ (Win7+ x64) | ✅ | ✅ | ❌ | **HVCI off 필수** — 26H2 클린 설치는 HVCI 기본 on |

### 25H2 관점 및 남은 제약

- **25H2(26200)는 이미 지원 범위 안**: 0x826 표에 `case 26200UL: return 0x840UL`이 등재되어 있고, 커널이 26100 라인이라 RVA 고정 기능도 **같은 누적 업데이트(커널 26100.10248)면 그대로 동작**합니다.
- **단, RVA 고정 4종(0x90C–0x90D, 0x911–0x916)은 커널 리비전 26100.10248 전용**입니다. 25H2 RTM(26200.6584, 커널 26100.6584)처럼 다른 패치 수준에서는 `.data` 심볼 RVA가 이동했을 수 있어 재추출이 필요합니다. 현재는 버전 가드가 없어, 다른 빌드에서 0x912/0x90D/0x916 쓰기 경로를 쓰면 잘못된 `.data`에 쓸 위험이 있습니다(ETW-TI는 GUID 검증으로 자체 차단).
- **26H1(28000)**: ARM 전용 — x64 드라이버·KDU 비대상. 0x826도 28000 미등재로 `STATUS_NOT_SUPPORTED` 반환.
- **26H2 클린 설치**: HVCI 기본 활성화 → KDU `-map` 전 HVCI off 필요(이 PC는 off 상태로 운용 중).
- **확장 예정**: ① 커널 리비전 가드 추가(미지 빌드에서 RVA 기능을 `STATUS_NOT_SUPPORTED`로 차단) ② 25H2 RTM 커널(26100.6584)용 RVA 재추출 또는 패턴 기반 심볼 해석으로 교체.
<a id="tray-load"></a>

## 🧰 트레이 프로그램에서 드라이버 로드·해제 (2026-12-31)

워크스페이스의 별도 도구 `tools\driver_tray\DriverTray.exe`(C# 5 · .NET Framework 4.x, 이 저장소 밖)가 시스템 트레이에서 드라이버를 로드·해제하고 상태를 관제합니다. 드라이버와의 계약(시드 파생 이름 · `0x901 AUTH` · `0x819` 상태 · `0x910 SELF_UNLOAD`)만 사용하며, 로드 자체는 KDU `-map`(BYOVD) 경로 그대로입니다.

```mermaid
flowchart TB
    subgraph UM["사용자 모드 — DriverTray.exe (시스템 트레이)"]
        A["로드 요청<br/>우클릭 메뉴 · 관제 창 버튼 · AutoLoad"]
        B{"이미 로드?<br/>CreateFileW \\.\VrkFctCfY6SU (예)"}
        C{"vgk (Riot Vanguard)<br/>RUNNING?"}
        D["sc stop vgk<br/>차단 해제"]
        E["KDU.exe -prv 21 -scv 4<br/>-map build\\SampleKernel1.sys"]
        F["디바이스 오픈 → 0x901 AUTH<br/>트레이 PID · StartKey 세션 바인딩"]
        G["0x819 상태 폴링<br/>버전 · IOCTL 누적 · 미니덤프 감시"]
        H["해제 요청 → 0x910 SELF_UNLOAD"]
    end

    subgraph KM["커널 — KDU -map (BYOVD, 서명된 취약 드라이버 경유)"]
        K1["provider 21 CEDRIVER73<br/>drv64.dll 리소스 추출 → NtLoadDriver"]
        K2["victim PROCEXP152.sys<br/>디스패치에 V4 로더 셸코드 패치"]
        K3["IOCTL 0xBADDAB 트리거"]
        K4["셸코드: NonPagedPool 매핑 + 리로케이션<br/>PsCreateSystemThread(AddressOfEntryPoint)"]
        K5["DriverEntry → IoCreateDriver<br/>\\Device\\VrkFctCfY6SU · \\DosDevices\\VrkFctCfY6SU (예)"]
        K6["CEDRIVER73 언로드 · 파일 삭제"]
        K7["0x910: rundown → 심볼릭링크·디바이스 삭제<br/>→ IoDeleteDriver → 매핑 이미지 풀 해제"]
    end

    A --> B
    B -->|"아니오"| C
    C -->|"예"| D --> E
    C -->|"아니오"| E
    E --> K1 --> K2 --> K3 --> K4 --> K5 --> K6 --> F --> G
    G -->|"해제"| H --> K7
    classDef tray fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e;
    classDef kern fill:#d1fae5,stroke:#059669,color:#064e3b;
    class A,B,C,D,E,F,G,H tray;
    class K1,K2,K3,K4,K5,K6,K7 kern;
```

| 단계 | 실제 동작 | 확인 근거 (2026-12-31) |
|:--|:--|:--|
| 0. 이름 파생 | `HKLM\SOFTWARE\VeniceDriver\Seed`에서 디바이스 이름·IOCTL 코드를 `naming.hpp`와 같은 LCG로 파생 | seed `0x92A3B4C5D6E7F801` → `\\.\VrkFctCfY6SU` |
| 1. 차단 해제 | Riot Vanguard `vgk`가 실행 중이면 취약 드라이버 `CEDRIVER73`의 `NtLoadDriver`가 `0xC0000365 STATUS_FAILED_DRIVER_ENTRY`로 거부됨 → `sc stop vgk` 후 진행 | vgk 실행 중 KDU 5회 실패 → 중지 후 즉시 성공 |
| 2. 매핑 로드 | `KDU.exe -prv 21 -scv 4 -map build\SampleKernel1.sys` (KDU 성공 = exit 1) | `tools\kdu_map_attempt63.log`, `Shellcode result: NTSTATUS (0x0)` |
| 3. 세션 인증 | 트레이가 디바이스를 열고 `0x901 AUTH`로 PID·StartKey를 바인딩. 다른 프로세스의 IOCTL은 `STATUS_ACCESS_DENIED` | 외부 스크립트의 `0x819` → `0xC0000022` |
| 4. 관제 | `0x819` 상태(버전·IOCTL 누적·드라이버 시작 시각)와 부팅 시각·미니덤프 개수를 주기적으로 감시 | 관제 창 · `tools\driver_tray\driver_tray.log` |
| 5. 해제 | `0x910 SELF_UNLOAD` → 디바이스·드라이버 오브젝트 삭제, 매핑 이미지 풀 해제(재부팅 불필요) | 해제 후 `\\.\VrkFctCfY6SU` 열기 실패 |
| 6. 자동화 | HKCU Run `VeniceDriverTray` = `DriverTray.exe --minimized`, `AutoLoad=1`이면 시작 직후 1~5를 자동 수행 | 재부팅 00:32:31 → 00:33:13 로드 성공(사람 개입 0회) |

> [!NOTE]
> 트레이 프로그램은 이 저장소가 아니라 워크스페이스의 `tools\driver_tray\`에 있습니다(`DriverTray.cs` · `build.cmd` · `DriverTray.bat`). KDU(`tools\kdu\KDU.exe`, `drv64.dll`)와 빌드 산출물 `build\SampleKernel1.sys`를 상대 경로로 찾으므로, 저장소 폴더와 같은 상위 폴더에 두어야 합니다.

<a id="documentation"></a>

## 📚 길을 잃지 않는 소스 지도

```text
SampleKernel1.sln                 드라이버 솔루션
main.cpp / ioctl_helper.hpp      수명 주기와 IOCTL 디스패치
helper.hpp / utils.hpp           메모리·이미지·스레드 보조 구현
MANUAL_KERNEL.hpp               커널 수동 매핑과 실패 진단
*_protocol.h                    공유 요청 계약
kernel_control_panel/
  kernel_studio.py / server.py   로컬 패널 진입점
  driver_bridge.py              ctypes / IOCTL 브리지
  manual_v4.py / static/        작업 상태와 브라우저 UI
  native/ / tools/ / presets/   네이티브 시험·패키징·구조 preset
samples/                        재현 가능한 PE/PDB 시험 자료 소스
docs/                           구조·검증·API/ABI 참고 자료
```

| 읽고 싶은 것 | 문서 |
|:--|:--|
| 화면별 사용법과 실제 제한 | [패널 사용 안내](kernel_control_panel/README_ko.md) |
| 파일별 구현 위치 | [소스 지도](docs/SOURCE_MAP.md) |
| IOCTL·구조체·HTTP 계약 | [API / ABI 참고](docs/reference/API_ABI.md) |
| 회귀 시험과 검증 범위 | [검증 안내](docs/VALIDATION.md) |
| 기능과 버전 변화 | [변경 이력](CHANGELOG.md) |
| EPROCESS / 이미지 / 스캔 / 디스어셈블리 | [문서 모음](docs/README.md) |

프로젝트 소스·설정·시험·문서를 추적합니다. IDE 캐시, 생성 바이너리, 개인 덤프·PDB·실행 DB, 서명 키는 추적하지 않습니다. 현재 프로젝트 라이선스는 지정되지 않았습니다. [기여 안내](CONTRIBUTING.md) · [보안 안내](SECURITY.md) · [지원](SUPPORT.md) · [라이선스 상태](LICENSE_STATUS.md)
