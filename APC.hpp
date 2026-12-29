// TESTED on Windows 25h2

#pragma warning(disable: 4996)

#pragma once
#ifndef APC_HPP
#define APC_HPP

#include <ntifs.h>
#include <stddef.h>

// ──────────────────────────────────────────────────────────────
// 커널 함수 선언
// ──────────────────────────────────────────────────────────────

// KE

typedef enum _KAPC_ENVIRONMENT
{
    OriginalApcEnvironment,
    AttachedApcEnvironment,
    CurrentApcEnvironment,
    InsertApcEnvironment
} KAPC_ENVIRONMENT, * PKAPC_ENVIRONMENT;

// 1. NormalRoutine — 반드시 먼저 선언
typedef VOID(NTAPI KNORMAL_ROUTINE)(
    PVOID NormalContext,
    PVOID SystemArgument1,
    PVOID SystemArgument2
    );

typedef KNORMAL_ROUTINE* PKNORMAL_ROUTINE;


// 2. KernelRoutine
typedef VOID(NTAPI KKERNEL_ROUTINE)(
    PRKAPC Apc,
    PKNORMAL_ROUTINE* NormalRoutine,
    PVOID* NormalContext,
    PVOID* SystemArgument1,
    PVOID* SystemArgument2
    );

typedef KKERNEL_ROUTINE* PKKERNEL_ROUTINE;


// 3. RundownRoutine
typedef VOID(NTAPI KRUNDOWN_ROUTINE)(
    PRKAPC Apc
    );

typedef KRUNDOWN_ROUTINE* PKRUNDOWN_ROUTINE;

extern "C" {

    NTKERNELAPI VOID KeInitializeApc(
        PRKAPC            Apc,
        PRKTHREAD         Thread,
        KAPC_ENVIRONMENT  Environment,
        PKKERNEL_ROUTINE  KernelRoutine,
        PKRUNDOWN_ROUTINE RundownRoutine,
        PKNORMAL_ROUTINE  NormalRoutine,
        KPROCESSOR_MODE   ApcMode,
        PVOID             NormalContext
    );

    NTKERNELAPI BOOLEAN KeInsertQueueApc(
        PRKAPC    Apc,
        PVOID     SystemArgument1,
        PVOID     SystemArgument2,
        KPRIORITY Increment
    );

    NTKERNELAPI
        BOOLEAN
        NTAPI
        KeTestAlertThread(
            _In_ KPROCESSOR_MODE Mode
        );

}

// ──────────────────────────────────────────────────────────────
// APC
// ──────────────────────────────────────────────────────────────

// 2026-12-29: seed-derived pool tag (was fixed 'CPAK').
#define APC_POOL_TAG (helper::naming::PoolTag())

//
// P0-4: APC pool accounting + rundown free.
//
// Every KAPC allocated for the user/kernel APC pair is counted here. Both
// the delivered path (ApcKernelRoutine) and the not-delivered path (thread
// exit -> ApcRundownRoutine) free the block and increment Freed.
// Live = Allocated - Freed, exposed through IOCTL 0x903.
//
#define IOCTL_HELPER_APC_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push, 8)
typedef struct _APC_STATS_REQUEST
{
    ULONGLONG Allocated;
    ULONGLONG Freed;
    ULONGLONG Live;
    NTSTATUS ResultStatus;
    ULONG Reserved;
} APC_STATS_REQUEST, *PAPC_STATS_REQUEST;
#pragma pack(pop)

static_assert(sizeof(APC_STATS_REQUEST) == 32, "apc stats ABI");
static_assert(offsetof(APC_STATS_REQUEST, ResultStatus) == 24, "apc stats status offset");

// P1-10: user-APC completion tracking (queued vs delivered/rundown).
volatile LONG64 g_ApcUserQueued = 0;
volatile LONG64 g_ApcUserCompleted = 0;

// P1-10: wait until every queued user APC has been delivered (or rundown).
#define IOCTL_HELPER_APC_DRAIN \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x907, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push, 8)
typedef struct _APC_DRAIN_REQUEST
{
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG TimeoutMilliseconds;
    ULONG Reserved;
    ULONG Pending;
    ULONG Completed;
    NTSTATUS ResultStatus;
    ULONG Reserved2;
} APC_DRAIN_REQUEST, *PAPC_DRAIN_REQUEST;
#pragma pack(pop)

static_assert(sizeof(APC_DRAIN_REQUEST) == 32, "apc drain ABI");
static_assert(offsetof(APC_DRAIN_REQUEST, ResultStatus) == 24, "apc drain status offset");

NTSTATUS HandleApcDrain(APC_DRAIN_REQUEST* request)
{
    if (!request) return STATUS_INVALID_PARAMETER;
    request->Pending = 0;
    request->Completed = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    if (request->TimeoutMilliseconds > 5000) return STATUS_INVALID_PARAMETER;

    LARGE_INTEGER start;
    KeQuerySystemTime(&start);
    for (;;)
    {
        const LONG64 queued = InterlockedCompareExchange64(&g_ApcUserQueued, 0, 0);
        const LONG64 completed = InterlockedCompareExchange64(&g_ApcUserCompleted, 0, 0);
        const LONG64 pending = queued - completed;
        request->Pending = pending > 0 ? static_cast<ULONG>(pending) : 0;
        request->Completed = static_cast<ULONG>(completed);
        if (pending <= 0) return STATUS_SUCCESS;
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        if ((now.QuadPart - start.QuadPart) / 10000 >= static_cast<LONGLONG>(request->TimeoutMilliseconds))
            return STATUS_TIMEOUT;
        LARGE_INTEGER delay;
        delay.QuadPart = -10000;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
}

volatile LONG64 g_ApcAllocatedCount = 0;
volatile LONG64 g_ApcFreedCount = 0;

static PRKAPC ApcAllocateBlock()
{
    PRKAPC apc = (PRKAPC)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), APC_POOL_TAG);
    if (apc)
    {
        RtlZeroMemory(apc, sizeof(KAPC));
        InterlockedIncrement64(&g_ApcAllocatedCount);
    }
    return apc;
}

static VOID ApcFreeBlock(PRKAPC apc)
{
    if (!apc) return;
    ExFreePoolWithTag(apc, APC_POOL_TAG);
    InterlockedIncrement64(&g_ApcFreedCount);
}

NTSTATUS QueryApcStats(APC_STATS_REQUEST* request)
{
    if (!request) return STATUS_INVALID_PARAMETER;
    LONG64 allocated = InterlockedCompareExchange64(&g_ApcAllocatedCount, 0, 0);
    LONG64 freed = InterlockedCompareExchange64(&g_ApcFreedCount, 0, 0);
    request->Allocated = (ULONGLONG)allocated;
    request->Freed = (ULONGLONG)freed;
    request->Live = (ULONGLONG)(allocated - freed);
    request->Reserved = 0;
    return STATUS_SUCCESS;
}

// ──────────────────────────────────────────────────────────────
// Kernel APC Routine
// ──────────────────────────────────────────────────────────────


extern "C" {

    static VOID ApcKernelRoutine(
        PRKAPC             Apc,
        PKNORMAL_ROUTINE* NormalRoutine,
        PVOID* NormalContext,
        PVOID* SystemArgument1,
        PVOID* SystemArgument2
    )
    {
        UNREFERENCED_PARAMETER(NormalRoutine);
        UNREFERENCED_PARAMETER(NormalContext);
        UNREFERENCED_PARAMETER(SystemArgument1);
        UNREFERENCED_PARAMETER(SystemArgument2);

        KeTestAlertThread(UserMode); // 이게 무조건 있어야 No Alertable 스레드 상태여도 NormalRoutine(프로세스 가상주소 공간 함수) 호출이 가능하다. (입증됨)

        if (Apc && Apc->ApcMode == UserMode)
            InterlockedIncrement64(&g_ApcUserCompleted);

        ApcFreeBlock(Apc);
    }

    // ──────────────────────────────────────────────────────────────
    // Rundown Routine — APC 미실행 채로 스레드 종료 시 호출
    // ──────────────────────────────────────────────────────────────

    static VOID ApcRundownRoutine(PRKAPC Apc)
    {
        // P0-4: free the KAPC when the thread exits with the APC still queued.
        if (Apc && Apc->ApcMode == UserMode)
            InterlockedIncrement64(&g_ApcUserCompleted);
        ApcFreeBlock(Apc);
    }

}

// ──────────────────────────────────────────────────────────────
// 메인 함수
// ──────────────────────────────────────────────────────────────

NTSTATUS RegisterUserApc(
    _In_ HANDLE  ProcessId,
    _In_ HANDLE  ThreadId,
    _In_ PVOID   UserApcFunction,     // 유저모드 함수 주소
    _In_opt_ PVOID   NormalContext,
    _In_opt_ PVOID   NormalSystemParameter1,
    _In_opt_ PVOID   NormalSystemParameter2
)
{
    NTSTATUS    status = STATUS_SUCCESS;
    PEPROCESS   process = NULL;
    PETHREAD    thread = NULL;

    // ── 1. 인자 기본 검증 ──────────────────────────────────────

    if (!ProcessId || !ThreadId || !UserApcFunction) {
        return STATUS_INVALID_PARAMETER;
    }

    // 유저모드 주소 범위 확인 (커널 주소 거부)
    if ((ULONG_PTR)UserApcFunction >= (ULONG_PTR)MmUserProbeAddress) {
        return STATUS_ACCESS_VIOLATION;
    }

    // ── 2. ProcessId → PEPROCESS ──────────────────────────────

    status = PsLookupProcessByProcessId(ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // 프로세스 종료 여부 확인
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        status = STATUS_PROCESS_IS_TERMINATING;
        goto Cleanup;
    }

    // ── 3. ThreadId → PETHREAD ────────────────────────────────

    status = PsLookupThreadByThreadId(ThreadId, &thread);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    // 스레드가 해당 프로세스 소속인지 확인
    if (PsGetThreadProcess(thread) != process) {
        status = STATUS_INVALID_PARAMETER;
        goto Cleanup;
    }

    // 스레드 종료 여부 확인
    if (PsIsThreadTerminating(thread)) {
        status = STATUS_THREAD_IS_TERMINATING;
        goto Cleanup;
    }

    // ── 4. APC 컨텍스트 할당 ──────────────────────────────────

    PRKAPC Kapc = ApcAllocateBlock();
    if (!Kapc) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    PRKAPC Uapc = ApcAllocateBlock();
    if (!Uapc) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        ApcFreeBlock(Kapc);
        goto Cleanup;
    }

    // ── 5. APC 초기화 ─────────────────────────────────────────

    // 유저용
    KeInitializeApc(
        Uapc,
        (PRKTHREAD)thread,
        OriginalApcEnvironment,
        ApcKernelRoutine,                       // Kernel routine
        ApcRundownRoutine,                       // Rundown routine
        (PKNORMAL_ROUTINE)UserApcFunction,       // ← 유저모드 함수 주소
        UserMode,                                // 커널모드는 Alertable no 상태에서  APC
        NormalContext                               // NormalContext (필요시 전달)
    );


    // 커널용
    KeInitializeApc(
        Kapc,
        (PRKTHREAD)thread,
        OriginalApcEnvironment,
        ApcKernelRoutine,                       // Kernel routine
        ApcRundownRoutine,                       // Rundown routine
        NULL,       // ← 유저모드 함수 주소
        KernelMode,                                // 커널모드는 Alertable no 상태에서  APC
        NULL                                     // NormalContext (필요시 전달)
    );

    // ── 7. APC 큐 삽입 ────────────────────────────────────────

    if (!KeInsertQueueApc(Uapc, NormalSystemParameter1, NormalSystemParameter2, IO_NO_INCREMENT)) {
        // 삽입 실패 = 스레드가 이미 종료 중이거나 APC 불가 상태
        status = STATUS_UNSUCCESSFUL;
        ApcFreeBlock(Uapc);
        Uapc = NULL;
        ApcFreeBlock(Kapc);
        goto Cleanup;
    }
    InterlockedIncrement64(&g_ApcUserQueued);

    if (!KeInsertQueueApc(Kapc, NULL, NULL, IO_NO_INCREMENT)) {
        // 삽입 실패 = 스레드가 이미 종료 중이거나 APC 불가 상태
        status = STATUS_UNSUCCESSFUL;
        ApcFreeBlock(Kapc);
        Kapc = NULL;
        goto Cleanup;
    }


    // 삽입 성공 시 ctx 소유권은 APC 런타임으로 이전
    // → Rundown 또는 KernelRoutine에서 해제됨
    // → 여기서 명시적 해제 금지

    ObDereferenceObject(thread);
    ObDereferenceObject(process);
    return STATUS_SUCCESS;

Cleanup:
    if (thread)  ObDereferenceObject(thread);
    if (process) ObDereferenceObject(process);
    return status;
}

#endif
