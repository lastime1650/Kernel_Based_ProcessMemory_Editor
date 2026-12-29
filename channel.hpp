#pragma once
#ifndef VENICE_CHANNEL_HPP
#define VENICE_CHANNEL_HPP

#include <ntifs.h>
#include <stddef.h>

//
// ============================================================
// P2-11 Kernel <-> user shared-memory command ring
//
// The client allocates a page in its own process, registers it once
// (0x908), then polls the header in its own memory. A driver system
// thread polls the ring every 10 ms and answers commands, so no
// further IOCTL is needed after registration.
//
// Header layout (48 bytes, pack 8):
//   +0  ULONG Magic      'VCHN' (0x4E484356)
//   +4  ULONG State      0 idle, 1 request, 2 response
//   +8  ULONG Command    1 ping, 2 ioctl count, 3 perf counter
//   +12 ULONG Status     response NTSTATUS
//   +16 ULONGLONG Arg1
//   +24 ULONGLONG Arg2
//   +32 ULONGLONG Result
//   +40 ULONGLONG Sequence (incremented by the driver per response)
// ============================================================
//

#define IOCTL_HELPER_CHANNEL_REGISTER \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x908, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_HELPER_CHANNEL_STOP \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x909, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define CHANNEL_MAGIC 0x4E484356UL
#define CHANNEL_STATE_IDLE 0UL
#define CHANNEL_STATE_REQUEST 1UL
#define CHANNEL_STATE_RESPONSE 2UL
#define CHANNEL_CMD_PING 1UL
#define CHANNEL_CMD_IOCTL_COUNT 2UL
#define CHANNEL_CMD_PERF_COUNTER 3UL

#pragma pack(push, 8)
typedef struct _CHANNEL_HEADER
{
    ULONG Magic;
    volatile ULONG State;
    ULONG Command;
    ULONG Status;
    ULONGLONG Arg1;
    ULONGLONG Arg2;
    ULONGLONG Result;
    ULONGLONG Sequence;
} CHANNEL_HEADER, *PCHANNEL_HEADER;

typedef struct _CHANNEL_REGISTER_REQUEST
{
    ULONGLONG BaseAddress;
    ULONG Size;
    ULONG Reserved;
    NTSTATUS ResultStatus;
    ULONG Reserved2;
} CHANNEL_REGISTER_REQUEST, *PCHANNEL_REGISTER_REQUEST;

typedef struct _CHANNEL_STOP_REQUEST
{
    NTSTATUS ResultStatus;
    ULONG Reserved;
} CHANNEL_STOP_REQUEST, *PCHANNEL_STOP_REQUEST;
#pragma pack(pop)

static_assert(sizeof(CHANNEL_HEADER) == 48, "channel header ABI");
static_assert(sizeof(CHANNEL_REGISTER_REQUEST) == 24, "channel register ABI");
static_assert(sizeof(CHANNEL_STOP_REQUEST) == 8, "channel stop ABI");

namespace helper
{
    namespace channel
    {
        struct STATE
        {
            KMUTEX Mutex;
            PEPROCESS Process;
            ULONGLONG BaseAddress;
            ULONG Size;
            PVOID Thread;
            volatile LONG Stop;
            volatile LONG Active;
            volatile LONG64 Commands;
        };

        inline STATE& State() { static STATE s = {}; return s; }
        inline VOID Lock() { KeWaitForSingleObject(&State().Mutex, Executive, KernelMode, FALSE, nullptr); }
        inline VOID Unlock() { KeReleaseMutex(&State().Mutex, FALSE); }

        inline VOID Initialize()
        {
            auto& s = State();
            RtlZeroMemory(&s, sizeof(s));
            KeInitializeMutex(&s.Mutex, 0);
        }

        inline BOOLEAN ReadHeader(PEPROCESS process, ULONGLONG base, CHANNEL_HEADER* out)
        {
            SIZE_T copied = 0;
            NTSTATUS status = MmCopyVirtualMemory(
                process,
                reinterpret_cast<PVOID>(base),
                PsGetCurrentProcess(),
                out,
                sizeof(CHANNEL_HEADER),
                KernelMode,
                &copied);
            return (NT_SUCCESS(status) && copied == sizeof(CHANNEL_HEADER)) ? TRUE : FALSE;
        }

        inline BOOLEAN WriteHeader(PEPROCESS process, ULONGLONG base, const CHANNEL_HEADER* in)
        {
            CHANNEL_HEADER local = *in;
            SIZE_T copied = 0;
            NTSTATUS status = MmCopyVirtualMemory(
                PsGetCurrentProcess(),
                &local,
                process,
                reinterpret_cast<PVOID>(base),
                sizeof(CHANNEL_HEADER),
                KernelMode,
                &copied);
            return (NT_SUCCESS(status) && copied == sizeof(CHANNEL_HEADER)) ? TRUE : FALSE;
        }

        inline VOID ProcessRequest(PEPROCESS process, ULONGLONG base, CHANNEL_HEADER* h)
        {
            switch (h->Command)
            {
            case CHANNEL_CMD_PING:
                h->Status = 0;
                h->Result = h->Arg1;
                break;
            case CHANNEL_CMD_IOCTL_COUNT:
                h->Status = 0;
                h->Result = static_cast<ULONGLONG>(InterlockedCompareExchange64(
                    helper::diagnostics::TotalIoctlCount(), 0, 0));
                break;
            case CHANNEL_CMD_PERF_COUNTER:
                h->Status = 0;
                h->Result = static_cast<ULONGLONG>(KeQueryPerformanceCounter(nullptr).QuadPart);
                break;
            default:
                h->Status = 0xC000000D;
                h->Result = 0;
                break;
            }
            h->Sequence = h->Sequence + 1;
            h->State = CHANNEL_STATE_RESPONSE;
            WriteHeader(process, base, h);
            InterlockedIncrement64(&State().Commands);
        }

        inline VOID Worker(PVOID context)
        {
            UNREFERENCED_PARAMETER(context);
            auto& s = State();
            for (;;)
            {
                if (InterlockedCompareExchange(&s.Stop, 0, 0)) break;
                LARGE_INTEGER delay;
                delay.QuadPart = -10000; // 10 ms
                KeDelayExecutionThread(KernelMode, FALSE, &delay);
                if (InterlockedCompareExchange(&s.Stop, 0, 0)) break;

                PEPROCESS process = nullptr;
                ULONGLONG base = 0;
                Lock();
                process = s.Process;
                base = s.BaseAddress;
                if (process) ObReferenceObject(process);
                Unlock();
                if (!process || !base) { if (process) ObDereferenceObject(process); continue; }

                CHANNEL_HEADER h = {};
                if (ReadHeader(process, base, &h) && h.Magic == CHANNEL_MAGIC && h.State == CHANNEL_STATE_REQUEST)
                {
                    ProcessRequest(process, base, &h);
                }
                ObDereferenceObject(process);
            }
            PsTerminateSystemThread(STATUS_SUCCESS);
        }

        inline NTSTATUS HandleRegister(CHANNEL_REGISTER_REQUEST* request)
        {
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!request->BaseAddress || request->BaseAddress > reinterpret_cast<ULONG_PTR>(MmHighestUserAddress))
                return STATUS_INVALID_PARAMETER;
            if (request->Size < sizeof(CHANNEL_HEADER)) return STATUS_INVALID_PARAMETER;

            auto& s = State();
            Lock();
            if (s.Active)
            {
                Unlock();
                return STATUS_DEVICE_BUSY;
            }
            PEPROCESS current = PsGetCurrentProcess();
            ObReferenceObject(current);
            s.Process = current;
            s.BaseAddress = request->BaseAddress;
            s.Size = request->Size;
            s.Stop = 0;
            s.Active = 1;
            HANDLE thread_handle = nullptr;
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);
            NTSTATUS st = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, nullptr, nullptr, Worker, nullptr);
            if (!NT_SUCCESS(st))
            {
                s.Active = 0;
                s.Process = nullptr;
                Unlock();
                ObDereferenceObject(current);
                return st;
            }
            s.Thread = thread_handle;
            Unlock();
            return STATUS_SUCCESS;
        }

        inline NTSTATUS HandleStop(CHANNEL_STOP_REQUEST* request)
        {
            UNREFERENCED_PARAMETER(request);
            auto& s = State();
            Lock();
            if (!s.Active) { Unlock(); return STATUS_INVALID_DEVICE_STATE; }
            InterlockedExchange(&s.Stop, 1);
            HANDLE thread_handle = reinterpret_cast<HANDLE>(s.Thread);
            s.Thread = nullptr;
            s.Active = 0;
            PEPROCESS process = s.Process;
            s.Process = nullptr;
            s.BaseAddress = 0;
            Unlock();
            if (thread_handle)
            {
                ZwWaitForSingleObject(thread_handle, FALSE, nullptr);
                ZwClose(thread_handle);
            }
            if (process) ObDereferenceObject(process);
            return STATUS_SUCCESS;
        }

        // P2-16: stop the worker and wait for it before the mapped image is freed.
        inline VOID Shutdown()
        {
            auto& s = State();
            Lock();
            InterlockedExchange(&s.Stop, 1);
            HANDLE thread_handle = reinterpret_cast<HANDLE>(s.Thread);
            s.Thread = nullptr;
            s.Active = 0;
            PEPROCESS process = s.Process;
            s.Process = nullptr;
            s.BaseAddress = 0;
            Unlock();
            if (thread_handle)
            {
                ZwWaitForSingleObject(thread_handle, FALSE, nullptr);
                ZwClose(thread_handle);
            }
            if (process) ObDereferenceObject(process);
        }
    }
}

#endif
