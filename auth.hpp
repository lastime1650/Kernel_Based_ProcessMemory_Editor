#pragma once
#ifndef VENICE_AUTH_HPP
#define VENICE_AUTH_HPP

#include <ntifs.h>
#include <stddef.h>

//
// ============================================================
// P0-1 Caller authentication
//
// The kernel-observed caller identity (PsGetCurrentProcessId +
// PsGetProcessStartKey(PsGetCurrentProcess())) is authoritative.
// The first caller that authenticates binds the session; every
// other IOCTL is rejected with STATUS_ACCESS_DENIED unless it
// comes from the bound process. The binding is released when the
// bound process exits (detected lazily on the next AUTH) or by an
// explicit AUTH_FLAG_RELEASE request from the bound process.
// ============================================================
//

#define IOCTL_HELPER_AUTH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define AUTH_FLAG_RELEASE 0x00000001UL

#pragma pack(push, 8)
typedef struct _AUTH_REQUEST
{
    ULONG ProcessId;            // input: caller PID (must equal the kernel-observed caller)
    ULONG Flags;                // input: AUTH_FLAG_RELEASE to drop the session
    ULONGLONG ProcessStartKey;  // input: 0 = unknown, otherwise cross-checked
    ULONGLONG SessionToken;     // output: session token (0 on failure)
    NTSTATUS ResultStatus;      // output
} AUTH_REQUEST, *PAUTH_REQUEST;
#pragma pack(pop)

static_assert(sizeof(AUTH_REQUEST) == 32, "auth request ABI");
static_assert(offsetof(AUTH_REQUEST, ResultStatus) == 24, "auth status offset");

namespace helper
{
    namespace auth
    {
        struct SESSION
        {
            KMUTEX Mutex;
            volatile LONG64 Bound;
            ULONGLONG ProcessId;
            ULONGLONG ProcessStartKey;
            ULONGLONG Token;
            LARGE_INTEGER BoundAt;
            volatile LONG64 AuthorizedCount;
            volatile LONG64 DeniedCount;
            volatile LONG64 BindCount;
        };

        inline SESSION& State()
        {
            static SESSION s = {};
            return s;
        }

        inline VOID Initialize()
        {
            auto& s = State();
            RtlZeroMemory(&s, sizeof(s));
            KeInitializeMutex(&s.Mutex, 0);
        }

        inline VOID Lock()
        {
            KeWaitForSingleObject(&State().Mutex, Executive, KernelMode, FALSE, nullptr);
        }

        inline VOID Unlock()
        {
            KeReleaseMutex(&State().Mutex, FALSE);
        }

        inline ULONGLONG GenerateToken()
        {
            LARGE_INTEGER now = {};
            KeQuerySystemTime(&now);
            LARGE_INTEGER perf = KeQueryPerformanceCounter(nullptr);
            ULONGLONG x = static_cast<ULONGLONG>(now.QuadPart);
            x ^= static_cast<ULONGLONG>(perf.QuadPart) << 32;
            x ^= static_cast<ULONGLONG>(perf.QuadPart) >> 17;
            x ^= static_cast<ULONGLONG>(reinterpret_cast<ULONG_PTR>(&now));
            x ^= static_cast<ULONGLONG>(reinterpret_cast<ULONG_PTR>(PsGetCurrentThread()));
            x ^= x >> 33;
            x *= 0xff51afd7ed558ccdULL;
            x ^= x >> 33;
            x *= 0xc4ceb9fe1a85ec53ULL;
            x ^= x >> 33;
            return x ? x : 0x9E3779B97F4A7C15ULL;
        }

        inline bool CallerIdentity(ULONGLONG* pid, ULONGLONG* start_key)
        {
            PEPROCESS current = PsGetCurrentProcess();
            if (!current) return false;
            *pid = static_cast<ULONGLONG>(reinterpret_cast<ULONG_PTR>(PsGetCurrentProcessId()));
            *start_key = static_cast<ULONGLONG>(PsGetProcessStartKey(current));
            return true;
        }

        inline bool IsAuthorizedCaller()
        {
            auto& s = State();
            if (s.Bound == 0) return false;
            ULONGLONG pid = 0;
            ULONGLONG key = 0;
            if (!CallerIdentity(&pid, &key)) return false;
            return pid == s.ProcessId && key == s.ProcessStartKey;
        }

        inline VOID RecordDenied() { InterlockedIncrement64(&State().DeniedCount); }
        inline VOID RecordAuthorized() { InterlockedIncrement64(&State().AuthorizedCount); }

        inline NTSTATUS HandleRequest(AUTH_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->SessionToken = 0;
            if (request->Flags & ~AUTH_FLAG_RELEASE) return STATUS_INVALID_PARAMETER;

            ULONGLONG caller_pid = 0;
            ULONGLONG caller_key = 0;
            if (!CallerIdentity(&caller_pid, &caller_key)) return STATUS_INTERNAL_ERROR;

            //
            // The request must describe the actual caller. The kernel-observed
            // identity is authoritative; the request fields are a cross-check.
            //
            if (static_cast<ULONGLONG>(request->ProcessId) != caller_pid)
            {
                RecordDenied();
                return STATUS_ACCESS_DENIED;
            }
            if (request->ProcessStartKey != 0 && request->ProcessStartKey != caller_key)
            {
                RecordDenied();
                return STATUS_ACCESS_DENIED;
            }

            auto& s = State();
            Lock();

            if (request->Flags & AUTH_FLAG_RELEASE)
            {
                if (s.Bound != 0 && s.ProcessId == caller_pid && s.ProcessStartKey == caller_key)
                {
                    s.Bound = 0;
                    s.ProcessId = 0;
                    s.ProcessStartKey = 0;
                    s.Token = 0;
                    Unlock();
                    return STATUS_SUCCESS;
                }
                Unlock();
                RecordDenied();
                return STATUS_ACCESS_DENIED;
            }

            if (s.Bound != 0)
            {
                if (s.ProcessId == caller_pid && s.ProcessStartKey == caller_key)
                {
                    request->SessionToken = s.Token;
                    Unlock();
                    return STATUS_SUCCESS;
                }

                //
                // Different caller: deny unless the bound process is gone.
                //
                bool alive = false;
                PEPROCESS bound_process = nullptr;
                if (NT_SUCCESS(PsLookupProcessByProcessId(
                        reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(s.ProcessId)),
                        &bound_process)))
                {
                    alive = PsGetProcessStartKey(bound_process) == s.ProcessStartKey &&
                            PsGetProcessExitStatus(bound_process) == STATUS_PENDING;
                    ObDereferenceObject(bound_process);
                }
                if (alive)
                {
                    Unlock();
                    RecordDenied();
                    return STATUS_ACCESS_DENIED;
                }
            }

            s.Bound = 1;
            s.ProcessId = caller_pid;
            s.ProcessStartKey = caller_key;
            s.Token = GenerateToken();
            KeQuerySystemTime(&s.BoundAt);
            InterlockedIncrement64(&s.BindCount);
            request->SessionToken = s.Token;
            Unlock();
            return STATUS_SUCCESS;
        }
    }
}

#endif
