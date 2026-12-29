#pragma once
#ifndef VENICE_LOG_HPP
#define VENICE_LOG_HPP

#include <ntifs.h>
#include <stddef.h>

//
// ============================================================
// P0-3 Debug output gate
//
// All driver diagnostics go through VENICE_LOG(). Output is OFF by
// default; Emitted/Suppressed counters are exposed through IOCTL
// 0x902 (IOCTL_HELPER_LOG_CONTROL) so the gate is verifiable.
// ============================================================
//

#define IOCTL_HELPER_LOG_CONTROL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push, 8)
typedef struct _LOG_CONTROL_REQUEST
{
    ULONG Enable;          // input: 0 = disable, 1 = enable, 0xFFFFFFFF = query only
    ULONG Reserved;
    ULONG Enabled;         // output
    ULONG Reserved2;
    ULONGLONG Emitted;     // output
    ULONGLONG Suppressed;  // output
    NTSTATUS ResultStatus; // output
} LOG_CONTROL_REQUEST, *PLOG_CONTROL_REQUEST;
#pragma pack(pop)

static_assert(sizeof(LOG_CONTROL_REQUEST) == 40, "log control ABI");
static_assert(offsetof(LOG_CONTROL_REQUEST, ResultStatus) == 32, "log control status offset");

namespace helper
{
    namespace log
    {
        struct STATE
        {
            volatile LONG Enabled;
            volatile LONG64 Emitted;
            volatile LONG64 Suppressed;
        };

        inline STATE& State()
        {
            static STATE s = {};
            return s;
        }

        inline BOOLEAN IsEnabled()
        {
            return State().Enabled != 0;
        }

        inline VOID SetEnabled(ULONG enable)
        {
            State().Enabled = enable ? 1 : 0;
        }

        inline VOID NoteEmitted() { InterlockedIncrement64(&State().Emitted); }
        inline VOID NoteSuppressed() { InterlockedIncrement64(&State().Suppressed); }

        inline NTSTATUS HandleControl(LOG_CONTROL_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            if (request->Enable != 0xFFFFFFFFUL)
            {
                SetEnabled(request->Enable);
            }
            request->Enabled = IsEnabled() ? 1 : 0;
            request->Emitted = State().Emitted;
            request->Suppressed = State().Suppressed;
            return STATUS_SUCCESS;
        }
    }
}

#define VENICE_LOG(level, ...) \
    do { \
        if (helper::log::IsEnabled()) { helper::log::NoteEmitted(); DbgPrintEx(DPFLTR_IHVDRIVER_ID, (level), __VA_ARGS__); } \
        else { helper::log::NoteSuppressed(); } \
    } while (0)

#endif
