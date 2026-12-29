#pragma once
#ifndef VENICE_TRACE_HPP
#define VENICE_TRACE_HPP

#include <ntifs.h>
#include <stddef.h>
#include "helper.hpp"

//
// ============================================================
// P2-13 Driver load trace query / cleanup
//
// 0x90C TRACE_QUERY : list MmUnloadedDrivers entries + PiDDBCache element count
// 0x90D TRACE_CLEAR : zero matching MmUnloadedDrivers entries
//
// Symbol RVAs are for ntoskrnl 10.0.26100.10248 (ntkrnlmp.pdb). The ntoskrnl
// base is resolved at runtime (ZwClose -> MZ scan). Every pointer is
// validated before it is dereferenced: a manually mapped driver has no
// registered exception directory, so a bad read would bugcheck.
// ============================================================
//

#define IOCTL_HELPER_TRACE_QUERY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90C, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_HELPER_TRACE_CLEAR \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90D, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define TRACE_MAX_ENTRIES 32UL
#define TRACE_NAME_CHARS 64UL
#define TRACE_UNLOADED_SLOTS 50UL
#define TRACE_UNLOADED_ENTRY_BYTES 0x28UL

// ntkrnlmp.pdb 10.0.26100.10248 public symbols (ntoskrnl.exe SHA256 identical).
#define TRACE_RVA_MM_UNLOADED_DRIVERS 0xEF57D0ULL
#define TRACE_RVA_MM_LAST_UNLOADED 0xEF57D8ULL
#define TRACE_RVA_PIDDB_CACHE_TABLE 0xFDB490ULL
#define TRACE_PIDDB_ELEMENTS_OFFSET 0x2CUL

#pragma pack(push, 8)
typedef struct _TRACE_ENTRY_INFO
{
    ULONG NameLength;          // bytes
    ULONG Flags;               // bit0: name looks printable
    ULONGLONG ModuleStart;
    ULONGLONG ModuleEnd;
    ULONGLONG UnloadTime;
    WCHAR Name[TRACE_NAME_CHARS];
} TRACE_ENTRY_INFO;

typedef struct _TRACE_QUERY_REQUEST
{
    ULONG MaxEntries;          // in: <= TRACE_MAX_ENTRIES
    ULONG EntryCount;          // out
    ULONG LastUnloadedIndex;   // out: MmLastUnloadedDriver value
    ULONG PiDdbElementCount;   // out: PiDDBCacheTable.NumberGenericTableElements
    NTSTATUS ResultStatus;     // out
    ULONG Reserved;
    ULONGLONG UnloadedArray;   // out: MmUnloadedDrivers pointer
    ULONGLONG NtBase;          // out: ntoskrnl base
    TRACE_ENTRY_INFO Entries[TRACE_MAX_ENTRIES];
} TRACE_QUERY_REQUEST;

typedef struct _TRACE_CLEAR_REQUEST
{
    WCHAR Filter[32];          // in: case-insensitive substring; empty = all
    ULONG ClearedCount;        // out
    NTSTATUS ResultStatus;     // out
    ULONG Reserved;
} TRACE_CLEAR_REQUEST;
#pragma pack(pop)

static_assert(sizeof(TRACE_ENTRY_INFO) == 160, "trace entry ABI");
static_assert(sizeof(TRACE_QUERY_REQUEST) == 5160, "trace query ABI");
static_assert(offsetof(TRACE_QUERY_REQUEST, ResultStatus) == 16, "trace query status offset");
static_assert(sizeof(TRACE_CLEAR_REQUEST) == 76, "trace clear ABI");
static_assert(offsetof(TRACE_CLEAR_REQUEST, ResultStatus) == 68, "trace clear status offset");

namespace helper
{
    namespace trace
    {
        inline bool IsKernelPointer(ULONGLONG p)
        {
            return p >= 0xFFFF800000000000ULL;
        }

        inline WCHAR UpcaseAscii(WCHAR c)
        {
            return (c >= L'a' && c <= L'z') ? static_cast<WCHAR>(c - 0x20) : c;
        }

        inline bool ContainsCI(const WCHAR* hay, ULONG hay_chars, const WCHAR* needle, ULONG needle_chars)
        {
            if (needle_chars == 0) return true;
            if (needle_chars > hay_chars) return false;
            for (ULONG i = 0; i + needle_chars <= hay_chars; ++i)
            {
                ULONG j = 0;
                while (j < needle_chars && UpcaseAscii(hay[i + j]) == UpcaseAscii(needle[j])) ++j;
                if (j == needle_chars) return true;
            }
            return false;
        }

        // Resolve ntoskrnl base + validate the image is large enough for our RVAs.
        inline PVOID ResolveNt(_Out_ PSIZE_T image_size)
        {
            *image_size = 0;
            PVOID base = helper::process::terminate_thread_internal::ResolveNtImageBase(image_size);
            if (!base || *image_size <= TRACE_RVA_PIDDB_CACHE_TABLE + TRACE_PIDDB_ELEMENTS_OFFSET + 4)
                return nullptr;
            return base;
        }

        // Read one MmUnloadedDrivers slot. Returns false when the slot is empty or
        // fails validation (never dereferences an unvalidated pointer).
        inline bool ReadSlot(ULONGLONG array, ULONG index, TRACE_ENTRY_INFO* out, ULONG* out_chars)
        {
            PUCHAR entry = reinterpret_cast<PUCHAR>(array) + static_cast<SIZE_T>(index) * TRACE_UNLOADED_ENTRY_BYTES;
            // MmCopyMemory: the mapped driver has no exception directory, so a
            // direct read of a stale/corrupt kernel pointer would bugcheck.
            UCHAR slot[TRACE_UNLOADED_ENTRY_BYTES] = {};
            MM_COPY_ADDRESS slot_source = {};
            slot_source.VirtualAddress = entry;
            SIZE_T copied = 0;
            if (!NT_SUCCESS(MmCopyMemory(slot, slot_source, sizeof(slot), MM_COPY_MEMORY_VIRTUAL, &copied)) ||
                copied != sizeof(slot)) return false;
            const USHORT len = *reinterpret_cast<const USHORT*>(slot);
            const USHORT maxlen = *reinterpret_cast<const USHORT*>(slot + 2);
            const ULONGLONG buf = *reinterpret_cast<const ULONGLONG*>(slot + 8);
            if (!len || !buf || (len & 1) || len > maxlen || maxlen > 0x400) return false;
            if (!IsKernelPointer(buf)) return false;
            const ULONG chars = static_cast<ULONG>(len) / 2;
            const ULONG copy_chars = chars < (TRACE_NAME_CHARS - 1) ? chars : (TRACE_NAME_CHARS - 1);
            RtlZeroMemory(out->Name, sizeof(out->Name));
            MM_COPY_ADDRESS name_source = {};
            name_source.VirtualAddress = reinterpret_cast<PVOID>(buf);
            copied = 0;
            if (!NT_SUCCESS(MmCopyMemory(out->Name, name_source,
                    static_cast<SIZE_T>(copy_chars) * sizeof(WCHAR), MM_COPY_MEMORY_VIRTUAL, &copied)) ||
                copied != static_cast<SIZE_T>(copy_chars) * sizeof(WCHAR)) return false;
            out->NameLength = len;
            out->Flags = 0;
            bool printable = true;
            for (ULONG i = 0; i < copy_chars; ++i)
            {
                if (out->Name[i] < 0x20 || out->Name[i] > 0x7E) { printable = false; break; }
            }
            if (printable) out->Flags |= 1;
            out->ModuleStart = *reinterpret_cast<const ULONGLONG*>(slot + 0x10);
            out->ModuleEnd = *reinterpret_cast<const ULONGLONG*>(slot + 0x18);
            out->UnloadTime = *reinterpret_cast<const ULONGLONG*>(slot + 0x20);
            *out_chars = copy_chars;
            return true;
        }

        inline NTSTATUS HandleQuery(TRACE_QUERY_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->EntryCount = 0;
            request->LastUnloadedIndex = 0;
            request->PiDdbElementCount = 0;
            request->UnloadedArray = 0;
            request->NtBase = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (request->MaxEntries == 0 || request->MaxEntries > TRACE_MAX_ENTRIES) return STATUS_INVALID_PARAMETER;

            SIZE_T nt_size = 0;
            PVOID nt_base = ResolveNt(&nt_size);
            if (!nt_base) return STATUS_NOT_SUPPORTED;
            request->NtBase = reinterpret_cast<ULONGLONG>(nt_base);

            const ULONGLONG array = *reinterpret_cast<volatile ULONGLONG*>(
                reinterpret_cast<PUCHAR>(nt_base) + TRACE_RVA_MM_UNLOADED_DRIVERS);
            const ULONG last = *reinterpret_cast<volatile ULONG*>(
                reinterpret_cast<PUCHAR>(nt_base) + TRACE_RVA_MM_LAST_UNLOADED);
            request->UnloadedArray = array;
            request->LastUnloadedIndex = last;

            const ULONG piddb = *reinterpret_cast<volatile ULONG*>(
                reinterpret_cast<PUCHAR>(nt_base) + TRACE_RVA_PIDDB_CACHE_TABLE + TRACE_PIDDB_ELEMENTS_OFFSET);
            request->PiDdbElementCount = (piddb < 100000UL) ? piddb : 0;

            if (!IsKernelPointer(array) || (array & 7) != 0) return STATUS_SUCCESS;

            ULONG count = 0;
            for (ULONG i = 0; i < TRACE_UNLOADED_SLOTS && count < request->MaxEntries; ++i)
            {
                TRACE_ENTRY_INFO info = {};
                ULONG chars = 0;
                if (!ReadSlot(array, i, &info, &chars)) continue;
                request->Entries[count++] = info;
            }
            request->EntryCount = count;
            return STATUS_SUCCESS;
        }

        inline NTSTATUS HandleClear(TRACE_CLEAR_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->ClearedCount = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

            ULONG flen = 0;
            while (flen < 32 && request->Filter[flen]) ++flen;
            if (flen == 32) return STATUS_INVALID_PARAMETER;

            SIZE_T nt_size = 0;
            PVOID nt_base = ResolveNt(&nt_size);
            if (!nt_base) return STATUS_NOT_SUPPORTED;

            const ULONGLONG array = *reinterpret_cast<volatile ULONGLONG*>(
                reinterpret_cast<PUCHAR>(nt_base) + TRACE_RVA_MM_UNLOADED_DRIVERS);
            if (!IsKernelPointer(array) || (array & 7) != 0) return STATUS_NOT_FOUND;

            ULONG cleared = 0;
            for (ULONG i = 0; i < TRACE_UNLOADED_SLOTS; ++i)
            {
                TRACE_ENTRY_INFO info = {};
                ULONG chars = 0;
                if (!ReadSlot(array, i, &info, &chars)) continue;
                if (!ContainsCI(info.Name, chars, request->Filter, flen)) continue;
                // Zero the slot: Name.Length becomes 0, so the entry is gone from
                // every enumeration. The old name buffer is left to the pool.
                PUCHAR entry = reinterpret_cast<PUCHAR>(array) + static_cast<SIZE_T>(i) * TRACE_UNLOADED_ENTRY_BYTES;
                RtlZeroMemory(entry, TRACE_UNLOADED_ENTRY_BYTES);
                ++cleared;
            }
            request->ClearedCount = cleared;
            return STATUS_SUCCESS;
        }
    }
}

#endif
