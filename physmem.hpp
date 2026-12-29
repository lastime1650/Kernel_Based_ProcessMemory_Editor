#pragma once
#ifndef VENICE_PHYSMEM_HPP
#define VENICE_PHYSMEM_HPP

#include <ntifs.h>
#include <stddef.h>

//
// ============================================================
// P1-7 Physical memory R/W + CR3 page-table walk
//
// 0x904 PHYS_READ   : read physical memory (MmCopyMemory, MM_COPY_MEMORY_PHYSICAL)
// 0x905 PHYS_WRITE  : write physical memory (MmGetVirtualForPhysical + RtlCopyMemory)
// 0x906 CR3_READ    : read another process's virtual memory by walking its
//                     page tables from EPROCESS.DirectoryTableBase (KPROCESS+0x28)
//                     without MmCopyVirtualMemory / KeStackAttachProcess.
// ============================================================
//

#define IOCTL_HELPER_PHYS_READ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x904, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_HELPER_PHYS_WRITE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x905, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_HELPER_CR3_READ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x906, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define PHYS_IO_MAX_BYTES 4096UL

#pragma pack(push, 8)
typedef struct _PHYS_READ_REQUEST
{
    ULONGLONG PhysicalAddress;
    ULONG Size;
    ULONG Reserved;
    NTSTATUS ResultStatus;
    ULONG BytesRead;
    UCHAR Data[PHYS_IO_MAX_BYTES];
} PHYS_READ_REQUEST, *PPHYS_READ_REQUEST;

typedef struct _PHYS_WRITE_REQUEST
{
    ULONGLONG PhysicalAddress;
    ULONG Size;
    ULONG Reserved;
    NTSTATUS ResultStatus;
    ULONG BytesWritten;
    UCHAR Data[PHYS_IO_MAX_BYTES];
} PHYS_WRITE_REQUEST, *PPHYS_WRITE_REQUEST;

typedef struct _CR3_READ_REQUEST
{
    ULONG ProcessId;
    ULONG Reserved;
    ULONGLONG VirtualAddress;
    ULONG Size;
    ULONG Reserved2;
    NTSTATUS ResultStatus;
    ULONG BytesRead;
    ULONGLONG DirectoryTableBase;
    ULONGLONG PhysicalAddress;
    UCHAR Data[PHYS_IO_MAX_BYTES];
} CR3_READ_REQUEST, *PCR3_READ_REQUEST;
#pragma pack(pop)

static_assert(sizeof(PHYS_READ_REQUEST) == 4120, "phys read ABI");
static_assert(sizeof(PHYS_WRITE_REQUEST) == 4120, "phys write ABI");
static_assert(sizeof(CR3_READ_REQUEST) == 4144, "cr3 read ABI");

namespace helper
{
    namespace physmem
    {
        inline BOOLEAN ReadPhysical(ULONGLONG physical, PVOID buffer, ULONG size)
        {
            if (!size) return TRUE;
            MM_COPY_ADDRESS source;
            source.PhysicalAddress.QuadPart = static_cast<LONGLONG>(physical);
            SIZE_T done = 0;
            NTSTATUS st = MmCopyMemory(buffer, source, size, MM_COPY_MEMORY_PHYSICAL, &done);
            return NT_SUCCESS(st) && done == size;
        }

        inline BOOLEAN WritePhysical(ULONGLONG physical, const VOID* buffer, ULONG size)
        {
            const UCHAR* src = static_cast<const UCHAR*>(buffer);
            while (size)
            {
                ULONG page_offset = static_cast<ULONG>(physical & 0xFFF);
                ULONG chunk = 0x1000 - page_offset;
                if (chunk > size) chunk = size;
                PHYSICAL_ADDRESS pa;
                pa.QuadPart = static_cast<LONGLONG>(physical & ~0xFFFULL);
                PVOID va = MmMapIoSpaceEx(pa, PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
                if (!va) return FALSE;
                RtlCopyMemory(static_cast<UCHAR*>(va) + page_offset, src, chunk);
                MmUnmapIoSpace(va, PAGE_SIZE);
                physical += chunk;
                src += chunk;
                size -= chunk;
            }
            return TRUE;
        }

        inline ULONGLONG ReadEntry(ULONGLONG table_phys, ULONG index, BOOLEAN* ok)
        {
            ULONGLONG entry = 0;
            if (!ReadPhysical(table_phys + static_cast<ULONGLONG>(index) * 8, &entry, sizeof(entry)))
            {
                *ok = FALSE;
                return 0;
            }
            *ok = TRUE;
            return entry;
        }

        // 4-level x64 page-table walk. Returns FALSE when any level is not present.
        inline BOOLEAN TranslateVirtual(ULONGLONG dtb, ULONGLONG va, ULONGLONG* physical)
        {
            BOOLEAN ok = FALSE;
            ULONGLONG pml4 = dtb & 0x000FFFFFFFFFF000ULL;
            ULONGLONG e = ReadEntry(pml4, static_cast<ULONG>((va >> 39) & 0x1FF), &ok);
            if (!ok || !(e & 1)) return FALSE;
            ULONGLONG pdpt = e & 0x000FFFFFFFFFF000ULL;
            e = ReadEntry(pdpt, static_cast<ULONG>((va >> 30) & 0x1FF), &ok);
            if (!ok || !(e & 1)) return FALSE;
            if (e & 0x80) // 1GB page
            {
                *physical = (e & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
                return TRUE;
            }
            ULONGLONG pd = e & 0x000FFFFFFFFFF000ULL;
            e = ReadEntry(pd, static_cast<ULONG>((va >> 21) & 0x1FF), &ok);
            if (!ok || !(e & 1)) return FALSE;
            if (e & 0x80) // 2MB page
            {
                *physical = (e & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
                return TRUE;
            }
            ULONGLONG pt = e & 0x000FFFFFFFFFF000ULL;
            e = ReadEntry(pt, static_cast<ULONG>((va >> 12) & 0x1FF), &ok);
            if (!ok || !(e & 1)) return FALSE;
            *physical = (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFFULL);
            return TRUE;
        }

        // P2-12: walk to the leaf PTE of a 4KB page and return its physical address and value.
        inline BOOLEAN WalkToPte(ULONGLONG dtb, ULONGLONG va, ULONGLONG* pte_address, ULONGLONG* pte_value)
        {
            BOOLEAN ok = FALSE;
            ULONGLONG pml4 = dtb & 0x000FFFFFFFFFF000ULL;
            ULONGLONG e = ReadEntry(pml4, static_cast<ULONG>((va >> 39) & 0x1FF), &ok);
            if (!ok || !(e & 1)) return FALSE;
            ULONGLONG pdpt = e & 0x000FFFFFFFFFF000ULL;
            e = ReadEntry(pdpt, static_cast<ULONG>((va >> 30) & 0x1FF), &ok);
            if (!ok || !(e & 1) || (e & 0x80)) return FALSE;
            ULONGLONG pd = e & 0x000FFFFFFFFFF000ULL;
            e = ReadEntry(pd, static_cast<ULONG>((va >> 21) & 0x1FF), &ok);
            if (!ok || !(e & 1) || (e & 0x80)) return FALSE;
            ULONGLONG pt = e & 0x000FFFFFFFFFF000ULL;
            const ULONG idx = static_cast<ULONG>((va >> 12) & 0x1FF);
            ULONGLONG pte = ReadEntry(pt, idx, &ok);
            if (!ok) return FALSE;
            *pte_address = pt + static_cast<ULONGLONG>(idx) * 8;
            *pte_value = pte;
            return TRUE;
        }

        // P2-12: derive the PTE self-map base (nt!MmPteBase) from the PML4
        // self-reference entry (the PML4 slot whose PFN is the PML4's own PFN).
        // Windows 10 RS1+ randomizes this base on every boot, so the historic
        // constant 0xFFFFF68000000000 must not be assumed (bugcheck 0x50 on
        // 2026-12-29 while reading 0xFFFFF68000003100). Returns 0 when the
        // self-reference entry is missing or ambiguous; callers must then not
        // touch the self-map at all.
        inline ULONGLONG FindPteBase(ULONGLONG dtb)
        {
            const ULONGLONG pml4_phys = dtb & 0x000FFFFFFFFFF000ULL;
            if (!pml4_phys) return 0;
            ULONG index = 0xFFFFFFFFUL;
            for (ULONG i = 0; i < 512; ++i)
            {
                ULONGLONG e = 0;
                if (!ReadPhysical(pml4_phys + static_cast<ULONGLONG>(i) * 8, &e, sizeof(e))) return 0;
                if ((e & 1) && ((e & 0x000FFFFFFFFFF000ULL) == pml4_phys))
                {
                    if (index != 0xFFFFFFFFUL) return 0; // ambiguous: refuse
                    index = i;
                }
            }
            if (index == 0xFFFFFFFFUL) return 0;
            return 0xFFFF000000000000ULL | (static_cast<ULONGLONG>(index) << 39);
        }

        inline NTSTATUS HandleRead(PHYS_READ_REQUEST* request)
        {
            request->BytesRead = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!request->Size || request->Size > PHYS_IO_MAX_BYTES) return STATUS_INVALID_PARAMETER;
            if (!ReadPhysical(request->PhysicalAddress, request->Data, request->Size)) return STATUS_UNSUCCESSFUL;
            request->BytesRead = request->Size;
            return STATUS_SUCCESS;
        }

        inline NTSTATUS HandleWrite(PHYS_WRITE_REQUEST* request)
        {
            request->BytesWritten = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!request->Size || request->Size > PHYS_IO_MAX_BYTES) return STATUS_INVALID_PARAMETER;
            if (!WritePhysical(request->PhysicalAddress, request->Data, request->Size)) return STATUS_UNSUCCESSFUL;
            request->BytesWritten = request->Size;
            return STATUS_SUCCESS;
        }

        inline NTSTATUS HandleCr3Read(CR3_READ_REQUEST* request)
        {
            request->BytesRead = 0;
            request->DirectoryTableBase = 0;
            request->PhysicalAddress = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!request->ProcessId || !request->Size || request->Size > PHYS_IO_MAX_BYTES) return STATUS_INVALID_PARAMETER;

            PEPROCESS process = nullptr;
            NTSTATUS status = PsLookupProcessByProcessId(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(request->ProcessId)), &process);
            if (!NT_SUCCESS(status)) return status;

            // EPROCESS is a referenced kernel object; KPROCESS.DirectoryTableBase
            // (+0x28) is always mapped. No __try here: the mapped driver has no
            // registered exception directory, so SEH cannot catch faults.
            const ULONGLONG dtb = *reinterpret_cast<volatile ULONGLONG*>(reinterpret_cast<PUCHAR>(process) + 0x28);
            ObDereferenceObject(process);
            if (!dtb || (dtb & 0xFFF)) return STATUS_UNSUCCESSFUL;
            request->DirectoryTableBase = dtb;

            ULONG done = 0;
            for (ULONG offset = 0; offset < request->Size; )
            {
                ULONGLONG va = request->VirtualAddress + offset;
                ULONGLONG phys = 0;
                if (!TranslateVirtual(dtb, va, &phys)) { status = STATUS_NOT_FOUND; break; }
                ULONG page_remaining = 0x1000 - static_cast<ULONG>(va & 0xFFF);
                ULONG chunk = request->Size - offset;
                if (chunk > page_remaining) chunk = page_remaining;
                if (!ReadPhysical(phys, request->Data + offset, chunk)) { status = STATUS_UNSUCCESSFUL; break; }
                if (offset == 0) request->PhysicalAddress = phys;
                offset += chunk;
                done = offset;
            }
            request->BytesRead = done;
            return status;
        }
    }
}

#endif
