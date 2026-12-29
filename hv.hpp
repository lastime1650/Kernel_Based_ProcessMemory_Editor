#pragma once
#ifndef VENICE_HV_HPP
#define VENICE_HV_HPP

#include <ntifs.h>
#include <stddef.h>
#include <intrin.h>
#include "physmem.hpp"

//
// ============================================================
// P2-12 Hypervisor / SLAT capability probe + page-table remap
//
// 0x90A HV_PROBE  : CPUID / MSR capability report (VMX, EPT, hypervisor).
// 0x90B PTE_REMAP : guest page-table level remap (SLAT-like hiding when
//                   a real hypervisor / EPT is unavailable).
// ============================================================
//

#define IOCTL_HELPER_HV_PROBE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90A, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_HELPER_PTE_REMAP \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90B, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push, 8)
typedef struct _HV_PROBE_REQUEST
{
    ULONG VmxSupported;        // CPUID.1:ECX[5]
    ULONG HypervisorPresent;   // CPUID.1:ECX[31]
    ULONG EptSupported;        // VMX && IA32_VMX_EPT_VPID_CAP (0x48C) != 0
    ULONG FeatureControlLow;   // IA32_FEATURE_CONTROL (0x3A) low 32 bits
    ULONG FeatureControlHigh;
    ULONG EptVpidCapLow;       // IA32_VMX_EPT_VPID_CAP (0x48C) low 32 bits
    ULONG EptVpidCapHigh;
    ULONG Reserved;
    CHAR  HypervisorVendor[16]; // CPUID 0x40000000 vendor string
    NTSTATUS ResultStatus;
    ULONG Reserved2;
} HV_PROBE_REQUEST, *PHV_PROBE_REQUEST;

typedef struct _PTE_REMAP_REQUEST
{
    ULONG ProcessId;
    ULONG Restore;             // 0 = remap to NewPhysical, 1 = write raw PTE value in NewPhysical
    ULONGLONG VirtualAddress;
    ULONGLONG NewPhysical;     // page-aligned physical address (Restore=0) or raw PTE value (Restore=1)
    ULONGLONG OldPte;          // out: PTE value before the write
    ULONGLONG NewPte;          // out: PTE value written
    NTSTATUS ResultStatus;
    ULONG Reserved;
} PTE_REMAP_REQUEST, *PPTE_REMAP_REQUEST;
#pragma pack(pop)

static_assert(sizeof(HV_PROBE_REQUEST) == 56, "hv probe ABI");
static_assert(offsetof(HV_PROBE_REQUEST, ResultStatus) == 48, "hv probe status offset");
static_assert(sizeof(PTE_REMAP_REQUEST) == 48, "pte remap ABI");
static_assert(offsetof(PTE_REMAP_REQUEST, ResultStatus) == 40, "pte remap status offset");

namespace helper
{
    namespace hv
    {
        inline NTSTATUS HandleProbe(HV_PROBE_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

            RtlZeroMemory(request->HypervisorVendor, sizeof(request->HypervisorVendor));
            request->VmxSupported = 0;
            request->HypervisorPresent = 0;
            request->EptSupported = 0;
            request->FeatureControlLow = 0;
            request->FeatureControlHigh = 0;
            request->EptVpidCapLow = 0;
            request->EptVpidCapHigh = 0;

            int regs[4] = { 0, 0, 0, 0 };
            __cpuid(regs, 0);
            char cpu_vendor[13] = {};
            RtlCopyMemory(cpu_vendor + 0, &regs[1], 4);
            RtlCopyMemory(cpu_vendor + 4, &regs[3], 4);
            RtlCopyMemory(cpu_vendor + 8, &regs[2], 4);
            __cpuid(regs, 1);
            request->VmxSupported = (static_cast<ULONG>(regs[2]) >> 5) & 1UL;
            request->HypervisorPresent = (static_cast<ULONG>(regs[2]) >> 31) & 1UL;
            // The hypervisor leaf 0x40000000 is valid whenever CPUID reports a hypervisor;
            // it is not bounded by the maximum basic leaf returned by CPUID.0.
            if (request->HypervisorPresent)
            {
                int hv_regs[4] = { 0, 0, 0, 0 };
                __cpuid(hv_regs, 0x40000000);
                RtlCopyMemory(request->HypervisorVendor + 0, &hv_regs[1], 4);
                RtlCopyMemory(request->HypervisorVendor + 4, &hv_regs[2], 4);
                RtlCopyMemory(request->HypervisorVendor + 8, &hv_regs[3], 4);
            }

            // Reading the IA32_VMX_* MSRs while VMX is not exposed raises #GP. This
            // driver is manually mapped, so its exception directory is not registered
            // and __try/__except cannot catch it (bugcheck 0x139 on 2026-12-29). Touch
            // the VMX MSRs only when CPUID advertises VMX on a GenuineIntel CPU.
            const bool intel_cpu = (cpu_vendor[0] == 'G' && cpu_vendor[1] == 'e' && cpu_vendor[2] == 'n' &&
                cpu_vendor[3] == 'u' && cpu_vendor[4] == 'i' && cpu_vendor[5] == 'n' && cpu_vendor[6] == 'e' &&
                cpu_vendor[7] == 'I' && cpu_vendor[8] == 'n' && cpu_vendor[9] == 't' && cpu_vendor[10] == 'e' &&
                cpu_vendor[11] == 'l');
            ULONGLONG feature_control = 0;
            ULONGLONG ept_cap = 0;
            if (intel_cpu && request->VmxSupported)
            {
                feature_control = __readmsr(0x3A);
                ept_cap = __readmsr(0x48C);
            }
            request->FeatureControlLow = static_cast<ULONG>(feature_control & 0xFFFFFFFFULL);
            request->FeatureControlHigh = static_cast<ULONG>(feature_control >> 32);
            request->EptVpidCapLow = static_cast<ULONG>(ept_cap & 0xFFFFFFFFULL);
            request->EptVpidCapHigh = static_cast<ULONG>(ept_cap >> 32);
            request->EptSupported = (request->VmxSupported && ept_cap != 0) ? 1UL : 0UL;
            return STATUS_SUCCESS;
        }

        inline NTSTATUS HandlePteRemap(PTE_REMAP_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->OldPte = 0;
            request->NewPte = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!request->ProcessId || !request->VirtualAddress) return STATUS_INVALID_PARAMETER;
            if (!request->Restore && (request->NewPhysical & 0xFFF)) return STATUS_INVALID_PARAMETER;

            PEPROCESS process = nullptr;
            NTSTATUS status = PsLookupProcessByProcessId(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(request->ProcessId)), &process);
            if (!NT_SUCCESS(status)) return status;

            // EPROCESS is a referenced kernel object; +0x28 (DirectoryTableBase)
            // is always mapped. No __try (mapped driver has no .pdata).
            const ULONGLONG dtb = *reinterpret_cast<volatile ULONGLONG*>(reinterpret_cast<PUCHAR>(process) + 0x28);

            ULONGLONG pte_addr = 0;
            ULONGLONG pte = 0;
            const BOOLEAN ok = dtb && helper::physmem::WalkToPte(dtb, request->VirtualAddress, &pte_addr, &pte);
            if (!ok)
            {
                ObDereferenceObject(process);
                return STATUS_NOT_FOUND;
            }

            request->OldPte = pte;
            ULONGLONG new_pte;
            if (request->Restore)
            {
                new_pte = request->NewPhysical; // raw PTE value to restore
            }
            else
            {
                new_pte = (pte & ~0x000FFFFFFFFFF000ULL) | (request->NewPhysical & 0x000FFFFFFFFFF000ULL);
            }
            // x64 page tables are self-mapped at nt!MmPteBase. Since Windows 10 RS1
            // that base is randomized per boot — the historic constant
            // 0xFFFFF68000000000 is NOT valid here (bugcheck 0x50 on 2026-12-29:
            // access to 0xFFFFF68000003100 faulted). Derive the base from the
            // PML4 self-reference entry and only touch the self-map when it was
            // found unambiguously.
            bool wrote = false;
            const ULONGLONG pte_base = helper::physmem::FindPteBase(dtb);
            if (pte_base)
            {
                // The mapped driver has no exception directory registered, so a
                // direct dereference of the self-map address inside __try cannot
                // catch a fault. Read/write the PTE with MmCopyVirtualMemory (it
                // switches to the target address space internally); only the TLB
                // invalidation needs attachment.
                PVOID pte_va = reinterpret_cast<PVOID>(pte_base + ((request->VirtualAddress >> 12) << 3));
                ULONGLONG current_pte = 0;
                SIZE_T copied = 0;
                NTSTATUS read_status = MmCopyVirtualMemory(process, pte_va, PsGetCurrentProcess(),
                    &current_pte, sizeof(current_pte), KernelMode, &copied);
                if (NT_SUCCESS(read_status) && copied == sizeof(current_pte) &&
                    (current_pte & 0x000FFFFFFFFFF000ULL) == (pte & 0x000FFFFFFFFFF000ULL))
                {
                    copied = 0;
                    NTSTATUS write_status = MmCopyVirtualMemory(PsGetCurrentProcess(), &new_pte,
                        process, pte_va, sizeof(new_pte), KernelMode, &copied);
                    if (NT_SUCCESS(write_status) && copied == sizeof(new_pte))
                    {
                        wrote = true;
                        KAPC_STATE apc;
                        KeStackAttachProcess(process, &apc);
                        __invlpg(reinterpret_cast<PVOID>(request->VirtualAddress));
                        KeUnstackDetachProcess(&apc);
                    }
                }
            }
            if (!wrote && !helper::physmem::WritePhysical(pte_addr, &new_pte, sizeof(new_pte)))
            {
                ObDereferenceObject(process);
                return STATUS_UNSUCCESSFUL;
            }
            request->NewPte = new_pte;


            ObDereferenceObject(process);
            return STATUS_SUCCESS;
        }
    }
}

#endif
