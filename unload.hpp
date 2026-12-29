#pragma once
#ifndef VENICE_UNLOAD_HPP
#define VENICE_UNLOAD_HPP

#include <ntifs.h>
#include <stddef.h>
#include "naming.hpp"

// Not declared by the current WDK km headers (ntoskrnl export).
extern "C"
{
    NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryObject(
        _In_ HANDLE DirectoryHandle,
        _Out_writes_bytes_opt_(Length) PVOID Buffer,
        _In_ ULONG Length,
        _In_ BOOLEAN ReturnSingleEntry,
        _In_ BOOLEAN RestartScan,
        _Inout_ PULONG Context,
        _Out_opt_ PULONG ReturnLength);

    NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(
        _In_ PUNICODE_STRING ObjectName,
        _In_ ULONG Attributes,
        _In_opt_ PVOID PassedAccessState,
        _In_opt_ ACCESS_MASK DesiredAccess,
        _In_ PVOID ObjectType,
        _In_ KPROCESSOR_MODE AccessMode,
        _In_opt_ PVOID ParseContext,
        _Out_ PVOID* Object);

    extern PVOID* IoDriverObjectType;
}

//
// ============================================================
// P2-16 Self-unload for the manually mapped driver
//
// 0x910 SELF_UNLOAD : remove the mapped driver without a reboot.
//
// The request is completed first. A system thread then
//   1. waits for the request rundown (all in-flight IRPs done),
//   2. stops the channel worker and DLL cleanup workers,
//   3. deletes the symbolic link and the device object,
//   4. waits for every open handle to close,
//   5. deletes the driver object created by IoCreateDriver,
//   6. frees the mapped image pool from a small executable
//      stub thread outside the image.
// Only available when DriverEntry received a NULL DriverObject
// (KDU -map path). A normally loaded driver returns
// STATUS_NOT_SUPPORTED.
// ============================================================
//

#define IOCTL_HELPER_SELF_UNLOAD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push, 8)
typedef struct _SELF_UNLOAD_REQUEST
{
    ULONG StructSize;      // in: sizeof(SELF_UNLOAD_REQUEST) = 16
    ULONG Flags;           // in: must be 0
    NTSTATUS ResultStatus; // out
    ULONG Reserved;        // out: 0
} SELF_UNLOAD_REQUEST, *PSELF_UNLOAD_REQUEST;
#pragma pack(pop)

static_assert(sizeof(SELF_UNLOAD_REQUEST) == 16, "self unload ABI");
static_assert(offsetof(SELF_UNLOAD_REQUEST, ResultStatus) == 8, "self unload status offset");

namespace helper
{
    namespace unload
    {
        struct STATE
        {
            PDRIVER_OBJECT DriverObject;
            PDEVICE_OBJECT DeviceObject;
            volatile LONG Mapped;
            volatile LONG Requested;
            volatile LONG OpenFiles;
            KEVENT ZeroHandles;
        };

        inline STATE& State()
        {
            static STATE s = {};
            return s;
        }

        inline VOID Initialize(PDRIVER_OBJECT driver_object, PDEVICE_OBJECT device_object, BOOLEAN mapped)
        {
            auto& s = State();
            RtlZeroMemory(&s, sizeof(s));
            KeInitializeEvent(&s.ZeroHandles, NotificationEvent, FALSE);
            s.DriverObject = driver_object;
            s.DeviceObject = device_object;
            s.Mapped = mapped ? 1 : 0;
        }

        // IRP_MJ_CREATE: reject new opens once unload was requested.
        inline BOOLEAN AcceptCreate()
        {
            auto& s = State();
            if (InterlockedCompareExchange(&s.Requested, 0, 0) != 0) return FALSE;
            InterlockedIncrement(&s.OpenFiles);
            return TRUE;
        }

        // IRP_MJ_CLOSE of a counted file object.
        inline VOID OnClose()
        {
            auto& s = State();
            if (InterlockedDecrement(&s.OpenFiles) == 0)
                KeSetEvent(&s.ZeroHandles, IO_NO_INCREMENT, FALSE);
        }

        // Locate this driver's mapped image base by scanning backwards from a
        // code pointer for a valid PE64 header that covers the pointer.
        inline PVOID FindOwnImageBase(_In_ PVOID hint, _Out_ PSIZE_T image_size)
        {
            *image_size = 0;
            if (!hint) return nullptr;
            const ULONG_PTR hint_value = reinterpret_cast<ULONG_PTR>(hint);
            ULONG_PTR page = hint_value & ~static_cast<ULONG_PTR>(PAGE_SIZE - 1);
            for (ULONG step = 0; step < 0x400; ++step)
            {
                MM_COPY_ADDRESS dos_source = {};
                dos_source.VirtualAddress = reinterpret_cast<PVOID>(page);
                HELPER_IMAGE_DOS_HEADER dos = {};
                SIZE_T copied = 0;
                NTSTATUS st = MmCopyMemory(&dos, dos_source, sizeof(dos), MM_COPY_MEMORY_VIRTUAL, &copied);
                if (NT_SUCCESS(st) && copied == sizeof(dos) &&
                    dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && dos.e_lfanew < 0x1000)
                {
                    MM_COPY_ADDRESS nt_source = {};
                    nt_source.VirtualAddress = reinterpret_cast<PVOID>(page + static_cast<ULONG>(dos.e_lfanew));
                    HELPER_IMAGE_NT_HEADERS64 nt = {};
                    copied = 0;
                    st = MmCopyMemory(&nt, nt_source, sizeof(nt), MM_COPY_MEMORY_VIRTUAL, &copied);
                    if (NT_SUCCESS(st) && copied == sizeof(nt) &&
                        nt.Signature == IMAGE_NT_SIGNATURE &&
                        nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                        nt.OptionalHeader.SizeOfImage >= PAGE_SIZE &&
                        nt.OptionalHeader.SizeOfImage <= 0x4000000 &&
                        hint_value >= page && hint_value < page + nt.OptionalHeader.SizeOfImage)
                    {
                        *image_size = nt.OptionalHeader.SizeOfImage;
                        return reinterpret_cast<PVOID>(page);
                    }
                }
                if (page < 0x10000) break;
                page -= PAGE_SIZE;
            }
            return nullptr;
        }

        inline VOID AppendMovImm64(PUCHAR* cursor, UCHAR opcode, ULONGLONG value)
        {
            *(*cursor)++ = 0x48;
            *(*cursor)++ = opcode;
            for (int i = 0; i < 8; ++i)
                *(*cursor)++ = static_cast<UCHAR>((value >> (i * 8)) & 0xFF);
        }

        // System-thread start routine in executable pool memory:
        //   KeDelayExecutionThread(KernelMode, FALSE, -500ms);
        //   ExFreePool(image_base);
        //   return;
        // The stub runs outside the image, so freeing the image is safe.
        inline PVOID BuildFreeStub(ULONGLONG image_base, ULONGLONG delay_function, ULONGLONG free_function)
        {
            if (!delay_function || !free_function) return nullptr;
            PUCHAR stub = static_cast<PUCHAR>(
                ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, PAGE_SIZE, helper::naming::PoolTag()));
            if (!stub) return nullptr;
            RtlZeroMemory(stub, PAGE_SIZE);
            PUCHAR p = stub;
            // sub rsp, 38h
            *p++ = 0x48; *p++ = 0x83; *p++ = 0xEC; *p++ = 0x38;
            // mov qword ptr [rsp+20h], -5000000 (relative 500 ms)
            *p++ = 0x48; *p++ = 0xC7; *p++ = 0x44; *p++ = 0x24; *p++ = 0x20;
            const LONG delay = -5000000;
            RtlCopyMemory(p, &delay, sizeof(delay));
            p += sizeof(delay);
            // xor ecx, ecx ; xor edx, edx ; lea r8, [rsp+20h]
            *p++ = 0x33; *p++ = 0xC9;
            *p++ = 0x33; *p++ = 0xD2;
            *p++ = 0x4C; *p++ = 0x8D; *p++ = 0x44; *p++ = 0x24; *p++ = 0x20;
            // mov rax, delay_function ; call rax
            AppendMovImm64(&p, 0xB8, delay_function);
            *p++ = 0xFF; *p++ = 0xD0;
            // mov rcx, image_base
            AppendMovImm64(&p, 0xB9, image_base);
            // mov rax, free_function ; call rax
            AppendMovImm64(&p, 0xB8, free_function);
            *p++ = 0xFF; *p++ = 0xD0;
            // add rsp, 38h ; ret
            *p++ = 0x48; *p++ = 0x83; *p++ = 0xC4; *p++ = 0x38;
            *p++ = 0xC3;
            return stub;
        }

        inline VOID ScheduleImageFree(_In_ PVOID hint)
        {
            SIZE_T image_size = 0;
            PVOID image_base = FindOwnImageBase(hint, &image_size);
            if (!image_base) return;
            // KDU allocates the payload with ExAllocatePoolWithTag(NonPagedPool,
            // SizeOfImage + PAGE_SIZE) and aligns it up; large pool allocations
            // are page aligned, so the image base is the allocation base. Only
            // free when that invariant holds.
            if (reinterpret_cast<ULONG_PTR>(image_base) & (PAGE_SIZE - 1)) return;

            UNICODE_STRING delay_name = RTL_CONSTANT_STRING(L"KeDelayExecutionThread");
            UNICODE_STRING free_name = RTL_CONSTANT_STRING(L"ExFreePool");
            const ULONGLONG delay_function =
                reinterpret_cast<ULONGLONG>(MmGetSystemRoutineAddress(&delay_name));
            const ULONGLONG free_function =
                reinterpret_cast<ULONGLONG>(MmGetSystemRoutineAddress(&free_name));
            PUCHAR stub = static_cast<PUCHAR>(BuildFreeStub(
                reinterpret_cast<ULONGLONG>(image_base), delay_function, free_function));
            if (!stub) return;

            HANDLE thread_handle = nullptr;
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);
            NTSTATUS st = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, nullptr, nullptr,
                reinterpret_cast<PKSTART_ROUTINE>(stub), nullptr);
            if (!NT_SUCCESS(st))
            {
                ExFreePoolWithTag(stub, helper::naming::PoolTag());
                return;
            }
            ZwClose(thread_handle);
        }

        // ------------------------------------------------------------
        // P2-17: remove driver objects left behind by earlier mapped
        // instances (failed unload tests / older builds) at load time.
        //
        // Every mapped instance creates \Driver\Drv<8 hex> through
        // IoCreateDriver: DriverStart is NULL, unlike real loader
        // drivers. Objects matching that pattern that are not this
        // instance are leftovers:
        //   * DeviceObject == NULL : an earlier instance whose unload
        //     worker returned before IoDeleteDriver.
        //   * DeviceObject != NULL : an older instance that is still
        //     loaded. Its DriverUnload removes the symbolic link and
        //     the device; the driver object is deleted afterwards.
        // The mapped image pool is released when the image base is
        // page aligned (KDU allocates SizeOfImage + PAGE_SIZE, aligned
        // up; large pool allocations are page aligned).
        // ------------------------------------------------------------
        inline BOOLEAN IsOwnDriverName(_In_ const UNICODE_STRING& name)
        {
            if (name.Buffer == nullptr) return FALSE;
            // 2026-12-29: current seed-derived name (12 random-looking chars).
            const auto& cfg = helper::naming::Config();
            if (cfg.ShortName[0] != 0 && name.Length == 12 * sizeof(WCHAR) &&
                RtlCompareMemory(name.Buffer, cfg.ShortName, 12 * sizeof(WCHAR)) == 12 * sizeof(WCHAR))
                return TRUE;
            // Legacy pattern Drv<8 hex> from builds before the rename.
            if (name.Length != 11 * sizeof(WCHAR)) return FALSE;
            const WCHAR* n = name.Buffer;
            if (n[0] != L'D' || n[1] != L'r' || n[2] != L'v') return FALSE;
            for (int i = 3; i < 11; ++i)
            {
                const WCHAR c = n[i];
                if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f')))
                    return FALSE;
            }
            return TRUE;
        }

        inline ULONG SweepOrphans(_In_ PDRIVER_OBJECT self)
        {
            if (self == nullptr || KeGetCurrentIrql() != PASSIVE_LEVEL) return 0;

            // Collect the names first: deleting objects while a directory
            // query context is in use can skip entries.
            WCHAR candidates[16][12];
            ULONG count = 0;

            UNICODE_STRING dir_name;
            RtlInitUnicodeString(&dir_name, L"\\Driver");
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, &dir_name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE dir = nullptr;
            NTSTATUS st = ZwOpenDirectoryObject(&dir, DIRECTORY_QUERY, &oa);
            if (NT_SUCCESS(st))
            {
                struct ODI { UNICODE_STRING Name; UNICODE_STRING TypeName; };
                UCHAR buffer[sizeof(ODI) + 128];
                ULONG context = 0;
                for (ULONG guard = 0; guard < 2048 && count < 16; ++guard)
                {
                    ULONG return_length = 0;
                    st = ZwQueryDirectoryObject(dir, buffer, sizeof(buffer), TRUE, FALSE, &context, &return_length);
                    if (st == STATUS_NO_MORE_ENTRIES || !NT_SUCCESS(st)) break;
                    const auto* info = reinterpret_cast<const ODI*>(buffer);
                    if (!IsOwnDriverName(info->Name)) continue;
                    if (info->TypeName.Length != 6 * sizeof(WCHAR) || info->TypeName.Buffer == nullptr) continue;
                    const WCHAR* t = info->TypeName.Buffer;
                    if ((t[0] | 0x20) != L'd' || (t[1] | 0x20) != L'r' || (t[2] | 0x20) != L'i' ||
                        (t[3] | 0x20) != L'v' || (t[4] | 0x20) != L'e' || (t[5] | 0x20) != L'r') continue;
                    RtlCopyMemory(candidates[count], info->Name.Buffer, 11 * sizeof(WCHAR));
                    candidates[count][11] = L'\0';
                    ++count;
                }
                ZwClose(dir);
            }

            ULONG removed = 0;
            for (ULONG i = 0; i < count; ++i)
            {
                WCHAR full[32];
                RtlCopyMemory(full, L"\\Driver\\", 8 * sizeof(WCHAR));
                RtlCopyMemory(full + 8, candidates[i], 12 * sizeof(WCHAR));
                UNICODE_STRING obj_name;
                RtlInitUnicodeString(&obj_name, full);
                PDRIVER_OBJECT obj = nullptr;
                st = ObReferenceObjectByName(&obj_name, OBJ_CASE_INSENSITIVE, nullptr, 0, *IoDriverObjectType,
                    KernelMode, nullptr, reinterpret_cast<PVOID*>(&obj));
                if (!NT_SUCCESS(st) || obj == nullptr) continue;
                if (obj == self)
                {
                    ObDereferenceObject(obj);
                    continue;
                }
                // 2026-12-29: DriverStart is now filled with the mapped image
                // base (fingerprint spoof), so it no longer distinguishes our
                // mapped instances from loader drivers. The name match above
                // is the only criterion.
                if (obj->DeviceObject != nullptr && obj->DriverUnload != nullptr)
                    obj->DriverUnload(obj); // older live instance: remove link + device
                if (obj->DeviceObject != nullptr)
                {
                    ObDereferenceObject(obj);
                    continue;
                }
                PVOID hint = reinterpret_cast<PVOID>(obj->DriverUnload);
                IoDeleteDriver(obj);
                ++removed;
                if (hint)
                {
                    SIZE_T image_size = 0;
                    PVOID image_base = FindOwnImageBase(hint, &image_size);
                    if (image_base) ExFreePool(image_base);
                }
                ObDereferenceObject(obj);
            }
            return removed;
        }

        inline VOID UnloadWorker(PVOID context)
        {
            UNREFERENCED_PARAMETER(context);
            auto& s = State();

            // 1. Wait for every in-flight request, including the SELF_UNLOAD
            //    IRP that started this thread, to release its rundown.
            helper::lifecycle::Shutdown();

            // 2. Stop threads that execute code from this image.
            helper::channel::Shutdown();
            helper::remote_call::Shutdown();
            helper::process::ReapDllCleanup(TRUE);

            // 3. Remove the symbolic link first (new opens fail), then the device.
            PDEVICE_OBJECT device = s.DeviceObject;
            s.DeviceObject = nullptr;
            helper::ioctl::UnregisterIoctlRoutine(device, helper::naming::Config().DosName);

            // 4. Wait until every open handle is closed. IRP_MJ_CLOSE is still
            //    delivered after the rundown is shut down and signals ZeroHandles.
            if (InterlockedCompareExchange(&s.OpenFiles, 0, 0) != 0)
            {
                // NotificationEvent stays signaled after an earlier close, so
                // reset it and re-check the count before waiting.
                KeResetEvent(&s.ZeroHandles);
                if (InterlockedCompareExchange(&s.OpenFiles, 0, 0) != 0)
                {
                    LARGE_INTEGER timeout;
                    timeout.QuadPart = -30LL * 10000000LL; // 30 seconds
                    KeWaitForSingleObject(&s.ZeroHandles, Executive, KernelMode, FALSE, &timeout);
                }
            }
            if (InterlockedCompareExchange(&s.OpenFiles, 0, 0) != 0)
                return; // A handle is still open: keep driver object and image alive.

            // 5. Delete the driver object created by IoCreateDriver.
            PDRIVER_OBJECT driver = s.DriverObject;
            s.DriverObject = nullptr;
            if (driver) IoDeleteDriver(driver);

            // 6. Free the mapped image from the stub thread outside the image.
            ScheduleImageFree(reinterpret_cast<PVOID>(&UnloadWorker));
        }

        inline NTSTATUS HandleRequest(SELF_UNLOAD_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->Reserved = 0;
            request->ResultStatus = STATUS_UNSUCCESSFUL;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL)
            {
                request->ResultStatus = STATUS_INVALID_DEVICE_STATE;
                return request->ResultStatus;
            }
            if (request->StructSize != sizeof(SELF_UNLOAD_REQUEST) || request->Flags != 0)
            {
                request->ResultStatus = STATUS_INVALID_PARAMETER;
                return request->ResultStatus;
            }
            auto& s = State();
            if (!s.Mapped)
            {
                request->ResultStatus = STATUS_NOT_SUPPORTED;
                return request->ResultStatus;
            }
            if (InterlockedCompareExchange(&s.Requested, 1, 0) != 0)
            {
                request->ResultStatus = STATUS_DEVICE_BUSY;
                return request->ResultStatus;
            }

            HANDLE thread_handle = nullptr;
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);
            NTSTATUS status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, nullptr, nullptr,
                reinterpret_cast<PKSTART_ROUTINE>(&UnloadWorker), nullptr);
            if (!NT_SUCCESS(status))
            {
                InterlockedExchange(&s.Requested, 0);
                request->ResultStatus = status;
                return status;
            }
            ZwClose(thread_handle);
            request->ResultStatus = STATUS_SUCCESS;
            return STATUS_SUCCESS;
        }
    }
}

#endif
