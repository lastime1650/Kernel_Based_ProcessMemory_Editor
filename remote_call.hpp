#pragma once

#include "remote_call_protocol.h"

// P2-16: defined in unload.hpp (included later by ioctl_helper.hpp).
namespace helper { namespace unload { inline BOOLEAN AcceptCreate(); inline VOID OnClose(); } }

namespace helper
{
    namespace remote_call
    {
        // Native export: not a documented WDK DDI. Resolve by name and fail
        // closed when unavailable; never scan/patch kernel memory or SSDT.
        using CREATE_USER_THREAD = decltype(&RtlCreateUserThread);

        struct RECORD
        {
            PFILE_OBJECT Owner;
            PETHREAD Thread; // Referenced object, independent of TID reuse.
            ULONGLONG CallId;
            ULONGLONG ProcessId;
            ULONGLONG ProcessStartKey;
            ULONGLONG ThreadId;
            ULONGLONG FunctionAddress;
            ULONGLONG Parameter;
            ULONGLONG StubAddress; // P0-5 trampoline page in the target (0 = none)
            ULONGLONG CreatedAtTime;
        };
        struct STATE
        {
            KMUTEX Mutex;
            CREATE_USER_THREAD CreateThread;
            ULONGLONG NextId;
            RECORD Records[FUNCTION_CALL_MAX_RECORDS];
        };
        inline STATE& State()
        {
            static STATE state = {};
            return state;
        }
        inline VOID Lock() { KeWaitForSingleObject(&State().Mutex, Executive, KernelMode, FALSE, nullptr); }
        inline VOID Unlock() { KeReleaseMutex(&State().Mutex, FALSE); }

        // P0-5: free a trampoline page left behind by a call that did not complete.
        inline VOID FreeRemoteStub(ULONGLONG process_id, ULONGLONG stub_address)
        {
            if (!stub_address || !process_id) return;
            PEPROCESS process = nullptr;
            if (!NT_SUCCESS(PsLookupProcessByProcessId(
                    reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(process_id)), &process))) return;
            HANDLE process_handle = nullptr;
            if (NT_SUCCESS(ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, nullptr,
                    PROCESS_VM_OPERATION, *PsProcessType, KernelMode, &process_handle)))
            {
                PVOID base = reinterpret_cast<PVOID>(stub_address);
                SIZE_T size = 0;
                ZwFreeVirtualMemory(process_handle, &base, &size, MEM_RELEASE);
                ZwClose(process_handle);
            }
            ObDereferenceObject(process);
        }

        // P0-5: mov rcx/rdx/r8/r9, imm64; mov rax, imm64; jmp rax
        inline ULONG BuildTrampoline(ULONGLONG arg1, ULONGLONG arg2, ULONGLONG arg3,
            ULONGLONG arg4, ULONGLONG function_address, UCHAR* out)
        {
            const UCHAR rex[5] = { 0x48, 0x48, 0x49, 0x49, 0x48 };
            const UCHAR op[5] = { 0xB9, 0xBA, 0xB8, 0xB9, 0xB8 };
            const ULONGLONG imm[5] = { arg1, arg2, arg3, arg4, function_address };
            ULONG n = 0;
            for (int r = 0; r < 5; r++)
            {
                out[n++] = rex[r];
                out[n++] = op[r];
                for (int i = 0; i < 8; i++)
                    out[n++] = static_cast<UCHAR>((imm[r] >> (i * 8)) & 0xFF);
            }
            out[n++] = 0xFF;
            out[n++] = 0xE0; // jmp rax
            return n;
        }
        inline VOID Initialize()
        {
            auto& state = State();
            RtlZeroMemory(&state, sizeof(state));
            KeInitializeMutex(&state.Mutex, 0);
            UNICODE_STRING name;
            RtlInitUnicodeString(&name, L"RtlCreateUserThread");
            state.CreateThread = reinterpret_cast<CREATE_USER_THREAD>(MmGetSystemRoutineAddress(&name));
        }
        inline bool IsClosed(PFILE_OBJECT owner)
        {
            return !owner || owner->FsContext2 != nullptr;
        }
        inline VOID CleanupFile(PFILE_OBJECT owner)
        {
            if (!owner) return;
            Lock();
            // This driver reserves FsContext2 for its cleanup marker. Holding
            // the same mutex as creation prevents insertion after cleanup.
            owner->FsContext2 = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(1));
            for (auto& record : State().Records)
            {
                if (record.Owner == owner)
                {
                    PETHREAD thread = record.Thread;
                    FreeRemoteStub(record.ProcessId, record.StubAddress);
                    RtlZeroMemory(&record, sizeof(record));
                    if (thread) ObDereferenceObject(thread);
                }
            }
            Unlock();
        }
        inline VOID Shutdown()
        {
            // Called only after request rundown. User threads execute no code
            // in this driver, so there is no need to wait for/terminate them.
            Lock();
            for (auto& record : State().Records)
            {
                PETHREAD thread = record.Thread;
                FreeRemoteStub(record.ProcessId, record.StubAddress);
                RtlZeroMemory(&record, sizeof(record));
                if (thread) ObDereferenceObject(thread);
            }
            Unlock();
        }

        inline VOID Observe(PETHREAD thread, ULONG wait_ms, PULONG completed,
            NTSTATUS* wait_status, NTSTATUS* exit_status, NTSTATUS* query_status)
        {
            *completed = 0;
            *exit_status = STATUS_PENDING;
            *query_status = STATUS_PENDING;
            LARGE_INTEGER timeout;
            timeout.QuadPart = -static_cast<LONGLONG>(wait_ms) * 10000LL;
            *wait_status = KeWaitForSingleObject(thread, Executive, KernelMode, FALSE, &timeout);
            // STATUS_TIMEOUT is nonnegative. NT_SUCCESS is not completion.
            if (*wait_status != STATUS_SUCCESS) return;
            *completed = 1;
            HANDLE handle = nullptr;
            *query_status = ObOpenObjectByPointer(thread, OBJ_KERNEL_HANDLE, nullptr,
                0x0040 /* THREAD_QUERY_INFORMATION */, *PsThreadType, KernelMode, &handle);
            if (!NT_SUCCESS(*query_status)) return;
            THREAD_BASIC_INFORMATION basic = {};
            *query_status = ZwQueryInformationThread(handle, static_cast<THREADINFOCLASS>(0),
                &basic, sizeof(basic), nullptr);
            if (NT_SUCCESS(*query_status)) *exit_status = basic.ExitStatus;
            ZwClose(handle);
        }

        inline NTSTATUS Create(PFILE_OBJECT owner, CREATE_FUNCTION_CALL_REQUEST* request)
        {
            const ULONG reserved = request->Reserved;
            request->ResultStatus = STATUS_UNSUCCESSFUL;
            request->CallId = request->ThreadId = 0;
            request->ThreadCreated = request->Completed = 0;
            request->WaitStatus = request->ExitStatus = request->QueryStatus = STATUS_PENDING;
            request->Reserved = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (request->StructSize != sizeof(*request) ||
                request->Version != FUNCTION_CALL_PROTOCOL_VERSION || request->Flags || reserved ||
                !owner || !request->ProcessId || !request->ProcessStartKey ||
                request->WaitMilliseconds > FUNCTION_CALL_MAX_WAIT_MS ||
                !request->FunctionAddress || request->FunctionAddress > reinterpret_cast<ULONG_PTR>(MmHighestUserAddress))
                return STATUS_INVALID_PARAMETER;
#if !defined(_AMD64_)
            return STATUS_NOT_SUPPORTED;
#else
            if (!State().CreateThread) return STATUS_NOT_SUPPORTED;
            PEPROCESS process = nullptr;
            NTSTATUS status = PsLookupProcessByProcessId(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(request->ProcessId)), &process);
            if (!NT_SUCCESS(status)) return status;
            HANDLE process_handle = nullptr;
            HANDLE thread_handle = nullptr;
            PETHREAD thread = nullptr;
            bool locked = false;
            PVOID stub_base = nullptr;
            do
            {
                if (process == PsInitialSystemProcess || PsGetProcessWow64Process(process))
                { status = STATUS_NOT_SUPPORTED; break; }
                if (PsGetProcessStartKey(process) != request->ProcessStartKey)
                { status = STATUS_INVALID_CID; break; }
                if (PsGetProcessExitStatus(process) != STATUS_PENDING)
                { status = STATUS_PROCESS_IS_TERMINATING; break; }
                status = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, nullptr,
                    0x0002 /* PROCESS_CREATE_THREAD */ | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                    PROCESS_VM_READ | PROCESS_VM_WRITE, *PsProcessType, KernelMode, &process_handle);
                if (!NT_SUCCESS(status)) break;
                MEMORY_BASIC_INFORMATION memory = {};
                status = ZwQueryVirtualMemory(process_handle, reinterpret_cast<PVOID>(request->FunctionAddress),
                    MemoryBasicInformation, &memory, sizeof(memory), nullptr);
                if (!NT_SUCCESS(status)) break;
                const ULONG executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                    PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
                if (memory.State != MEM_COMMIT || (memory.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
                    !(memory.Protect & executable))
                { status = STATUS_ACCESS_VIOLATION; break; }
                // P0-5: 4-argument trampoline (RCX/RDX/R8/R9) in the target.
                UCHAR stub[64] = {};
                const ULONG stub_length = BuildTrampoline(request->Parameter, request->Argument2,
                    request->Argument3, request->Argument4, request->FunctionAddress, stub);
                SIZE_T stub_region = 0x1000;
                status = ZwAllocateVirtualMemory(process_handle, &stub_base, 0, &stub_region,
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (!NT_SUCCESS(status)) break;
                {
                    SIZE_T stub_copied = 0;
                    status = MmCopyVirtualMemory(PsGetCurrentProcess(), stub, process, stub_base,
                        stub_length, KernelMode, &stub_copied);
                    if (!NT_SUCCESS(status) || stub_copied != stub_length)
                    {
                        if (NT_SUCCESS(status)) status = STATUS_PARTIAL_COPY;
                        break;
                    }
                }
                // 2026-12-29: W^X — the stub page is allocated RWX, written,
                // then flipped to RX so no RWX private page remains in the target.
                {
                    PVOID protect_base = stub_base;
                    SIZE_T protect_size = 0x1000;
                    ULONG old_protect = 0;
                    status = ZwProtectVirtualMemory(process_handle, &protect_base, &protect_size,
                        PAGE_EXECUTE_READ, &old_protect);
                    if (!NT_SUCCESS(status)) break;
                }
                Lock(); locked = true;
                if (IsClosed(owner)) { status = STATUS_DELETE_PENDING; break; }
                RECORD* slot = nullptr;
                ULONG owned = 0;
                for (auto& record : State().Records)
                {
                    if (!record.Thread && !slot) slot = &record;
                    if (record.Owner == owner) ++owned;
                }
                if (!slot || owned >= FUNCTION_CALL_MAX_RECORDS_PER_FILE)
                { status = STATUS_QUOTA_EXCEEDED; break; }
                // Reserve a non-repeating ID before the irreversible create.
                if (State().NextId == ~static_cast<ULONGLONG>(0))
                { status = STATUS_INTEGER_OVERFLOW; break; }
                const ULONGLONG call_id = ++State().NextId;
                CLIENT_ID client_id = {};
                // The ntoskrnl RtlCreateUserThread wrapper creates a private
                // kernel handle (OBJ_KERNEL_HANDLE), unlike its ntdll counterpart.
                // No process attachment or PreviousMode modification is used.
                status = State().CreateThread(process_handle, nullptr, FALSE, 0, 0, 0,
                    reinterpret_cast<PUSER_THREAD_START_ROUTINE>(stub_base),
                    nullptr, &thread_handle, &client_id);
                if (!NT_SUCCESS(status)) break;
                request->ThreadCreated = 1;
                request->ThreadId = reinterpret_cast<ULONG_PTR>(client_id.UniqueThread);
                status = ObReferenceObjectByHandle(thread_handle, SYNCHRONIZE, *PsThreadType,
                    KernelMode, reinterpret_cast<PVOID*>(&thread), nullptr);
                if (!NT_SUCCESS(status)) break; // Already created: never automatically retry.
                request->ThreadId = reinterpret_cast<ULONG_PTR>(PsGetThreadId(thread));
                slot->Owner = owner;
                slot->Thread = thread; // Transfer this reference to the record.
                slot->CallId = request->CallId = call_id;
                slot->ProcessId = request->ProcessId;
                slot->ProcessStartKey = request->ProcessStartKey;
                slot->ThreadId = request->ThreadId;
                slot->FunctionAddress = request->FunctionAddress;
                slot->Parameter = request->Parameter;
                slot->StubAddress = reinterpret_cast<ULONGLONG>(stub_base);
                LARGE_INTEGER now;
                KeQuerySystemTime(&now);
                slot->CreatedAtTime = now.QuadPart;
                // A separate reference keeps observation safe if cleanup runs.
                ObReferenceObject(thread);
                Unlock(); locked = false;
                Observe(thread, request->WaitMilliseconds, &request->Completed,
                    &request->WaitStatus, &request->ExitStatus, &request->QueryStatus);
                ObDereferenceObject(thread);
                if (request->Completed)
                {
                    SIZE_T zero = 0;
                    ZwFreeVirtualMemory(process_handle, &stub_base, &zero, MEM_RELEASE);
                    Lock();
                    if (slot->Owner == owner && slot->CallId == call_id) slot->StubAddress = 0;
                    Unlock();
                    stub_base = nullptr;
                }
                status = STATUS_SUCCESS;
            } while (false);
            if (locked) Unlock();
            if (stub_base && !request->ThreadCreated)
            {
                SIZE_T zero = 0;
                ZwFreeVirtualMemory(process_handle, &stub_base, &zero, MEM_RELEASE);
                stub_base = nullptr;
            }
            if (thread_handle) ZwClose(thread_handle);
            if (process_handle) ZwClose(process_handle);
            ObDereferenceObject(process);
            return status;
#endif
        }

        inline NTSTATUS Query(PFILE_OBJECT owner, QUERY_FUNCTION_CALL_REQUEST* request)
        {
            const ULONG reserved = request->Reserved;
            request->ProcessId = request->ProcessStartKey = request->ThreadId = 0;
            request->FunctionAddress = request->Parameter = request->CreatedAtTime = 0;
            request->ThreadCreated = request->Completed = 0;
            request->WaitStatus = request->ExitStatus = request->QueryStatus = STATUS_PENDING;
            request->Reserved = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!owner || !request->CallId || request->StructSize != sizeof(*request) ||
                request->Version != FUNCTION_CALL_PROTOCOL_VERSION || reserved ||
                request->WaitMilliseconds > FUNCTION_CALL_MAX_WAIT_MS)
                return STATUS_INVALID_PARAMETER;
            RECORD snapshot = {};
            Lock();
            if (IsClosed(owner)) { Unlock(); return STATUS_DELETE_PENDING; }
            for (auto& record : State().Records)
            {
                if (record.Owner == owner && record.CallId == request->CallId)
                {
                    snapshot = record;
                    ObReferenceObject(snapshot.Thread);
                    break;
                }
            }
            Unlock();
            if (!snapshot.Thread) return STATUS_NOT_FOUND;
            request->ProcessId = snapshot.ProcessId;
            request->ProcessStartKey = snapshot.ProcessStartKey;
            request->ThreadId = snapshot.ThreadId;
            request->FunctionAddress = snapshot.FunctionAddress;
            request->Parameter = snapshot.Parameter;
            request->CreatedAtTime = snapshot.CreatedAtTime;
            request->ThreadCreated = 1;
            Observe(snapshot.Thread, request->WaitMilliseconds, &request->Completed,
                &request->WaitStatus, &request->ExitStatus, &request->QueryStatus);
            ObDereferenceObject(snapshot.Thread);
            if (request->WaitStatus != STATUS_SUCCESS && request->WaitStatus != STATUS_TIMEOUT)
                return request->WaitStatus;
            return request->Completed ? request->QueryStatus : STATUS_SUCCESS;
        }

        inline NTSTATUS Release(PFILE_OBJECT owner, RELEASE_FUNCTION_CALL_REQUEST* request)
        {
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
            if (!owner || !request->CallId || request->StructSize != sizeof(*request) ||
                request->Version != FUNCTION_CALL_PROTOCOL_VERSION || request->Reserved)
                return STATUS_INVALID_PARAMETER;
            PETHREAD thread = nullptr;
            Lock();
            if (IsClosed(owner)) { Unlock(); return STATUS_DELETE_PENDING; }
            for (auto& record : State().Records)
            {
                if (record.Owner == owner && record.CallId == request->CallId)
                {
                    thread = record.Thread;
                    FreeRemoteStub(record.ProcessId, record.StubAddress);
                    RtlZeroMemory(&record, sizeof(record));
                    break;
                }
            }
            Unlock();
            if (!thread) return STATUS_NOT_FOUND;
            ObDereferenceObject(thread);
            // Releasing tracking does not terminate the thread or free its argument.
            return STATUS_SUCCESS;
        }

        _Dispatch_type_(IRP_MJ_CREATE)
        _Dispatch_type_(IRP_MJ_CLEANUP)
        _Dispatch_type_(IRP_MJ_CLOSE)
        inline DRIVER_DISPATCH FileRoutine;
        inline NTSTATUS FileRoutine(PDEVICE_OBJECT device, PIRP irp)
        {
            UNREFERENCED_PARAMETER(device);
            auto stack = IoGetCurrentIrpStackLocation(irp);
            NTSTATUS status = STATUS_SUCCESS;
            bool critical = false;
            bool acquired = false;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) status = STATUS_INVALID_DEVICE_STATE;
            else
            {
                KeEnterCriticalRegion();
                critical = true;
                acquired = ExAcquireRundownProtection(&helper::lifecycle::Requests()) != FALSE;
                if (!acquired) status = STATUS_DELETE_PENDING;
                else if (!stack->FileObject) status = STATUS_INVALID_PARAMETER;
                else
                {
                    if (stack->MajorFunction == IRP_MJ_CREATE)
                    {
                        stack->FileObject->FsContext2 = nullptr;
                        // P2-16: count open handles so SELF_UNLOAD can wait for
                        // every handle to close before deleting the driver object.
                        if (helper::unload::AcceptCreate())
                            stack->FileObject->FsContext = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(1));
                        else
                            status = STATUS_DELETE_PENDING;
                    }
                    else CleanupFile(stack->FileObject);
                }
            }
            // IRP_MJ_CLOSE is delivered without rundown protection after
            // SELF_UNLOAD shut the rundown down; the handle count must still
            // drop so the unload worker can finish.
            if (stack->MajorFunction == IRP_MJ_CLOSE && stack->FileObject &&
                stack->FileObject->FsContext == reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(1)))
            {
                stack->FileObject->FsContext = nullptr;
                helper::unload::OnClose();
            }
            irp->IoStatus.Status = status;
            irp->IoStatus.Information = 0;
            IoCompleteRequest(irp, IO_NO_INCREMENT);
            if (acquired) ExReleaseRundownProtection(&helper::lifecycle::Requests());
            if (critical) KeLeaveCriticalRegion();
            return status;
        }
    }
}
