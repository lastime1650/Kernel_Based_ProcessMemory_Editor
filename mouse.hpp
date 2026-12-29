#pragma once
#ifndef VENICE_MOUSE_HPP
#define VENICE_MOUSE_HPP

#include <ntifs.h>
#include <stddef.h>
#include "naming.hpp"

// Not declared by the current WDK km headers (both are ntoskrnl exports).
extern "C"
{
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
// P2-14 Kernel input emulation — MouClass service callback injection
//
// 0x90E MOUSE_INJECT : build one MOUSE_INPUT_DATA and hand it to the
//                      mouse class driver's service callback, so the
//                      input enters the normal mouclass queue without a
//                      user-mode SendInput / synthetic HID device.
// 0x90F MOUSE_DIAG   : diagnostics (device/extension dump, callback lookup)
//
// The callback is the ClassService pointer of the port driver's CONNECT_DATA
// { ClassDeviceObject, ClassService }. It is searched in the device extension
// of the MouHID device objects (ClassDeviceObject == \Device\PointerClass0
// device object, ClassService inside the mouclass image range).
// ============================================================
//

#define IOCTL_HELPER_MOUSE_INJECT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90E, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_HELPER_MOUSE_DIAG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90F, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push, 8)
typedef struct _MOUSE_INJECT_REQUEST
{
    LONG dx;                   // in: relative X (or absolute when flags & 1)
    LONG dy;                   // in: relative Y
    ULONG buttons;             // in: ButtonFlags (0x0001 left down, 0x0002 left up, ...)
    ULONG flags;               // in: MOUSE_MOVE_RELATIVE(0) / MOUSE_MOVE_ABSOLUTE(1)
    NTSTATUS ResultStatus;     // out
    ULONG Consumed;            // out: InputDataConsumed returned by the callback
    ULONGLONG ServiceCallback; // out: resolved class service callback
    ULONGLONG DeviceObject;    // out: \Device\PointerClass0 device object
    ULONG Reserved;
    ULONG Reserved2;
} MOUSE_INJECT_REQUEST, *PMOUSE_INJECT_REQUEST;

typedef struct _MOUSE_DIAG_REQUEST
{
    ULONGLONG DeviceObject;
    ULONGLONG DriverObject;
    ULONGLONG DriverStart;
    ULONG DriverSize;
    ULONG Reserved;
    ULONGLONG DeviceExtension;
    NTSTATUS ResultStatus;
    ULONG Reserved2;
    ULONGLONG Dump[64];        // first 0x200 bytes of the class device extension
    ULONG MouHidDeviceCount;
    ULONG MouHidFoundCallback;
    ULONGLONG MouHidCallback;
    ULONGLONG MouHidDeviceObject;
    ULONGLONG MouHidExtension;
    ULONGLONG MouHidDriverObject;
    ULONGLONG MouHidDump[32];  // first 0x100 bytes of the matching MouHID extension
    NTSTATUS MouHidStatus;
    ULONG Reserved3;
} MOUSE_DIAG_REQUEST, *PMOUSE_DIAG_REQUEST;
#pragma pack(pop)

static_assert(sizeof(MOUSE_INJECT_REQUEST) == 48, "mouse inject ABI");
static_assert(offsetof(MOUSE_INJECT_REQUEST, ResultStatus) == 16, "mouse inject status offset");
static_assert(sizeof(MOUSE_DIAG_REQUEST) == 864, "mouse diag ABI");

namespace helper
{
    namespace mouse
    {
        typedef struct _VENICE_MOUSE_INPUT_DATA
        {
            USHORT UnitId;
            USHORT Flags;
            union
            {
                ULONG Buttons;
                struct
                {
                    USHORT ButtonFlags;
                    USHORT ButtonData;
                };
            };
            ULONG RawButtons;
            LONG LastX;
            LONG LastY;
            ULONG ExtraInformation;
        } VENICE_MOUSE_INPUT_DATA;

        static_assert(sizeof(VENICE_MOUSE_INPUT_DATA) == 24, "MOUSE_INPUT_DATA ABI");

        typedef VOID (*MOUSE_SERVICE_CALLBACK)(
            PDEVICE_OBJECT DeviceObject,
            PVOID InputDataStart,
            PVOID InputDataEnd,
            PULONG InputDataConsumed);

        // Scan a device extension for CONNECT_DATA { ClassDeviceObject, ClassService }:
        // the first qword equals the class device object and the next qword points
        // into the class driver image.
        inline ULONGLONG ScanExtension(PVOID extension, ULONG bytes, PDEVICE_OBJECT class_device,
            ULONG_PTR image_start, ULONG_PTR image_end)
        {
            if (!extension || !class_device || !image_start || image_end <= image_start) return 0;
            PUCHAR ext = static_cast<PUCHAR>(extension);
            for (ULONG off = 0; off + 16 <= bytes; off += 8)
            {
                const ULONGLONG a = *reinterpret_cast<volatile ULONGLONG*>(ext + off);
                if (a != reinterpret_cast<ULONGLONG>(class_device)) continue;
                const ULONGLONG b = *reinterpret_cast<volatile ULONGLONG*>(ext + off + 8);
                if (b >= image_start && b < image_end) return b;
            }
            return 0;
        }

        // Search the device objects of the MouHID driver for the CONNECT_DATA pair.
        // Returns the callback (0 when not found) and optionally fills diagnostics.
        inline ULONGLONG FindServiceCallback(PDEVICE_OBJECT class_device, PDRIVER_OBJECT class_driver,
            MOUSE_DIAG_REQUEST* diag)
        {
            if (!class_device || !class_driver || !class_driver->DriverStart || !class_driver->DriverSize) return 0;
            const ULONG_PTR image_start = reinterpret_cast<ULONG_PTR>(class_driver->DriverStart);
            const ULONG_PTR image_end = image_start + class_driver->DriverSize;

            UNICODE_STRING driver_name;
            RtlInitUnicodeString(&driver_name, L"\\Driver\\MouHID");
            PDRIVER_OBJECT mouhid = nullptr;
            NTSTATUS status = ObReferenceObjectByName(&driver_name, OBJ_CASE_INSENSITIVE, nullptr, 0,
                *IoDriverObjectType, KernelMode, nullptr, reinterpret_cast<PVOID*>(&mouhid));
            if (diag) diag->MouHidStatus = status;
            if (!NT_SUCCESS(status) || !mouhid) return 0;
            if (diag) diag->MouHidDriverObject = reinterpret_cast<ULONGLONG>(mouhid);

            ULONG needed = 0;
            IoEnumerateDeviceObjectList(mouhid, nullptr, 0, &needed);
            ULONGLONG found = 0;
            if (needed)
            {
                const ULONG bytes = needed + 64; // small slack for the size query race
                auto list = static_cast<PDEVICE_OBJECT*>(ExAllocatePool2(POOL_FLAG_PAGED, bytes, helper::naming::PoolTag()));
                if (list)
                {
                    ULONG count = 0;
                    if (NT_SUCCESS(IoEnumerateDeviceObjectList(mouhid, list, bytes, &count)))
                    {
                        if (diag) diag->MouHidDeviceCount = count;
                        for (ULONG i = 0; i < count; ++i)
                        {
                            PDEVICE_OBJECT d = list[i];
                            if (!d) continue;
                            const ULONGLONG cb = ScanExtension(d->DeviceExtension, 0x400, class_device, image_start, image_end);
                            if (cb && !found)
                            {
                                found = cb;
                                if (diag)
                                {
                                    diag->MouHidFoundCallback = 1;
                                    diag->MouHidCallback = cb;
                                    diag->MouHidDeviceObject = reinterpret_cast<ULONGLONG>(d);
                                    diag->MouHidExtension = reinterpret_cast<ULONGLONG>(d->DeviceExtension);
                                    if (d->DeviceExtension) RtlCopyMemory(diag->MouHidDump, d->DeviceExtension, sizeof(diag->MouHidDump));
                                }
                            }
                            ObDereferenceObject(d);
                        }
                    }
                    ExFreePoolWithTag(list, helper::naming::PoolTag());
                }
            }
            ObDereferenceObject(mouhid);
            return found;
        }

        inline NTSTATUS HandleInject(MOUSE_INJECT_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->Consumed = 0;
            request->ServiceCallback = 0;
            request->DeviceObject = 0;
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

            UNICODE_STRING name;
            RtlInitUnicodeString(&name, L"\\Device\\PointerClass0");
            PFILE_OBJECT file = nullptr;
            PDEVICE_OBJECT dev = nullptr;
            NTSTATUS status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &file, &dev);
            if (!NT_SUCCESS(status) || !dev)
            {
                if (file) ObDereferenceObject(file);
                return NT_SUCCESS(status) ? STATUS_NOT_FOUND : status;
            }
            request->DeviceObject = reinterpret_cast<ULONGLONG>(dev);

            ULONGLONG callback = 0;
            PDRIVER_OBJECT driver = dev->DriverObject;
            if (driver && driver->DriverStart && driver->DriverSize)
            {
                const ULONG_PTR image_start = reinterpret_cast<ULONG_PTR>(driver->DriverStart);
                const ULONG_PTR image_end = image_start + driver->DriverSize;
                callback = ScanExtension(dev->DeviceExtension, 0x400, dev, image_start, image_end);
                if (!callback) callback = FindServiceCallback(dev, driver, nullptr);
            }

            if (!callback)
            {
                if (file) ObDereferenceObject(file);
                return STATUS_NOT_FOUND;
            }

            VENICE_MOUSE_INPUT_DATA data;
            RtlZeroMemory(&data, sizeof(data));
            data.Flags = static_cast<USHORT>(request->flags & 0xFFFF);
            data.ButtonFlags = static_cast<USHORT>(request->buttons & 0xFFFF);
            data.LastX = request->dx;
            data.LastY = request->dy;
            ULONG consumed = 0;
            auto fn = reinterpret_cast<MOUSE_SERVICE_CALLBACK>(callback);
            fn(dev, &data, &data + 1, &consumed);
            request->Consumed = consumed;
            request->ServiceCallback = callback;

            if (file) ObDereferenceObject(file);
            return STATUS_SUCCESS;
        }

        inline NTSTATUS HandleDiag(MOUSE_DIAG_REQUEST* request)
        {
            if (!request) return STATUS_INVALID_PARAMETER;
            request->DeviceObject = 0;
            request->DriverObject = 0;
            request->DriverStart = 0;
            request->DriverSize = 0;
            request->DeviceExtension = 0;
            request->MouHidDeviceCount = 0;
            request->MouHidFoundCallback = 0;
            request->MouHidCallback = 0;
            request->MouHidDeviceObject = 0;
            request->MouHidExtension = 0;
            request->MouHidDriverObject = 0;
            RtlZeroMemory(request->Dump, sizeof(request->Dump));
            RtlZeroMemory(request->MouHidDump, sizeof(request->MouHidDump));
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

            UNICODE_STRING name;
            RtlInitUnicodeString(&name, L"\\Device\\PointerClass0");
            PFILE_OBJECT file = nullptr;
            PDEVICE_OBJECT dev = nullptr;
            NTSTATUS status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &file, &dev);
            if (!NT_SUCCESS(status) || !dev)
            {
                if (file) ObDereferenceObject(file);
                return NT_SUCCESS(status) ? STATUS_NOT_FOUND : status;
            }
            request->DeviceObject = reinterpret_cast<ULONGLONG>(dev);
            if (dev->DriverObject)
            {
                request->DriverObject = reinterpret_cast<ULONGLONG>(dev->DriverObject);
                request->DriverStart = reinterpret_cast<ULONGLONG>(dev->DriverObject->DriverStart);
                request->DriverSize = dev->DriverObject->DriverSize;
            }
            if (dev->DeviceExtension)
            {
                request->DeviceExtension = reinterpret_cast<ULONGLONG>(dev->DeviceExtension);
                RtlCopyMemory(request->Dump, dev->DeviceExtension, sizeof(request->Dump));
            }
            FindServiceCallback(dev, dev->DriverObject, request);
            if (file) ObDereferenceObject(file);
            return STATUS_SUCCESS;
        }
    }
}

#endif
