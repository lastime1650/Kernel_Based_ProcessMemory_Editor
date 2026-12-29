#include "helper.hpp"
#include "remote_call.hpp"
#include "MANUAL_KERNEL.hpp"
#include "ioctl_helper.hpp"

//
// Track the control device created by this driver for safe destruction
//
static PDEVICE_OBJECT g_ControlDeviceObject = nullptr;

extern "C" DRIVER_INITIALIZE DriverEntry;

DRIVER_UNLOAD DriverUnloadRoutine;

VOID DriverUnloadRoutine(
    _In_ PDRIVER_OBJECT DriverObject
)
{
    UNREFERENCED_PARAMETER(DriverObject);

    //
    // 1. Drain active requests and deferred DLL cleanup
    //
    helper::lifecycle::Shutdown();
    // ObRegisterCallbacks feature is disconnected (2026-12-29): the implementation
    // remains in ob_callbacks.hpp but is not initialized, dispatched or shut down.
    helper::channel::Shutdown();
    helper::remote_call::Shutdown();
    helper::process::ReapDllCleanup(TRUE);

    //
    // 2. Unregister device objects and symbolic links
    //
    PDEVICE_OBJECT device = g_ControlDeviceObject;
    g_ControlDeviceObject = nullptr;
    helper::ioctl::UnregisterIoctlRoutine(device, helper::naming::Config().DosName);
}

extern "C"
NTSTATUS DriverEntry(
    PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    // Record driver load start time for diagnostics telemetry
    helper::diagnostics::RecordDriverStart();

    // Initialize request rundown, user-function call tracking and DLL cleanup
    helper::lifecycle::Initialize();
    helper::auth::Initialize();
    // P0-2: seed-based device/driver names and IOCTL code translation
    helper::naming::Initialize();
    // P2-11: shared-memory command channel state
    helper::channel::Initialize();
    helper::remote_call::Initialize();
    helper::manual_map::Initialize();
    helper::process::InitializeDllCleanup();

    auto& names = helper::naming::Config();

    // A normal load uses its owning driver object. Keep the dynamic path
    // for callers that do not supply one, with the same device/IOCTL ABI.
    PDRIVER_OBJECT target_driver = DriverObject;
    if (target_driver == nullptr)
    {
        NTSTATUS status = helper::driver::CreateDriver(names.DriverName, &target_driver);
        if (!NT_SUCCESS(status)) return status;
    }

    if (target_driver != nullptr)
    {
        target_driver->DriverUnload = DriverUnloadRoutine;
        target_driver->MajorFunction[IRP_MJ_CREATE] = helper::remote_call::FileRoutine;
        target_driver->MajorFunction[IRP_MJ_CLEANUP] = helper::remote_call::FileRoutine;
        target_driver->MajorFunction[IRP_MJ_CLOSE] = helper::remote_call::FileRoutine;
        target_driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = helper::ioctl_helper::DeviceControlRoutine;
    }
    else
    {
        return STATUS_UNSUCCESSFUL;
    }

    NTSTATUS status = helper::ioctl::RegisterIoctlRoutine(
        target_driver,
        names.DeviceName,
        names.DosName,
        &g_ControlDeviceObject
    );
    if (!NT_SUCCESS(status))
    {
        if (DriverObject == nullptr) IoDeleteDriver(target_driver);
        g_ControlDeviceObject = nullptr;
    }
    else
    {
        // P2-16: remember our objects so 0x910 SELF_UNLOAD can remove them.
        // Mapped = DriverEntry received no DriverObject (KDU -map path).
        helper::unload::Initialize(target_driver, g_ControlDeviceObject, DriverObject == nullptr);
        // P2-17: remove driver objects left behind by earlier mapped
        // instances (failed unload tests / older builds) without a reboot.
        helper::unload::SweepOrphans(target_driver);
    }
    // ObRegisterCallbacks feature is disconnected (2026-12-29): ob_callbacks.hpp
    // is kept in the tree but not included, initialized or dispatched by this driver.
    return status;
}
