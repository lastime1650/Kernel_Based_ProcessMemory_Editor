#pragma once
#ifndef VENICE_NAMING_HPP
#define VENICE_NAMING_HPP

#include <ntifs.h>

//
// ============================================================
// P0-2 Name / IOCTL code randomization
//
// A 64-bit seed is stored in \Registry\Machine\SOFTWARE\VeniceDriver
// (value "Seed", REG_QWORD). If missing, the driver generates one and
// writes it back. From the seed:
//   DeviceType   = 0x8000 | (Seed & 0x7FFF)
//   FunctionBase = 0x800 + ((Seed >> 16) % 0x601)
//   NameSuffix   = 8 hex digits of ((Seed & 0xFFFFFFFF) ^ (Seed >> 32)) ^ (>>16)
//   \Device\Dv<suffix>, \DosDevices\Dv<suffix>, \Driver\Drv<suffix>
// IOCTL function numbers are translated: new_fn = FunctionBase + (orig_fn - 0x800),
// so the dispatch code keeps comparing the original IOCTL_HELPER_* constants.
// ============================================================
//

namespace helper
{
    namespace naming
    {
        struct CONFIG
        {
            ULONGLONG Seed;
            ULONG DeviceType;
            ULONG FunctionBase;
            ULONG PoolTag;            // seed-derived pool tag (replaces fixed 'KmHA' etc.)
            WCHAR ShortName[20];      // 12-char random-looking object name
            WCHAR DeviceName[64];
            WCHAR DosName[64];
            WCHAR DriverName[64];
        };

        inline CONFIG& Config()
        {
            static CONFIG c = {};
            return c;
        }

        inline ULONGLONG GenerateSeed()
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

        inline NTSTATUS ReadRegistrySeed(ULONGLONG* seed)
        {
            UNICODE_STRING path;
            RtlInitUnicodeString(&path, L"\\Registry\\Machine\\SOFTWARE\\VeniceDriver");
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE key = nullptr;
            NTSTATUS st = ZwOpenKey(&key, KEY_QUERY_VALUE, &oa);
            if (!NT_SUCCESS(st)) return st;
            UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONGLONG) + 8];
            ULONG len = 0;
            UNICODE_STRING value_name;
            RtlInitUnicodeString(&value_name, L"Seed");
            st = ZwQueryValueKey(key, &value_name, KeyValuePartialInformation, buffer, sizeof(buffer), &len);
            if (NT_SUCCESS(st))
            {
                auto info = reinterpret_cast<PKEY_VALUE_PARTIAL_INFORMATION>(buffer);
                if (info->Type == REG_QWORD && info->DataLength == sizeof(ULONGLONG))
                    *seed = *reinterpret_cast<ULONGLONG*>(info->Data);
                else
                    st = STATUS_OBJECT_TYPE_MISMATCH;
            }
            ZwClose(key);
            return st;
        }

        inline NTSTATUS WriteRegistrySeed(ULONGLONG seed)
        {
            UNICODE_STRING path;
            RtlInitUnicodeString(&path, L"\\Registry\\Machine\\SOFTWARE\\VeniceDriver");
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE key = nullptr;
            NTSTATUS st = ZwCreateKey(&key, KEY_SET_VALUE | KEY_QUERY_VALUE, &oa, 0, nullptr, REG_OPTION_NON_VOLATILE, nullptr);
            if (!NT_SUCCESS(st)) return st;
            UNICODE_STRING value_name;
            RtlInitUnicodeString(&value_name, L"Seed");
            st = ZwSetValueKey(key, &value_name, 0, REG_QWORD, &seed, sizeof(seed));
            ZwClose(key);
            return st;
        }

        inline VOID BuildName(WCHAR* dst, ULONG dst_chars, const WCHAR* prefix, const WCHAR* suffix)
        {
            ULONG i = 0;
            while (prefix[i] && i + 1 < dst_chars) { dst[i] = prefix[i]; i++; }
            ULONG j = 0;
            while (suffix[j] && i + 1 < dst_chars) { dst[i] = suffix[j]; i++; j++; }
            dst[i] = 0;
        }

        inline VOID Initialize()
        {
            auto& c = Config();
            RtlZeroMemory(&c, sizeof(c));

            ULONGLONG seed = 0;
            if (!NT_SUCCESS(ReadRegistrySeed(&seed)) || seed == 0)
            {
                seed = GenerateSeed();
                WriteRegistrySeed(seed);
            }

            c.Seed = seed;
            c.DeviceType = 0x8000UL | static_cast<ULONG>(seed & 0x7FFFULL);
            c.FunctionBase = 0x800UL + static_cast<ULONG>((seed >> 16) % 0x601ULL);

            // 2026-12-29: no fixed "Dv"/"Drv" prefix any more. A 12-character
            // random-looking alphanumeric name (first char always a letter) is
            // derived from the seed with a 32-bit LCG; the last 4 of the 16
            // generated characters form the pool tag used by every allocation
            // of this driver. Clients (live_probe.ps1, driver_bridge.py,
            // native_client) replicate the same derivation.
            static const WCHAR alphabet[] = L"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
            ULONG h = static_cast<ULONG>(seed & 0xFFFFFFFFULL) ^ static_cast<ULONG>(seed >> 32);
            h ^= h >> 16;
            WCHAR name[17];
            for (int i = 0; i < 16; i++)
            {
                h = h * 1664525u + 1013904223u;
                const ULONG idx = (h >> 24) % (i == 0 ? 48u : 56u);
                name[i] = alphabet[idx];
            }
            name[16] = 0;
            // Object name = first 12 chars; chars 12..15 form the pool tag.
            RtlCopyMemory(c.ShortName, name, 12 * sizeof(WCHAR));
            c.ShortName[12] = 0;
            c.PoolTag = static_cast<ULONG>(name[12]) |
                        (static_cast<ULONG>(name[13]) << 8) |
                        (static_cast<ULONG>(name[14]) << 16) |
                        (static_cast<ULONG>(name[15]) << 24);

            BuildName(c.DeviceName, 64, L"\\Device\\", c.ShortName);
            BuildName(c.DosName, 64, L"\\DosDevices\\", c.ShortName);
            BuildName(c.DriverName, 64, L"\\Driver\\", c.ShortName);
        }

        // Seed-derived pool tag. Falls back to the legacy 'KmHA' before
        // Initialize() ran (e.g. allocations during early DriverEntry).
        inline ULONG PoolTag()
        {
            const ULONG tag = Config().PoolTag;
            return tag ? tag : 0x41484D4BUL;
        }

        inline ULONG EncodeIoctl(ULONG original_code)
        {
            auto& c = Config();
            ULONG fn = (original_code >> 2) & 0xFFF;
            ULONG new_fn = c.FunctionBase + (fn - 0x800);
            return CTL_CODE(c.DeviceType, new_fn, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
        }

        inline ULONG DecodeIoctl(ULONG incoming)
        {
            auto& c = Config();
            ULONG dt = (incoming >> 16) & 0xFFFF;
            ULONG acc = (incoming >> 14) & 0x3;
            ULONG fn = (incoming >> 2) & 0xFFF;
            ULONG method = incoming & 0x3;
            if (dt != c.DeviceType || acc != 3 || method != 0) return incoming;
            if (fn < c.FunctionBase || fn > c.FunctionBase + 0x1FF) return incoming;
            ULONG orig_fn = 0x800 + (fn - c.FunctionBase);
            return CTL_CODE(FILE_DEVICE_UNKNOWN, orig_fn, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
        }
    }
}

#endif
