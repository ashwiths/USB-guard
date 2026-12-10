use serde::{Deserialize, Serialize};

#[cfg(windows)]
use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};
#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use tauri::Emitter;
#[cfg(all(windows, debug_assertions))]
use tauri::Manager;
#[cfg(windows)]
use windows::core::{PCWSTR, w};
#[cfg(windows)]
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
};
#[cfg(windows)]
use windows::Win32::Devices::Usb::GUID_DEVINTERFACE_USB_DEVICE;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, ERROR_NO_MORE_ITEMS, HANDLE};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};
#[cfg(windows)]
use windows::Win32::System::SystemServices::FILE_READ_ONLY_VOLUME;
#[cfg(all(windows, debug_assertions))]
use windows::Win32::System::Threading::{INFINITE, WaitForSingleObject};
#[cfg(windows)]
use windows::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;
#[cfg(windows)]
use windows::Win32::UI::Shell::{
    IsUserAnAdmin, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{
    DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVTYP_VOLUME, DEV_BROADCAST_HDR,
    DEV_BROADCAST_VOLUME, SW_SHOWNORMAL, WM_DEVICECHANGE,
};
#[cfg(windows)]
use wmi::{FilterValue, WMIConnection};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Default encrypted VeraCrypt container filename stored at the root of a protected USB drive.
pub const VAULT_FILE_NAME: &str = "USBGuardVault.hc";

/// Elevation status for the running USB Guard process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeStatus {
    pub is_elevated: bool,
    pub message: String,
}

/// Availability and paths of the local VeraCrypt binaries on Windows.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VeraCryptStatus {
    pub installed: bool,
    pub veracrypt_exe: Option<String>,
    pub veracrypt_format_exe: Option<String>,
    pub message: String,
}

/// Metadata and VeraCrypt vault state for a connected USB/removable volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbDriveInfo {
    pub drive_letter: String,
    pub volume_label: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_read_only: bool,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub pnp_device_id: Option<String>,
    pub vault_exists: bool,
    pub vault_path: String,
    pub vault_size_bytes: Option<u64>,
    pub vault_status: String,
}

/// Available (free) and active drive letters for mounting/dismounting VeraCrypt containers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountLettersInfo {
    pub available_letters: Vec<String>,
    pub mounted_letters: Vec<String>,
}

/// Outcome returned by vault creation, mount, and dismount commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveActionResult {
    pub drive_letter: String,
    pub success: bool,
    pub message: String,
}

/// High-level summary of a `WM_DEVICECHANGE` volume arrival/removal event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UsbDeviceEvent {
    Arrived(Vec<String>),
    Removed(Vec<String>),
}

/// Structured outcome of scanning a removable USB drive with Windows Defender.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanStatus {
    Clean,
    ThreatDetected,
    ScanUnavailable,
    Error,
}

/// Individual threat entry parsed from Windows Defender scan output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDetection {
    pub threat_name: String,
    pub threat_type: String,
    pub affected_paths: Vec<String>,
}

/// Complete threat scan report for a USB drive letter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveScanResult {
    pub drive_letter: String,
    pub status: ScanStatus,
    pub threat_name: Option<String>,
    pub threat_type: Option<String>,
    pub affected_paths: Vec<String>,
    pub detections: Vec<ThreatDetection>,
    pub message: String,
    pub scanner: String,
    pub scanned_at_epoch_ms: u64,
    pub scanned_files: u64,
    pub duration_ms: u64,
}

/// Event payload emitted when a scan begins on a USB drive.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStartedPayload {
    pub drive_letter: String,
}

/// Shared state tracking background USB insertion monitoring, confirmation prompts, and cached scan results.
#[derive(Clone, Default)]
pub struct UsbMonitorState {
    pub results: Arc<Mutex<HashMap<String, DriveScanResult>>>,
    pub scanning: Arc<Mutex<HashSet<String>>>,
    pub dismissed_alerts: Arc<Mutex<HashSet<String>>>,
    pub pending_prompts: Arc<Mutex<Vec<UsbDriveInfo>>>,
    pub stop_flag: Arc<AtomicBool>,
}

#[cfg(windows)]
#[derive(Deserialize, Debug)]
#[serde(rename = "Win32_DiskDrive")]
#[serde(rename_all = "PascalCase")]
struct WmiDiskDrive {
    #[serde(rename = "__Path")]
    path: String,
    model: Option<String>,
    serial_number: Option<String>,
    #[serde(rename = "PNPDeviceID")]
    pnp_device_id: Option<String>,
}

#[cfg(windows)]
#[derive(Deserialize, Debug)]
#[serde(rename = "Win32_DiskPartition")]
struct WmiDiskPartition {
    #[serde(rename = "__Path")]
    path: String,
}

#[cfg(windows)]
#[derive(Deserialize, Debug)]
#[serde(rename = "Win32_DiskDriveToDiskPartition")]
struct Win32DiskDriveToDiskPartition {}

#[cfg(windows)]
#[derive(Deserialize, Debug)]
#[serde(rename = "Win32_LogicalDiskToPartition")]
struct Win32LogicalDiskToPartition {}

#[cfg(windows)]
#[derive(Deserialize, Debug)]
#[serde(rename = "Win32_LogicalDisk")]
#[serde(rename_all = "PascalCase")]
struct WmiLogicalDisk {
    #[serde(rename = "DeviceID")]
    device_id: String,
    volume_name: Option<String>,
    file_system: Option<String>,
    size: Option<u64>,
    free_space: Option<u64>,
}

#[cfg(windows)]
fn to_wide_null(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Checks whether the current process has Windows Administrator privileges.
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        unsafe { IsUserAnAdmin().as_bool() }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
struct DeviceInfoSetGuard(HDEVINFO);

#[cfg(windows)]
impl Drop for DeviceInfoSetGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
}

/// Counts active USB device interfaces via SetupAPI (`GUID_DEVINTERFACE_USB_DEVICE`).
pub fn count_present_usb_devices() -> Result<usize, String> {
    #[cfg(windows)]
    unsafe {
        let dev_info = SetupDiGetClassDevsW(
            Some(&GUID_DEVINTERFACE_USB_DEVICE),
            None,
            None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
        .map_err(|e| format!("SetupDiGetClassDevsW failed: {e}"))?;

        if dev_info.is_invalid() {
            return Err("SetupDiGetClassDevsW returned an invalid handle".into());
        }

        let _guard = DeviceInfoSetGuard(dev_info);
        let mut count = 0usize;
        let mut index = 0u32;
        let mut interface_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };

        loop {
            match SetupDiEnumDeviceInterfaces(
                dev_info,
                None,
                &GUID_DEVINTERFACE_USB_DEVICE,
                index,
                &mut interface_data,
            ) {
                Ok(()) => {
                    count += 1;
                    index += 1;
                }
                Err(err) if err.code() == ERROR_NO_MORE_ITEMS.to_hresult() => break,
                Err(err) => {
                    return Err(format!(
                        "SetupDiEnumDeviceInterfaces failed at index {index}: {err}"
                    ));
                }
            }
        }

        Ok(count)
    }
    #[cfg(not(windows))]
    {
        Ok(0)
    }
}

/// Decodes a `WM_DEVICECHANGE` window message into arrived/removed drive letters (`"E:"`, etc.).
#[cfg(windows)]
pub fn parse_device_change_message(
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> Option<UsbDeviceEvent> {
    if msg != WM_DEVICECHANGE || lparam == 0 {
        return None;
    }

    let event_code = wparam as u32;
    if event_code != DBT_DEVICEARRIVAL && event_code != DBT_DEVICEREMOVECOMPLETE {
        return None;
    }

    // Safety: lparam points to DEV_BROADCAST_HDR when Windows sends DBT_DEVICEARRIVAL/REMOVECOMPLETE.
    let hdr = unsafe { &*(lparam as *const DEV_BROADCAST_HDR) };
    if hdr.dbch_devicetype != DBT_DEVTYP_VOLUME {
        return None;
    }

    let vol = unsafe { &*(lparam as *const DEV_BROADCAST_VOLUME) };
    let letters = drive_letters_from_mask(vol.dbcv_unitmask);
    if letters.is_empty() {
        return None;
    }

    if event_code == DBT_DEVICEARRIVAL {
        Some(UsbDeviceEvent::Arrived(letters))
    } else {
        Some(UsbDeviceEvent::Removed(letters))
    }
}

fn drive_letters_from_mask(mask: u32) -> Vec<String> {
    let mut drives = Vec::new();
    for bit in 0..26u32 {
        if (mask & (1 << bit)) != 0 {
            let letter = (b'A' + bit as u8) as char;
            drives.push(format!("{letter}:"));
        }
    }
    drives
}

/// Normalizes a drive letter like `"e"`, `"e:"`, or `"E:\\"` into `"E:"`.
pub fn normalize_drive_letter(input: &str) -> Result<String, String> {
    let trimmed = input.trim().trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    let letter = match bytes {
        [ch] if ch.is_ascii_alphabetic() => (*ch as char).to_ascii_uppercase(),
        [ch, b':'] if ch.is_ascii_alphabetic() => (*ch as char).to_ascii_uppercase(),
        _ => return Err(format!("Invalid drive letter format: '{input}'")),
    };

    if letter == 'C' {
        return Err("Refusing to target the primary Windows system drive (C:).".into());
    }

    Ok(format!("{letter}:"))
}

/// Normalizes a mount/dismount letter (`D`..=`Z`) into `('X', "X:")` for VeraCrypt CLI arguments.
pub fn normalize_mount_letter(input: &str) -> Result<(String, String), String> {
    let normalized = normalize_drive_letter(input)?;
    let ch = normalized
        .chars()
        .next()
        .ok_or_else(|| "Missing drive letter.".to_string())?;
    if matches!(ch, 'A' | 'B' | 'C') {
        return Err(format!("Drive letter {normalized} is reserved and cannot be used."));
    }
    Ok((ch.to_string(), normalized))
}

/// Validates a PIN / passphrase for VeraCrypt container protection.
pub fn validate_pin(pin: &str, confirm_pin: &str) -> Result<(), String> {
    if pin.is_empty() {
        return Err("PIN cannot be empty.".into());
    }
    if pin != confirm_pin {
        return Err("PIN and confirmation PIN do not match.".into());
    }
    let len = pin.chars().count();
    if !(6..=64).contains(&len) {
        return Err("PIN must be between 6 and 64 characters long.".into());
    }
    if pin.chars().any(|c| c.is_control()) {
        return Err("PIN cannot contain control characters.".into());
    }
    Ok(())
}

/// Validates and parses a VeraCrypt `/size` value (e.g., `"256M"`, `"1G"`) into `(normalized_str, bytes)`.
pub fn validate_container_size(input: &str) -> Result<(String, u64), String> {
    let trimmed = input.trim().to_ascii_uppercase();
    if trimmed.len() < 2 {
        return Err(format!("Invalid container size: '{input}'"));
    }

    let (num_part, unit) = trimmed.split_at(trimmed.len() - 1);
    let amount: u64 = num_part
        .parse()
        .map_err(|_| format!("Invalid container size number: '{input}'"))?;
    if amount == 0 {
        return Err("Container size must be greater than zero.".into());
    }

    let multiplier: u64 = match unit {
        "K" => 1024,
        "M" => 1024 * 1024,
        "G" => 1024 * 1024 * 1024,
        _ => {
            return Err(format!(
                "Unsupported container size unit in '{input}'. Use K, M, or G (for example, 512M or 1G)."
            ));
        }
    };

    let bytes = amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("Container size is too large: '{input}'"))?;

    if bytes < 10 * 1024 * 1024 {
        return Err("Container size must be at least 10M.".into());
    }

    Ok((format!("{amount}{unit}"), bytes))
}

/// Normalizes supported VeraCrypt inner filesystems (`NTFS`, `FAT`, `ExFAT`).
pub fn validate_filesystem(input: &str) -> Result<&'static str, String> {
    match input.trim().to_ascii_uppercase().as_str() {
        "NTFS" => Ok("NTFS"),
        "FAT" | "FAT32" => Ok("FAT"),
        "EXFAT" => Ok("ExFAT"),
        _ => Err(format!(
            "Unsupported filesystem '{input}'. Choose NTFS, FAT, or ExFAT."
        )),
    }
}

/// Redacts sensitive PIN values if an external tool echoes them in output.
fn sanitize_secret_text(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.trim().to_string();
    }
    text.replace(secret, "[REDACTED]").trim().to_string()
}

fn veracrypt_candidate_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(env_key) {
            let candidate = PathBuf::from(val).join("VeraCrypt");
            if !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
    }
    for fixed in [
        r"C:\Program Files\VeraCrypt",
        r"C:\Program Files (x86)\VeraCrypt",
    ] {
        let candidate = PathBuf::from(fixed);
        if !dirs.contains(&candidate) {
            dirs.push(candidate);
        }
    }
    dirs
}

fn locate_veracrypt_binaries() -> (Option<PathBuf>, Option<PathBuf>) {
    let mut vc_exe = None;
    let mut format_exe = None;

    for dir in veracrypt_candidate_dirs() {
        if vc_exe.is_none() {
            let candidate = dir.join("VeraCrypt.exe");
            if candidate.is_file() {
                vc_exe = Some(candidate);
            }
        }
        if format_exe.is_none() {
            let candidate = dir.join("VeraCrypt Format.exe");
            if candidate.is_file() {
                format_exe = Some(candidate);
            }
        }
        if vc_exe.is_some() && format_exe.is_some() {
            break;
        }
    }

    (vc_exe, format_exe)
}

#[cfg(windows)]
fn query_volume_win32_metadata(drive_letter: &str) -> (String, String, u64, u64, bool) {
    let root = format!("{drive_letter}\\");
    let wide_root = to_wide_null(&root);

    let mut label_buf = [0u16; 261];
    let mut fs_buf = [0u16; 64];
    let mut fs_flags = 0u32;

    let vol_ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(wide_root.as_ptr()),
            Some(&mut label_buf),
            None,
            None,
            Some(&mut fs_flags),
            Some(&mut fs_buf),
        )
        .is_ok()
    };

    let (volume_label, file_system, is_read_only) = if vol_ok {
        let label = wide_buf_to_string(&label_buf);
        let fs = wide_buf_to_string(&fs_buf);
        let read_only = (fs_flags & FILE_READ_ONLY_VOLUME) != 0;
        (label, fs, read_only)
    } else {
        (String::new(), String::new(), false)
    };

    let mut total_bytes = 0u64;
    let mut free_bytes = 0u64;
    let _ = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide_root.as_ptr()),
            None,
            Some(&mut total_bytes),
            Some(&mut free_bytes),
        )
    };

    (
        volume_label,
        file_system,
        total_bytes,
        free_bytes,
        is_read_only,
    )
}

fn inspect_drive_vault(drive_letter: &str, is_read_only: bool) -> (bool, String, Option<u64>, String) {
    let vault_path = format!("{drive_letter}\\{VAULT_FILE_NAME}");
    let path = Path::new(&vault_path);

    if path.is_file() {
        let size = std::fs::metadata(path).ok().map(|m| m.len());
        let status = if is_read_only {
            "Vault Ready (Read-Only)".to_string()
        } else {
            "Vault Ready".to_string()
        };
        (true, vault_path, size, status)
    } else {
        let status = if is_read_only {
            "Read-Only".to_string()
        } else {
            "No Vault".to_string()
        };
        (false, vault_path, None, status)
    }
}

#[cfg(windows)]
fn collect_usb_drives_windows() -> Result<Vec<UsbDriveInfo>, String> {
    let mut drives_by_letter: BTreeMap<String, UsbDriveInfo> = BTreeMap::new();

    // 1. Query WMI USB disk drives and map physical drives -> partitions -> logical disks.
    if let Ok(wmi_con) = WMIConnection::new() {
        let mut filters = HashMap::new();
        filters.insert("InterfaceType".to_string(), FilterValue::Str("USB"));

        if let Ok(usb_disks) = wmi_con.filtered_query::<WmiDiskDrive>(&filters) {
            for disk in usb_disks {
                let partitions = wmi_con
                    .associators::<WmiDiskPartition, Win32DiskDriveToDiskPartition>(&disk.path)
                    .unwrap_or_default();

                for partition in partitions {
                    let logical_disks = wmi_con
                        .associators::<WmiLogicalDisk, Win32LogicalDiskToPartition>(
                            &partition.path,
                        )
                        .unwrap_or_default();

                    for logical in logical_disks {
                        let Ok(letter) = normalize_drive_letter(&logical.device_id) else {
                            continue;
                        };
                        let (win_label, win_fs, win_total, win_free, is_read_only) =
                            query_volume_win32_metadata(&letter);

                        let volume_label = logical
                            .volume_name
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(win_label);
                        let file_system = logical
                            .file_system
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(win_fs);
                        let total_bytes = logical.size.unwrap_or(win_total);
                        let free_bytes = logical.free_space.unwrap_or(win_free);
                        let (vault_exists, vault_path, vault_size_bytes, vault_status) =
                            inspect_drive_vault(&letter, is_read_only);

                        drives_by_letter.insert(
                            letter.clone(),
                            UsbDriveInfo {
                                drive_letter: letter,
                                volume_label: if volume_label.is_empty() {
                                    "USB Drive".into()
                                } else {
                                    volume_label
                                },
                                file_system: if file_system.is_empty() {
                                    "Unknown".into()
                                } else {
                                    file_system
                                },
                                total_bytes,
                                free_bytes,
                                is_read_only,
                                model: disk.model.as_deref().map(str::trim).map(str::to_string),
                                serial_number: disk
                                    .serial_number
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string),
                                pnp_device_id: disk.pnp_device_id.clone(),
                                vault_exists,
                                vault_path,
                                vault_size_bytes,
                                vault_status,
                            },
                        );
                    }
                }
            }
        }
    }

    // 2. Supplement with Win32 GetLogicalDrives + DRIVE_REMOVABLE for card readers / unmapped USB volumes.
    let bitmask = unsafe { GetLogicalDrives() };
    for letter in drive_letters_from_mask(bitmask) {
        if drives_by_letter.contains_key(&letter) || letter == "C:" {
            continue;
        }
        let root = format!("{letter}\\");
        let wide_root = to_wide_null(&root);
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide_root.as_ptr())) };
        if drive_type != DRIVE_REMOVABLE {
            continue;
        }

        let (label, fs, total_bytes, free_bytes, is_read_only) =
            query_volume_win32_metadata(&letter);
        let (vault_exists, vault_path, vault_size_bytes, vault_status) =
            inspect_drive_vault(&letter, is_read_only);

        drives_by_letter.insert(
            letter.clone(),
            UsbDriveInfo {
                drive_letter: letter,
                volume_label: if label.is_empty() {
                    "Removable Drive".into()
                } else {
                    label
                },
                file_system: if fs.is_empty() {
                    "Unknown".into()
                } else {
                    fs
                },
                total_bytes,
                free_bytes,
                is_read_only,
                model: None,
                serial_number: None,
                pnp_device_id: None,
                vault_exists,
                vault_path,
                vault_size_bytes,
                vault_status,
            },
        );
    }

    Ok(drives_by_letter.into_values().collect())
}

/// Checks whether `VeraCrypt.exe` and `VeraCrypt Format.exe` exist in standard Windows install paths.
#[tauri::command]
pub fn check_veracrypt_status() -> VeraCryptStatus {
    let (vc_exe, format_exe) = locate_veracrypt_binaries();
    let installed = vc_exe.is_some() && format_exe.is_some();

    let message = match (&vc_exe, &format_exe) {
        (Some(_), Some(_)) => {
            "VeraCrypt detected (VeraCrypt.exe and VeraCrypt Format.exe ready).".into()
        }
        (None, None) => {
            "VeraCrypt was not found in C:\\Program Files\\VeraCrypt or C:\\Program Files (x86)\\VeraCrypt. Install VeraCrypt to create, unlock, and lock encrypted USB containers."
                .into()
        }
        (None, Some(_)) => {
            "VeraCrypt.exe is missing from standard VeraCrypt installation folders.".into()
        }
        (Some(_), None) => {
            "VeraCrypt Format.exe is missing from standard VeraCrypt installation folders.".into()
        }
    };

    VeraCryptStatus {
        installed,
        veracrypt_exe: vc_exe.map(|p| p.to_string_lossy().into_owned()),
        veracrypt_format_exe: format_exe.map(|p| p.to_string_lossy().into_owned()),
        message,
    }
}

/// Returns whether the process currently runs with Windows Administrator privileges.
#[tauri::command]
pub fn get_privilege_status() -> PrivilegeStatus {
    let is_elevated = is_process_elevated();
    let message = if is_elevated {
        "Running with Administrator privileges.".into()
    } else {
        "Standard user mode: Administrator elevation is recommended for VeraCrypt volume operations."
            .into()
    };

    PrivilegeStatus {
        is_elevated,
        message,
    }
}

/// Lists connected Windows USB and removable drives along with VeraCrypt container status.
#[tauri::command]
pub fn list_usb_drives() -> Result<Vec<UsbDriveInfo>, String> {
    let _usb_node_count = count_present_usb_devices().unwrap_or(0);

    #[cfg(windows)]
    {
        collect_usb_drives_windows()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Returns available unused drive letters (for mounting) and active non-USB drive letters (for dismounting).
#[tauri::command]
pub fn get_mount_letters() -> MountLettersInfo {
    #[cfg(windows)]
    {
        let bitmask = unsafe { GetLogicalDrives() };
        let usb_letters: std::collections::HashSet<String> = collect_usb_drives_windows()
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.drive_letter)
            .collect();

        let mut available_letters = Vec::new();
        let mut mounted_letters = Vec::new();

        // Check E..=Z for mount targets / active virtual volumes (never touch A:, B:, C:).
        for bit in 4..26u32 {
            let ch = (b'A' + bit as u8) as char;
            let letter = format!("{ch}:");
            if (bitmask & (1 << bit)) == 0 {
                available_letters.push(letter);
            } else if !usb_letters.contains(&letter) {
                mounted_letters.push(letter);
            }
        }

        // Prefer high letters (Z:, Y:, X:...) first for mounting virtual vaults.
        available_letters.reverse();

        MountLettersInfo {
            available_letters,
            mounted_letters,
        }
    }
    #[cfg(not(windows))]
    {
        MountLettersInfo {
            available_letters: Vec::new(),
            mounted_letters: Vec::new(),
        }
    }
}

/// Validates elevation, USB drive, and PIN, then creates `USBGuardVault.hc` via `VeraCrypt Format.exe`.
#[tauri::command]
pub fn configure_drive_pin(
    drive_letter: String,
    pin: String,
    confirm_pin: String,
    container_size: Option<String>,
    filesystem: Option<String>,
) -> Result<DriveActionResult, String> {
    let normalized = normalize_drive_letter(&drive_letter)?;
    validate_pin(&pin, &confirm_pin)?;
    let (size_arg, size_bytes) =
        validate_container_size(container_size.as_deref().unwrap_or("512M"))?;
    let fs_arg = validate_filesystem(filesystem.as_deref().unwrap_or("NTFS"))?;

    if !is_process_elevated() {
        return Err(
            "Administrator privileges are required to create a VeraCrypt container on a USB drive."
                .into(),
        );
    }

    #[cfg(windows)]
    {
        let drives = collect_usb_drives_windows()?;
        let target = drives
            .into_iter()
            .find(|d| d.drive_letter == normalized)
            .ok_or_else(|| format!("Drive {normalized} is not a connected USB/removable drive."))?;

        if target.is_read_only {
            return Err(format!(
                "Drive {normalized} is mounted read-only and cannot store an encrypted vault."
            ));
        }

        if target.file_system.eq_ignore_ascii_case("FAT32") && size_bytes >= 4 * 1024 * 1024 * 1024 {
            return Err(format!(
                "Drive {normalized} is formatted as FAT32, which limits individual files to under 4 GB. Choose a smaller container size (such as 2G or 512M)."
            ));
        }

        if target.free_bytes > 0 && size_bytes > target.free_bytes {
            return Err(format!(
                "Not enough free space on {normalized} for a {size_arg} container."
            ));
        }

        let (_, format_exe) = locate_veracrypt_binaries();
        let format_exe = format_exe.ok_or_else(|| {
            "VeraCrypt Format.exe was not found in C:\\Program Files\\VeraCrypt or C:\\Program Files (x86)\\VeraCrypt."
                .to_string()
        })?;

        let container_path = format!("{normalized}\\{VAULT_FILE_NAME}");

        let output = Command::new(&format_exe)
            .args([
                "/create",
                &container_path,
                "/size",
                &size_arg,
                "/password",
                &pin,
                "/encryption",
                "AES",
                "/hash",
                "sha512",
                "/filesystem",
                fs_arg,
                "/silent",
                "/force",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute VeraCrypt Format.exe: {e}"))?;

        if output.status.success() && Path::new(&container_path).is_file() {
            Ok(DriveActionResult {
                drive_letter: normalized,
                success: true,
                message: format!(
                    "Created PIN-protected VeraCrypt vault at {container_path} ({size_arg}, AES + SHA-512, {fs_arg})."
                ),
            })
        } else {
            let raw_err = format!(
                "{} {}",
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout)
            );
            let sanitized = sanitize_secret_text(&raw_err, &pin);
            let code_info = output
                .status
                .code()
                .map_or_else(|| "terminated by signal".to_string(), |c| format!("exit code {c}"));
            if sanitized.is_empty() {
                Err(format!(
                    "VeraCrypt Format.exe failed to create {container_path} ({code_info})."
                ))
            } else {
                Err(format!(
                    "VeraCrypt Format.exe failed ({code_info}): {sanitized}"
                ))
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (size_arg, size_bytes, fs_arg);
        Err("VeraCrypt container creation is only supported on Windows.".into())
    }
}

/// Unlocks and mounts `USBGuardVault.hc` from `drive_letter` onto `mount_letter` via `VeraCrypt.exe`.
#[tauri::command]
pub fn unlock_usb_drive(
    drive_letter: String,
    mount_letter: String,
    pin: String,
) -> Result<DriveActionResult, String> {
    let normalized_usb = normalize_drive_letter(&drive_letter)?;
    let (mount_arg, mount_display) = normalize_mount_letter(&mount_letter)?;

    if pin.is_empty() {
        return Err("Enter your vault PIN or passphrase to unlock.".into());
    }
    if pin.chars().any(|c| c.is_control()) {
        return Err("PIN cannot contain control characters.".into());
    }

    if !is_process_elevated() {
        return Err(
            "Administrator privileges are required to mount a VeraCrypt USB container.".into(),
        );
    }

    #[cfg(windows)]
    {
        let drives = collect_usb_drives_windows()?;
        if !drives.iter().any(|d| d.drive_letter == normalized_usb) {
            return Err(format!(
                "Drive {normalized_usb} is not a connected USB/removable drive."
            ));
        }

        let container_path = format!("{normalized_usb}\\{VAULT_FILE_NAME}");
        if !Path::new(&container_path).is_file() {
            return Err(format!(
                "No VeraCrypt vault found at {container_path}. Create one first using Set Drive PIN."
            ));
        }

        let bitmask = unsafe { GetLogicalDrives() };
        if drive_letters_from_mask(bitmask).contains(&mount_display) {
            return Err(format!(
                "Mount letter {mount_display} is already in use. Choose an unused drive letter."
            ));
        }

        let (vc_exe, _) = locate_veracrypt_binaries();
        let vc_exe = vc_exe.ok_or_else(|| {
            "VeraCrypt.exe was not found in C:\\Program Files\\VeraCrypt or C:\\Program Files (x86)\\VeraCrypt."
                .to_string()
        })?;

        let output = Command::new(&vc_exe)
            .args([
                "/q",
                "/v",
                &container_path,
                "/l",
                &mount_arg,
                "/p",
                &pin,
                "/e",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute VeraCrypt.exe: {e}"))?;

        if output.status.success() {
            Ok(DriveActionResult {
                drive_letter: mount_display.clone(),
                success: true,
                message: format!(
                    "Unlocked {container_path} and mounted encrypted volume as {mount_display}."
                ),
            })
        } else {
            let raw_err = format!(
                "{} {}",
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout)
            );
            let sanitized = sanitize_secret_text(&raw_err, &pin);
            let code_info = output
                .status
                .code()
                .map_or_else(|| "terminated by signal".to_string(), |c| format!("exit code {c}"));
            if sanitized.is_empty() {
                Err(format!(
                    "Failed to unlock {container_path} on {mount_display} ({code_info}). Verify your PIN and try again."
                ))
            } else {
                Err(format!(
                    "VeraCrypt mount failed on {mount_display} ({code_info}): {sanitized}"
                ))
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (mount_arg, mount_display);
        Err("VeraCrypt container mounting is only supported on Windows.".into())
    }
}

/// Locks and dismounts a mounted VeraCrypt drive letter via `VeraCrypt.exe /q /d` (with `/f` fallback).
#[tauri::command]
pub fn lock_usb_drive(mount_letter: String) -> Result<DriveActionResult, String> {
    let (mount_arg, mount_display) = normalize_mount_letter(&mount_letter)?;

    if !is_process_elevated() {
        return Err(
            "Administrator privileges are required to dismount and lock a VeraCrypt volume.".into(),
        );
    }

    #[cfg(windows)]
    {
        let (vc_exe, _) = locate_veracrypt_binaries();
        let vc_exe = vc_exe.ok_or_else(|| {
            "VeraCrypt.exe was not found in C:\\Program Files\\VeraCrypt or C:\\Program Files (x86)\\VeraCrypt."
                .to_string()
        })?;

        let first = Command::new(&vc_exe)
            .args(["/q", "/d", &mount_arg])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute VeraCrypt.exe: {e}"))?;

        if first.status.success() {
            return Ok(DriveActionResult {
                drive_letter: mount_display.clone(),
                success: true,
                message: format!("Dismounted and locked VeraCrypt volume {mount_display}."),
            });
        }

        // Fall back to forced dismount if open handles kept the volume busy.
        let forced = Command::new(&vc_exe)
            .args(["/q", "/d", &mount_arg, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute VeraCrypt.exe forced dismount: {e}"))?;

        if forced.status.success() {
            Ok(DriveActionResult {
                drive_letter: mount_display.clone(),
                success: true,
                message: format!(
                    "Force-dismounted and locked VeraCrypt volume {mount_display}."
                ),
            })
        } else {
            let detail = format!(
                "{} {}",
                String::from_utf8_lossy(&forced.stderr),
                String::from_utf8_lossy(&forced.stdout)
            )
            .trim()
            .to_string();
            let code_info = forced
                .status
                .code()
                .map_or_else(|| "terminated by signal".to_string(), |c| format!("exit code {c}"));
            if detail.is_empty() {
                Err(format!(
                    "Failed to dismount {mount_display} via VeraCrypt.exe ({code_info})."
                ))
            } else {
                Err(format!(
                    "Failed to dismount {mount_display} ({code_info}): {detail}"
                ))
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (mount_arg, mount_display);
        Err("VeraCrypt dismounting is only supported on Windows.".into())
    }
}

/// Relaunches the application with Windows Administrator elevation via UAC (`runas`).
#[tauri::command]
pub fn relaunch_as_admin(
    app: tauri::AppHandle,
    state: tauri::State<'_, UsbMonitorState>,
) -> Result<(), String> {
    if is_process_elevated() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Failed to locate executable path: {e}"))?;
        let wide_exe = to_wide_null(&exe_path.to_string_lossy());
        let wide_dir = std::env::current_dir()
            .ok()
            .map(|p| to_wide_null(&p.to_string_lossy()));

        let mut exec_info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: w!("runas"),
            lpFile: PCWSTR(wide_exe.as_ptr()),
            lpDirectory: wide_dir
                .as_ref()
                .map_or(PCWSTR::null(), |buf| PCWSTR(buf.as_ptr())),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };

        unsafe {
            ShellExecuteExW(&mut exec_info).map_err(|err| {
                if err.code() == ERROR_CANCELLED.to_hresult() {
                    "Administrator elevation was cancelled at the UAC prompt.".to_string()
                } else {
                    format!("Failed to request Administrator elevation: {err}")
                }
            })?;
        }

        state.stop_flag.store(true, Ordering::Relaxed);
        let proc_handle_raw = exec_info.hProcess.0 as usize;

        // In debug (`tauri dev`), keep the parent process alive hidden until the elevated child
        // exits so `tauri dev` does not shut down the Vite dev server prematurely.
        #[cfg(debug_assertions)]
        {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.hide();
            }
            std::thread::spawn(move || {
                if proc_handle_raw != 0 {
                    let h = HANDLE(proc_handle_raw as *mut core::ffi::c_void);
                    unsafe {
                        let _ = WaitForSingleObject(h, INFINITE);
                        let _ = CloseHandle(h);
                    }
                }
                app.exit(0);
            });
        }

        #[cfg(not(debug_assertions))]
        {
            if proc_handle_raw != 0 {
                let h = HANDLE(proc_handle_raw as *mut core::ffi::c_void);
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
            app.exit(0);
        }

        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (app, state);
        Err("UAC elevation is only supported on Windows.".into())
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Locates Windows Defender's `MpCmdRun.exe` in standard Windows installation directories.
pub fn locate_mpcmdrun() -> Option<PathBuf> {
    let current_ver =
        PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Platform\CurrentVersion\MpCmdRun.exe");
    if current_ver.is_file() {
        return Some(current_ver);
    }

    let platform_root = Path::new(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
    if let Ok(entries) = std::fs::read_dir(platform_root) {
        let mut versioned: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("MpCmdRun.exe"))
            .filter(|p| p.is_file())
            .collect();
        versioned.sort();
        if let Some(latest) = versioned.pop() {
            return Some(latest);
        }
    }

    for candidate in [
        r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        r"C:\Program Files (x86)\Windows Defender\MpCmdRun.exe",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }

    None
}

/// Maps a Windows Defender threat signature name to a user-friendly threat category.
pub fn classify_threat_type(threat_name: &str) -> String {
    let lower = threat_name.to_ascii_lowercase();
    if lower.contains("trojan") {
        "Trojan".into()
    } else if lower.contains("worm") {
        "Worm".into()
    } else if lower.contains("spyware") || lower.contains("stealer") || lower.contains("keylogger") {
        "Spyware".into()
    } else if lower.contains("ransom") {
        "Ransomware".into()
    } else if lower.contains("backdoor") {
        "Backdoor".into()
    } else if lower.contains("vbs")
        || lower.contains("js/")
        || lower.contains("powershell")
        || lower.contains("ps1")
        || lower.contains("script")
        || lower.contains("autorun")
        || lower.contains("lnk")
        || lower.contains("bat")
    {
        "Suspicious script/autorun".into()
    } else if lower.contains("adware") || lower.contains("pua") {
        "Adware / PUA".into()
    } else if lower.contains("eicar") {
        "Test Malware (EICAR)".into()
    } else if let Some((prefix, _)) = threat_name.split_once(':') {
        let trimmed = prefix.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            "Malware".into()
        }
    } else {
        "Malware".into()
    }
}

/// Parses `MpCmdRun.exe` stdout/stderr and exit code into a structured [`DriveScanResult`].
pub fn parse_defender_output(
    drive_letter: &str,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> DriveScanResult {
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_ascii_lowercase();
    let scanner = "Windows Defender (MpCmdRun.exe)".to_string();
    let scanned_at_epoch_ms = current_epoch_ms();

    let mut detections: Vec<ThreatDetection> = Vec::new();
    let mut current_threat: Option<ThreatDetection> = None;

    for raw_line in combined.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some((key, val)) = line.split_once(':') {
            let key_norm = key.trim().to_ascii_lowercase();
            let val_clean = val.trim();

            if key_norm == "threat" && !val_clean.is_empty() {
                if let Some(prev) = current_threat.take() {
                    detections.push(prev);
                }
                current_threat = Some(ThreatDetection {
                    threat_name: val_clean.to_string(),
                    threat_type: classify_threat_type(val_clean),
                    affected_paths: Vec::new(),
                });
                continue;
            }

            if matches!(key_norm.as_str(), "file" | "containerfile" | "process" | "resource")
                && !val_clean.is_empty()
            {
                let path_str = val_clean.to_string();
                if let Some(active) = current_threat.as_mut() {
                    if !active.affected_paths.contains(&path_str) {
                        active.affected_paths.push(path_str);
                    }
                } else {
                    detections.push(ThreatDetection {
                        threat_name: "Detected Threat".into(),
                        threat_type: "Malware".into(),
                        affected_paths: vec![path_str],
                    });
                }
                continue;
            }
        }
    }

    if let Some(last) = current_threat.take() {
        detections.push(last);
    }

    let mentions_found_threats = lower.contains("found ")
        && lower.contains("threat")
        && !lower.contains("no threats");

    if !detections.is_empty() || (exit_code == Some(2) && mentions_found_threats) {
        if detections.is_empty() {
            detections.push(ThreatDetection {
                threat_name: "Unclassified Defender Detection".into(),
                threat_type: "Malware".into(),
                affected_paths: Vec::new(),
            });
        }

        let primary = &detections[0];
        let mut all_paths = Vec::new();
        for det in &detections {
            for p in &det.affected_paths {
                if !all_paths.contains(p) {
                    all_paths.push(p.clone());
                }
            }
        }

        let message = if all_paths.is_empty() {
            format!(
                "Threat detected on {drive_letter}: {} ({}).",
                primary.threat_name, primary.threat_type
            )
        } else {
            format!(
                "Threat detected on {drive_letter}: {} ({}) in {}.",
                primary.threat_name,
                primary.threat_type,
                all_paths.join(", ")
            )
        };

        return DriveScanResult {
            drive_letter: drive_letter.to_string(),
            status: ScanStatus::ThreatDetected,
            threat_name: Some(primary.threat_name.clone()),
            threat_type: Some(primary.threat_type.clone()),
            affected_paths: all_paths,
            detections,
            message,
            scanner,
            scanned_at_epoch_ms,
            scanned_files: 0,
            duration_ms: 0,
        };
    }

    if exit_code == Some(0) && (lower.contains("no threats") || !lower.contains("failed")) {
        return DriveScanResult {
            drive_letter: drive_letter.to_string(),
            status: ScanStatus::Clean,
            threat_name: None,
            threat_type: None,
            affected_paths: Vec::new(),
            detections: Vec::new(),
            message: format!("No threats detected on {drive_letter}."),
            scanner,
            scanned_at_epoch_ms,
            scanned_files: 0,
            duration_ms: 0,
        };
    }

    if lower.contains("0x8050800c")
        || lower.contains("0x80070422")
        || lower.contains("service isn't running")
        || lower.contains("antivirus is disabled")
        || lower.contains("real-time protection is turned off")
        || lower.contains("not enabled")
        || lower.contains("not running")
    {
        return DriveScanResult {
            drive_letter: drive_letter.to_string(),
            status: ScanStatus::ScanUnavailable,
            threat_name: None,
            threat_type: None,
            affected_paths: Vec::new(),
            detections: Vec::new(),
            message: format!(
                "Windows Defender service is disabled or unavailable while scanning {drive_letter}."
            ),
            scanner,
            scanned_at_epoch_ms,
            scanned_files: 0,
            duration_ms: 0,
        };
    }

    let detail = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let code_label = exit_code.map_or_else(|| "unknown exit".to_string(), |c| format!("exit code {c}"));

    DriveScanResult {
        drive_letter: drive_letter.to_string(),
        status: ScanStatus::Error,
        threat_name: None,
        threat_type: None,
        affected_paths: Vec::new(),
        detections: Vec::new(),
        message: if detail.is_empty() {
            format!("Defender scan on {drive_letter} failed ({code_label}).")
        } else {
            format!("Defender scan on {drive_letter} failed ({code_label}): {detail}")
        },
        scanner,
        scanned_at_epoch_ms,
        scanned_files: 0,
        duration_ms: 0,
    }
}

/// Counts accessible user files under `root` within bounded entry and wall-clock limits.
pub fn count_drive_files_bounded(root: &Path, max_files: u64, time_budget_ms: u64) -> u64 {
    let start = Instant::now();
    let mut stack = vec![root.to_path_buf()];
    let mut count = 0u64;

    while let Some(dir) = stack.pop() {
        if count >= max_files || start.elapsed().as_millis() as u64 >= time_budget_ms {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if count >= max_files || start.elapsed().as_millis() as u64 >= time_budget_ms {
                break;
            }
            let name = entry.file_name();
            let name_lower = name.to_string_lossy().to_ascii_lowercase();
            if name_lower == "system volume information" || name_lower == "$recycle.bin" {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                count += 1;
            }
        }
    }

    count
}

fn upsert_pending_prompt(prompts: &mut Vec<UsbDriveInfo>, drive: UsbDriveInfo) {
    if let Some(existing) = prompts
        .iter_mut()
        .find(|item| item.drive_letter == drive.drive_letter)
    {
        *existing = drive;
    } else {
        prompts.push(drive);
    }
}

fn remove_pending_prompt(prompts: &mut Vec<UsbDriveInfo>, drive_letter: &str) {
    prompts.retain(|item| item.drive_letter != drive_letter);
}

#[cfg(windows)]
fn run_defender_scan_internal(
    drive_letter: &str,
    disable_remediation: bool,
) -> Result<DriveScanResult, String> {
    let normalized = normalize_drive_letter(drive_letter)?;
    let drive_root = format!("{normalized}\\");

    if !Path::new(&drive_root).exists() {
        return Err(format!("Drive {normalized} is not accessible or not connected."));
    }

    let Some(mpcmdrun) = locate_mpcmdrun() else {
        return Ok(DriveScanResult {
            drive_letter: normalized,
            status: ScanStatus::ScanUnavailable,
            threat_name: None,
            threat_type: None,
            affected_paths: Vec::new(),
            detections: Vec::new(),
            message: "Windows Defender MpCmdRun.exe was not found on this system.".into(),
            scanner: "Windows Defender (MpCmdRun.exe)".into(),
            scanned_at_epoch_ms: current_epoch_ms(),
            scanned_files: 0,
            duration_ms: 0,
        });
    };

    let started = Instant::now();
    let scanned_files = count_drive_files_bounded(Path::new(&drive_root), 100_000, 1_500);

    let mut args = vec!["-Scan", "-ScanType", "3", "-File", &drive_root];
    if disable_remediation {
        args.push("-DisableRemediation");
    }

    let output = Command::new(&mpcmdrun)
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to execute MpCmdRun.exe for {normalized}: {e}"))?;

    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let mut result = parse_defender_output(&normalized, output.status.code(), &stdout, &stderr);
    result.scanned_files = scanned_files;
    result.duration_ms = duration_ms;
    Ok(result)
}

/// Runs a Windows Defender custom scan (`MpCmdRun.exe -Scan -ScanType 3 -File <drive_root> -DisableRemediation`) synchronously.
pub fn scan_drive_blocking(drive_letter: &str) -> Result<DriveScanResult, String> {
    #[cfg(windows)]
    {
        run_defender_scan_internal(drive_letter, true)
    }

    #[cfg(not(windows))]
    {
        let normalized = normalize_drive_letter(drive_letter)?;
        Ok(DriveScanResult {
            drive_letter: normalized,
            status: ScanStatus::ScanUnavailable,
            threat_name: None,
            threat_type: None,
            affected_paths: Vec::new(),
            detections: Vec::new(),
            message: "Windows Defender scanning is only supported on Windows.".into(),
            scanner: "Windows Defender (MpCmdRun.exe)".into(),
            scanned_at_epoch_ms: current_epoch_ms(),
            scanned_files: 0,
            duration_ms: 0,
        })
    }
}

/// Runs Windows Defender with active remediation to quarantine detected threats, then re-verifies the drive.
pub fn remediate_drive_blocking(drive_letter: &str) -> Result<DriveScanResult, String> {
    #[cfg(windows)]
    {
        let _remediate = run_defender_scan_internal(drive_letter, false)?;
        run_defender_scan_internal(drive_letter, true)
    }

    #[cfg(not(windows))]
    {
        scan_drive_blocking(drive_letter)
    }
}

#[cfg(windows)]
fn record_and_emit_scan_result(
    app: &tauri::AppHandle,
    state: &UsbMonitorState,
    result: &DriveScanResult,
) {
    if let Ok(mut map) = state.results.lock() {
        map.insert(result.drive_letter.clone(), result.clone());
    }
    if result.status == ScanStatus::ThreatDetected {
        if let Ok(mut dismissed) = state.dismissed_alerts.lock() {
            dismissed.remove(&result.drive_letter);
        }
        let _ = app.emit("usb-threat-detected", result);
    }
    let _ = app.emit("usb-scan-completed", result);
}

/// Starts a background Windows USB arrival/removal watcher that prompts the user before scanning new drives.
pub fn start_usb_monitor(app: tauri::AppHandle, state: UsbMonitorState) {
    #[cfg(windows)]
    std::thread::spawn(move || {
        let mut prev_bitmask: Option<u32> = None;
        let mut known_drives: HashSet<String> = HashSet::new();

        while !state.stop_flag.load(Ordering::Relaxed) {
            let bitmask = unsafe { GetLogicalDrives() };
            if prev_bitmask != Some(bitmask) {
                prev_bitmask = Some(bitmask);

                if let Ok(drives) = collect_usb_drives_windows() {
                    let current_letters: HashSet<String> =
                        drives.iter().map(|d| d.drive_letter.clone()).collect();

                    // Remove cached state & pending prompts for unplugged USB drives.
                    let removed: Vec<String> =
                        known_drives.difference(&current_letters).cloned().collect();
                    if !removed.is_empty() {
                        if let Ok(mut map) = state.results.lock() {
                            for letter in &removed {
                                map.remove(letter);
                            }
                        }
                        if let Ok(mut dismissed) = state.dismissed_alerts.lock() {
                            for letter in &removed {
                                dismissed.remove(letter);
                            }
                        }
                        if let Ok(mut prompts) = state.pending_prompts.lock() {
                            for letter in &removed {
                                remove_pending_prompt(&mut prompts, letter);
                            }
                        }
                    }

                    // Queue user confirmation prompt for each newly inserted USB pendrive.
                    let newly_connected: Vec<String> =
                        current_letters.difference(&known_drives).cloned().collect();
                    known_drives = current_letters;

                    let _ = app.emit("usb-drives-changed", &drives);

                    if !newly_connected.is_empty() {
                        let new_set: HashSet<&str> =
                            newly_connected.iter().map(String::as_str).collect();
                        let newly_inserted_drives: Vec<UsbDriveInfo> = drives
                            .into_iter()
                            .filter(|d| new_set.contains(d.drive_letter.as_str()))
                            .collect();

                        if !newly_inserted_drives.is_empty() {
                            if let Ok(mut prompts) = state.pending_prompts.lock() {
                                for drive in &newly_inserted_drives {
                                    upsert_pending_prompt(&mut prompts, drive.clone());
                                }
                            }
                            let _ = app.emit("usb-scan-prompt", &newly_inserted_drives);
                        }
                    }
                }
            }

            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    });

    #[cfg(not(windows))]
    {
        let _ = (app, state);
    }
}

async fn run_drive_scan_command(
    app: tauri::AppHandle,
    state: UsbMonitorState,
    drive_letter: String,
    remediate: bool,
) -> Result<DriveScanResult, String> {
    let normalized = normalize_drive_letter(&drive_letter)?;

    if let Ok(mut prompts) = state.pending_prompts.lock() {
        remove_pending_prompt(&mut prompts, &normalized);
    }

    {
        let mut scanning = state
            .scanning
            .lock()
            .map_err(|_| "USB scanner state lock poisoned.".to_string())?;
        if !scanning.insert(normalized.clone()) {
            return Err(format!("A scan is already running for {normalized}."));
        }
    }

    #[cfg(windows)]
    let _ = app.emit(
        "usb-scan-started",
        ScanStartedPayload {
            drive_letter: normalized.clone(),
        },
    );

    let drive_for_scan = normalized.clone();
    let scan_join = tauri::async_runtime::spawn_blocking(move || {
        if remediate {
            remediate_drive_blocking(&drive_for_scan)
        } else {
            scan_drive_blocking(&drive_for_scan)
        }
    })
    .await
    .map_err(|e| format!("Background scan task failed: {e}"));

    if let Ok(mut scanning) = state.scanning.lock() {
        scanning.remove(&normalized);
    }

    let result = scan_join??;

    #[cfg(windows)]
    record_and_emit_scan_result(&app, &state, &result);

    #[cfg(not(windows))]
    let _ = app;

    Ok(result)
}

/// Manually scans (or re-scans) a connected USB drive letter without blocking the UI thread.
#[tauri::command]
pub async fn scan_usb_drive(
    app: tauri::AppHandle,
    state: tauri::State<'_, UsbMonitorState>,
    drive_letter: String,
) -> Result<DriveScanResult, String> {
    run_drive_scan_command(app, state.inner().clone(), drive_letter, false).await
}

/// Quarantines detected threats on `drive_letter` using Windows Defender and runs a verification scan.
#[tauri::command]
pub async fn remediate_usb_threats(
    app: tauri::AppHandle,
    state: tauri::State<'_, UsbMonitorState>,
    drive_letter: String,
) -> Result<DriveScanResult, String> {
    run_drive_scan_command(app, state.inner().clone(), drive_letter, true).await
}

/// Returns pending USB insertion prompts waiting for user confirmation to scan or skip.
#[tauri::command]
pub fn get_pending_scan_prompts(state: tauri::State<'_, UsbMonitorState>) -> Vec<UsbDriveInfo> {
    state
        .pending_prompts
        .lock()
        .map(|p| p.clone())
        .unwrap_or_default()
}

/// Dismisses a pending USB scan prompt when the user skips scanning or starts manually.
#[tauri::command]
pub fn dismiss_scan_prompt(
    state: tauri::State<'_, UsbMonitorState>,
    drive_letter: String,
) -> Result<(), String> {
    let normalized = normalize_drive_letter(&drive_letter)?;
    let mut prompts = state
        .pending_prompts
        .lock()
        .map_err(|_| "Scan prompt lock poisoned.".to_string())?;
    remove_pending_prompt(&mut prompts, &normalized);
    Ok(())
}

/// Returns cached Defender scan results keyed by drive letter (`"D:"`).
#[tauri::command]
pub fn get_drive_scan_results(
    state: tauri::State<'_, UsbMonitorState>,
) -> HashMap<String, DriveScanResult> {
    state
        .results
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default()
}

/// Returns drive letters currently being scanned in the background.
#[tauri::command]
pub fn get_scanning_drives(state: tauri::State<'_, UsbMonitorState>) -> Vec<String> {
    state
        .scanning
        .lock()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

/// Marks a threat alert banner for `drive_letter` as acknowledged/dismissed.
#[tauri::command]
pub fn dismiss_threat_alert(
    state: tauri::State<'_, UsbMonitorState>,
    drive_letter: String,
) -> Result<(), String> {
    let normalized = normalize_drive_letter(&drive_letter)?;
    let mut dismissed = state
        .dismissed_alerts
        .lock()
        .map_err(|_| "Alert state lock poisoned.".to_string())?;
    dismissed.insert(normalized);
    Ok(())
}

/// Returns drive letters whose threat alerts have been acknowledged/dismissed.
#[tauri::command]
pub fn get_dismissed_alerts(state: tauri::State<'_, UsbMonitorState>) -> Vec<String> {
    state
        .dismissed_alerts
        .lock()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_drive_letters() {
        assert_eq!(normalize_drive_letter("e").unwrap(), "E:");
        assert_eq!(normalize_drive_letter("e:").unwrap(), "E:");
        assert_eq!(normalize_drive_letter("F:\\").unwrap(), "F:");
    }

    #[test]
    fn rejects_system_drive_and_invalid_inputs() {
        assert!(normalize_drive_letter("C:").is_err());
        assert!(normalize_drive_letter("c:\\").is_err());
        assert!(normalize_drive_letter("").is_err());
        assert!(normalize_drive_letter("12:").is_err());
    }

    #[test]
    fn normalizes_mount_letters_for_veracrypt() {
        assert_eq!(
            normalize_mount_letter("z:").unwrap(),
            ("Z".into(), "Z:".into())
        );
        assert_eq!(
            normalize_mount_letter("m").unwrap(),
            ("M".into(), "M:".into())
        );
        assert!(normalize_mount_letter("A:").is_err());
        assert!(normalize_mount_letter("B:").is_err());
        assert!(normalize_mount_letter("C:").is_err());
    }

    #[test]
    fn validates_pin_rules() {
        assert!(validate_pin("123456", "123456").is_ok());
        assert!(validate_pin("12345", "12345").is_err());
        assert!(validate_pin("123456", "654321").is_err());
        assert!(validate_pin("", "").is_err());
        assert!(validate_pin("123\n456", "123\n456").is_err());
    }

    #[test]
    fn validates_container_sizes_and_filesystems() {
        assert_eq!(
            validate_container_size("512m").unwrap(),
            ("512M".into(), 512 * 1024 * 1024)
        );
        assert_eq!(
            validate_container_size("2G").unwrap(),
            ("2G".into(), 2 * 1024 * 1024 * 1024)
        );
        assert!(validate_container_size("0M").is_err());
        assert!(validate_container_size("5M").is_err());
        assert!(validate_container_size("1T").is_err());

        assert_eq!(validate_filesystem("ntfs").unwrap(), "NTFS");
        assert_eq!(validate_filesystem("fat").unwrap(), "FAT");
        assert_eq!(validate_filesystem("exfat").unwrap(), "ExFAT");
        assert!(validate_filesystem("ext4").is_err());
    }

    #[test]
    fn sanitizes_pin_from_error_output() {
        let cleaned = sanitize_secret_text("bad arg /password mySecret99 failed", "mySecret99");
        assert!(!cleaned.contains("mySecret99"));
        assert!(cleaned.contains("[REDACTED]"));
    }

    #[test]
    fn decodes_volume_unitmask() {
        // Bit 4 = E:, Bit 5 = F:
        let drives = drive_letters_from_mask((1 << 4) | (1 << 5));
        assert_eq!(drives, vec!["E:", "F:"]);
    }

    #[test]
    fn checks_veracrypt_status_without_panicking() {
        let status = check_veracrypt_status();
        assert!(!status.message.is_empty());
    }

    #[test]
    fn parses_clean_defender_scan_output() {
        let out = "Scan starting...\nScan finished.\nScanning D:\\ found no threats.\n";
        let res = parse_defender_output("D:", Some(0), out, "");
        assert_eq!(res.status, ScanStatus::Clean);
        assert!(res.detections.is_empty());
        assert!(res.affected_paths.is_empty());
    }

    #[test]
    fn parses_threat_detections_and_types() {
        let out = r#"
Scan starting...
Scan finished.
Scanning E:\ found 2 threats.

<===========================LIST OF DETECTED THREATS==========================>
----------------------------- Threat information ------------------------------
Threat                  : Trojan:Win32/Wacatac.B!ml
Resources               : 1 total
    file                : E:\dropper.exe
-------------------------------------------------------------------------------
Threat                  : VBS/Autorun.gen!A
Resources               : 1 total
    file                : E:\autorun.vbs
-------------------------------------------------------------------------------
"#;
        let res = parse_defender_output("E:", Some(2), out, "");
        assert_eq!(res.status, ScanStatus::ThreatDetected);
        assert_eq!(res.threat_name.as_deref(), Some("Trojan:Win32/Wacatac.B!ml"));
        assert_eq!(res.threat_type.as_deref(), Some("Trojan"));
        assert_eq!(
            res.affected_paths,
            vec!["E:\\dropper.exe", "E:\\autorun.vbs"]
        );
        assert_eq!(res.detections.len(), 2);
        assert_eq!(res.detections[1].threat_type, "Suspicious script/autorun");
    }

    #[test]
    fn parses_defender_disabled_and_errors_safely() {
        let disabled = parse_defender_output(
            "D:",
            Some(2),
            "ERROR: Antivirus is disabled (0x8050800c)",
            "",
        );
        assert_eq!(disabled.status, ScanStatus::ScanUnavailable);

        let err = parse_defender_output("D:", Some(-1), "", "Unexpected scan failure");
        assert_eq!(err.status, ScanStatus::Error);
    }

    #[test]
    fn counts_usb_devices_without_error() {
        let result = count_present_usb_devices();
        if let Err(ref err) = result {
            eprintln!("count_present_usb_devices failed: {err}");
        }
        assert!(result.is_ok(), "count_present_usb_devices failed: {result:?}");
    }

    #[test]
    fn manages_pending_scan_prompts_without_duplicates() {
        let mut prompts = Vec::new();
        let drive_e = UsbDriveInfo {
            drive_letter: "E:".into(),
            volume_label: "USB".into(),
            file_system: "FAT32".into(),
            total_bytes: 1024,
            free_bytes: 512,
            is_read_only: false,
            model: None,
            serial_number: None,
            pnp_device_id: None,
            vault_exists: false,
            vault_path: "E:\\USBGuardVault.hc".into(),
            vault_size_bytes: None,
            vault_status: "No Vault".into(),
        };
        let mut drive_e_updated = drive_e.clone();
        drive_e_updated.volume_label = "MY_USB".into();

        upsert_pending_prompt(&mut prompts, drive_e);
        upsert_pending_prompt(&mut prompts, drive_e_updated);
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].volume_label, "MY_USB");

        remove_pending_prompt(&mut prompts, "E:");
        assert!(prompts.is_empty());
    }

    #[test]
    fn counts_bounded_files_on_temp_directory() {
        let base = std::env::temp_dir().join("usb_guard_count_test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::create_dir_all(base.join("System Volume Information")).unwrap();
        std::fs::write(base.join("a.txt"), b"ok").unwrap();
        std::fs::write(base.join("sub").join("b.txt"), b"ok").unwrap();
        std::fs::write(base.join("System Volume Information").join("sys.dat"), b"skip").unwrap();

        let count = count_drive_files_bounded(&base, 100, 1000);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(count, 2);
    }
}
