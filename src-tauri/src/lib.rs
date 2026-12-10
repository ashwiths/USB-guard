pub mod usb;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let monitor_state = usb::UsbMonitorState::default();

    tauri::Builder::default()
        .manage(monitor_state.clone())
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            usb::start_usb_monitor(app.handle().clone(), monitor_state.clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            usb::check_veracrypt_status,
            usb::get_privilege_status,
            usb::list_usb_drives,
            usb::get_mount_letters,
            usb::configure_drive_pin,
            usb::unlock_usb_drive,
            usb::lock_usb_drive,
            usb::relaunch_as_admin,
            usb::scan_usb_drive,
            usb::remediate_usb_threats,
            usb::get_pending_scan_prompts,
            usb::dismiss_scan_prompt,
            usb::get_drive_scan_results,
            usb::get_scanning_drives,
            usb::dismiss_threat_alert,
            usb::get_dismissed_alerts,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
