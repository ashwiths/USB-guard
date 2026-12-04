fn main() {
    #[cfg(windows)]
    {
        // Request Administrator elevation (UAC) in release executables so BitLocker / manage-bde
        // and VeraCrypt operations have elevated privileges. Keep `asInvoker` for debug/dev/test
        // builds because `cargo run` / `tauri dev` launch binaries via CreateProcess and fail
        // with os error 740 when `requireAdministrator` is set from a non-elevated terminal.
        println!("cargo:rerun-if-env-changed=PROFILE");
        println!("cargo:rerun-if-changed=icons/icon.ico");
        let execution_level = if std::env::var("PROFILE").as_deref() == Ok("release") {
            "requireAdministrator"
        } else {
            "asInvoker"
        };

        let manifest = format!(
            r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{execution_level}" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#
        );

        let windows = tauri_build::WindowsAttributes::new()
            .window_icon_path("icons/icon.ico")
            .app_manifest(manifest);
        let attrs = tauri_build::Attributes::new().windows_attributes(windows);
        tauri_build::try_build(attrs).expect("failed to run tauri-build");
    }

    #[cfg(not(windows))]
    {
        tauri_build::build();
    }
}
