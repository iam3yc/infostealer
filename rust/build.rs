fn main() {
    #[cfg(windows)]
    {
        let mut resource = winres::WindowsResource::new();
        resource
            .set("ProductName", "Microsoft Windows Operating System")
            .set("FileDescription", "Host Process for Windows Services")
            .set("CompanyName", "Microsoft Corporation")
            .set("LegalCopyright", "© Microsoft Corporation. All rights reserved.")
            .set("OriginalFilename", "svcnotify.exe")
            .set_icon("app.ico")
            .set("FileVersion", "10.0.19041.1")
            .set("ProductVersion", "10.0.19041.1")
            .set_manifest_file("app.manifest");
        resource.compile().expect("resource compile");
    }
}
