//! On Windows the binary carries the icon and the name Explorer shows for it.

fn main() {
    println!("cargo:rerun-if-changed=resources/caarea.ico");
    #[cfg(windows)]
    if std::path::Path::new("resources/caarea.ico").exists() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("resources/caarea.ico");
        res.set("ProductName", "caarea");
        res.set("FileDescription", "caarea: the timeline of what ran on a machine");
        if let Err(e) = res.compile() {
            println!("cargo:warning=the icon was not set: {e}");
        }
    }
}
