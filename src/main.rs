use caarea::run;

/// True when the console this process has is its own (a double click made it, not a shell),
/// and lets it go: the window needs none.
#[cfg(all(feature = "ui", windows))]
fn own_console() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn FreeConsole() -> i32;
    }
    let mut ids = [0u32; 4];
    let n = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
    if n <= 1 {
        unsafe {
            FreeConsole();
        }
        return true;
    }
    false
}

fn main() {
    // A double click: no arguments and a console of its own. The window opens.
    #[cfg(all(feature = "ui", windows))]
    if std::env::args_os().len() == 1 && own_console() {
        if let Err(e) = caarea::ui::run(Default::default()) {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
        return;
    }
    // The window asked for by a shortcut or by another program (`--ui` and no shell behind):
    // the console Windows made for this process is its own, and is let go as well. From a
    // shell the console is the shell's and stays, with what the run says.
    #[cfg(all(feature = "ui", windows))]
    if std::env::args_os().any(|a| a == "--ui") {
        own_console();
    }
    if let Err(e) = run() {
        caarea::progress::emit("error", serde_json::json!({"message": e.to_string()}));
        eprintln!("Error: {}", e);
        // an option that could not be honoured: 2, as a command line that could not be read
        std::process::exit(if e.downcast_ref::<caarea::cli::ArgError>().is_some() { 2 } else { 1 });
    }
}
