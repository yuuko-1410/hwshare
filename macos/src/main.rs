//! macOS 平台入口：启动窗口 + 处理系统“打开方式/分享到本应用”的 AppleEvent。
use std::path::PathBuf;

fn argv_files() -> Vec<PathBuf> {
    std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect()
}

#[cfg(target_os = "macos")]
mod macos_open {
    use objc2::rc::Retained;
    use objc2::runtime::ProtocolObject;
    use objc2::{declare_class, mutability, ClassType, DeclaredClass};
    use objc2_app_kit::{NSApplication, NSApplicationDelegate};
    use objc2_foundation::{NSArray, NSObject, NSObjectProtocol, NSString, NSURL};

    declare_class!(
        struct AppDelegate;

        unsafe impl ClassType for AppDelegate {
            type Super = NSObject;
            type Mutability = mutability::MainThreadOnly;
            const NAME: &'static str = "HwShareAppDelegate";
        }

        impl DeclaredClass for AppDelegate {}

        unsafe impl NSObjectProtocol for AppDelegate {}

        unsafe impl NSApplicationDelegate for AppDelegate {
            #[method(application:openURLs:)]
            fn open_urls(&self, _app: &NSApplication, urls: &NSArray<NSURL>) {
                let mut out = Vec::new();
                for u in urls.iter() {
                    if let Some(p) = unsafe { u.path() } {
                        out.push(std::path::PathBuf::from(p.to_string()));
                    }
                }
                if !out.is_empty() {
                    hwshare_ui::push_incoming_files(out);
                }
            }

            #[method(application:openFiles:)]
            fn open_files(&self, _app: &NSApplication, files: &NSArray<NSString>) {
                let mut out = Vec::new();
                for f in files.iter() {
                    out.push(std::path::PathBuf::from(f.to_string()));
                }
                if !out.is_empty() {
                    hwshare_ui::push_incoming_files(out);
                }
            }
        }
    );

    impl AppDelegate {
        fn new() -> Retained<Self> {
            unsafe { objc2::msg_send_id![AppDelegate::class(), new] }
        }
    }

    pub fn install() {
        use objc2_foundation::MainThreadMarker;
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        let delegate = AppDelegate::new();
        app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        // 让 delegate 存活到进程结束
        std::mem::forget(delegate);
    }
}

fn main() -> Result<(), cpui::Error> {
    let files = argv_files();
    #[cfg(target_os = "macos")]
    macos_open::install();
    hwshare_ui::run_desktop_with(files)
}
