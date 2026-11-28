#![allow(unsafe_code)]

#[cfg(target_os = "macos")]
use std::cell::RefCell;
#[cfg(target_os = "macos")]
use std::ffi::c_void;
#[cfg(target_os = "macos")]
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use antropic_broker::WindowRole;
#[cfg(target_os = "macos")]
use block2::{DynBlock, RcBlock};
#[cfg(target_os = "macos")]
use objc2::ffi::{OBJC_ASSOCIATION_RETAIN_NONATOMIC, objc_setAssociatedObject};
#[cfg(target_os = "macos")]
use objc2::rc::Retained;
#[cfg(target_os = "macos")]
use objc2::runtime::{AnyObject, NSObject, ProtocolObject};
#[cfg(target_os = "macos")]
use objc2::{DeclaredClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
#[cfg(target_os = "macos")]
use objc2_app_kit::NSApplication;
#[cfg(target_os = "macos")]
use objc2_foundation::{
    NSDate, NSDefaultRunLoopMode, NSError, NSObjectProtocol, NSRunLoop, NSSet, NSString, NSUUID,
};
#[cfg(target_os = "macos")]
use objc2_web_kit::{
    WKContentRuleList, WKContentRuleListStore, WKDownload, WKNavigation, WKNavigationAction,
    WKNavigationActionPolicy, WKNavigationDelegate, WKNavigationResponse,
    WKNavigationResponsePolicy, WKWebView, WKWebViewConfiguration, WKWebsiteDataStore,
};

#[cfg(target_os = "macos")]
use crate::isolation::is_allowed_navigation;

const GUEST_CONTENT_RULE_LIST_JSON: &str = r#"[
  {
    "trigger": {
      "url-filter": "^http://.*"
    },
    "action": {
      "type": "block"
    }
  },
  {
    "trigger": {
      "url-filter": "^https://.*"
    },
    "action": {
      "type": "block"
    }
  },
  {
    "trigger": {
      "url-filter": "^ws://.*"
    },
    "action": {
      "type": "block"
    }
  },
  {
    "trigger": {
      "url-filter": "^wss://.*"
    },
    "action": {
      "type": "block"
    }
  }
]"#;

const RULE_LIST_IDENTIFIER: &str = "com.antropic.guest.egress.block.v1";

#[cfg(target_os = "macos")]
static NAV_DELEGATE_ASSOC_KEY: u8 = 0;

#[cfg(target_os = "macos")]
struct AntropicNavigationDelegateIvars {
    role: WindowRole,
    expected_origin: String,
    external_nav_blocked: Arc<AtomicBool>,
    original: Option<Retained<ProtocolObject<dyn WKNavigationDelegate>>>,
}

#[cfg(target_os = "macos")]
define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = AntropicNavigationDelegateIvars]
    struct AntropicNavigationDelegate;

    unsafe impl NSObjectProtocol for AntropicNavigationDelegate {}

    unsafe impl WKNavigationDelegate for AntropicNavigationDelegate {
        #[unsafe(method(webView:decidePolicyForNavigationAction:decisionHandler:))]
        fn navigation_policy(
            &self,
            web_view: &WKWebView,
            navigation_action: &WKNavigationAction,
            decision_handler: &DynBlock<dyn Fn(WKNavigationActionPolicy)>,
        ) {
            let ivars = self.ivars();
            let url_str = unsafe {
                navigation_action
                    .request()
                    .URL()
                    .and_then(|u| u.absoluteString())
                    .map(|s| s.to_string())
            };
            let allowed = url_str
                .as_deref()
                .and_then(|s| tauri::Url::parse(s).ok())
                .is_some_and(|u| is_allowed_navigation(ivars.role, &ivars.expected_origin, &u));

            if !allowed {
                ivars.external_nav_blocked.store(true, Ordering::SeqCst);
                decision_handler.call((WKNavigationActionPolicy::Cancel,));
                return;
            }

            if let Some(ref orig) = ivars.original {
                let fwd = orig.respondsToSelector(
                    sel!(webView:decidePolicyForNavigationAction:decisionHandler:),
                );
                if fwd {
                    unsafe {
                        orig.webView_decidePolicyForNavigationAction_decisionHandler(
                            web_view,
                            navigation_action,
                            decision_handler,
                        );
                    }
                    return;
                }
            }
            decision_handler.call((WKNavigationActionPolicy::Allow,));
        }

        #[unsafe(method(webView:decidePolicyForNavigationResponse:decisionHandler:))]
        fn navigation_policy_response(
            &self,
            web_view: &WKWebView,
            navigation_response: &WKNavigationResponse,
            decision_handler: &DynBlock<dyn Fn(WKNavigationResponsePolicy)>,
        ) {
            let ivars = self.ivars();
            let url_str = unsafe {
                navigation_response
                    .response()
                    .URL()
                    .and_then(|u| u.absoluteString())
                    .map(|s| s.to_string())
            };
            let allowed = url_str
                .as_deref()
                .and_then(|s| tauri::Url::parse(s).ok())
                .is_some_and(|u| is_allowed_navigation(ivars.role, &ivars.expected_origin, &u));

            if !allowed {
                decision_handler.call((WKNavigationResponsePolicy::Cancel,));
                return;
            }

            if let Some(ref orig) = ivars.original {
                let fwd = orig.respondsToSelector(
                    sel!(webView:decidePolicyForNavigationResponse:decisionHandler:),
                );
                if fwd {
                    unsafe {
                        orig.webView_decidePolicyForNavigationResponse_decisionHandler(
                            web_view,
                            navigation_response,
                            decision_handler,
                        );
                    }
                    return;
                }
            }
            decision_handler.call((WKNavigationResponsePolicy::Allow,));
        }

        #[unsafe(method(webView:didCommitNavigation:))]
        fn did_commit_navigation(&self, web_view: &WKWebView, navigation: Option<&WKNavigation>) {
            if let Some(ref orig) = self.ivars().original
                && orig.respondsToSelector(sel!(webView:didCommitNavigation:))
            {
                unsafe {
                    orig.webView_didCommitNavigation(web_view, navigation);
                }
            }
        }

        #[unsafe(method(webView:didFinishNavigation:))]
        fn did_finish_navigation(&self, web_view: &WKWebView, navigation: Option<&WKNavigation>) {
            if let Some(ref orig) = self.ivars().original
                && orig.respondsToSelector(sel!(webView:didFinishNavigation:))
            {
                unsafe {
                    orig.webView_didFinishNavigation(web_view, navigation);
                }
            }
        }

        #[unsafe(method(webView:navigationAction:didBecomeDownload:))]
        fn navigation_download_action(
            &self,
            web_view: &WKWebView,
            navigation_action: &WKNavigationAction,
            download: &WKDownload,
        ) {
            if let Some(ref orig) = self.ivars().original
                && orig.respondsToSelector(sel!(webView:navigationAction:didBecomeDownload:))
            {
                unsafe {
                    orig.webView_navigationAction_didBecomeDownload(
                        web_view,
                        navigation_action,
                        download,
                    );
                }
            }
        }

        #[unsafe(method(webView:navigationResponse:didBecomeDownload:))]
        fn navigation_download_response(
            &self,
            web_view: &WKWebView,
            navigation_response: &WKNavigationResponse,
            download: &WKDownload,
        ) {
            if let Some(ref orig) = self.ivars().original
                && orig.respondsToSelector(sel!(webView:navigationResponse:didBecomeDownload:))
            {
                unsafe {
                    orig.webView_navigationResponse_didBecomeDownload(
                        web_view,
                        navigation_response,
                        download,
                    );
                }
            }
        }

        #[unsafe(method(webViewWebContentProcessDidTerminate:))]
        fn web_content_process_did_terminate(&self, web_view: &WKWebView) {
            if let Some(ref orig) = self.ivars().original
                && orig.respondsToSelector(sel!(webViewWebContentProcessDidTerminate:))
            {
                unsafe {
                    orig.webViewWebContentProcessDidTerminate(web_view);
                }
            }
        }
    }
);

#[cfg(target_os = "macos")]
impl AntropicNavigationDelegate {
    fn new(
        mtm: MainThreadMarker,
        role: WindowRole,
        expected_origin: String,
        external_nav_blocked: Arc<AtomicBool>,
        original: Option<Retained<ProtocolObject<dyn WKNavigationDelegate>>>,
    ) -> Retained<Self> {
        let this =
            mtm.alloc::<AntropicNavigationDelegate>()
                .set_ivars(AntropicNavigationDelegateIvars {
                    role,
                    expected_origin,
                    external_nav_blocked,
                    original,
                });
        unsafe { msg_send![super(this), init] }
    }
}

#[cfg(target_os = "macos")]
pub fn build_isolated_webview_configuration(
    store_id: [u8; 16],
    blocker_error: &Arc<Mutex<Option<String>>>,
) -> Result<Retained<WKWebViewConfiguration>, String> {
    let Some(mtm) = MainThreadMarker::new() else {
        let msg = "build_isolated_webview_configuration must run on the main thread".to_owned();
        record_blocker_error(blocker_error, msg.clone());
        return Err(msg);
    };

    // SAFETY: `mtm` proves main-thread execution.
    let config = unsafe { WKWebViewConfiguration::new(mtm) };
    let identifier = NSUUID::from_bytes(store_id);
    // SAFETY: `mtm` proves main-thread execution; `identifier` is a valid non-zero UUID.
    let data_store = unsafe { WKWebsiteDataStore::dataStoreForIdentifier(&identifier, mtm) };
    unsafe { config.setWebsiteDataStore(&data_store) };

    let mut loads_configured = false;
    if config.respondsToSelector(sel!(_setLoadsFromNetwork:)) {
        unsafe {
            let (): () = msg_send![&*config, _setLoadsFromNetwork: false];
        }
        loads_configured = true;
    } else if config.respondsToSelector(sel!(setLoadsFromNetwork:)) {
        unsafe {
            let (): () = msg_send![&*config, setLoadsFromNetwork: false];
        }
        loads_configured = true;
    }

    let mut hosts_configured = false;
    let empty_hosts = NSSet::<NSString>::new();
    if config.respondsToSelector(sel!(_setAllowedNetworkHosts:)) {
        unsafe {
            let (): () = msg_send![&*config, _setAllowedNetworkHosts: &*empty_hosts];
        }
        hosts_configured = true;
    } else if config.respondsToSelector(sel!(setAllowedNetworkHosts:)) {
        unsafe {
            let (): () = msg_send![&*config, setAllowedNetworkHosts: &*empty_hosts];
        }
        hosts_configured = true;
    }

    if !loads_configured && !hosts_configured {
        let msg = "WKWebViewConfiguration does not support loadsFromNetwork or allowedNetworkHosts lockdown".to_owned();
        record_blocker_error(blocker_error, msg.clone());
        return Err(msg);
    }

    if config.respondsToSelector(sel!(_loadsFromNetwork)) {
        let loads_from_net: bool = unsafe { msg_send![&*config, _loadsFromNetwork] };
        if loads_from_net {
            let msg =
                "WKWebViewConfiguration._loadsFromNetwork remained true after lockdown".to_owned();
            record_blocker_error(blocker_error, msg.clone());
            return Err(msg);
        }
    } else if config.respondsToSelector(sel!(loadsFromNetwork)) {
        let loads_from_net: bool = unsafe { msg_send![&*config, loadsFromNetwork] };
        if loads_from_net {
            let msg =
                "WKWebViewConfiguration.loadsFromNetwork remained true after lockdown".to_owned();
            record_blocker_error(blocker_error, msg.clone());
            return Err(msg);
        }
    }

    let prefs: Retained<AnyObject> = unsafe { msg_send![&*config, preferences] };
    let has_underscore_dns: bool =
        unsafe { msg_send![&*prefs, respondsToSelector: sel!(_setDNSPrefetchingEnabled:)] };
    if has_underscore_dns {
        unsafe {
            let (): () = msg_send![&*prefs, _setDNSPrefetchingEnabled: false];
        }
    } else {
        let has_dns: bool =
            unsafe { msg_send![&*prefs, respondsToSelector: sel!(setDNSPrefetchingEnabled:)] };
        if has_dns {
            unsafe {
                let (): () = msg_send![&*prefs, setDNSPrefetchingEnabled: false];
            }
        }
    }

    Ok(config)
}

#[cfg(target_os = "macos")]
fn record_blocker_error(err_store: &Arc<Mutex<Option<String>>>, msg: String) {
    if let Ok(mut guard) = err_store.lock()
        && guard.is_none()
    {
        *guard = Some(msg);
    }
}

#[cfg(target_os = "macos")]
struct PendingBlockerGuard {
    ready: Arc<AtomicBool>,
    pending: Arc<AtomicUsize>,
}

#[cfg(target_os = "macos")]
impl Drop for PendingBlockerGuard {
    fn drop(&mut self) {
        if self.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.ready.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub fn install_guest_network_blocker(
    window: &tauri::WebviewWindow,
    role: WindowRole,
    expected_origin: &str,
    external_nav_blocked: Arc<AtomicBool>,
    network_blocker_ready: Arc<AtomicBool>,
    network_blocker_pending: Arc<AtomicUsize>,
    network_blocker_error: Arc<Mutex<Option<String>>>,
) -> Result<(), String> {
    let expected_origin_owned = expected_origin.to_owned();
    network_blocker_ready.store(false, Ordering::SeqCst);
    network_blocker_pending.fetch_add(1, Ordering::SeqCst);

    let ready_cb = Arc::clone(&network_blocker_ready);
    let pending_cb = Arc::clone(&network_blocker_pending);
    let err_store_cb = Arc::clone(&network_blocker_error);

    let dispatch_res = window.with_webview(move |platform_webview| {
        let _guard = PendingBlockerGuard {
            ready: ready_cb,
            pending: pending_cb,
        };

        let Some(mtm) = MainThreadMarker::new() else {
            record_blocker_error(
                &err_store_cb,
                "install_guest_network_blocker not on main thread".to_owned(),
            );
            return;
        };

        let wk_ptr = platform_webview.inner().cast::<WKWebView>();
        if wk_ptr.is_null() {
            record_blocker_error(&err_store_cb, "WKWebView pointer was null".to_owned());
            return;
        }

        // SAFETY: `platform_webview.inner()` on macOS Tauri/wry is a valid `WKWebView`
        // on the main thread for the duration of `with_webview`.
        unsafe {
            let wk_webview = &*wk_ptr;

            // Wrap WryNavigationDelegate with AntropicNavigationDelegate so disallowed
            // navigations (including <a download> with shouldPerformDownload == true)
            // are cancelled BEFORE WebKit creates a WKDownload or opens a TCP socket.
            let original_delegate = wk_webview.navigationDelegate();
            let wrapper = AntropicNavigationDelegate::new(
                mtm,
                role,
                expected_origin_owned,
                external_nav_blocked,
                original_delegate,
            );
            objc_setAssociatedObject(
                wk_ptr.cast::<AnyObject>(),
                (&raw const NAV_DELEGATE_ASSOC_KEY).cast::<c_void>(),
                Retained::as_ptr(&wrapper).cast::<AnyObject>().cast_mut(),
                OBJC_ASSOCIATION_RETAIN_NONATOMIC,
            );
            wk_webview.setNavigationDelegate(Some(ProtocolObject::from_ref(&*wrapper)));

            let config = wk_webview.configuration();
            let ucc = config.userContentController();
            let store = match WKContentRuleListStore::defaultStore(mtm) {
                Some(s) => s,
                None => {
                    record_blocker_error(
                        &err_store_cb,
                        "WKContentRuleListStore::defaultStore returned nil".to_owned(),
                    );
                    return;
                }
            };

            let done = Rc::new(AtomicBool::new(false));
            let compile_err: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
            let done_cb = Rc::clone(&done);
            let err_cb = Rc::clone(&compile_err);
            let ucc_cb = ucc.clone();

            let id_ns = NSString::from_str(RULE_LIST_IDENTIFIER);
            let rules_ns = NSString::from_str(GUEST_CONTENT_RULE_LIST_JSON);
            let store_for_compile = store.clone();
            let id_for_compile = id_ns.clone();

            let lookup_block = RcBlock::new(
                move |found_ptr: *mut WKContentRuleList, _lookup_err: *mut NSError| {
                    if !found_ptr.is_null() {
                        ucc_cb.addContentRuleList(&*found_ptr);
                        done_cb.store(true, Ordering::SeqCst);
                        return;
                    }
                    let done_inner = Rc::clone(&done_cb);
                    let err_inner = Rc::clone(&err_cb);
                    let ucc_inner = ucc_cb.clone();
                    let compile_block = RcBlock::new(
                        move |rule_list_ptr: *mut WKContentRuleList, ns_err_ptr: *mut NSError| {
                            if !rule_list_ptr.is_null() {
                                ucc_inner.addContentRuleList(&*rule_list_ptr);
                            } else if !ns_err_ptr.is_null() {
                                let ns_err = &*ns_err_ptr;
                                *err_inner.borrow_mut() =
                                    Some(ns_err.localizedDescription().to_string());
                            } else {
                                *err_inner.borrow_mut() = Some(
                                    "compileContentRuleList returned nil without NSError"
                                        .to_owned(),
                                );
                            }
                            done_inner.store(true, Ordering::SeqCst);
                        },
                    );
                    store_for_compile
                        .compileContentRuleListForIdentifier_encodedContentRuleList_completionHandler(
                            Some(&id_for_compile),
                            Some(&rules_ns),
                            Some(&compile_block),
                        );
                },
            );

            store.lookUpContentRuleListForIdentifier_completionHandler(
                Some(&id_ns),
                Some(&lookup_block),
            );

            let run_loop = NSRunLoop::currentRunLoop();
            let deadline = Instant::now() + Duration::from_millis(1500);
            while !done.load(Ordering::SeqCst) && Instant::now() < deadline {
                let until = NSDate::dateWithTimeIntervalSinceNow(0.01);
                let _ = run_loop.runMode_beforeDate(NSDefaultRunLoopMode, &until);
            }

            if let Some(err_msg) = compile_err.borrow().as_ref() {
                record_blocker_error(
                    &err_store_cb,
                    format!("WKContentRuleList compile error: {err_msg}"),
                );
            } else if !done.load(Ordering::SeqCst) {
                record_blocker_error(
                    &err_store_cb,
                    "WKContentRuleList lookup/compile timed out after 1500ms".to_owned(),
                );
            }
        }
    });

    if let Err(e) = dispatch_res {
        let msg = format!("with_webview error: {e}");
        record_blocker_error(&network_blocker_error, msg.clone());
        if network_blocker_pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            network_blocker_ready.store(true, Ordering::SeqCst);
        }
        return Err(msg);
    }

    Ok(())
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
pub fn install_guest_network_blocker(
    _window: &tauri::WebviewWindow,
    _role: WindowRole,
    _expected_origin: &str,
    _external_nav_blocked: Arc<AtomicBool>,
    network_blocker_ready: Arc<AtomicBool>,
    network_blocker_pending: Arc<AtomicUsize>,
    _network_blocker_error: Arc<Mutex<Option<String>>>,
) -> Result<(), String> {
    if network_blocker_pending.load(Ordering::SeqCst) == 0 {
        network_blocker_ready.store(true, Ordering::SeqCst);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn read_wkwebview_store_uuid(window: &tauri::WebviewWindow) -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel::<Result<Option<String>, String>>();
    window
        .with_webview(move |platform_webview| {
            let wk_ptr = platform_webview.inner().cast::<WKWebView>();
            if wk_ptr.is_null() {
                let _ = tx.send(Err("WKWebView pointer was null".to_owned()));
                return;
            }
            // SAFETY: Valid WKWebView pointer on main thread during with_webview.
            unsafe {
                let wk = &*wk_ptr;
                let ds = wk.configuration().websiteDataStore();
                let uuid = ds.identifier().map(|u| u.UUIDString().to_string());
                let _ = tx.send(Ok(uuid));
            }
        })
        .map_err(|e| format!("with_webview error: {e}"))?;

    rx.recv_timeout(Duration::from_millis(2000))
        .map_err(|e| format!("read_wkwebview_store_uuid timed out or channel closed: {e}"))?
}

#[cfg(not(target_os = "macos"))]
pub fn read_wkwebview_store_uuid(_window: &tauri::WebviewWindow) -> Result<Option<String>, String> {
    Ok(None)
}

#[cfg(target_os = "macos")]
pub fn activate_app_mac() {
    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
    }
}

#[cfg(not(target_os = "macos"))]
pub fn activate_app_mac() {}

#[cfg(all(feature = "e2e", target_os = "macos"))]
pub fn eval_wkwebview_json_sync(
    window: &tauri::WebviewWindow,
    script: &str,
    timeout_ms: u64,
) -> Result<serde_json::Value, String> {
    let script_owned = script.to_owned();
    let (tx, rx) = std::sync::mpsc::channel::<Result<serde_json::Value, String>>();

    window
        .with_webview(move |platform_webview| {
            let wk_ptr = platform_webview.inner().cast::<WKWebView>();
            if wk_ptr.is_null() {
                let _ = tx.send(Err("WKWebView pointer was null".to_owned()));
                return;
            }

            // SAFETY: Valid WKWebView on main thread during `with_webview`.
            unsafe {
                let wk = &*wk_ptr;
                let tx_cb = tx.clone();

                let block = RcBlock::new(move |obj_ptr: *mut AnyObject, err_ptr: *mut NSError| {
                    let parsed = if !err_ptr.is_null() {
                        let err = &*err_ptr;
                        Err(format!("JS eval error: {}", err.localizedDescription()))
                    } else if obj_ptr.is_null() {
                        Ok(serde_json::Value::Null)
                    } else {
                        let obj: &AnyObject = &*obj_ptr;
                        if let Some(ns_str) = obj.downcast_ref::<NSString>() {
                            let s = ns_str.to_string();
                            match serde_json::from_str::<serde_json::Value>(&s) {
                                Ok(v) => Ok(v),
                                Err(_) => Ok(serde_json::Value::String(s)),
                            }
                        } else {
                            let desc: Retained<NSString> = objc2::msg_send![obj, description];
                            Ok(serde_json::Value::String(desc.to_string()))
                        }
                    };
                    let _ = tx_cb.send(parsed);
                });

                let ns_script = NSString::from_str(&script_owned);
                wk.evaluateJavaScript_completionHandler(&ns_script, Some(&block));
            }
        })
        .map_err(|e| format!("with_webview error: {e}"))?;

    rx.recv_timeout(Duration::from_millis(timeout_ms))
        .map_err(|e| format!("JS eval timed out or channel closed: {e}"))?
}
