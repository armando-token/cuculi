pub fn build_guest_init_script(title: &str, spec_json: &str, view_prefs_json: &str) -> String {
    let title_json = serde_json::to_string(title).unwrap_or_else(|_| "\"CSV Review\"".to_owned());
    let spec_literal = serde_json::from_str::<serde_json::Value>(spec_json)
        .map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_owned()))
        .unwrap_or_else(|_| "{}".to_owned());
    let prefs_literal = serde_json::from_str::<serde_json::Value>(view_prefs_json)
        .map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_owned()))
        .unwrap_or_else(|_| "{}".to_owned());

    format!(
        r#"(() => {{
  "use strict";
  const tauriInvoke = globalThis.__TAURI_INTERNALS__ && typeof globalThis.__TAURI_INTERNALS__.invoke === "function"
    ? globalThis.__TAURI_INTERNALS__.invoke.bind(globalThis.__TAURI_INTERNALS__)
    : null;

  async function callBroker(cmd, args) {{
    if (!tauriInvoke) {{
      throw {{
        code: "CAPABILITY_UNAVAILABLE",
        retryable: false,
        requestId: "req-missing-ipc",
        reason: "CAPABILITY_REVOKED",
        message: "Native host IPC bridge unavailable"
      }};
    }}
    try {{
      return await tauriInvoke(cmd, args);
    }} catch (err) {{
      if (typeof err === "string") {{
        try {{
          throw JSON.parse(err);
        }} catch (parseErr) {{
          if (parseErr && typeof parseErr === "object" && "code" in parseErr) {{
            throw parseErr;
          }}
        }}
      }}
      throw err;
    }}
  }}

  Object.defineProperty(window, "__ANTROPIC_HOST_HANDSHAKE__", {{
    value: Object.freeze({{ sdkMajor: 1 }}),
    writable: false,
    configurable: false
  }});

  window.__ANTROPIC_APP_TITLE__ = {title_json};
  window.__ANTROPIC_APP_SPEC__ = {spec_literal};
  window.__ANTROPIC_VIEW_PREFS__ = {prefs_literal};

  const desktopHost = Object.freeze({{
    records: Object.freeze({{
      list(q) {{
        return callBroker("guest_records_list", {{ payloadJson: JSON.stringify(q ?? {{}}) }});
      }},
      update(q) {{
        return callBroker("guest_records_update", {{ payloadJson: JSON.stringify(q ?? {{}}) }});
      }}
    }}),
    files: Object.freeze({{
      importTable() {{
        return callBroker("guest_files_import_table", {{}});
      }},
      exportView(q) {{
        return callBroker("guest_files_export_view", {{ payloadJson: JSON.stringify(q ?? {{}}) }});
      }}
    }}),
    ai: Object.freeze({{
      suggest(q) {{
        return callBroker("guest_ai_suggest", {{ payloadJson: JSON.stringify(q ?? {{}}) }});
      }}
    }}),
    lifecycle: Object.freeze({{
      ready() {{
        return callBroker("guest_lifecycle_ready", {{}});
      }}
    }})
  }});

  Object.defineProperty(window, "desktopHost", {{
    value: desktopHost,
    writable: false,
    configurable: false
  }});

  window.addEventListener("antropic:view-pref-changed", (ev) => {{
    try {{
      const detail = ev && ev.detail ? ev.detail : {{}};
      if (typeof detail.key === "string") {{
        void callBroker("guest_view_pref_set", {{
          key: detail.key,
          valueJson: JSON.stringify(detail.value ?? "")
        }}).catch(() => {{}});
      }}
    }} catch (_e) {{}}
  }});
}})();"#
    )
}
