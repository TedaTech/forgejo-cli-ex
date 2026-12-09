use regex::Regex;

pub fn html_decode(s: &str) -> String {
    html_escape::decode_html_entities(s).to_string()
}

pub fn get_html_attribute_value(html: &str, attribute_name: &str) -> Option<String> {
    let pattern = format!(
        r#"{}\s*=\s*(?:"([^"]*)"|'([^']*)')"#,
        regex::escape(attribute_name)
    );
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(html)?;
    let value = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str())?;
    Some(html_decode(value))
}

pub fn get_csrf_from_login_html(html: &str) -> Option<String> {
    let re = Regex::new(r#"name="_csrf"\s+value="([^"]+)""#).ok()?;
    let caps = re.captures(html)?;
    let value = caps.get(1)?.as_str();
    Some(html_decode(value))
}

pub fn has_local_login_form(html: &str) -> bool {
    html.contains(r#"name="user_name""#)
}

pub fn get_oauth_provider_href(html: &str) -> Option<String> {
    let re = Regex::new(r#"href="([^"]*/user/oauth2/[^"]*)""#).ok()?;
    let caps = re.captures(html)?;
    Some(html_decode(caps.get(1)?.as_str()))
}

pub fn get_form_action(html: &str, marker: &str) -> Option<String> {
    let re = Regex::new(r#"(?is)<form[^>]*\baction="([^"]*)""#).ok()?;
    for caps in re.captures_iter(html) {
        let action = html_decode(caps.get(1)?.as_str());
        if action.contains(marker) {
            return Some(action);
        }
    }
    None
}

pub fn get_kc_context_string(html: &str, key: &str) -> Option<String> {
    let pattern = format!(r#""{}"\s*:\s*("(?:[^"\\]|\\.)*")"#, regex::escape(key));
    let re = Regex::new(&pattern).ok()?;
    let literal = re.captures(html)?.get(1)?.as_str();
    serde_json::from_str(literal).ok()
}

pub fn get_hidden_inputs(html: &str) -> Vec<(String, String)> {
    let (Ok(input_re), Ok(attr_re)) = (
        Regex::new(r#"(?is)<input\b[^>]*type="hidden"[^>]*>"#),
        Regex::new(r#"name="([^"]*)"(?:\s+value="([^"]*)")?"#),
    ) else {
        return Vec::new();
    };

    input_re
        .captures_iter(html)
        .filter_map(|caps| {
            let tag = caps.get(0)?.as_str();
            let attrs = attr_re.captures(tag)?;
            let name = html_decode(attrs.get(1)?.as_str());
            let value = attrs
                .get(2)
                .map(|m| html_decode(m.as_str()))
                .unwrap_or_default();
            Some((name, value))
        })
        .collect()
}

pub fn is_otp_page(html: &str) -> bool {
    html.contains("kc-form-otp")
        || html.contains(r#"name="totp""#)
        || html.contains(r#""templateName": "login-otp.ftl""#)
}

pub fn get_keycloak_feedback(html: &str) -> Option<String> {
    let patterns = [
        r#"(?is)id="input-error[^"]*"[^>]*>\s*([^<]{1,300})"#,
        r#"(?is)class="[^"]*alert-error[^"]*"[^>]*>.*?<span[^>]*>([^<]{1,300})"#,
        r#"(?is)class="[^"]*alert-error[^"]*"[^>]*>\s*([^<]{1,300})"#,
        r#"(?is)"message"\s*:\s*\{[^}]*"summary"\s*:\s*"([^"]{1,300})""#,
        r#"Invalid username or password."#,
    ];
    for pattern in patterns {
        let Ok(re) = Regex::new(pattern) else {
            continue;
        };
        if let Some(caps) = re.captures(html) {
            let value = caps.get(1).map(|m| m.as_str()).unwrap_or(pattern).trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub fn get_csrf_token_from_html(html: &str) -> Option<String> {
    // Forgejo/Gitea pages typically embed the CSRF token in `window.config`.
    let patterns = [
        r#"csrfToken:\s*'([^']+)'"#,
        r#"csrfToken:\s*"([^"]+)""#,
        // Some pages also expose it via htmx headers on the <body>.
        r#"hx-headers=['"][^'"]*"x-csrf-token"\s*:\s*"([^"]+)"[^'"]*['"]"#,
    ];

    for pattern in patterns {
        let re = Regex::new(pattern).ok()?;
        if let Some(caps) = re.captures(html) {
            if let Some(value) = caps.get(1).map(|m| m.as_str()) {
                if !value.trim().is_empty() {
                    return Some(html_decode(value));
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_is_extracted_and_decoded() {
        let html = r#"<input type="hidden" name="_csrf" value="abc&amp;123">"#;
        assert_eq!(get_csrf_from_login_html(html).as_deref(), Some("abc&123"));
    }

    #[test]
    fn csrf_token_is_extracted_from_page_script() {
        let html = r#"window.config = {csrfToken: 'abc&amp;123', other: 1};"#;
        assert_eq!(get_csrf_token_from_html(html).as_deref(), Some("abc&123"));
    }

    #[test]
    fn csrf_token_is_extracted_from_hx_headers() {
        let html = r#"<body hx-headers='{"x-csrf-token": "abc&amp;123"}'>"#;
        assert_eq!(get_csrf_token_from_html(html).as_deref(), Some("abc&123"));
    }

    #[test]
    fn data_attribute_is_extracted_and_decoded() {
        let html = r#"<div data-initial-post-response="{&quot;a&quot;:1}"></div>"#;
        assert_eq!(
            get_html_attribute_value(html, "data-initial-post-response").as_deref(),
            Some(r#"{"a":1}"#)
        );
    }

    #[test]
    fn data_attribute_accepts_single_quotes_and_whitespace() {
        let html = r#"<div data-initial-post-response = '{&quot;a&quot;:1}'></div>"#;
        assert_eq!(
            get_html_attribute_value(html, "data-initial-post-response").as_deref(),
            Some(r#"{"a":1}"#)
        );
    }

    #[test]
    fn data_attribute_accepts_double_quotes_and_whitespace() {
        let html = r#"<div data-initial-post-response = "{&quot;a&quot;:1}"></div>"#;
        assert_eq!(
            get_html_attribute_value(html, "data-initial-post-response").as_deref(),
            Some(r#"{"a":1}"#)
        );
    }

    #[test]
    fn local_login_form_is_detected() {
        assert!(has_local_login_form(
            r#"<input id="user_name" name="user_name" type="text">"#
        ));
        assert!(!has_local_login_form(
            r#"<a href="/user/oauth2/Keycloak">Sign in</a>"#
        ));
    }

    #[test]
    fn oauth_provider_href_is_extracted() {
        let html = r#"<a href="/user/oauth2/Keycloak">
            <img alt="Keycloak">Sign in with Keycloak</a>"#;
        assert_eq!(
            get_oauth_provider_href(html).as_deref(),
            Some("/user/oauth2/Keycloak")
        );
    }

    #[test]
    fn form_action_is_extracted_with_html_entities_decoded() {
        let html = r#"<form id="kc-form-login" action="https://kc.example.com/realms/cozy/login-actions/authenticate?session_code=abc&amp;execution=e1&amp;client_id=forgejo&amp;tab_id=t1&amp;client_data=eyJydSI6fQ" method="post">"#;
        let action = get_form_action(html, "login-actions/authenticate").unwrap();
        assert_eq!(
            action,
            "https://kc.example.com/realms/cozy/login-actions/authenticate?session_code=abc&execution=e1&client_id=forgejo&tab_id=t1&client_data=eyJydSI6fQ"
        );
    }

    #[test]
    fn form_action_is_none_when_marker_absent() {
        let html = r#"<form action="/user/login" method="post"></form>"#;
        assert!(get_form_action(html, "login-actions/authenticate").is_none());
    }

    #[test]
    fn kc_context_login_action_is_extracted_and_unescaped() {
        let html = r#"<script>const kcContext = {
    "url": {
        "oauthAction": "\/realms/cozy/login-actions/authenticate",
        "loginAction": "https://kc.example.com\/realms/cozy/login-actions/authenticate?session_code=abc&execution=e1&client_id=forgejo&tab_id=t1",
    },
};</script>"#;
        assert_eq!(
            get_kc_context_string(html, "loginAction").as_deref(),
            Some("https://kc.example.com/realms/cozy/login-actions/authenticate?session_code=abc&execution=e1&client_id=forgejo&tab_id=t1")
        );
        assert!(get_kc_context_string(html, "registrationAction").is_none());
    }

    #[test]
    fn hidden_inputs_handle_missing_value_and_attribute_order() {
        let html = r#"<input type="hidden" id="id-hidden-input" name="credentialId" />
            <input type="hidden" name="execution" value="e&amp;1">"#;
        let inputs = get_hidden_inputs(html);
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0], ("credentialId".to_string(), String::new()));
        assert_eq!(inputs[1], ("execution".to_string(), "e&1".to_string()));
    }

    #[test]
    fn otp_page_is_detected() {
        assert!(is_otp_page(r#"<form id="kc-form-otp" action="x">"#));
        assert!(is_otp_page(r#"<input name="totp" type="text">"#));
        assert!(is_otp_page(r#""templateName": "login-otp.ftl","#));
        assert!(!is_otp_page(r#"<form id="kc-form-login">"#));
        assert!(!is_otp_page(r#""templateName": "login.ftl","#));
    }

    #[test]
    fn keycloak_feedback_is_extracted() {
        assert_eq!(
            get_keycloak_feedback(r#"<div id="input-error">Invalid username or password.</div>"#)
                .as_deref(),
            Some("Invalid username or password.")
        );
        assert_eq!(
            get_keycloak_feedback(
                r#"<div class="alert-error pf-m-danger"><span class="message-text">Account is disabled</span></div>"#
            )
            .as_deref(),
            Some("Account is disabled")
        );
        assert_eq!(
            get_keycloak_feedback(
                r#""message": { "type": "error", "summary": "Invalid username or password." },"#
            )
            .as_deref(),
            Some("Invalid username or password.")
        );
        assert!(get_keycloak_feedback("<div>no feedback</div>").is_none());
    }
}
