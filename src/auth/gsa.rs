// src/auth/gsa.rs
use anyhow::{anyhow, Result};
use plist::{Dictionary, Value};
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE, USER_AGENT};
use std::collections::HashMap;
use std::time::Duration;

use crate::auth::anisette::AnisetteClient;
use crate::constants::GSA_URL;

pub struct GsaClient {
    pub client: Client,
    pub anisette: AnisetteClient,
    pub user_id: String,
    pub device_id: String,
    pub client_info: String,
    pub user_agent: String,
}

impl GsaClient {
    pub fn create_client() -> Client {
        Client::builder()
            .danger_accept_invalid_certs(true)
            .cookie_store(true)
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(0)
            .no_proxy()
            .http1_only()
            .build()
            .expect("Failed to build reqwest client")
    }

    pub fn rebuild_session(&mut self) {
        self.client = Self::create_client();
    }

    pub fn new(anisette: AnisetteClient, user_id: String, device_id: String) -> Self {
        let client = Self::create_client();

        let client_info = crate::config::Config::client_info();
        let user_agent = crate::config::Config::user_agent();

        Self {
            client,
            anisette,
            user_id,
            device_id,
            client_info,
            user_agent,
        }
    }

    pub fn set_client_info(&mut self, ci: &str, ua: Option<&str>) {
        self.client_info = ci.to_string();
        self.user_agent = ua
            .map(|s| s.to_string())
            .unwrap_or_else(|| crate::constants::match_user_agent_for_client_info(ci));
    }

    pub fn request(
        &mut self,
        parameters: HashMap<String, Value>,
        max_retries: u32,
    ) -> Result<Dictionary> {
        self.request_with_headers(parameters, max_retries, None)
    }

    pub fn request_with_headers(
        &mut self,
        parameters: HashMap<String, Value>,
        max_retries: u32,
        extra_headers: Option<HeaderMap>,
    ) -> Result<Dictionary> {
        let op = parameters
            .get("o")
            .and_then(|v| v.as_string())
            .unwrap_or("?")
            .to_string();

        let effective_retries = if op == "apptokens" { 7 } else { max_retries.max(7) };

        for attempt in 0..effective_retries {
            let mut resolved_ci = self.client_info.clone();

            let mut cpd = match self.anisette.build_cpd(
                &self.user_id,
                &mut self.device_id,
                &mut resolved_ci,
                false, // Giữ nguyên OTP Anisette của session, không làm mới giữa chừng
            ) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[gsa] Khong lay duoc cpd: {}", e);
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };

            if resolved_ci != self.client_info {
                self.client_info = resolved_ci.clone();
                if crate::config::Config::custom_client_info().is_none() {
                    self.user_agent = crate::constants::match_user_agent_for_client_info(&self.client_info);
                }
            }

            let effective_ci = if op == "apptokens" {
                Self::mac_client_info(&self.client_info)
            } else {
                self.client_info.clone()
            };
            let effective_ua = if op == "apptokens" {
                crate::constants::match_user_agent_for_client_info(&effective_ci)
            } else {
                self.user_agent.clone()
            };
            if op == "apptokens" {
                if let Some(obj) = cpd.as_object_mut() {
                    obj.insert("X-MMe-Client-Info".to_string(), serde_json::Value::String(effective_ci.clone()));
                }
            }

            let mut request_dict = Dictionary::new();
            request_dict.insert("cpd".into(), json_to_plist(&cpd));

            for (k, v) in &parameters {
                request_dict.insert(k.clone(), v.clone());
            }

            let mut header_dict = Dictionary::new();
            header_dict.insert("Version".into(), Value::String("1.0.1".into()));

            let mut body_dict = Dictionary::new();
            body_dict.insert("Header".into(), Value::Dictionary(header_dict));
            body_dict.insert("Request".into(), Value::Dictionary(request_dict));

            let mut body_bytes: Vec<u8> = Vec::new();
            if let Err(e) = plist::to_writer_xml(&mut body_bytes, &Value::Dictionary(body_dict)) {
                return Err(anyhow!("Plist encode XML that bai: {}", e));
            }

            eprintln!("[gsa] {} (lan {}/{})", op, attempt + 1, effective_retries);

            let mut headers = self.build_headers_for(&effective_ci, &effective_ua)?;
            if let Ok(ani) = self.anisette.fetch(false) {
                if let Some(mdm) = ani.get("X-Apple-I-MD-M") {
                    if let Ok(v) = HeaderValue::from_str(mdm) {
                        headers.insert("X-Apple-I-MD-M", v);
                    }
                }
                if let Some(did) = ani.get("X-Mme-Device-Id") {
                    if let Ok(v) = HeaderValue::from_str(did) {
                        headers.insert("X-Mme-Device-Id", v);
                    }
                }
            }
            if op == "apptokens" {
                headers.insert("X-Apple-App-Info", HeaderValue::from_static("com.apple.gs.xcode.auth"));
                headers.insert("X-Xcode-Version", HeaderValue::from_static("27.0 (27A5218g)"));
            }
            if let Some(extra) = &extra_headers {
                for (k, v) in extra.iter() {
                    headers.insert(k.clone(), v.clone());
                }
            }

            let resp = self
                .client
                .post(GSA_URL)
                .headers(headers)
                .body(body_bytes)
                .send();

            match resp {
                Ok(r) => {
                    let status = r.status();
                    eprintln!("[gsa] HTTP {}", status);

                    if status.as_u16() == 429 {
                        eprintln!("[gsa] 429 rate limit");
                        if attempt + 1 < effective_retries {
                            std::thread::sleep(Duration::from_secs(10));
                            continue;
                        }
                        return Err(anyhow!("GSA 429 rate limit"));
                    }

                    if status.is_server_error() {
                        let wait = std::cmp::min(2u64.pow((attempt as u32).min(3)) + 1, 10);
                        eprintln!(
                            "[gsa] HTTP {} - Đóng session và đợi {}s để retry (lần {}/{})...",
                            status, wait, attempt + 1, effective_retries
                        );
                        self.rebuild_session();
                        if attempt + 1 < effective_retries {
                            std::thread::sleep(Duration::from_secs(wait));
                            continue;
                        }
                        return Err(anyhow!("GSA HTTP {} (Server Error sau {} lần thử)", status, effective_retries));
                    }

                    let bytes = r.bytes()?;

                    // DEBUG: chỉ in khi build dev, bỏ khi release
                    #[cfg(debug_assertions)]
                    {
                        eprintln!("[gsa] === RAW RESPONSE ({} bytes) ===", bytes.len());
                        eprintln!(
                            "{}",
                            String::from_utf8_lossy(&bytes[..bytes.len().min(800)])
                        );
                        eprintln!("[gsa] ================================");
                    }

                    let content = ensure_plist_wrapper(&bytes);

                    let plist_val: Value = match plist::from_bytes(&content) {
                        Ok(v) => v,
                        Err(e) => {
                            return Err(anyhow!(
                                "Plist parse that bai: {}. Content: {:?}",
                                e,
                                String::from_utf8_lossy(&content[..content.len().min(200)])
                            ));
                        }
                    };

                    let response = plist_val
                        .as_dictionary()
                        .and_then(|d| d.get("Response"))
                        .and_then(|v| v.as_dictionary())
                        .ok_or_else(|| anyhow!("Response thieu key 'Response'"))?
                        .clone();

                    let ec = response
                        .get("Status")
                        .and_then(|v| v.as_dictionary())
                        .and_then(|d| d.get("ec"))
                        .and_then(plist_integer)
                        .unwrap_or(0);

                    if ec != 0 {
                        let em = response
                            .get("Status")
                            .and_then(|v| v.as_dictionary())
                            .and_then(|d| d.get("em"))
                            .and_then(|v| v.as_string())
                            .unwrap_or("?");
                        eprintln!("[gsa] ec={} em={}", ec, em);
                    } else {
                        eprintln!("[gsa] OK");
                    }

                    return Ok(response);
                }
                Err(e) => {
                    if attempt + 1 >= effective_retries {
                        return Err(anyhow!("GSA HTTP error: {}", e));
                    }
                    eprintln!("[gsa] Loi: {} - thu lai", e);
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }

        Err(anyhow!("GSA request that bai sau {} lan", effective_retries))
    }

    pub fn mac_client_info(raw_ci: &str) -> String {
        let trimmed = raw_ci.trim();
        if trimmed.contains("<Mac") || trimmed.contains("Mac OS X;") {
            return trimmed.replace("<macOS;", "<Mac OS X;");
        }
        "<MacBookPro18,1> <Mac OS X;14.5;23F79> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".to_string()
    }

    fn build_headers_for(&self, client_info: &str, user_agent: &str) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();

        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        headers.insert(ACCEPT, HeaderValue::from_static("text/x-xml-plist"));
        headers.insert(USER_AGENT, HeaderValue::from_str(user_agent)?);
        headers.insert(
            "X-Mme-Client-Info",
            HeaderValue::from_str(client_info)?,
        );
        headers.insert(
            "X-MMe-Client-Info",
            HeaderValue::from_str(client_info)?,
        );
        headers.insert(
            reqwest::header::CONNECTION,
            HeaderValue::from_static("close"),
        );

        Ok(headers)
    }
}

pub fn ensure_plist_wrapper(bytes: &[u8]) -> Vec<u8> {
    let stripped = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &bytes[i..])
        .unwrap_or(bytes);

    if stripped.starts_with(b"<?xml") || stripped.starts_with(b"bplist") {
        return bytes.to_vec();
    }

    let header = b"<?xml version='1.0' encoding='UTF-8'?>\n<!DOCTYPE plist PUBLIC '-//Apple//DTD PLIST 1.0//EN' 'http://www.apple.com/DTDs/PropertyList-1.0.dtd'>\n<plist version='1.0'>\n";
    let footer = b"\n</plist>";

    let mut out = Vec::with_capacity(header.len() + bytes.len() + footer.len());
    out.extend_from_slice(header);
    out.extend_from_slice(bytes);
    out.extend_from_slice(footer);
    out
}

pub fn json_to_plist(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::String("".into()),
        serde_json::Value::Bool(b) => Value::Boolean(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Integer(i.into())
            } else if let Some(u) = n.as_u64() {
                Value::Integer((u as i64).into())
            } else if let Some(f) = n.as_f64() {
                Value::Real(f)
            } else {
                Value::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(arr) => Value::Array(arr.iter().map(json_to_plist).collect()),
        serde_json::Value::Object(obj) => {
            let mut d = Dictionary::new();
            for (k, val) in obj {
                d.insert(k.clone(), json_to_plist(val));
            }
            Value::Dictionary(d)
        }
    }
}

fn plist_integer(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i.to_string().parse::<i64>().ok(),
        Value::Real(r) => Some(*r as i64),
        _ => None,
    }
}
