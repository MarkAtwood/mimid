//! A fake tailscaled for the tailnet identity tests (docs/design/
//! frontend-auth.md §4.6): a Unix socket answering the two LocalAPI paths
//! the agent asks for, with the JSON shapes §4.6 cites. Shared by
//! tests/tailnet.rs and tests/irc_program.rs.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

/// A fake tailscaled: it answers `GET /localapi/v0/status` and
/// `/localapi/v0/whois?...` from what the test put in it, as HTTP/1.0 with
/// the connection closed after, which is what `tls::localapi_get` reads.
pub struct FakeTailscaled {
    pub socket: PathBuf,
    answers: Arc<Mutex<Answers>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Answers {
    status: Value,
    whois: Option<Value>,
    /// How many `whois` calls arrived, so a test can see the recheck.
    whois_calls: usize,
    /// Whether `whois` is accepted and never answered.
    whois_stalls: bool,
}

impl FakeTailscaled {
    /// Listens on a socket under `dir`, answering `status` and, until a
    /// test changes it, `whois`.
    pub async fn start(dir: &Path, status: Value, whois: Option<Value>) -> Self {
        let socket = dir.join("tailscaled.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let answers = Arc::new(Mutex::new(Answers {
            status,
            whois,
            whois_calls: 0,
            whois_stalls: false,
        }));
        let task = tokio::spawn({
            let answers = Arc::clone(&answers);
            async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        return;
                    };
                    let answers = Arc::clone(&answers);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut request = vec![0u8; 4096];
                        let read = stream.read(&mut request).await.unwrap_or(0);
                        let head = String::from_utf8_lossy(&request[..read]).to_string();
                        let mut stalls = false;
                        let body = {
                            let mut answers =
                                answers.lock().unwrap_or_else(PoisonError::into_inner);
                            if head.contains("/localapi/v0/status?peers=false ") {
                                // What tailscaled leaves out without
                                // peers: `populatePeerStatusLocked` fills
                                // both (ipn/ipnlocal/local.go).
                                let mut status = answers.status.clone();
                                if let Some(status) = status.as_object_mut() {
                                    status.remove("Peer");
                                    status.remove("User");
                                }
                                Some(status)
                            } else if head.contains("/localapi/v0/status ") {
                                Some(answers.status.clone())
                            } else if head.contains("/localapi/v0/whois") {
                                answers.whois_calls += 1;
                                stalls = answers.whois_stalls;
                                answers.whois.clone()
                            } else {
                                None
                            }
                        };
                        if stalls {
                            // Holds the connection open with no answer,
                            // as a stuck tailscaled does.
                            std::future::pending::<()>().await;
                        }
                        let answer = match body {
                            Some(value) => {
                                let text = value.to_string();
                                format!(
                                    "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{text}"
                                )
                            }
                            // What tailscaled answers for an address it
                            // knows no node for.
                            None => "HTTP/1.0 404 Not Found\r\n\r\nno node".to_owned(),
                        };
                        let _ = stream.write_all(answer.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        });
        Self {
            socket,
            answers,
            task,
        }
    }

    /// What `whois` answers from now on; `None` for "no such node", which
    /// is what removing a node from the tailnet looks like.
    pub fn set_whois(&self, whois: Option<Value>) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .whois = whois;
    }

    /// From now on `whois` is accepted and never answered.
    pub fn stall_whois(&self) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .whois_stalls = true;
    }

    pub fn whois_calls(&self) -> usize {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .whois_calls
    }
}

impl Drop for FakeTailscaled {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `status` for a node of alice's that is not tagged, with her phone
/// among its peers.
pub fn status() -> Value {
    json!({
        "Self": {"ID": "nSELF", "UserID": 7, "Tags": []},
        "User": {"7": {"LoginName": "alice@github", "DisplayName": "Alice"}},
        "Peer": {
            "nodekey:pixel": {
                "ID": "nPIXEL",
                "HostName": "pixel-8",
                "DNSName": "pixel-8.tailnet.ts.net.",
                "UserID": 7,
            },
        },
    })
}

/// `whois` for alice's own phone: untagged, routing nothing.
pub fn alices_phone() -> Value {
    json!({
        "Node": {
            "Name": "pixel-8.tailnet.ts.net.",
            "StableID": "nPIXEL",
            "Addresses": ["100.64.1.9/32"],
            "AllowedIPs": ["100.64.1.9/32"],
        },
        "UserProfile": {"LoginName": "alice@github"},
    })
}
