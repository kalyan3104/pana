use anyhow::{ensure, Result};
use axum::{
    extract::{Request, State},
    http::{header::AUTHORIZATION, StatusCode},
    middleware::{self, Next},
    response::Response,
    Router,
};
use rand::RngCore;
use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore};

pub fn credential(dir: &Path) -> Result<String> {
    let path = dir.join("api.token");
    if !path.try_exists()? {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut bytes)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        writeln!(file, "{}", hex::encode(bytes))?;
        file.as_file().sync_all()?;
        file.persist_noclobber(&path)?;
    }
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file() && meta.len() <= 66, "invalid api.token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "api.token must be private (chmod 600)"
        );
    }
    let key = std::fs::read_to_string(path)?;
    let token = key.trim();
    ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid api.token"
    );
    Ok(format!("Bearer {token}"))
}

struct Access {
    key: Option<String>,
    window: Mutex<(Instant, u32)>,
    active: Semaphore,
}

impl Access {
    fn admit(&self, now: Instant) -> bool {
        let mut window = self.window.lock().unwrap();
        if now.duration_since(window.0) >= Duration::from_secs(1) {
            *window = (now, 0);
        }
        if window.1 >= 120 {
            return false;
        }
        window.1 += 1;
        true
    }
}

async fn gate(
    State(access): State<Arc<Access>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if request.uri().path() != "/health" {
        if let Some(expected) = &access.key {
            let value = request
                .headers()
                .get(AUTHORIZATION)
                .map(|h| h.as_bytes())
                .unwrap_or_default();
            if !bool::from(expected.as_bytes().ct_eq(value)) {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        if !access.admit(Instant::now()) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }
    let _permit = access
        .active
        .try_acquire()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::time::timeout(Duration::from_secs(30), next.run(request))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)
}

pub fn serve(
    listener: TcpListener,
    app: Router,
    key: Option<String>,
) -> tokio::task::JoinHandle<()> {
    let access = Arc::new(Access {
        key,
        window: Mutex::new((Instant::now(), 0)),
        active: Semaphore::new(32),
    });
    let app = app.layer(middleware::from_fn_with_state(access, gate));
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error,"node HTTP server stopped");
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_window_resets() {
        let now = Instant::now();
        let access = Access {
            key: None,
            window: Mutex::new((now, 0)),
            active: Semaphore::new(32),
        };
        for _ in 0..120 {
            assert!(access.admit(now));
        }
        assert!(!access.admit(now));
        assert!(access.admit(now + Duration::from_secs(1)));
    }
    #[test]
    fn persistent_key_rejects_invalid_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let key = credential(dir.path()).unwrap();
        assert_eq!(key, credential(dir.path()).unwrap());
        std::fs::write(dir.path().join("api.token"), "").unwrap();
        assert!(credential(dir.path()).is_err());
    }
}
