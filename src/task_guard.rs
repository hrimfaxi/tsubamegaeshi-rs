use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// 每 N 次 spawn 才清扫一次已结束句柄，避免饱和时每个请求都 O(n) 扫全表
const CLEANUP_INTERVAL: usize = 64;

pub struct TaskGuard {
    cancel: CancellationToken,
    handles: Mutex<Vec<JoinHandle<()>>>,
    spawns_since_cleanup: AtomicUsize,
}

impl TaskGuard {
    pub fn new() -> Self {
        Self {
            cancel: CancellationToken::new(),
            handles: Mutex::new(Vec::new()),
            spawns_since_cleanup: AtomicUsize::new(0),
        }
    }

    pub fn child_token(&self) -> CancellationToken {
        self.cancel.child_token()
    }

    fn track(&self, handle: JoinHandle<()>) {
        let mut handles = self.handles.lock().expect("bad taskguard lock");
        let spawns = self.spawns_since_cleanup.fetch_add(1, Ordering::Relaxed) + 1;
        if spawns >= CLEANUP_INTERVAL {
            self.spawns_since_cleanup.store(0, Ordering::Relaxed);
            handles.retain(|h| !h.is_finished());
        }
        handles.push(handle);
    }

    /// 异步 spawn，guard 不跨 await，完全安全
    pub fn spawn<F>(&self, build: impl FnOnce(CancellationToken) -> F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let token = self.child_token();
        self.track(tokio::spawn(build(token)));
    }

    /// spawn_blocking 包装，统一生命周期管理
    pub fn spawn_blocking<F, R>(&self, f: F)
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let inner = tokio::task::spawn_blocking(f);
        self.track(tokio::spawn(async move {
            let _ = inner.await;
        }));
    }

    pub async fn shutdown(&self, timeout: Duration) -> bool {
        self.cancel.cancel();

        let handles: Vec<_> = {
            let mut h = self.handles.lock().expect("bad taskguard lock");
            h.drain(..).collect()
        };

        let deadline = tokio::time::Instant::now() + timeout;
        let mut ok = true;

        for mut handle in handles {
            let now = tokio::time::Instant::now();

            if now >= deadline {
                handle.abort();
                let _ = handle.await;
                ok = false;
                continue;
            }

            match tokio::time::timeout_at(deadline, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!("task exited with JoinError: {}", e);
                }
                Err(_) => {
                    handle.abort();
                    let _ = handle.await;
                    ok = false;
                }
            }
        }

        ok
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn finished_handles_are_reaped_every_interval() {
        let guard = TaskGuard::new();
        for _ in 0..CLEANUP_INTERVAL - 1 {
            guard.spawn(|_| async {});
        }
        loop {
            if guard
                .handles
                .lock()
                .unwrap()
                .iter()
                .all(|h| h.is_finished())
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            guard.handles.lock().unwrap().len(),
            CLEANUP_INTERVAL - 1,
            "未到清理间隔不应反复全量扫描"
        );

        guard.spawn(|_| async {});
        assert_eq!(guard.handles.lock().unwrap().len(), 1);

        assert!(guard.shutdown(Duration::from_secs(1)).await);
    }
}
