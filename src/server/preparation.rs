//! Request-scoped preparation liveness. A lookup never creates or renews work.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use aoe_daemon_client::preparation::{PreparationProgress, PREPARATION_KEY_HEADER};
use axum::extract::{Path, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use futures_util::{future::Either, FutureExt};

use super::auth::{
    AuthenticatedBrowserSession, AuthenticatedDeviceClient, AuthenticatedTokenHash, CallerAddress,
};
use super::principal::Principal;
use super::state::AppState;

const MAX_PREPARATIONS: usize = 1024;

type Instances = Arc<tokio::sync::RwLock<Vec<crate::session::Instance>>>;

struct LaunchBinding {
    profile: String,
    id: String,
    generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Caller {
    Socket(u32),
    Browser([u8; 32], Option<[u8; 32]>),
    Token([u8; 32], Option<[u8; 32]>),
    Open(IpAddr, Option<[u8; 32]>),
}

fn caller(request: &Request, no_auth: bool) -> Option<Caller> {
    let extensions = request.extensions();
    let device = extensions.get::<AuthenticatedDeviceClient>().map(|v| v.0);
    match extensions.get::<Principal>()? {
        Principal::LocalPeer { uid } => Some(Caller::Socket(*uid)),
        Principal::Device => extensions
            .get::<AuthenticatedBrowserSession>()
            .map(|session| Caller::Browser(super::push::sha256_token(&session.0), device)),
        Principal::TokenHolder if no_auth => extensions
            .get::<CallerAddress>()
            .map(|address| Caller::Open(address.0, device)),
        Principal::TokenHolder => extensions
            .get::<AuthenticatedTokenHash>()
            .map(|token| Caller::Token(token.0, device)),
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    caller: Caller,
    profile: String,
    key: String,
}

/// Propagated to blocking launch stores. Losing an exact lifecycle generation
/// revokes this owner even when an unlimited hook has not returned yet.
#[derive(Clone, Default)]
pub(crate) struct PreparationOwner(Arc<Owner>);

#[derive(Default)]
struct Owner {
    revoked: AtomicBool,
    delegated: AtomicBool,
    queued: AtomicUsize,
    binding: Mutex<Option<LaunchBinding>>,
    children: Mutex<Vec<Weak<Owner>>>,
}

impl PreparationOwner {
    pub(crate) fn bind_launch(&self, profile: &str, id: &str, generation: u64) {
        *self
            .0
            .binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(LaunchBinding {
            profile: profile.to_owned(),
            id: id.to_owned(),
            generation,
        });
    }

    // Synchronous collection: no ownership-tree mutex guard crosses an await.
    fn collect_owners(&self, owners: &mut Vec<Self>) {
        owners.push(self.clone());
        let children = self
            .0
            .children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for child in children.iter().filter_map(Weak::upgrade) {
            Self(child).collect_owners(owners);
        }
    }

    fn prove(&self, rows: &[crate::session::Instance]) {
        let binding = self
            .0
            .binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(binding) = binding.as_ref() {
            if !rows.iter().any(|row| {
                row.id == binding.id
                    && row.source_profile == binding.profile
                    && row.lifecycle_reservation_is_owned(
                        crate::session::LifecycleOperation::Launch,
                        binding.generation,
                    )
            }) {
                self.revoke();
            }
        }
    }

    pub(crate) fn revoke(&self) {
        self.0.revoked.store(true, Ordering::SeqCst);
    }

    fn is_live(&self) -> bool {
        if self.0.revoked.load(Ordering::SeqCst) {
            return false;
        }
        if !self.0.delegated.load(Ordering::SeqCst) || self.0.queued.load(Ordering::SeqCst) != 0 {
            return true;
        }
        self.0
            .children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .any(|child| Self(child).is_live())
    }

    fn branch(&self) -> Self {
        let child = Self::default();
        let mut children = self
            .0
            .children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        children.retain(|child| child.strong_count() != 0);
        children.push(Arc::downgrade(&child.0));
        self.0.delegated.store(true, Ordering::SeqCst);
        child
    }
}

tokio::task_local! {
    static ASYNC_OWNER: PreparationOwner;
}

thread_local! {
    static BLOCKING_OWNER: RefCell<Option<PreparationOwner>> = const { RefCell::new(None) };
}

pub(crate) fn current() -> Option<PreparationOwner> {
    ASYNC_OWNER
        .try_with(Clone::clone)
        .ok()
        .or_else(|| BLOCKING_OWNER.with(|owner| owner.borrow().clone()))
}

struct BlockingScope(Option<PreparationOwner>);

impl Drop for BlockingScope {
    fn drop(&mut self) {
        BLOCKING_OWNER.with(|owner| *owner.borrow_mut() = self.0.take());
    }
}

/// Like Tokio's helper, but preserves preparation ownership across the thread
/// boundary and restores the previous context on return or panic.
pub(crate) fn spawn_blocking<F, R>(work: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let owner = current();
    tokio::task::spawn_blocking(move || {
        let _scope = BlockingScope(BLOCKING_OWNER.with(|slot| slot.replace(owner)));
        work()
    })
}

/// Capture context before another task is scheduled; task locals are not
/// inherited by Tokio or RuntimeWork spawns.
pub(crate) fn scope_current<F: Future>(work: F) -> impl Future<Output = F::Output> {
    // Select synchronously so the future is stored only once. An async wrapper
    // retains its captured work alongside the nested await state, multiplying
    // large launch futures through RuntimeWork and task supervision.
    match current() {
        Some(owner) => Either::Left(ASYNC_OWNER.scope(owner, work)),
        None => Either::Right(work),
    }
}

pub(crate) fn spawn<F>(work: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(scope_current(work))
}

struct EndOwner(PreparationOwner);

impl Drop for EndOwner {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

/// Queued items count before they enter the concurrency window. A stopped
/// active item's unlimited hook must not silence work still waiting for a slot.
pub(crate) struct QueuedPreparations {
    owner: Option<PreparationOwner>,
    remaining: usize,
}

pub(crate) fn batch(size: usize) -> QueuedPreparations {
    let owner = current();
    if let Some(owner) = &owner {
        owner.0.queued.fetch_add(size, Ordering::SeqCst);
        if size != 0 {
            owner.0.delegated.store(true, Ordering::SeqCst);
        }
    }
    QueuedPreparations {
        owner,
        remaining: size,
    }
}

impl QueuedPreparations {
    pub(crate) fn branch<F: Future>(&mut self, work: F) -> impl Future<Output = F::Output> {
        let owner = self.owner.as_ref().map(|parent| {
            // Publish the child before consuming its queued ownership.
            let child = parent.branch();
            parent.0.queued.fetch_sub(1, Ordering::SeqCst);
            child
        });
        self.remaining -= 1;
        match owner {
            Some(owner) => {
                let end = EndOwner(owner.clone());
                Either::Left(ASYNC_OWNER.scope(
                    owner,
                    work.map(move |output| {
                        drop(end);
                        output
                    }),
                ))
            }
            None => Either::Right(work),
        }
    }
}

impl Drop for QueuedPreparations {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            owner.0.queued.fetch_sub(self.remaining, Ordering::SeqCst);
        }
    }
}

struct Lease {
    owner: PreparationOwner,
    epoch: String,
    profile: String,
    operation: String,
    revision: AtomicU64,
}

#[derive(Clone, Default)]
pub(super) struct Preparations(Arc<Mutex<HashMap<Key, Weak<Lease>>>>);

struct Registration {
    registry: Preparations,
    key: Key,
    lease: Arc<Lease>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.lease.owner.revoke();
        let mut entries = self
            .registry
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries
            .get(&self.key)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(&self.lease)))
        {
            entries.remove(&self.key);
        }
    }
}

impl Preparations {
    fn register(&self, key: Key, epoch: &str, operation: &str) -> Result<Registration, StatusCode> {
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries
            .get(&key)
            .and_then(Weak::upgrade)
            .is_some_and(|lease| lease.owner.is_live())
        {
            return Err(StatusCode::CONFLICT);
        }
        entries.remove(&key);
        if entries.len() >= MAX_PREPARATIONS {
            entries.retain(|_, entry| entry.upgrade().is_some_and(|lease| lease.owner.is_live()));
            if entries.len() >= MAX_PREPARATIONS {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let lease = Arc::new(Lease {
            owner: PreparationOwner::default(),
            epoch: epoch.to_owned(),
            profile: key.profile.clone(),
            operation: operation.to_owned(),
            revision: AtomicU64::new(1),
        });
        entries.insert(key.clone(), Arc::downgrade(&lease));
        Ok(Registration {
            registry: self.clone(),
            key,
            lease,
        })
    }

    fn lookup(&self, key: &Key) -> Option<Arc<Lease>> {
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lease = entries.get(key)?.upgrade();
        let Some(lease) = lease.filter(|lease| lease.owner.is_live()) else {
            entries.remove(key);
            return None;
        };
        Some(lease)
    }

    fn snapshot_owned(&self, key: &Key, lease: &Arc<Lease>) -> Option<PreparationProgress> {
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !std::ptr::eq(entries.get(key)?.as_ptr(), Arc::as_ptr(lease)) {
            return None;
        }
        if !lease.owner.is_live() {
            entries.remove(key);
            return None;
        }
        Some(PreparationProgress {
            epoch: lease.epoch.clone(),
            profile: lease.profile.clone(),
            operation: lease.operation.clone(),
            revision: lease.revision.load(Ordering::SeqCst),
        })
    }

    async fn snapshot_proven(
        &self,
        key: &Key,
        instances: &Instances,
    ) -> Option<PreparationProgress> {
        let lease = self.lookup(key)?;
        let rows = instances.read().await;
        let mut owners = Vec::new();
        lease.owner.collect_owners(&mut owners);
        for owner in owners {
            owner.prove(&rows);
        }
        let snapshot = self.snapshot_owned(key, &lease);
        drop(rows);
        snapshot
    }

    #[cfg(test)]
    fn snapshot(&self, key: &Key) -> Option<PreparationProgress> {
        self.snapshot_owned(key, &self.lookup(key)?)
    }
}

async fn observe<F: Future>(
    registration: Registration,
    period: Duration,
    instances: Instances,
    work: F,
) -> F::Output {
    let owner = registration.lease.owner.clone();
    ASYNC_OWNER
        .scope(owner, async move {
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tokio::pin!(work);
            loop {
                tokio::select! {
                    biased;
                    result = &mut work => return result,
                    _ = ticks.tick() => {
                        // Continue polling work while waiting for rows: the
                        // handler itself may currently own their write guard.
                        tokio::select! {
                            biased;
                            result = &mut work => return result,
                            rows = instances.read() => {
                                let mut owners = Vec::new();
                                registration.lease.owner.collect_owners(&mut owners);
                                for owner in owners {
                                    owner.prove(&rows);
                                }
                                if registration.lease.owner.is_live() {
                                    // Stop cannot commit between ownership
                                    // proof and this revision's linearization.
                                    registration.lease.revision.fetch_add(1, Ordering::SeqCst);
                                }
                                drop(rows);
                            }
                        }
                    }
                }
            }
        })
        .await
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn preparation_route(request: &Request) -> bool {
    request.method() == Method::POST
        && request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|path| {
                matches!(
                    path.as_str(),
                    "/api/sessions"
                        | "/api/sessions/{id}/ensure"
                        | "/api/sessions/{id}/start"
                        | "/api/sessions/{id}/restart"
                        | "/api/sessions/restart-all"
                        | "/api/sessions/{id}/recreate-container"
                        | "/api/sessions/{id}/terminal"
                        | "/api/sessions/{id}/container-terminal"
                        | "/api/sessions/{id}/tools/ensure"
                        | "/api/sessions/{id}/projects"
                        | "/api/sessions/{id}/acp/spawn"
                        | "/api/sessions/{id}/acp/restart"
                        | "/api/acp/quickstart"
                        | "/api/sessions/import/launch"
                        | "/api/sandbox/login"
                        | "/api/suggestions/start"
                        | "/api/suggestions/start-batch"
                )
            })
}

/// Runs *inside* mutation_scope's detached worker and after auth, CityHall and
/// epoch admission, before body extraction or any long handler-side wait.
pub(super) async fn middleware(
    State(state): State<Arc<AppState>>,
    Extension(registry): Extension<Preparations>,
    request: Request,
    next: Next,
) -> Response {
    // Handlers retain read-only admission: Ensure can observe an existing
    // agent without launching one, so progress tracking must not reject it.
    if state.read_only
        || !preparation_route(&request)
        || !request.headers().contains_key(PREPARATION_KEY_HEADER)
    {
        return next.run(request).await;
    }
    let mut keys = request.headers().get_all(PREPARATION_KEY_HEADER).iter();
    let key = keys
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_key(value));
    let Some(key) = key.filter(|_| keys.next().is_none()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(caller) = caller(&request, state.auth_mode == "none") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let key = Key {
        caller,
        profile: state.served_profile().to_string(),
        key: key.to_owned(),
    };
    let registration = match registry.register(key, state.runtime.epoch(), request.uri().path()) {
        Ok(registration) => registration,
        Err(status) => return status.into_response(),
    };
    observe(
        registration,
        aoe_daemon_client::deadlines::SANDBOX_PREPARATION_WINDOW / 6,
        state.instances.clone(),
        next.run(request),
    )
    .await
}

pub(super) async fn get(
    State(state): State<Arc<AppState>>,
    Extension(registry): Extension<Preparations>,
    Path(key): Path<String>,
    request: Request,
) -> Response {
    let selected = caller(&request, state.auth_mode == "none")
        .zip(valid_key(&key).then_some(key))
        .map(|(caller, key)| Key {
            caller,
            profile: state.served_profile().to_string(),
            key,
        });
    let snapshot = if let Some(key) = selected {
        registry.snapshot_proven(&key, &state.instances).await
    } else {
        None
    };
    let mut response = match snapshot {
        Some(progress) => Json(progress).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    };
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key {
            caller: Caller::Token([1; 32], None),
            profile: "default".into(),
            key: uuid::Uuid::new_v4().to_string(),
        }
    }

    #[test]
    fn preparation_keys_accept_browser_fallbacks_but_bound_untrusted_input() {
        assert!(valid_key("lan-1234_random-key"));
        assert!(valid_key(&uuid::Uuid::new_v4().to_string()));
        assert!(valid_key(&"x".repeat(128)));
        for invalid in [
            "".to_owned(),
            "x".repeat(129),
            "a/b".into(),
            "a?b".into(),
            "a b".into(),
        ] {
            assert!(!valid_key(&invalid));
        }
    }

    #[test]
    fn preparation_lookup_is_scoped_and_never_renews() {
        let registry = Preparations::default();
        let key = key();
        let owner = registry
            .register(key.clone(), "epoch", "/api/sessions")
            .unwrap();
        let first = registry.snapshot(&key).unwrap();
        let mut other = key.clone();
        other.caller = Caller::Token([2; 32], None);
        assert!(registry.snapshot(&other).is_none());
        other = key.clone();
        other.profile = "other".into();
        assert!(registry.snapshot(&other).is_none());
        assert_eq!(registry.snapshot(&key).unwrap().revision, first.revision);
        assert_eq!(first.epoch, "epoch");
        assert_eq!(first.profile, "default");
        assert_eq!(first.operation, "/api/sessions");
        drop(owner);
        assert!(registry.snapshot(&key).is_none());
    }

    #[test]
    fn preparation_browser_identity_is_not_the_shared_token() {
        let request = |session: &str, device| {
            let mut request = Request::new(axum::body::Body::empty());
            request.extensions_mut().insert(Principal::Device);
            request
                .extensions_mut()
                .insert(AuthenticatedTokenHash([1; 32]));
            request
                .extensions_mut()
                .insert(AuthenticatedBrowserSession(session.into()));
            request
                .extensions_mut()
                .insert(AuthenticatedDeviceClient(device));
            request
        };
        let alice = caller(&request("alice", [1; 32]), false).unwrap();
        assert_ne!(alice, caller(&request("bob", [1; 32]), false).unwrap());
        assert_ne!(alice, caller(&request("alice", [2; 32]), false).unwrap());
        let mut unauthenticated = Request::new(axum::body::Body::empty());
        unauthenticated
            .extensions_mut()
            .insert(AuthenticatedDeviceClient([1; 32]));
        assert!(caller(&unauthenticated, false).is_none());
    }

    #[test]
    fn preparation_duplicate_cannot_replace_and_old_drop_cannot_remove_successor() {
        let registry = Preparations::default();
        let key = key();
        let first = registry
            .register(key.clone(), "epoch", "/api/sessions")
            .unwrap();
        assert!(matches!(
            registry.register(key.clone(), "epoch", "/api/other"),
            Err(StatusCode::CONFLICT)
        ));
        first.lease.owner.revoke();
        assert!(registry.snapshot(&key).is_none());
        let second = registry
            .register(key.clone(), "epoch", "/api/next")
            .unwrap();
        drop(first);
        assert_eq!(registry.snapshot(&key).unwrap().operation, "/api/next");
        drop(second);
        assert!(registry.snapshot(&key).is_none());
    }

    #[test]
    fn preparation_capacity_recovers_after_owner_completion() {
        let registry = Preparations::default();
        let mut owners: Vec<_> = (0..MAX_PREPARATIONS)
            .map(|_| registry.register(key(), "epoch", "/api/sessions").unwrap())
            .collect();
        assert!(matches!(
            registry.register(key(), "epoch", "/api/sessions"),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        ));
        owners.pop();
        assert!(registry.register(key(), "epoch", "/api/sessions").is_ok());
    }

    fn launch_row() -> (crate::session::Instance, u64) {
        let mut row = crate::session::Instance::new("Preparing", "/tmp/preparation-fixture");
        row.source_profile = "default".into();
        let generation = row
            .try_acquire_lifecycle_reservation(
                crate::session::LifecycleOperation::Launch,
                crate::time::Duration::seconds(60),
                crate::time::Timestamp::now(),
            )
            .unwrap();
        (row, generation)
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_canonical_supersession_fences_heartbeat_and_lookup() {
        let registry = Preparations::default();
        let key = key();
        let (row, generation) = launch_row();
        let instances: Instances = Arc::new(tokio::sync::RwLock::new(vec![row.clone()]));
        let registration = registry
            .register(key.clone(), "epoch", "/api/sessions/id/start")
            .unwrap();
        registration
            .lease
            .owner
            .bind_launch(&row.source_profile, &row.id, generation);
        let mut lookup_key = key.clone();
        lookup_key.key.push_str("-lookup");
        let lookup = registry
            .register(lookup_key.clone(), "epoch", "/api/sessions/id/start")
            .unwrap();
        lookup
            .lease
            .owner
            .bind_launch(&row.source_profile, &row.id, generation);
        let lease = registration.lease.clone();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (finish, finished) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(observe(
            registration,
            Duration::from_millis(10),
            instances.clone(),
            async {
                let _ = entered.send(());
                finished.await.unwrap();
            },
        ));
        started.await.unwrap();
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        let revision = registry
            .snapshot_proven(&key, &instances)
            .await
            .unwrap()
            .revision;
        assert!(revision > 1);
        {
            let mut rows = instances.write().await;
            rows[0].lifecycle_generation += 1;
            let reservation = rows[0].lifecycle_reservation.as_mut().unwrap();
            reservation.generation += 1;
            reservation.op = crate::session::LifecycleOperation::Stop;
        }
        // Lookup proves the generation immediately, without a renewal timer.
        assert!(registry
            .snapshot_proven(&lookup_key, &instances)
            .await
            .is_none());
        tokio::time::advance(Duration::from_millis(20)).await;
        tokio::task::yield_now().await;
        assert_eq!(lease.revision.load(Ordering::SeqCst), revision);
        assert!(registry.snapshot(&key).is_none());
        assert!(!worker.is_finished(), "the stopped hook still runs");
        finish.send(()).unwrap();
        worker.await.unwrap();
    }

    #[test]
    fn preparation_launch_proof_rejects_missing_wrong_profile_operation_or_generation() {
        let (row, generation) = launch_row();
        for change in 0..5 {
            let owner = PreparationOwner::default();
            owner.bind_launch(&row.source_profile, &row.id, generation);
            owner.prove(std::slice::from_ref(&row));
            assert!(owner.is_live());
            let mut changed = row.clone();
            match change {
                0 => changed.source_profile = "other".into(),
                1 => {
                    changed.lifecycle_reservation.as_mut().unwrap().op =
                        crate::session::LifecycleOperation::Stop
                }
                2 => changed.lifecycle_generation += 1,
                3 => changed.lifecycle_reservation = None,
                _ => changed.id = "another-session".into(),
            }
            owner.prove(&[changed]);
            assert!(!owner.is_live());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_superseded_worker_stays_alive_without_renewing() {
        let registry = Preparations::default();
        let key = key();
        let registration = registry
            .register(key.clone(), "epoch", "/api/sessions")
            .unwrap();
        let lease = registration.lease.clone();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (finish, finished) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(observe(
            registration,
            Duration::from_millis(10),
            Default::default(),
            async {
                let _ = entered.send(());
                finished.await.unwrap();
            },
        ));
        started.await.unwrap();
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(lease.revision.load(Ordering::SeqCst) > 1);
        lease.owner.revoke();
        let revision = lease.revision.load(Ordering::SeqCst);
        tokio::time::advance(Duration::from_millis(30)).await;
        tokio::task::yield_now().await;
        assert_eq!(lease.revision.load(Ordering::SeqCst), revision);
        assert!(registry.snapshot(&key).is_none());
        assert!(!worker.is_finished(), "the hook is still allowed to run");
        finish.send(()).unwrap();
        worker.await.unwrap();
        assert!(registry.snapshot(&key).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_queued_batch_items_keep_progress_after_active_owner_is_lost() {
        let registry = Preparations::default();
        let key = key();
        let registration = registry
            .register(key.clone(), "epoch", "/api/suggestions/start-batch")
            .unwrap();
        let (lost, loss) = tokio::sync::oneshot::channel();
        let (release_hook, hook_released) = tokio::sync::oneshot::channel();
        let (start_next, next_started) = tokio::sync::oneshot::channel();
        let (next_done, next_completed) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(observe(
            registration,
            Duration::from_millis(10),
            Default::default(),
            async move {
                let mut batch = batch(2);
                let stopped = batch.branch(async move {
                    current().unwrap().revoke();
                    let _ = lost.send(());
                    hook_released.await.unwrap();
                });
                let queued = async move {
                    next_started.await.unwrap();
                    batch.branch(async {}).await;
                    let _ = next_done.send(());
                };
                tokio::join!(stopped, queued);
            },
        ));
        loss.await.unwrap();
        let before = registry.snapshot(&key).unwrap().revision;
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(registry.snapshot(&key).unwrap().revision > before);
        start_next.send(()).unwrap();
        next_completed.await.unwrap();
        assert!(
            registry.snapshot(&key).is_none(),
            "only the stopped hook remains"
        );
        assert!(!worker.is_finished());
        release_hook.send(()).unwrap();
        worker.await.unwrap();
        assert!(registry.snapshot(&key).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_detached_worker_outlives_request_and_cleans_completion() {
        let registry = Preparations::default();
        let key = key();
        let registration = registry
            .register(key.clone(), "epoch", "/api/sessions")
            .unwrap();
        let work = Arc::new(crate::runtime_work::RuntimeWork::default());
        let (entered, started) = tokio::sync::oneshot::channel();
        let (finish, finished) = tokio::sync::oneshot::channel();
        let request = tokio::spawn({
            let work = work.clone();
            async move {
                work.run(
                    "preparation.test",
                    observe(
                        registration,
                        Duration::from_millis(10),
                        Default::default(),
                        async {
                            let _ = entered.send(());
                            finished.await.unwrap();
                        },
                    ),
                )
                .await
            }
        });
        started.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        let before = registry.snapshot(&key).unwrap().revision;
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(registry.snapshot(&key).unwrap().revision > before);
        finish.send(()).unwrap();
        work.drain().await;
        assert!(registry.snapshot(&key).is_none());
    }

    #[tokio::test]
    async fn preparation_panic_and_cancellation_remove_progress() {
        let registry = Preparations::default();
        let key = key();
        let registration = registry
            .register(key.clone(), "epoch", "/api/sessions")
            .unwrap();
        let panic = tokio::spawn(observe(
            registration,
            Duration::from_millis(1),
            Default::default(),
            async {
                spawn_blocking(|| panic!("injected preparation panic"))
                    .await
                    .unwrap();
            },
        ));
        assert!(panic.await.unwrap_err().is_panic());
        assert!(registry.snapshot(&key).is_none());
        let registration = registry
            .register(key.clone(), "epoch", "/api/sessions")
            .unwrap();
        let (entered, started) = tokio::sync::oneshot::channel();
        let cancel = tokio::spawn(observe(
            registration,
            Duration::from_millis(1),
            Default::default(),
            async {
                let _ = entered.send(());
                std::future::pending::<()>().await;
            },
        ));
        started.await.unwrap();
        cancel.abort();
        assert!(cancel.await.unwrap_err().is_cancelled());
        assert!(registry.snapshot(&key).is_none());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn preparation_authenticated_routes_keep_work_and_reject_other_identities() {
        use base64::Engine;
        use tower::ServiceExt;

        let home = tempfile::tempdir().unwrap();
        let _home = crate::session::test_support::isolate_app_dir_at(home.path());
        let state = crate::server::test_support::build_test_app_state_with_policy_configured(
            Vec::new(),
            vec!["localhost".into()],
            Vec::new(),
            Some("preparation-test-token".into()),
            |state| state.auth_mode = "token",
        );
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        let finished = Arc::new(Mutex::new(Some(finished)));
        let app = axum::Router::new()
            .route("/api/preparations/{key}", axum::routing::get(get))
            .route(
                "/api/sessions",
                axum::routing::post({
                    let (entered, finished) = (entered.clone(), finished.clone());
                    move || {
                        let entered = entered.clone();
                        let finished = finished.lock().unwrap().take().unwrap();
                        async move {
                            spawn_blocking(move || {
                                assert!(current().is_some());
                                entered.add_permits(1);
                                // Sender drop also releases this thread if the test fails.
                                let _ = finished.recv();
                                StatusCode::NO_CONTENT
                            })
                            .await
                            .unwrap()
                        }
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                super::super::runtime::mutation_scope,
            ))
            .layer(Extension(Preparations::default()))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                super::super::runtime::epoch_gate,
            ))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                super::super::access::cityhall_gate,
            ))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                super::super::auth::auth_middleware,
            ))
            .with_state(state.clone());
        let key = uuid::Uuid::new_v4().to_string();
        let lookup = format!("/api/preparations/{key}");
        let request = |method, path: &str| {
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", "Bearer preparation-test-token")
                .header(PREPARATION_KEY_HEADER, &key)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let original = tokio::spawn(
            app.clone()
                .oneshot(request(Method::POST, "/api/sessions?wait=1")),
        );
        tokio::time::timeout(Duration::from_secs(2), entered.acquire())
            .await
            .expect("the authenticated preparation must reach its worker")
            .unwrap()
            .forget();
        original.abort();
        assert!(original.await.unwrap_err().is_cancelled());
        let response = app
            .clone()
            .oneshot(request(Method::GET, &lookup))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let progress: PreparationProgress = serde_json::from_slice(&body).unwrap();
        assert_eq!(progress.operation, "/api/sessions");
        assert_eq!(progress.epoch, state.runtime.epoch());
        assert_eq!(
            app.clone()
                .oneshot(request(Method::POST, "/api/sessions"))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        let mut other_browser = request(Method::GET, &lookup);
        other_browser.headers_mut().insert(
            "x-aoe-device-binding",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode([9; 32])
                .parse()
                .unwrap(),
        );
        assert_eq!(
            app.clone().oneshot(other_browser).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        let mut unauthenticated = request(Method::GET, &lookup);
        unauthenticated.headers_mut().remove("authorization");
        assert_eq!(
            app.clone().oneshot(unauthenticated).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let mut stale_epoch = request(Method::GET, &lookup);
        stale_epoch.headers_mut().insert(
            crate::daemon::RUNTIME_EPOCH_HEADER,
            "old-daemon".parse().unwrap(),
        );
        assert_ne!(
            app.clone().oneshot(stale_epoch).await.unwrap().status(),
            StatusCode::OK
        );
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), state.runtime.work.drain())
            .await
            .expect("the original worker must complete after its gate opens");
        assert_eq!(
            app.oneshot(request(Method::GET, &lookup))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_blocking_generation_loss_stops_only_its_batch_branch() {
        let root = PreparationOwner::default();
        ASYNC_OWNER
            .scope(root.clone(), async {
                let (started, wait) = tokio::sync::oneshot::channel();
                let (finish, done) = tokio::sync::oneshot::channel();
                let mut batch = batch(2);
                let stopped = batch.branch(async {
                    spawn_blocking(|| current().unwrap().revoke())
                        .await
                        .unwrap();
                    let _ = started.send(());
                    done.await.unwrap();
                });
                let running = batch.branch(async {
                    wait.await.unwrap();
                    assert!(root.is_live(), "another owned item still runs");
                    finish.send(()).unwrap();
                });
                tokio::join!(stopped, running);
            })
            .await;
        assert!(
            !root.is_live(),
            "completed/revoked items cannot renew a batch"
        );
    }
}
