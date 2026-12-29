//! The URL tests `urltest`, `load-balance` and `fallback` check their
//! members with: every member at once, through it, every `interval`, while
//! the group is in use and the network is up, and at once when the network
//! changes, as sing-box's urltest does.

use std::collections::{hash_map, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use futures::future::{abortable, AbortHandle, BoxFuture};
use futures::FutureExt;
use serde_derive::Deserialize;
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::debug;

use super::members::{Member, MemberKey, MemberLatencies, Members, Snapshot, Tested};
use crate::adapter::AnyOutboundHandler;
use crate::app::healthcheck::HttpProbe;
use crate::app::SyncDnsClient;
use crate::net::network::Network;

/// How long one test may take, by default, before its member counts as
/// failed.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// A failed connection asks for the members to be tested again, but not
/// more often than this.
const MIN_RETEST: Duration = Duration::from_secs(2);

/// How many failed connections that do not tell the member is down, within
/// a test's timeout of the first, have the members tested again: Mihomo's
/// `max-failed-times` default (adapter/outboundgroup/groupbase.go).
pub const DEFAULT_MAX_FAILED_TIMES: u32 = 5;

/// The failed connections counted since the last round of tests, as
/// Mihomo's groups count them (adapter/outboundgroup/groupbase.go,
/// `onDialFailed`): within `window` of the first.
#[derive(Default)]
#[cfg_attr(
    not(any(feature = "outbound-urltest", feature = "outbound-fallback")),
    allow(dead_code)
)]
struct Failures {
    count: u32,
    first: Option<Instant>,
}

impl Failures {
    /// Counts one at `now`; whether `max` were counted within `window` of
    /// the first. A failure past the window counts as the first of a new
    /// one, where Mihomo drops it with the count: one it would miss.
    #[cfg_attr(
        not(any(feature = "outbound-urltest", feature = "outbound-fallback")),
        allow(dead_code)
    )]
    fn failed(&mut self, now: Instant, window: Duration, max: u32) -> bool {
        match self.first {
            Some(first) if now.duration_since(first) <= window => {}
            _ => {
                self.count = 0;
                self.first = Some(now);
            }
        }
        self.count += 1;
        self.count >= max
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

pub use crate::app::healthcheck::DEFAULT_URL;
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(3 * 60);

/// With several check URLs, which a member must answer to pass, a
/// fallback's `url_policy`.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UrlPolicy {
    /// One of them: a member passes when one URL answers, which tells a
    /// dead member from a URL blocked.
    #[default]
    Any,
    /// Every one of them.
    All,
}

/// What a checker requests through each member to test it: one URL, or
/// several, tested at once, and which must answer, see `UrlPolicy`.
pub struct Probes {
    probes: Vec<HttpProbe>,
    policy: UrlPolicy,
}

impl Probes {
    /// Of `probes`, one at least, under `policy`.
    #[cfg(feature = "outbound-fallback")]
    pub fn new(probes: Vec<HttpProbe>, policy: UrlPolicy) -> Self {
        assert!(!probes.is_empty(), "one probe at least");
        Self { probes, policy }
    }

    /// The first URL's: the one the API shows.
    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    fn first(&self) -> &HttpProbe {
        &self.probes[0]
    }

    /// Whether they test as `other` do: the same URLs, in order, the same
    /// statuses passing, the same policy.
    fn tests_as(&self, other: &Probes) -> bool {
        self.policy == other.policy
            && self.probes.len() == other.probes.len()
            && self
                .probes
                .iter()
                .zip(&other.probes)
                .all(|(a, b)| a.tests_as(b))
    }
}

impl From<HttpProbe> for Probes {
    fn from(probe: HttpProbe) -> Self {
        Self {
            probes: vec![probe],
            policy: UrlPolicy::Any,
        }
    }
}

/// Runs a member's `tests`, one per URL, in order, at once, each for
/// `timeout` at most: what each gave, and the member's latency under
/// `policy`, none if it failed. Under `any`, the latency is that of the
/// first URL that answered; under `all`, the first URL's, once every one
/// answered. With one URL, both are its own test.
async fn run_tests<Fut>(
    policy: UrlPolicy,
    timeout: Duration,
    tests: impl IntoIterator<Item = Fut>,
) -> (Vec<Result<Duration, String>>, Option<Duration>)
where
    Fut: Future<Output = anyhow::Result<Duration>>,
{
    let results: Vec<Result<Duration, String>> =
        futures::future::join_all(tests.into_iter().map(|test| async move {
            match tokio::time::timeout(timeout, test).await {
                Ok(Ok(latency)) => Ok(latency),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("timed out".to_string()),
            }
        }))
        .await;
    let latency = match policy {
        UrlPolicy::Any => results.iter().find_map(|r| r.as_ref().ok().copied()),
        UrlPolicy::All => match results.iter().all(Result::is_ok) {
            true => results.first().and_then(|r| r.as_ref().ok().copied()),
            false => None,
        },
    };
    (results, latency)
}

/// Whether the rounds test `member`; in `members`, where the smart group,
/// which has no checker, reads it too.
pub(crate) use super::members::is_tested;

/// How many rounds in a row turn a member's standing, a fallback's
/// `debounce`: `fail_after` failed rounds take a member that is up down,
/// `recover_after` passed ones bring one that is down back up. One and
/// one, the default, go by the last round alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Debounce {
    pub fail_after: u32,
    pub recover_after: u32,
}

impl Default for Debounce {
    fn default() -> Self {
        Self {
            fail_after: 1,
            recover_after: 1,
        }
    }
}

/// Whether a member is up, as its rounds have it, and how many rounds in
/// a row went the other way since it last turned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub up: bool,
    pub against: u32,
}

impl Standing {
    #[cfg(feature = "outbound-fallback")]
    const DOWN: Self = Self {
        up: false,
        against: 0,
    };

    /// The standing a member's first round gives it: what the round says,
    /// there being nothing before it to weigh it against.
    fn first(passed: bool) -> Self {
        Self {
            up: passed,
            against: 0,
        }
    }

    /// Counts a round, `passed` or not; whether the standing turned.
    fn counted(&mut self, passed: bool, debounce: Debounce) -> bool {
        if passed == self.up {
            self.against = 0;
            return false;
        }
        self.against = self.against.saturating_add(1);
        let needed = match self.up {
            true => debounce.fail_after,
            false => debounce.recover_after,
        };
        if self.against < needed {
            return false;
        }
        *self = Self::first(passed);
        true
    }
}

/// Called after every round of tests with the checker, the members tested
/// and their latencies, in the same order; none for a member that failed,
/// and for one that is not tested, see `is_tested`.
pub type OnTested = Box<dyn Fn(&Checker, &Snapshot, &[Option<Duration>]) + Send + Sync>;

pub struct Checker {
    tag: String,
    members: Arc<Members>,
    probes: Probes,
    dns_client: SyncDnsClient,
    /// Tests pause while it is down: the members are not failed for it.
    network: Network,
    interval: Duration,
    /// How long one test, of one URL, may take before it counts as
    /// failed; also the window failed connections are counted in.
    timeout: Duration,
    /// How many failed connections within `timeout` have the members
    /// tested, see `failed`.
    #[cfg_attr(
        not(any(feature = "outbound-urltest", feature = "outbound-fallback")),
        allow(dead_code)
    )]
    max_failed_times: u32,
    failures: Mutex<Failures>,
    /// Tests pause once the group has not been used for this long, and
    /// resume, at once, when it is used again.
    idle: Option<Duration>,
    /// A member is taken to be up until it is tested; one that is not
    /// tested, see `is_tested`, has none.
    latencies: MemberLatencies,
    /// How many rounds in a row turn a member's standing.
    debounce: Debounce,
    /// The members' standings, as their rounds turn them; a member missing
    /// was not tested yet, or is not tested, and is up.
    standings: Mutex<HashMap<MemberKey, Standing>>,
    /// Held through a round: one asked for through the API waits for the
    /// one under way, rather than running beside it.
    round: tokio::sync::Mutex<()>,
    last_used: Mutex<Instant>,
    wake: Notify,
    /// Whether the next round runs even though the group is idle: the
    /// network changed.
    forced: AtomicBool,
    /// Whether every tested member currently stands down, so the next
    /// successful real connection wakes a recovery check.
    all_down: AtomicBool,
    on_tested: OnTested,
    /// The test loop, until there is a runtime to spawn it on.
    task: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl Checker {
    /// A checker of `members`, and the handle that stops its tests.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: &str,
        members: Arc<Members>,
        probes: Probes,
        dns_client: SyncDnsClient,
        network: Network,
        interval: Duration,
        timeout: Duration,
        max_failed_times: u32,
        idle: Option<Duration>,
        debounce: Debounce,
        on_tested: OnTested,
    ) -> (Arc<Self>, AbortHandle) {
        let checker = Arc::new(Self {
            tag: tag.to_string(),
            members,
            probes,
            dns_client,
            network,
            interval,
            timeout,
            max_failed_times,
            failures: Default::default(),
            idle,
            latencies: Default::default(),
            debounce,
            standings: Default::default(),
            round: Default::default(),
            last_used: Mutex::new(Instant::now()),
            wake: Notify::new(),
            forced: AtomicBool::new(false),
            all_down: AtomicBool::new(false),
            on_tested,
            task: Mutex::new(None),
        });
        // The loop holds the checker weakly: a checker that is dropped
        // before its loop was ever spawned is not kept alive by it.
        let (task, abort_handle) = abortable(test_loop(Arc::downgrade(&checker)));
        if let Ok(mut slot) = checker.task.lock() {
            *slot = Some(task.map(|_| ()).boxed());
        }
        checker.start();
        (checker, abort_handle)
    }

    /// Spawns the test loop, once there is a runtime: a configuration can
    /// be built without one, to be checked.
    fn start(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let task = self.task.lock().ok().and_then(|mut slot| slot.take());
        if let Some(task) = task {
            crate::runtime::scope::spawn_essential("group health check", task);
        }
    }

    /// For the selector, which shows them.
    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    pub fn latencies(&self) -> MemberLatencies {
        self.latencies.clone()
    }

    /// The members it tests now.
    pub fn members(&self) -> Arc<Snapshot> {
        self.members.load()
    }

    /// Whether it tests its members as `other` does: the same URLs and
    /// statuses passing, under the same policy, on the same network.
    fn tests_as(&self, other: &Checker) -> bool {
        self.probes.tests_as(&other.probes) && self.network.is(&other.network)
    }

    /// Starts from what `previous` found, the checker of the group this
    /// one's replaces, if it tests as this one does: of the members it
    /// had, `before`, those that are members here and that `unchanged`
    /// says are as they were, given each as it was and as it is, take
    /// their last checks and standings, but not the failed connections
    /// counted. Those of a round that ended first stay. The group then
    /// chooses, as after a round, a member with no check carried counting
    /// as one with no latency. The tests go on as they would: their first
    /// round replaces what was carried.
    pub fn carry(
        &self,
        previous: &Checker,
        before: &Snapshot,
        unchanged: impl Fn(&Member, &Member) -> bool,
    ) {
        if !self.tests_as(previous) {
            return;
        }
        let snapshot = self.members.load();
        let was: HashMap<&MemberKey, &Member> =
            before.members.iter().map(|m| (&m.key, m)).collect();
        let carried: Vec<&MemberKey> = snapshot
            .members
            .iter()
            .filter(|now| was.get(&now.key).is_some_and(|was| unchanged(was, now)))
            .map(|m| &m.key)
            .collect();
        let tested: Vec<(MemberKey, Tested)> = previous.latencies.read(|tested| {
            carried
                .iter()
                .filter_map(|&key| tested.get(key).map(|t| (key.clone(), *t)))
                .collect()
        });
        let standings: Vec<(MemberKey, Standing)> = {
            let standings = previous.standings.lock().unwrap_or_else(|e| e.into_inner());
            carried
                .iter()
                .filter_map(|&key| standings.get(key).map(|s| (key.clone(), *s)))
                .collect()
        };
        if tested.is_empty() && standings.is_empty() {
            return;
        }
        {
            let mut current = self.standings.lock().unwrap_or_else(|e| e.into_inner());
            for (key, standing) in standings {
                current.entry(key).or_insert(standing);
            }
        }
        self.latencies.update(|current| {
            let mut changed = false;
            for (key, t) in tested {
                if let hash_map::Entry::Vacant(e) = current.entry(key) {
                    e.insert(t);
                    changed = true;
                }
            }
            changed
        });
        let latencies: Vec<Option<Duration>> = self.latencies.read(|tested| {
            snapshot
                .members
                .iter()
                .map(|m| tested.get(&m.key).and_then(|t| t.latency))
                .collect()
        });
        debug!(
            "[{}] carries the checks of {} members over",
            self.tag,
            carried.len()
        );
        (self.on_tested)(self, &snapshot, &latencies);
    }

    /// Whether `member` stands up, as its rounds of tests have it, see
    /// `Debounce`, or was not tested yet, or is not tested, see
    /// `is_tested`. With the default debounce, as
    /// load-balance and urltest have it, whether it passed its last test.
    /// A `pass` outbound is never up, see `Snapshot::first_up`; this goes
    /// by the tests only.
    #[cfg(any(feature = "outbound-load-balance", feature = "outbound-fallback"))]
    pub fn is_up(&self, member: &MemberKey) -> bool {
        self.standing(member).is_none_or(|s| s.up)
    }

    /// Whether `member` passed its last test, or was not tested yet,
    /// whatever its standing.
    #[cfg(feature = "outbound-fallback")]
    pub fn passed(&self, member: &MemberKey) -> bool {
        self.latencies.read(|l| is_up(l, member))
    }

    /// `member`'s standing, if it was tested.
    #[cfg(any(feature = "outbound-load-balance", feature = "outbound-fallback"))]
    pub fn standing(&self, member: &MemberKey) -> Option<Standing> {
        self.standings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(member)
            .copied()
    }

    #[cfg(feature = "outbound-fallback")]
    pub fn debounce(&self) -> Debounce {
        self.debounce
    }

    /// Counts a test of `member`, `passed` or not, toward its standing.
    fn count(
        standings: &mut HashMap<MemberKey, Standing>,
        debounce: Debounce,
        member: &MemberKey,
        passed: bool,
    ) {
        match standings.get_mut(member) {
            Some(standing) => {
                standing.counted(passed, debounce);
            }
            None => {
                standings.insert(member.clone(), Standing::first(passed));
            }
        }
    }

    /// A connection through `member` failed in a way that says the member
    /// itself cannot be reached: it is down from now until rounds of tests
    /// that begin after this pass it, `recover_after` in a row, which are
    /// asked for. `fail_after` does not apply: such a failure is evidence
    /// enough. True if it was up. Not for a member that is not tested, see
    /// `is_tested`, which no round would bring back.
    #[cfg(feature = "outbound-fallback")]
    pub fn mark_down(&self, member: &MemberKey) -> bool {
        let at = SystemTime::now();
        let was_up = self
            .standings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(member.clone(), Standing::DOWN)
            .is_none_or(|s| s.up);
        // One that failed its last test and still stood is down from now
        // too: a round under way does not bring it back.
        self.latencies.update(|tested| {
            if !was_up && tested.get(member).is_some_and(|t| t.latency.is_none()) {
                return false;
            }
            tested.insert(member.clone(), Tested { latency: None, at });
            true
        });
        if was_up {
            debug!(
                "[{}] [{}] is down until tested again",
                self.tag, member.name
            );
        }
        let snapshot = self.members.load();
        if self.every_tested_down(&snapshot) {
            self.all_down.store(true, Ordering::Relaxed);
        }
        self.retest();
        was_up
    }

    fn every_tested_down(&self, snapshot: &Snapshot) -> bool {
        let standings = self.standings.lock().unwrap_or_else(|e| e.into_inner());
        let mut any_tested = false;
        for m in &snapshot.members {
            if m.handler.is_pass() || !is_tested(&m.handler) {
                continue;
            }
            any_tested = true;
            if standings.get(&m.key).is_none_or(|s| s.up) {
                return false;
            }
        }
        any_tested
    }

    /// A test of `member` made elsewhere, through the API, ended at `at`:
    /// it counts as the member's last check, and as a round toward its
    /// standing, and, once every member was checked, the group chooses
    /// again, as after a round. One of a member the group does not test,
    /// see `is_tested`, says nothing of it, and is dropped.
    ///
    /// It never awaits and never takes the selector's `RwLock`; it may set
    /// the `Selection`, whose own lock is separate. The API calls it under
    /// the selector's read lock, so this must stay true.
    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    pub fn record(&self, member: &MemberKey, latency: Option<Duration>, at: SystemTime) {
        let snapshot = self.members.load();
        let tested = snapshot
            .position(member)
            .is_some_and(|i| is_tested(&snapshot.members[i].handler));
        if !tested {
            return;
        }
        Self::count(
            &mut self.standings.lock().unwrap_or_else(|e| e.into_inner()),
            self.debounce,
            member,
            latency.is_some(),
        );
        self.latencies.update(|tested| {
            let new = Tested { latency, at };
            tested.insert(member.clone(), new) != Some(new)
        });
        let latencies: Option<Vec<Option<Duration>>> = self.latencies.read(|tested| {
            snapshot
                .members
                .iter()
                .map(|m| match is_tested(&m.handler) {
                    true => tested.get(&m.key).map(|t| t.latency),
                    false => Some(None),
                })
                .collect()
        });
        if let Some(latencies) = latencies {
            (self.on_tested)(self, &snapshot, &latencies);
        }
    }

    /// Tests every member now, after the round under way if there is one,
    /// and returns the members tested with their latencies, as the round
    /// leaves them.
    ///
    /// Cancellation-safe: the round writes its results only once every
    /// test is done, so a future dropped before then records nothing; the
    /// round's lock goes with it; and the scheduled rounds run in a task of
    /// their own, which it does not touch. A request that times out and is
    /// dropped so discards the whole round's measurements: the group keeps
    /// showing the previous round's until its next scheduled check. Mihomo's
    /// group test returns partial results instead.
    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    pub async fn check(&self) -> (Arc<Snapshot>, Vec<Option<Duration>>) {
        self.start();
        self.test_all().await
    }

    /// Notes that the group is being used, which resumes paused tests.
    pub fn used(&self) {
        self.start();
        let now = Instant::now();
        let was_idle = match self.last_used.lock() {
            Ok(mut last) => {
                let idle = self
                    .idle
                    .is_some_and(|idle| now.duration_since(*last) > idle);
                *last = now;
                idle
            }
            Err(_) => false,
        };
        if was_idle {
            self.wake.notify_one();
        }
    }

    /// Asks for the members to be tested again soon, after a connection
    /// through one failed.
    pub fn retest(&self) {
        self.wake.notify_one();
    }

    /// A connection through a member failed in a way that does not tell
    /// the member is down (see `attempt::member_unreachable`): the members
    /// are tested again once `max_failed_times` such failures were counted
    /// within a test's timeout of the first, as Mihomo's groups do, not at
    /// each, so that a destination that fails every connection does not
    /// keep the tests running.
    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    pub fn failed(&self) {
        let enough = self
            .failures
            .lock()
            .map(|mut f| f.failed(Instant::now(), self.timeout, self.max_failed_times))
            .unwrap_or(true);
        if enough {
            debug!(
                "[{}] {} connections failed, tests again",
                self.tag, self.max_failed_times
            );
            self.retest();
        }
    }

    /// A connection through a member succeeded: the failures counted are
    /// forgotten, unless a round of tests is under way, which forgets them
    /// as it ends; as Mihomo's `onDialSuccess`. When every tested member
    /// stood down, wakes a recovery check so healthy standings return
    /// without waiting for the full check interval.
    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    pub fn succeeded(&self) {
        if self.round.try_lock().is_ok() {
            if let Ok(mut f) = self.failures.lock() {
                f.reset();
            }
        }
        if self.all_down.load(Ordering::Relaxed) && self.all_down.swap(false, Ordering::Relaxed) {
            debug!(
                "[{}] a connection succeeded while all members stood down, tests again",
                self.tag
            );
            self.retest();
        }
    }

    /// The network changed: the members are tested again at once, idle
    /// as the group may be, unless it is down, when the change that ends
    /// that tests them. The latencies known are kept until then, as
    /// sing-box keeps its history. Twice is as once.
    pub fn network_changed(&self) {
        if self.network.is_down() {
            return;
        }
        self.start();
        self.forced.store(true, Ordering::Relaxed);
        self.wake.notify_one();
    }

    fn is_idle(&self) -> bool {
        let Some(idle) = self.idle else {
            return false;
        };
        self.last_used
            .lock()
            .map(|last| last.elapsed() > idle)
            .unwrap_or(false)
    }

    async fn test_all(&self) -> (Arc<Snapshot>, Vec<Option<Duration>>) {
        let _round = self.round.lock().await;
        let started = SystemTime::now();
        let snapshot = self.members.load();
        // A panic testing one member is that test's failure, not the
        // loop's.
        let tests = snapshot.members.iter().map(|m| async move {
            crate::runtime::scope::contain("group health test", self.test(&m.handler))
                .await
                .flatten()
        });
        let latencies = futures::future::join_all(tests).await;
        self.round_ended(snapshot, started, latencies)
    }

    /// Tests `member` at every URL at once; its latency, none if it
    /// failed. A pass outbound fails any connection: it is down, and not
    /// tested. Nor is a member that carries no stream, see `is_tested`,
    /// which the round then leaves as it was.
    async fn test(&self, member: &AnyOutboundHandler) -> Option<Duration> {
        if member.is_pass() || !is_tested(member) {
            return None;
        }
        let probes = &self.probes.probes;
        let tests = probes
            .iter()
            .map(|probe| probe.run(self.dns_client.clone(), member, self.timeout));
        let (results, latency) = run_tests(self.probes.policy, self.timeout, tests).await;
        for (probe, result) in probes.iter().zip(&results) {
            if let Err(e) = result {
                match probes.len() {
                    1 => debug!("[{}] test of [{}] failed: {}", self.tag, member.tag(), e),
                    _ => debug!(
                        "[{}] test of [{}] at {} failed: {}",
                        self.tag,
                        member.tag(),
                        probe.url(),
                        e
                    ),
                }
            }
        }
        latency
    }

    /// Ends a round of tests of `snapshot` begun at `started`: records
    /// its `latencies`, counts them toward the members' standings, and
    /// has the group choose. A member that is not tested, see `is_tested`,
    /// has no latency, and neither a check recorded nor a standing.
    fn round_ended(
        &self,
        snapshot: Arc<Snapshot>,
        started: SystemTime,
        latencies: Vec<Option<Duration>>,
    ) -> (Arc<Snapshot>, Vec<Option<Duration>>) {
        // The round's time is when it ended, as Mihomo's and sing-box's
        // histories have it, the same for every member.
        let at = SystemTime::now();
        // A member a connection found down since the round began stays
        // down: its test may have passed before.
        let latencies: Vec<Option<Duration>> = self.latencies.read(|tested| {
            snapshot
                .members
                .iter()
                .zip(latencies)
                .map(|(m, l)| match tested.get(&m.key) {
                    _ if !is_tested(&m.handler) => None,
                    Some(t) if t.latency.is_none() && t.at >= started => None,
                    _ => l,
                })
                .collect()
        });
        debug!(
            "[{}] tested: {}",
            self.tag,
            snapshot
                .members
                .iter()
                .zip(&latencies)
                .map(|(m, l)| match l {
                    Some(l) => format!("{}({}ms)", m.key.name, l.as_millis()),
                    None if is_tested(&m.handler) => format!("{}(failed)", m.key.name),
                    None => format!("{}(not tested)", m.key.name),
                })
                .collect::<Vec<_>>()
                .join(" ")
        );
        {
            // Those of members since gone are dropped, as their latencies,
            // and those of members no longer tested.
            let mut standings = self.standings.lock().unwrap_or_else(|e| e.into_inner());
            let mut before = std::mem::take(&mut *standings);
            for (m, l) in snapshot.members.iter().zip(&latencies) {
                if !is_tested(&m.handler) {
                    continue;
                }
                if let Some(standing) = before.remove(&m.key) {
                    standings.insert(m.key.clone(), standing);
                }
                Self::count(&mut standings, self.debounce, &m.key, l.is_some());
            }
            let any_tested = snapshot
                .members
                .iter()
                .any(|m| !m.handler.is_pass() && is_tested(&m.handler));
            let all_down = any_tested
                && snapshot
                    .members
                    .iter()
                    .filter(|m| !m.handler.is_pass() && is_tested(&m.handler))
                    .all(|m| standings.get(&m.key).is_some_and(|s| !s.up));
            self.all_down.store(all_down, Ordering::Relaxed);
        }
        // The failures counted asked for this round, or come before it;
        // forgotten before the round is seen to have ended, so that a
        // failure counted after its time is shown counts toward the next.
        if let Ok(mut f) = self.failures.lock() {
            f.reset();
        }
        self.latencies.replace(measured(&snapshot, &latencies, at));
        (self.on_tested)(self, &snapshot, &latencies);
        (snapshot, latencies)
    }

    /// A round of tests that began now, after anything marked down, and
    /// ended with `latencies`, for the members as they are now.
    #[cfg(test)]
    #[cfg_attr(
        not(any(
            feature = "outbound-fallback",
            feature = "outbound-urltest",
            feature = "outbound-load-balance",
            feature = "outbound-direct"
        )),
        allow(dead_code)
    )]
    pub(crate) fn round(&self, latencies: &[Option<Duration>]) {
        let started = SystemTime::now() + Duration::from_nanos(1);
        self.round_ended(self.members.load(), started, latencies.to_vec());
    }
}

/// A checker as the outbound manager keeps it, behind a trait object: a
/// checker's types lead back to the manager, and proving the manager
/// `Send` through them all overflows the compiler.
pub(crate) trait Kept: Send + Sync {
    fn checker(&self) -> &Checker;
}

impl Kept for Checker {
    fn checker(&self) -> &Checker {
        self
    }
}

/// What the API runs and feeds: the group's own checks.
#[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
#[async_trait::async_trait]
impl crate::app::outbound::selector::GroupChecks for Checker {
    async fn check(&self) -> Vec<(MemberKey, Option<Duration>)> {
        let (snapshot, latencies) = Checker::check(self).await;
        snapshot
            .members
            .iter()
            .map(|m| m.key.clone())
            .zip(latencies)
            .collect()
    }

    fn record(&self, member: &MemberKey, latency: Option<Duration>, at: SystemTime) {
        Checker::record(self, member, latency, at)
    }

    /// The first URL, as Mihomo shows the group's own.
    fn url(&self) -> String {
        self.probes.first().url().to_string()
    }

    fn expected_status(&self) -> String {
        self.probes.first().expected_status()
    }
}

/// The latencies of a round of tests of `snapshot`, ended at `at`, by
/// member: those of members since gone are dropped, and a member that is
/// not tested, see `is_tested`, has none.
fn measured(
    snapshot: &Snapshot,
    latencies: &[Option<Duration>],
    at: SystemTime,
) -> HashMap<MemberKey, Tested> {
    snapshot
        .members
        .iter()
        .zip(latencies)
        .filter(|(m, _)| is_tested(&m.handler))
        .map(|(m, l)| (m.key.clone(), Tested { latency: *l, at }))
        .collect()
}

#[cfg(feature = "outbound-fallback")]
fn is_up(tested: &HashMap<MemberKey, Tested>, member: &MemberKey) -> bool {
    tested.get(member).is_none_or(|t| t.latency.is_some())
}

async fn test_loop(checker: Weak<Checker>) {
    loop {
        let Some(c) = checker.upgrade() else {
            return;
        };
        if c.network.is_down() {
            debug!("[{}] the network is down, tests paused", c.tag);
        } else if c.forced.swap(false, Ordering::Relaxed) || !c.is_idle() {
            c.test_all().await;
        } else {
            debug!("[{}] not used lately, tests paused", c.tag);
        }
        let tested = Instant::now();
        let interval = c.interval;
        // Woken early by a failure, by use after a pause, or by a change of
        // network.
        let woken = tokio::time::timeout(interval, c.wake.notified())
            .await
            .is_ok();
        // A change of network is not a failure: no wait for it.
        let forced = c.forced.load(Ordering::Relaxed);
        drop(c);
        if woken && !forced {
            tokio::time::sleep_until(tested + MIN_RETEST.min(interval)).await;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::net::network::{ChangeReason, NetworkState};
    use crate::protocol::group::members::tests::{member, outbounds};
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn a_round_keeps_the_members_tested_and_only_them() {
        let ms = |v| Some(Duration::from_millis(v));
        let members = outbounds(&["a", "b", "c"]);
        let at = SystemTime::now();
        let before = measured(&members.load(), &[ms(10), None, ms(30)], at);
        assert_eq!(before.len(), 3);

        members.publish(vec![member(None, "c"), member(Some("p"), "d")]);
        let snapshot = members.load();
        let after = measured(&snapshot, &[None, ms(40)], at);
        assert_eq!(after.len(), 2);
        assert!(!after.contains_key(&MemberKey::outbound("a")));
        assert_eq!(after[&snapshot.members[0].key].latency, None);
        assert_eq!(after[&snapshot.members[1].key].latency, ms(40));
        assert_eq!(after[&snapshot.members[1].key].at, at);
    }

    #[cfg(feature = "outbound-fallback")]
    #[test]
    fn a_member_is_up_until_it_fails_a_test() {
        let members = outbounds(&["a", "b"]);
        let latencies = measured(
            &members.load(),
            &[Some(Duration::from_millis(10)), None],
            SystemTime::now(),
        );
        assert!(is_up(&latencies, &MemberKey::outbound("a")));
        assert!(!is_up(&latencies, &MemberKey::outbound("b")));
        // One new since the round is not tested yet.
        assert!(is_up(&latencies, &MemberKey::outbound("c")));
    }

    /// A member that carries UDP alone, which the tests' requests cannot
    /// go through: the rounds leave it not tested, and so up.
    #[cfg(feature = "outbound-fallback")]
    #[tokio::test]
    async fn a_member_that_carries_no_stream_is_not_tested_and_stays_up() {
        use crate::protocol::group::members::tests::one;
        let ms = Some(Duration::from_millis(10));
        let members = outbounds(&[]);
        members.publish(vec![member(None, "a"), one("u", false)]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let checker = checker(
            members.clone(),
            Debounce {
                fail_after: 2,
                recover_after: 3,
            },
            Box::new({
                let seen = seen.clone();
                move |_: &Checker, _: &Snapshot, latencies: &[Option<Duration>]| {
                    seen.lock().unwrap().push(latencies.to_vec())
                }
            }),
        );
        let (a, u) = (MemberKey::outbound("a"), MemberKey::outbound("u"));
        assert!(is_tested(&members.load().members[0].handler));
        assert!(!is_tested(&members.load().members[1].handler));
        for _ in 0..4 {
            // Its test gives nothing, whatever a round is told of it.
            checker.round(&[ms, None]);
            checker.round(&[None, ms]);
            assert!(checker.is_up(&u) && checker.passed(&u));
            assert_eq!(checker.standing(&u), None);
            assert_eq!(checker.latencies().get(&u), None);
        }
        assert!(!checker.passed(&a));
        assert_eq!(*seen.lock().unwrap().last().unwrap(), [None, None]);
        // A test of it through the API says nothing either, and does not
        // keep the group from choosing once the others were checked.
        let rounds = seen.lock().unwrap().len();
        checker.record(&u, None, SystemTime::now());
        assert!(checker.is_up(&u) && checker.standing(&u).is_none());
        assert_eq!(seen.lock().unwrap().len(), rounds);
        checker.record(&a, ms, SystemTime::now());
        assert_eq!(*seen.lock().unwrap().last().unwrap(), [ms, None]);
        // Once it carries a stream, under the same name, it is tested.
        members.publish(vec![member(None, "a"), member(None, "u")]);
        checker.round(&[ms, None]);
        assert!(!checker.passed(&u));
        // And its check and standing go when it no longer does.
        members.publish(vec![member(None, "a"), one("u", false)]);
        checker.round(&[ms, None]);
        assert!(checker.is_up(&u) && checker.passed(&u));
        assert_eq!(checker.standing(&u), None);
    }

    #[test]
    fn failures_count_within_the_window_of_the_first() {
        let window = Duration::from_secs(5);
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut f = Failures::default();
        assert!(!f.failed(at(0), window, 3));
        assert!(!f.failed(at(1000), window, 3));
        assert!(f.failed(at(4000), window, 3));
        // Each further one too, until the round they asked for.
        assert!(f.failed(at(4500), window, 3));
        f.reset();
        assert!(!f.failed(at(4600), window, 3));

        // Spread wider than the window: never enough.
        let mut f = Failures::default();
        assert!(!f.failed(at(0), window, 2));
        assert!(!f.failed(at(5001), window, 2));
        assert!(f.failed(at(6000), window, 2));
        assert!(!f.failed(at(11002), window, 2));

        // One is enough when one is the most.
        assert!(Failures::default().failed(at(0), window, 1));
    }

    /// A checker of `members`, debounced so, that tests nothing by itself:
    /// the network is down. Its rounds are `Checker::round`'s.
    pub(crate) fn checker(
        members: Arc<Members>,
        debounce: Debounce,
        on_tested: OnTested,
    ) -> Arc<Checker> {
        let network = Network::default();
        network.detected(NetworkState::default(), ChangeReason::State);
        let (checker, abort) = with(members, &network, None, debounce, on_tested);
        abort.abort();
        checker
    }

    /// A checker of `members` that tests them, on a network that is up.
    #[cfg(feature = "outbound-urltest")]
    pub(crate) fn running(members: Arc<Members>, on_tested: OnTested) -> Arc<Checker> {
        let network = Network::default();
        network.detected(on("en0"), ChangeReason::State);
        with(members, &network, None, Default::default(), on_tested).0
    }

    /// A checker of no members, which counts its rounds, on `network`.
    fn counting(network: &Network, idle: Option<Duration>) -> (Arc<Checker>, Arc<AtomicUsize>) {
        let rounds = Arc::new(AtomicUsize::new(0));
        let (checker, _) = with(
            outbounds(&[]),
            network,
            idle,
            Default::default(),
            Box::new({
                let rounds = rounds.clone();
                move |_, _, _| {
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            }),
        );
        (checker, rounds)
    }

    /// A DNS client of defaults, which nothing here asks.
    pub(crate) fn dns() -> SyncDnsClient {
        crate::app::dns::DnsClient::new(
            &Default::default(),
            Arc::new(crate::net::DialDefaults::default()),
            &Default::default(),
        )
        .unwrap()
        .into_shared()
    }

    fn with(
        members: Arc<Members>,
        network: &Network,
        idle: Option<Duration>,
        debounce: Debounce,
        on_tested: OnTested,
    ) -> (Arc<Checker>, AbortHandle) {
        let dns_client = dns();
        let probe = HttpProbe::new(
            "http://example.com/",
            dns_client.clone(),
            &Default::default(),
        )
        .unwrap();
        Checker::new(
            "t",
            members,
            probe.into(),
            dns_client,
            network.clone(),
            DEFAULT_INTERVAL,
            DEFAULT_TIMEOUT,
            DEFAULT_MAX_FAILED_TIMES,
            idle,
            debounce,
            on_tested,
        )
    }

    #[test]
    fn a_standing_turns_after_enough_rounds_in_a_row() {
        let d = Debounce {
            fail_after: 2,
            recover_after: 3,
        };
        let mut s = Standing::first(true);
        // One failed round of two: still up; a pass forgets it.
        assert!(!s.counted(false, d));
        assert_eq!((s.up, s.against), (true, 1));
        assert!(!s.counted(true, d));
        assert_eq!((s.up, s.against), (true, 0));
        assert!(!s.counted(false, d));
        assert!(s.counted(false, d));
        assert_eq!((s.up, s.against), (false, 0));
        // Down: three passed in a row bring it back, a failure in between
        // starts them again.
        assert!(!s.counted(true, d));
        assert!(!s.counted(true, d));
        assert!(!s.counted(false, d));
        assert_eq!((s.up, s.against), (false, 0));
        assert!(!s.counted(true, d));
        assert!(!s.counted(true, d));
        assert_eq!(s.against, 2);
        assert!(s.counted(true, d));
        assert_eq!((s.up, s.against), (true, 0));
        // By default each round turns it.
        let d = Debounce::default();
        assert!(s.counted(false, d));
        assert!(s.counted(true, d));
        assert!(!s.counted(true, d));
    }

    #[cfg(feature = "outbound-fallback")]
    #[tokio::test]
    async fn a_checker_counts_rounds_toward_its_members_standings() {
        let ms = Some(Duration::from_millis(10));
        let members = outbounds(&["a", "b"]);
        let checker = checker(
            members.clone(),
            Debounce {
                fail_after: 2,
                recover_after: 3,
            },
            Box::new(|_, _, _| ()),
        );
        let (a, b) = (MemberKey::outbound("a"), MemberKey::outbound("b"));
        // Untested, both are up; the first round says what each is.
        assert!(checker.is_up(&a) && checker.is_up(&b));
        checker.round(&[ms, None]);
        assert!(checker.is_up(&a));
        assert!(!checker.is_up(&b));
        // [a] fails one round: it still stands, though it failed its last
        // test.
        checker.round(&[None, ms]);
        assert!(checker.is_up(&a) && !checker.passed(&a));
        assert_eq!(checker.standing(&a).unwrap().against, 1);
        assert!(!checker.is_up(&b) && checker.passed(&b));
        checker.round(&[None, ms]);
        assert!(!checker.is_up(&a));
        assert!(!checker.is_up(&b));
        checker.round(&[ms, ms]);
        assert!(checker.is_up(&b));
        // Marked down, at once, whatever `fail_after`; and three rounds to
        // come back, as after failed ones.
        assert!(checker.mark_down(&b));
        assert!(!checker.mark_down(&b));
        assert!(!checker.is_up(&b) && !checker.passed(&b));
        for _ in 0..2 {
            checker.round(&[ms, ms]);
            assert!(!checker.is_up(&b));
        }
        checker.round(&[ms, ms]);
        assert!(checker.is_up(&b));
        // A test through the API counts as a round of its member.
        checker.record(&b, None, SystemTime::now());
        checker.record(&b, None, SystemTime::now());
        assert!(!checker.is_up(&b));
        // A member gone is forgotten: back, it is untested.
        members.publish(vec![crate::protocol::group::members::tests::member(
            None, "a",
        )]);
        checker.round(&[ms]);
        members.publish(vec![
            crate::protocol::group::members::tests::member(None, "a"),
            crate::protocol::group::members::tests::member(None, "b"),
        ]);
        assert!(checker.standing(&b).is_none() && checker.is_up(&b));
    }

    fn on(interface: &str) -> NetworkState {
        NetworkState {
            interface: Some(interface.into()),
            ..Default::default()
        }
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_of_network_tests_at_once_idle_as_the_group_is() {
        let network = Network::default();
        network.detected(on("en0"), ChangeReason::State);
        let (checker, rounds) = counting(&network, Some(Duration::from_secs(1)));
        settle().await;
        assert_eq!(rounds.load(Ordering::Relaxed), 1);
        tokio::time::sleep(Duration::from_secs(10)).await;
        // Idle: the tick passes it by.
        tokio::time::sleep(DEFAULT_INTERVAL).await;
        assert_eq!(rounds.load(Ordering::Relaxed), 1);
        network.detected(on("en1"), ChangeReason::State);
        checker.network_changed();
        // Twice, as a group that is both stream and datagram hears it.
        checker.network_changed();
        settle().await;
        assert_eq!(rounds.load(Ordering::Relaxed), 2);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(rounds.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_tested_while_the_network_is_down() {
        let network = Network::default();
        network.detected(on("en0"), ChangeReason::State);
        let (checker, rounds) = counting(&network, None);
        settle().await;
        assert_eq!(rounds.load(Ordering::Relaxed), 1);
        network.detected(NetworkState::default(), ChangeReason::State);
        checker.network_changed();
        checker.retest();
        // Between two ticks: only the change can test before the next.
        tokio::time::sleep(DEFAULT_INTERVAL * 3 + Duration::from_secs(30)).await;
        assert_eq!(rounds.load(Ordering::Relaxed), 1);
        // Back: tested at once.
        network.detected(on("en0"), ChangeReason::State);
        checker.network_changed();
        settle().await;
        assert_eq!(rounds.load(Ordering::Relaxed), 2);
    }

    #[cfg(any(feature = "outbound-urltest", feature = "outbound-fallback"))]
    #[tokio::test(start_paused = true)]
    async fn a_success_after_every_member_failed_wakes_a_retest() {
        let network = Network::default();
        network.detected(on("en0"), ChangeReason::State);
        let rounds = Arc::new(AtomicUsize::new(0));
        let (checker, _abort) = with(
            outbounds(&["a", "b"]),
            &network,
            None,
            Default::default(),
            Box::new({
                let rounds = rounds.clone();
                move |_, _, _| {
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            }),
        );
        settle().await;
        assert_eq!(rounds.load(Ordering::Relaxed), 1);

        // Both tested members fail their probe (`AllDown`), arming `all_down`;
        // past `MIN_RETEST`, one real connection succeeding wakes a recovery
        // round without waiting for `DEFAULT_INTERVAL`.
        tokio::time::sleep(MIN_RETEST + Duration::from_secs(1)).await;
        assert_eq!(rounds.load(Ordering::Relaxed), 1);
        checker.succeeded();
        settle().await;
        assert_eq!(rounds.load(Ordering::Relaxed), 2);
    }

    /// A test of a URL that answers after `ms`.
    fn answers(ms: u64) -> BoxFuture<'static, anyhow::Result<Duration>> {
        let latency = Duration::from_millis(ms);
        async move {
            tokio::time::sleep(latency).await;
            Ok(latency)
        }
        .boxed()
    }

    /// A test of a URL whose host never answers.
    fn silent() -> BoxFuture<'static, anyhow::Result<Duration>> {
        futures::future::pending().boxed()
    }

    /// A test of a URL that is refused.
    fn refused() -> BoxFuture<'static, anyhow::Result<Duration>> {
        futures::future::ready(Err(anyhow::anyhow!("refused"))).boxed()
    }

    /// The latency a member's `tests` give it under `policy`, and how long
    /// they took.
    async fn verdict(
        policy: UrlPolicy,
        tests: Vec<BoxFuture<'static, anyhow::Result<Duration>>>,
    ) -> (Option<Duration>, Duration) {
        let start = Instant::now();
        let (_, latency) = run_tests(policy, DEFAULT_TIMEOUT, tests).await;
        (latency, start.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn under_any_a_member_passes_when_one_url_answers() {
        let ms = |v| Some(Duration::from_millis(v));
        // The other's host never answers: the round waits out its timeout,
        // no more.
        let (latency, took) = verdict(UrlPolicy::Any, vec![answers(30), silent()]).await;
        assert_eq!((latency, took), (ms(30), DEFAULT_TIMEOUT));
        // The first that answered gives the latency.
        assert_eq!(
            verdict(UrlPolicy::Any, vec![silent(), answers(40)]).await.0,
            ms(40)
        );
        assert_eq!(
            verdict(UrlPolicy::Any, vec![refused(), answers(40), answers(10)])
                .await
                .0,
            ms(40)
        );
        assert_eq!(
            verdict(UrlPolicy::Any, vec![refused(), silent()]).await.0,
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn under_all_every_url_must_answer() {
        let ms = |v| Some(Duration::from_millis(v));
        assert_eq!(
            verdict(UrlPolicy::All, vec![answers(30), silent()]).await,
            (None, DEFAULT_TIMEOUT)
        );
        assert_eq!(
            verdict(UrlPolicy::All, vec![answers(30), refused()])
                .await
                .0,
            None
        );
        // At once, not one after the other; the first URL's latency.
        assert_eq!(
            verdict(UrlPolicy::All, vec![answers(50), answers(30)]).await,
            (ms(50), Duration::from_millis(50))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_url_is_its_own_test_under_either_policy() {
        for policy in [UrlPolicy::Any, UrlPolicy::All] {
            assert_eq!(
                verdict(policy, vec![answers(30)]).await,
                (Some(Duration::from_millis(30)), Duration::from_millis(30))
            );
            assert_eq!(verdict(policy, vec![refused()]).await.0, None);
            assert_eq!(
                verdict(policy, vec![silent()]).await,
                (None, DEFAULT_TIMEOUT)
            );
        }
    }
}
